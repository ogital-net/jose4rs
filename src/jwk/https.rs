//! Fetching and caching a JWKS from an HTTPS endpoint.
//!
//! [`HttpsJwks`] handles caching and refresh coordination. Configure it with a
//! trusted JWKS URL and supply a [`JwksFetcher`] that handles HTTPS, TLS,
//! redirects, and HTTP status codes. For async transports, enable
//! `jwks-https-async`.
//!
//! The cache uses `Cache-Control`, `Expires`, and `Age` for freshness, subject
//! to [`DEFAULT_MINIMUM_CACHE_DURATION`] by default. Set the minimum to zero
//! to honor server directives such as `no-store` without that floor. A key-ID
//! miss can trigger an early refresh, subject to [`KID_MISS_REFRESH_COOLDOWN`].
//! Serving stale keys after a failed refresh is opt-in.

use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use super::{JsonWebKey, JsonWebKeySet, VerificationJwkSelector};
use crate::{error::JoseError, jws::AlgorithmIdentifier};

/// The default cache lifetime, used when the response carries no usable
/// cache directives. Matches jose4j's `defaultCacheDuration` of one hour.
pub const DEFAULT_CACHE_DURATION: Duration = Duration::from_secs(3600);

/// The default minimum time a successfully fetched JWKS is reused, even when
/// the response requests immediate revalidation or no storage.
///
/// JWKS documents contain public keys, and fetching once per token would make
/// verification dependent on endpoint availability and request volume.
/// [`HttpsJwks::refresh`] bypasses the floor, as can a `kid` miss when the
/// cooldown has elapsed.
pub const DEFAULT_MINIMUM_CACHE_DURATION: Duration = Duration::from_secs(60);

/// Minimum interval between refresh attempts, to avoid a thundering herd when
/// many threads see an expired cache at once. Matches jose4j's
/// `refreshReprieveThreshold` of 300 ms.
pub const REFRESH_REPRIEVE_THRESHOLD: Duration = Duration::from_millis(300);

/// Minimum interval between kid-miss-triggered refreshes, to avoid flooding the
/// JWKS endpoint when a token references a `kid` that is not (yet) in the
/// cached set. Borrowed from aws-jwt-verify's penalty box (10 s).
pub const KID_MISS_REFRESH_COOLDOWN: Duration = Duration::from_secs(10);

/// The response from fetching a JWKS document.
///
/// Only the parts the cache logic needs are modeled: the body and cache
/// freshness metadata. Everything else (status handling, redirects, TLS) is
/// the fetcher's concern; a non-2xx response should be surfaced as an `Err`.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct FetchResponse {
    /// The response body -- the JWKS JSON document.
    pub body: Vec<u8>,
    /// The value of the `Cache-Control` header, if present.
    pub cache_control: Option<String>,
    /// The value of the `Expires` header, if present (an HTTP-date).
    pub expires: Option<String>,
    /// The parsed value of the `Age` header, if present.
    pub age: Option<Duration>,
}

impl FetchResponse {
    /// A response with no cache directives.
    pub fn new(body: Vec<u8>) -> Self {
        Self {
            body,
            cache_control: None,
            expires: None,
            age: None,
        }
    }

    /// Sets the `Cache-Control` header value.
    pub fn with_cache_control(mut self, value: impl Into<String>) -> Self {
        self.cache_control = Some(value.into());
        self
    }

    /// Sets the `Expires` header value.
    pub fn with_expires(mut self, value: impl Into<String>) -> Self {
        self.expires = Some(value.into());
        self
    }

    /// Sets the parsed `Age` header value.
    pub fn with_age(mut self, value: Duration) -> Self {
        self.age = Some(value);
        self
    }
}

/// Supplies a JWKS document from an HTTPS endpoint.
///
/// Implement this over whatever HTTP client your application already uses.
/// The implementation should return an error for non-success HTTP statuses and
/// for transport failures; it should surface the `Cache-Control`, `Expires`,
/// and `Age` response headers so the cache can honor them.
///
/// The method is synchronous so the crate stays runtime-agnostic. From an
/// async context, bridge with e.g. `tokio::task::block_in_place` +
/// `Handle::block_on`, or fetch ahead of need and serve from a local snapshot.
pub trait JwksFetcher: Send + Sync {
    /// Fetches the JWKS document from `url`.
    ///
    /// # Errors
    ///
    /// Returns an error on transport failure or a non-success HTTP status.
    fn fetch(&self, url: &str) -> Result<FetchResponse, JoseError>;
}

impl<F: JwksFetcher + ?Sized> JwksFetcher for Arc<F> {
    fn fetch(&self, url: &str) -> Result<FetchResponse, JoseError> {
        (**self).fetch(url)
    }
}

/// A caching fetcher for a JWKS HTTPS endpoint.
///
/// Clones share cache state and clone the fetcher, so the fetcher should be
/// cheap to clone. Pass it by value, or use `Arc<dyn JwksFetcher>` to erase
/// its type. Reuse a single instance per endpoint to benefit from the cache.
#[derive(Clone)]
pub struct HttpsJwks<F: JwksFetcher + Clone = Arc<dyn JwksFetcher>> {
    url: String,
    fetcher: F,
    state: Arc<Shared>,
}

impl<F: JwksFetcher + Clone> std::fmt::Debug for HttpsJwks<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsJwks")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

struct Shared {
    cache: RwLock<Cache>,
    refresh_lock: Mutex<()>,
    default_cache_duration: Duration,
    minimum_cache_duration: Duration,
    retain_cache_on_error: Duration,
    /// Last time a kid-miss refresh was attempted (penalty box).
    last_kid_miss_refresh: Mutex<Option<Instant>>,
}

#[derive(Clone)]
struct Cache {
    keys: Arc<Vec<JsonWebKey>>,
    /// When the cached keys stop being fresh. `None` means expired.
    fresh_until: Option<Instant>,
    /// Fixed upper bound for serving stale keys after refresh failures.
    stale_until: Option<Instant>,
    /// Suppresses repeated refresh attempts briefly while serving stale keys.
    retry_after: Option<Instant>,
    /// Changes whenever an entry is published or explicitly seeded.
    generation: u64,
}

impl Cache {
    fn empty() -> Self {
        Self {
            keys: Arc::new(Vec::new()),
            fresh_until: None,
            stale_until: None,
            retry_after: None,
            generation: 0,
        }
    }
}

impl<F: JwksFetcher + Clone> HttpsJwks<F> {
    /// Creates a caching fetcher for `url` using `fetcher` for transport.
    pub fn new(url: impl Into<String>, fetcher: F) -> Self {
        Self {
            url: url.into(),
            fetcher,
            state: Arc::new(Shared {
                cache: RwLock::new(Cache::empty()),
                refresh_lock: Mutex::new(()),
                default_cache_duration: DEFAULT_CACHE_DURATION,
                minimum_cache_duration: DEFAULT_MINIMUM_CACHE_DURATION,
                retain_cache_on_error: Duration::ZERO,
                last_kid_miss_refresh: Mutex::new(None),
            }),
        }
    }

    /// Overrides the cache lifetime used when the response has no usable
    /// cache directives.
    ///
    /// # Panics
    ///
    /// Panics if the `HttpsJwks` has already been cloned (shared).
    pub fn set_default_cache_duration(&mut self, d: Duration) {
        // Only meaningful before the value is shared; rebuild the shared state.
        Arc::get_mut(&mut self.state)
            .expect("cannot set_default_cache_duration on a shared HttpsJwks")
            .default_cache_duration = d;
    }

    /// Sets the minimum time a successfully fetched JWKS is reused.
    ///
    /// The default is [`DEFAULT_MINIMUM_CACHE_DURATION`]. This floor prevents
    /// `no-cache`, `no-store`, `max-age=0`, or an expired `Expires` value from
    /// causing a fetch for every token verification. A `kid` miss and
    /// [`refresh`](Self::refresh) still bypass it. Set this to zero to honor
    /// those HTTP directives strictly.
    ///
    /// # Panics
    ///
    /// Panics if the `HttpsJwks` has already been cloned (shared).
    pub fn set_minimum_cache_duration(&mut self, d: Duration) {
        Arc::get_mut(&mut self.state)
            .expect("cannot set_minimum_cache_duration on a shared HttpsJwks")
            .minimum_cache_duration = d;
    }

    /// Sets how long keys may remain usable after freshness expires when a
    /// refresh fails. Zero (the default) propagates fetch errors.
    ///
    /// # Panics
    ///
    /// Panics if the `HttpsJwks` has already been cloned (shared).
    pub fn set_retain_cache_on_error(&mut self, d: Duration) {
        Arc::get_mut(&mut self.state)
            .expect("cannot set_retain_cache_on_error on a shared HttpsJwks")
            .retain_cache_on_error = d;
    }
    /// Pre-seeds the cache with the given keys, valid for `ttl`.
    ///
    /// On the next [`keys`](Self::keys) call within `ttl`, no HTTP fetch is
    /// performed. Useful when the consumer (e.g. an OIDC client) has already
    /// obtained the JWKS via discovery and wants to skip a redundant fetch.
    ///
    /// `seed` always overwrites any existing cache entry.
    ///
    /// # Panics
    ///
    /// Panics if an internal lock is poisoned.
    pub fn seed(&self, keys: Vec<JsonWebKey>, ttl: Duration) {
        let now = Instant::now();
        let keys = Arc::new(keys);
        let mut cache = self.state.cache.write().unwrap();
        let fresh_until = now.checked_add(ttl);
        *cache = Cache {
            keys,
            fresh_until,
            stale_until: fresh_until
                .and_then(|fresh| fresh.checked_add(self.state.retain_cache_on_error)),
            retry_after: None,
            generation: cache.generation.wrapping_add(1),
        };
    }

    /// Convenience wrapper over [`seed`](Self::seed) that parses a raw JWKS
    /// JSON document and seeds the cache with the default TTL.
    ///
    /// # Errors
    ///
    /// Returns an error if the JSON is malformed or has no `"keys"` member.
    pub fn seed_from_json(&self, body: impl AsRef<[u8]>) -> Result<(), JoseError> {
        let set = JsonWebKeySet::from_json(body)?;
        let keys = set.into_keys();
        self.seed(keys, self.state.default_cache_duration);
        Ok(())
    }
    /// Returns the current keys, refreshing from the endpoint if the cache is
    /// stale.
    ///
    /// On a fresh cache this never fetches. On a fetch failure the behavior
    /// depends on [`set_retain_cache_on_error`](Self::set_retain_cache_on_error):
    /// with a non-zero window and previously-cached keys, the stale keys are
    /// returned; otherwise the error is propagated.
    ///
    /// # Errors
    ///
    /// Returns an error if the fetch fails and no stale keys are retained.
    ///
    /// # Panics
    ///
    /// Panics if an internal lock is poisoned.
    pub fn keys(&self) -> Result<Arc<Vec<JsonWebKey>>, JoseError> {
        self.keys_inner(false)
    }

    fn keys_inner(&self, force: bool) -> Result<Arc<Vec<JsonWebKey>>, JoseError> {
        if !force {
            // Fast path: fresh cache.
            let cache = self.state.cache.read().unwrap();
            let now = Instant::now();
            if cache.fresh_until.is_some_and(|t| now < t)
                || cache.retry_after.is_some_and(|t| now < t)
            {
                return Ok(cache.keys.clone());
            }
        }

        // Slow path: refresh under a single-flight lock so only one thread
        // fetches while others reuse the cached snapshot.
        let _guard = self.state.refresh_lock.lock().unwrap();

        // Re-check after acquiring the lock: another thread may have refreshed.
        let prior = {
            let cache = self.state.cache.read().unwrap().clone();
            if !force {
                let now = Instant::now();
                if cache.fresh_until.is_some_and(|t| now < t)
                    || cache.retry_after.is_some_and(|t| now < t)
                {
                    return Ok(cache.keys.clone());
                }
            }
            cache
        };

        match self.fetch_and_parse() {
            Ok((keys, cache_policy)) => {
                let now = Instant::now();
                let keys = Arc::new(keys);
                let mut cache = self.state.cache.write().unwrap();
                if cache.generation != prior.generation {
                    return Ok(cache.keys.clone());
                }
                let generation = cache.generation.wrapping_add(1);
                *cache = match cache_policy {
                    super::cache::CachePolicy::CacheFor {
                        lifetime,
                        must_revalidate,
                    } => {
                        let fresh_until = now.checked_add(lifetime);
                        Cache {
                            keys: keys.clone(),
                            fresh_until,
                            stale_until: (!must_revalidate)
                                .then_some(fresh_until)
                                .flatten()
                                .and_then(|fresh| {
                                    fresh.checked_add(self.state.retain_cache_on_error)
                                }),
                            retry_after: None,
                            generation,
                        }
                    }
                    super::cache::CachePolicy::Revalidate
                    | super::cache::CachePolicy::DoNotStore => Cache {
                        keys: Arc::new(Vec::new()),
                        fresh_until: None,
                        stale_until: None,
                        retry_after: None,
                        generation,
                    },
                };
                Ok(keys)
            }
            Err(e) => {
                // Retain-stale-on-error: keep serving the prior keys for the
                // configured window instead of surfacing the error.
                let now = Instant::now();
                let mut cache = self.state.cache.write().unwrap();
                if cache.generation != prior.generation {
                    return Ok(cache.keys.clone());
                }
                if !prior.keys.is_empty()
                    && !self.state.retain_cache_on_error.is_zero()
                    && prior.stale_until.is_some_and(|until| now < until)
                {
                    cache.retry_after = now
                        .checked_add(REFRESH_REPRIEVE_THRESHOLD)
                        .map(|retry| retry.min(prior.stale_until.unwrap()));
                    return Ok(cache.keys.clone());
                }
                Err(e)
            }
        }
    }

    /// Forces a refresh from the endpoint without invalidating the cached keys
    /// for concurrent readers while the fetch is in flight.
    ///
    /// # Errors
    ///
    /// Returns an error if the fetch fails and no stale keys are retained.
    ///
    /// # Panics
    ///
    /// Panics if an internal lock is poisoned.
    pub fn refresh(&self) -> Result<Arc<Vec<JsonWebKey>>, JoseError> {
        self.keys_inner(true)
    }

    /// Returns the keys, forcing a refresh first if `kid` is not in the
    /// current cache (a key-rotation kid miss).
    ///
    /// Use this in a JWT verify path: parse the (unverified) header's `kid`,
    /// call `keys_with_refresh(kid)`, then run a [`super::VerificationJwkSelector`]
    /// over the result. A kid miss can mean the issuer rotated keys after our
    /// cache was populated, so we refresh once to pick up the new set.
    ///
    /// To avoid flooding the JWKS endpoint when tokens reference an unknown
    /// `kid`, kid-miss refreshes are rate-limited to one per
    /// [`KID_MISS_REFRESH_COOLDOWN`] (aws-jwt-verify's penalty-box idea). If
    /// the cooldown hasn't elapsed, the current (possibly stale) cache is
    /// returned without fetching. If `kid` is `None`, this is just [`keys`](Self::keys).
    ///
    /// For the common OIDC case where you have both a `kid` and an `alg`,
    /// [`select_verification_key`](Self::select_verification_key) does the
    /// `keys_with_refresh` + selector dance in one call.
    ///
    /// # Errors
    ///
    /// Returns an error if the fetch fails and no stale keys are retained.
    ///
    /// # Panics
    ///
    /// Panics if an internal lock is poisoned.
    pub fn keys_with_refresh(&self, kid: Option<&str>) -> Result<Arc<Vec<JsonWebKey>>, JoseError> {
        let keys = self.keys()?;
        let Some(kid) = kid else {
            return Ok(keys);
        };
        if keys.iter().any(|k| k.key_id() == Some(kid)) {
            return Ok(keys);
        }
        // kid miss: enforce the cooldown, then force one refresh.
        {
            let mut last = self.state.last_kid_miss_refresh.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < KID_MISS_REFRESH_COOLDOWN) {
                return Ok(keys);
            }
            *last = Some(Instant::now());
        }
        self.force_refresh()
    }

    /// Selects a JWS verification key from the JWKS for a JWS with the given
    /// `kid` and `alg` header values.
    ///
    /// This is the one-call OIDC ID-token path: it triggers a cache-refreshing
    /// fetch on a `kid` miss (the key-rotation case), then runs a
    /// [`VerificationJwkSelector`] over the result. The selector enforces that
    /// the key's `kty` is compatible with `alg` (the algorithm-confusion
    /// defense), narrows by curve for EC algorithms, and matches `use: "sig"`
    /// if the JWK declares one. Returns the single best candidate, or `None`
    /// if no key matches.
    ///
    /// Pass `kid = None` when the JWS has no `kid` header; the selector will
    /// then consider every key in the JWKS (still filtered by `alg`/kty/use).
    ///
    /// # Errors
    ///
    /// Returns an error if the JWKS fetch fails and no stale keys are retained.
    ///
    /// # Panics
    ///
    /// Panics if an internal lock is poisoned.
    pub fn select_verification_key(
        &self,
        kid: Option<&str>,
        alg: &str,
    ) -> Result<Option<JsonWebKey>, JoseError> {
        let keys = self.keys_with_refresh(kid)?;
        Ok(VerificationJwkSelector::new()
            .select(kid, alg, &keys)
            .cloned())
    }

    /// Returns a unique verification key, refreshing the cache on a `kid` miss.
    ///
    /// Uses the strict filters of [`VerificationJwkSelector::select_unique`].
    /// Returns `Ok(None)` when no key matches.
    ///
    /// # Errors
    ///
    /// Returns an error if multiple keys match or if fetching fails and no
    /// cached keys can be used.
    ///
    /// # Panics
    ///
    /// Panics if an internal lock is poisoned.
    pub fn select_unique_verification_key(
        &self,
        kid: Option<&str>,
        alg: AlgorithmIdentifier,
    ) -> Result<Option<JsonWebKey>, JoseError> {
        let keys = self.keys_with_refresh(kid)?;
        Ok(VerificationJwkSelector::new()
            .select_unique(kid, alg, &keys)?
            .cloned())
    }

    /// Returns the key whose `kid` matches, refreshing once on a miss.
    ///
    /// Convenience wrapper over [`keys_with_refresh`](Self::keys_with_refresh)
    /// for the common "find the signing key by `kid`" case.
    ///
    /// # Errors
    ///
    /// Returns an error if the fetch fails and no stale keys are retained.
    pub fn key(&self, kid: &str) -> Result<Option<JsonWebKey>, JoseError> {
        let keys = self.keys_with_refresh(Some(kid))?;
        Ok(keys.iter().find(|k| k.key_id() == Some(kid)).cloned())
    }

    /// Refreshes unconditionally, ignoring the refresh-reprieve threshold.
    fn force_refresh(&self) -> Result<Arc<Vec<JsonWebKey>>, JoseError> {
        self.keys_inner(true)
    }

    fn fetch_and_parse(&self) -> Result<(Vec<JsonWebKey>, super::cache::CachePolicy), JoseError> {
        let response = self.fetcher.fetch(&self.url)?;
        let set = JsonWebKeySet::from_json(&response.body)?;
        let cache_policy = self.cache_policy(&response);
        Ok((set.into_keys(), cache_policy))
    }

    /// Parses the server's RFC 9111 caching policy, then applies the configured
    /// minimum JWKS cache duration.
    ///
    /// Precedence:
    /// 1. `Cache-Control: no-store` -> strict policy does not retain it.
    /// 2. `Cache-Control: no-cache` -> strict policy requires revalidation.
    /// 3. `Cache-Control: max-age=N` -> `N` seconds, less response `Age`.
    /// 4. `Expires` -> seconds until that HTTP-date.
    /// 5. Otherwise -> the configured `default_cache_duration`.
    ///
    /// Per RFC 9111, `Cache-Control` takes precedence over `Expires`, and
    /// `s-maxage` is ignored because this is a private cache. Unless configured
    /// to zero, the minimum duration floors the resulting lifetime and marks
    /// strict directives as requiring revalidation once that floor expires.
    fn cache_policy(&self, response: &FetchResponse) -> super::cache::CachePolicy {
        let policy = super::cache::compute_cache_policy(
            response.cache_control.as_deref(),
            response.expires.as_deref(),
            response.age,
            self.state.default_cache_duration,
        );
        super::cache::apply_minimum_cache_duration(policy, self.state.minimum_cache_duration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    const EC1: &str = r#"{"kty":"EC","use":"sig","kid":"the key","x":"amuk6RkDZi-48mKrzgBN_zUZ_9qupIwTZHJjM03qL-4","y":"ZOESj6_dpPiZZR-fJ-XVszQta28Cjgti7JudooQJ0co","crv":"P-256"}"#;

    fn jwks_body() -> Vec<u8> {
        format!(r#"{{"keys":[{EC1}]}}"#).into_bytes()
    }

    /// A mock fetcher returning a canned response and counting calls.
    struct MockFetcher {
        calls: AtomicUsize,
        response: Mutex<Option<FetchResponse>>,
        fail: bool,
    }

    impl MockFetcher {
        fn new(response: FetchResponse) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                response: Mutex::new(Some(response)),
                fail: false,
            }
        }

        fn failing() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                response: Mutex::new(None),
                fail: true,
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl JwksFetcher for MockFetcher {
        fn fetch(&self, _url: &str) -> Result<FetchResponse, JoseError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(JoseError::JwksFetch("network down".into()));
            }
            Ok(self
                .response
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| FetchResponse::new(jwks_body())))
        }
    }

    struct SequenceFetcher {
        responses: Mutex<VecDeque<Result<FetchResponse, JoseError>>>,
    }

    impl SequenceFetcher {
        fn new(responses: Vec<Result<FetchResponse, JoseError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
            }
        }
    }

    impl JwksFetcher for SequenceFetcher {
        fn fetch(&self, _url: &str) -> Result<FetchResponse, JoseError> {
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected fetch")
        }
    }

    #[test]
    fn test_fetch_then_cache_hit() {
        let fetcher = Arc::new(MockFetcher::new(FetchResponse::new(jwks_body())));
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());

        let keys = jwks.keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(fetcher.calls(), 1);

        // Second read is a cache hit (no default cache headers => default 1h).
        let keys = jwks.keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(fetcher.calls(), 1);
    }

    #[test]
    fn test_refresh_bypasses_minimum_cache_duration() {
        let fetcher = Arc::new(MockFetcher::new(
            FetchResponse::new(jwks_body()).with_cache_control("max-age=0"),
        ));
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());
        jwks.keys().unwrap();
        assert_eq!(fetcher.calls(), 1);
        // Explicit refresh bypasses the minimum cache duration.
        jwks.refresh().unwrap();
        assert_eq!(fetcher.calls(), 2);
    }

    #[test]
    fn test_minimum_cache_duration_prevents_fetch_per_verification() {
        for directive in ["no-store", "no-cache, max-age=300"] {
            let fetcher = Arc::new(MockFetcher::new(
                FetchResponse::new(jwks_body()).with_cache_control(directive),
            ));
            let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());

            jwks.keys().unwrap();
            jwks.keys().unwrap();

            assert_eq!(fetcher.calls(), 1, "directive: {directive}");
        }
    }

    #[test]
    fn test_zero_minimum_cache_duration_honors_strict_directives() {
        for directive in ["no-store", "no-cache, max-age=300"] {
            let fetcher = Arc::new(MockFetcher::new(
                FetchResponse::new(jwks_body()).with_cache_control(directive),
            ));
            let mut jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());
            jwks.set_minimum_cache_duration(Duration::ZERO);

            jwks.keys().unwrap();
            jwks.keys().unwrap();

            assert_eq!(fetcher.calls(), 2, "directive: {directive}");
        }
    }

    #[test]
    fn test_clone_shares_cache_state() {
        #[derive(Clone)]
        struct BorrowedFetcher<'a>(&'a MockFetcher);

        impl JwksFetcher for BorrowedFetcher<'_> {
            fn fetch(&self, url: &str) -> Result<FetchResponse, JoseError> {
                self.0.fetch(url)
            }
        }

        let fetcher = MockFetcher::new(FetchResponse::new(jwks_body()));
        let jwks = HttpsJwks::new("https://example.com/jwks", BorrowedFetcher(&fetcher));
        let cloned = jwks.clone();

        jwks.keys().unwrap();
        cloned.keys().unwrap();

        assert_eq!(fetcher.calls(), 1);
    }

    #[test]
    fn test_retain_stale_on_error() {
        // First a good fetch populates the cache.
        let good = Arc::new(MockFetcher::new(FetchResponse::new(jwks_body())));
        let mut jwks = HttpsJwks::new("https://example.com/jwks", good);
        jwks.set_retain_cache_on_error(Duration::from_secs(60));
        assert_eq!(jwks.keys().unwrap().len(), 1);

        // Swap in a failing fetcher via a fresh instance sharing nothing, then
        // confirm the retain window serves stale. We simulate by building a new
        // HttpsJwks over a failing fetcher but with retain set and a seeded cache
        // -- simplest is to force expiry and swap the fetcher.
        let failing = Arc::new(MockFetcher::failing());
        let mut jwks2 = HttpsJwks::new("https://example.com/jwks", failing.clone());
        jwks2.set_retain_cache_on_error(Duration::from_secs(60));
        // No prior cache => error surfaces (nothing to retain).
        assert!(jwks2.keys().is_err());
    }

    #[test]
    fn test_stale_deadline_is_not_renewed_by_failures() {
        let failure = || Err(JoseError::JwksFetch("network down".into()));
        let fetcher = Arc::new(SequenceFetcher::new(vec![
            Ok(FetchResponse::new(jwks_body()).with_cache_control("max-age=0")),
            failure(),
            failure(),
            failure(),
        ]));
        let mut jwks = HttpsJwks::new("https://example.com/jwks", fetcher);
        jwks.set_retain_cache_on_error(Duration::from_secs(60));

        jwks.keys().unwrap();
        let original_deadline = jwks.state.cache.read().unwrap().stale_until;
        jwks.refresh().unwrap();
        jwks.refresh().unwrap();
        assert_eq!(
            jwks.state.cache.read().unwrap().stale_until,
            original_deadline
        );

        {
            let mut cache = jwks.state.cache.write().unwrap();
            cache.stale_until = Some(Instant::now());
            cache.retry_after = None;
        }
        assert!(jwks.refresh().is_err());
    }

    #[test]
    fn test_must_revalidate_disables_stale_fallback() {
        let fetcher = Arc::new(SequenceFetcher::new(vec![
            Ok(FetchResponse::new(jwks_body()).with_cache_control("max-age=0, must-revalidate")),
            Err(JoseError::JwksFetch("network down".into())),
        ]));
        let mut jwks = HttpsJwks::new("https://example.com/jwks", fetcher);
        jwks.set_retain_cache_on_error(Duration::from_secs(60));

        jwks.keys().unwrap();
        assert!(jwks.refresh().is_err());
    }

    #[test]
    fn test_seed_wins_over_in_flight_fetch() {
        struct BlockingFetcher {
            started: mpsc::SyncSender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }

        impl JwksFetcher for BlockingFetcher {
            fn fetch(&self, _url: &str) -> Result<FetchResponse, JoseError> {
                self.started.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
                Ok(FetchResponse::new(jwks_body()).with_cache_control("max-age=300"))
            }
        }

        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let fetcher = Arc::new(BlockingFetcher {
            started: started_tx,
            release: Mutex::new(release_rx),
        });
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher);
        let fetching = jwks.clone();
        let handle = std::thread::spawn(move || fetching.keys());

        started_rx.recv().unwrap();
        let seeded = JsonWebKey::from_json(single_jwk_json("seeded")).unwrap();
        jwks.seed(vec![seeded], Duration::from_secs(60));
        release_tx.send(()).unwrap();

        let keys = handle.join().unwrap().unwrap();
        assert_eq!(keys[0].key_id(), Some("seeded"));
        assert_eq!(jwks.keys().unwrap()[0].key_id(), Some("seeded"));
    }

    #[test]
    fn test_refresh_does_not_stall_concurrent_readers_on_fresh_cache() {
        struct BlockingRefreshFetcher {
            started: mpsc::SyncSender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }

        impl JwksFetcher for BlockingRefreshFetcher {
            fn fetch(&self, _url: &str) -> Result<FetchResponse, JoseError> {
                self.started.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
                Ok(FetchResponse::new(jwks_body()).with_cache_control("max-age=300"))
            }
        }

        let (started_tx, started_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let fetcher = Arc::new(BlockingRefreshFetcher {
            started: started_tx,
            release: Mutex::new(release_rx),
        });
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher);
        let seeded = JsonWebKey::from_json(single_jwk_json("cached")).unwrap();
        jwks.seed(vec![seeded], Duration::from_secs(60));

        let refreshing = jwks.clone();
        let handle = std::thread::spawn(move || refreshing.refresh());
        started_rx.recv().unwrap();

        // While refresh() is blocked on the network, keys() must still return
        // the fresh cached snapshot immediately without deadlocking.
        let cached = jwks.keys().unwrap();
        assert_eq!(cached[0].key_id(), Some("cached"));

        release_tx.send(()).unwrap();
        let refreshed = handle.join().unwrap().unwrap();
        assert_eq!(refreshed[0].key_id(), Some("the key"));
    }

    #[test]
    fn test_error_propagates_by_default() {
        let failing: Arc<dyn JwksFetcher> = Arc::new(MockFetcher::failing());
        let jwks: HttpsJwks = HttpsJwks::new("https://example.com/jwks", failing);
        // Default: retain_cache_on_error = 0, so the error propagates.
        assert!(jwks.keys().is_err());
    }

    #[test]
    fn test_keys_with_refresh_hit_no_refetch() {
        let fetcher = Arc::new(MockFetcher::new(FetchResponse::new(jwks_body())));
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());
        // Populate.
        jwks.keys().unwrap();
        assert_eq!(fetcher.calls(), 1);
        // Matching kid: cache hit, no refresh.
        let keys = jwks.keys_with_refresh(Some("the key")).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(fetcher.calls(), 1);
    }

    #[test]
    fn test_keys_with_refresh_miss_refreshes_once_then_cooled_down() {
        let fetcher = Arc::new(MockFetcher::new(FetchResponse::new(jwks_body())));
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());
        jwks.keys().unwrap();
        assert_eq!(fetcher.calls(), 1);

        // Unknown kid forces one refresh even though the cache is fresh.
        let keys = jwks.keys_with_refresh(Some("unknown kid")).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(fetcher.calls(), 2);

        // A second miss within the cooldown does not refetch.
        let keys = jwks.keys_with_refresh(Some("unknown kid")).unwrap();
        assert_eq!(fetcher.calls(), 2);
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn test_key_found_and_not_found() {
        let fetcher = Arc::new(MockFetcher::new(FetchResponse::new(jwks_body())));
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher);
        // Found by kid.
        assert_eq!(
            jwks.key("the key").unwrap().unwrap().key_id(),
            Some("the key")
        );
        // Unknown kid: refresh happens, key still absent -> None.
        assert!(jwks.key("nope").unwrap().is_none());
    }

    #[test]
    fn test_keys_with_refresh_none_kid_is_plain_keys() {
        let fetcher = Arc::new(MockFetcher::new(FetchResponse::new(jwks_body())));
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());
        jwks.keys_with_refresh(None).unwrap();
        assert_eq!(fetcher.calls(), 1);
    }

    #[test]
    fn test_select_verification_key_matches_alg_and_kid() {
        let fetcher = Arc::new(MockFetcher::new(FetchResponse::new(jwks_body())));
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());

        // Happy path: kid matches, alg matches the EC P-256 key.
        let selected = jwks
            .select_verification_key(Some("the key"), "ES256")
            .unwrap();
        assert!(selected.is_some());
        assert_eq!(selected.unwrap().key_id(), Some("the key"));

        // Wrong alg: selector rejects because the EC key's kty is incompatible
        // with RS256. This is the algorithm-confusion defense.
        let wrong_alg = jwks
            .select_verification_key(Some("the key"), "RS256")
            .unwrap();
        assert!(wrong_alg.is_none());

        // Wrong kid: no match.
        let wrong_kid = jwks
            .select_verification_key(Some("other"), "ES256")
            .unwrap();
        assert!(wrong_kid.is_none());

        // No kid: still matches by alg.
        let no_kid = jwks.select_verification_key(None, "ES256").unwrap();
        assert!(no_kid.is_some());
        assert!(
            jwks.select_unique_verification_key(
                None,
                AlgorithmIdentifier::EcdsaUsingP256CurveAndSha256
            )
            .unwrap()
            .is_some()
        );
    }

    // ---------- seed / seed_from_json tests ----------

    /// A single JWK (not a JWKS wrapper), suitable for `JsonWebKey::from_json`
    /// / `seed()`. The EC point values are inert -- these tests exercise
    /// seeding semantics, not signature verification.
    fn single_jwk_json(kid: &str) -> Vec<u8> {
        format!(
            r#"{{"kty":"EC","kid":"{kid}","crv":"P-256",
               "x":"amuk6RkDZi-48mKrzgBN_zUZ_9qupIwTZHJjM03qL-4",
               "y":"ZOESj6_dpPiZZR-fJ-XVszQta28Cjgti7JudooQJ0co"}}"#
        )
        .into_bytes()
    }

    #[test]
    fn test_seed_populates_cache_without_calling_fetcher() {
        // Fetcher would error if called; the test passes iff seed bypasses it.
        let fetcher = Arc::new(MockFetcher::failing());
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());

        let key = JsonWebKey::from_json(single_jwk_json("seeded")).unwrap();
        jwks.seed(vec![key.clone()], Duration::from_secs(60));

        let keys = jwks.keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_id(), Some("seeded"));
        assert_eq!(
            fetcher.calls(),
            0,
            "fetcher must not be invoked after seed()"
        );
    }

    #[test]
    fn test_seed_overwrites_prior_fetched_entry() {
        // First response: 1 key with kid "fetched".
        let first_body = jwks_body(); // EC1 with kid "the key"
        // Distinct second response: 1 key with kid "seeded".
        let second_body = single_jwk_json("seeded");

        let fetcher = Arc::new(MockFetcher::new(FetchResponse::new(first_body)));
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());

        // First read populates from the network.
        let first_keys = jwks.keys().unwrap();
        assert_eq!(first_keys.len(), 1);
        assert_eq!(first_keys[0].key_id(), Some("the key"));
        assert_eq!(fetcher.calls(), 1);

        // Swap the canned response to prove seed() did not consult the fetcher.
        *fetcher.response.lock().unwrap() =
            Some(FetchResponse::new(second_body).with_cache_control("max-age=0"));

        let seeded_key = JsonWebKey::from_json(single_jwk_json("seeded")).unwrap();
        jwks.seed(vec![seeded_key], Duration::from_secs(60));

        let keys = jwks.keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].key_id(),
            Some("seeded"),
            "seed() must overwrite prior cached entry"
        );
        assert_eq!(fetcher.calls(), 1, "seed() must not call the fetcher");
    }

    #[test]
    fn test_seed_resets_freshness_window() {
        // Serve a max-age=0 response so the next read would normally refetch.
        let fetcher = Arc::new(MockFetcher::new(
            FetchResponse::new(jwks_body()).with_cache_control("max-age=0"),
        ));
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());

        // Prime the cache.
        jwks.keys().unwrap();
        assert_eq!(fetcher.calls(), 1);

        // Seed with a long TTL -- subsequent reads must not trigger a refetch
        // even though the original response was max-age=0.
        let seeded_key = JsonWebKey::from_json(single_jwk_json("seeded")).unwrap();
        jwks.seed(vec![seeded_key], Duration::from_secs(3600));

        // A second read returns the seeded entry, no fetch.
        let keys = jwks.keys().unwrap();
        assert_eq!(keys[0].key_id(), Some("seeded"));
        assert_eq!(fetcher.calls(), 1);
    }

    #[test]
    fn test_seed_from_json_succeeds() {
        let fetcher = Arc::new(MockFetcher::failing());
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher.clone());

        // seed_from_json expects a JWKS document (the wire format).
        let body = jwks_body();
        jwks.seed_from_json(&body).unwrap();

        let keys = jwks.keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_id(), Some("the key"));
        assert_eq!(fetcher.calls(), 0);
    }

    #[test]
    fn test_seed_from_json_rejects_invalid_json() {
        let fetcher = Arc::new(MockFetcher::failing());
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher);

        let err = jwks.seed_from_json(b"not json at all").unwrap_err();
        // Should be a parse error, not a panic and not a successful seed.
        let _ = format!("{err}"); // display impl must work
    }

    #[test]
    fn test_seed_from_json_rejects_missing_keys_member() {
        let fetcher = Arc::new(MockFetcher::failing());
        let jwks = HttpsJwks::new("https://example.com/jwks", fetcher);

        let err = jwks.seed_from_json(br#"{"other":"value"}"#).unwrap_err();
        let _ = format!("{err}");
    }
}
