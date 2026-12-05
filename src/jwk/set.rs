//! A JSON Web Key Set (JWKS) -- a collection of [`JsonWebKey`]s.
//!
//! Mirrors jose4j's `JsonWebKeySet`. Parsing is tolerant: a document with a
//! missing `"keys"` member is an error, but an individual key that fails to
//! parse is silently skipped (so a JWKS advertising algorithms or key types
//! this crate doesn't support still yields the usable keys).

use simd_json::prelude::*;

use super::{JsonWebKey, JsonWriter, KeyUse};
use crate::{crypto::mem::Zeroizing, error::JoseError};

/// A set of JSON Web Keys, as defined by RFC 7517.
#[derive(Clone, Default)]
pub struct JsonWebKeySet {
    keys: Vec<JsonWebKey>,
}

impl JsonWebKeySet {
    /// Parses a JWKS JSON document (`{"keys":[...]}`).
    ///
    /// # Errors
    ///
    /// Returns an error unless the JSON is valid and `"keys"` is an array.
    /// Individual keys that fail to parse are skipped, not treated as errors,
    /// so the resulting set may be empty (or smaller than the source array).
    pub fn from_json(json: impl AsRef<[u8]>) -> Result<Self, JoseError> {
        let mut buf: Box<[u8]> = Box::from(json.as_ref());
        let value = simd_json::to_borrowed_value(&mut buf).map_err(JoseError::json)?;

        let entries = value
            .get("keys")
            .and_then(|keys| keys.as_array())
            .ok_or_else(|| JoseError::InvalidJson("JWKS 'keys' must be an array".into()))?;

        let keys = entries
            .iter()
            .filter_map(|key| JsonWebKey::from_borrowed_value(key).ok())
            .collect();

        Ok(Self { keys })
    }

    /// Creates a set from existing keys.
    #[must_use]
    pub fn from_keys(keys: Vec<JsonWebKey>) -> Self {
        Self { keys }
    }

    /// Adds a key to the set.
    pub fn add_key(&mut self, key: JsonWebKey) {
        self.keys.push(key);
    }

    /// All keys in the set, in insertion order.
    #[must_use]
    pub fn keys(&self) -> &[JsonWebKey] {
        &self.keys
    }

    /// Returns an iterator over the keys in insertion order.
    pub fn iter(&self) -> std::slice::Iter<'_, JsonWebKey> {
        self.keys.as_slice().iter()
    }

    /// Consumes the set, returning the keys.
    #[must_use]
    pub fn into_keys(self) -> Vec<JsonWebKey> {
        self.keys
    }

    /// Returns `true` if the set contains no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The number of keys in the set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Finds the first key matching all non-`None` criteria.
    ///
    /// A criterion that is `None` is ignored; a criterion that is `Some` must
    /// equal the key's corresponding field exactly (a key missing that field
    /// never matches a `Some` criterion). This mirrors jose4j's
    /// `JsonWebKeySet.findJsonWebKey`.
    ///
    /// # When to use this vs. `VerificationJwkSelector`
    ///
    /// `find_key` is a **strict equality match** -- it does *not* verify that
    /// the key type (`kty`) is compatible with any algorithm, that the key is
    /// declared for signature use, or that the curve matches. It is suitable
    /// for ad-hoc inspection of a JWKS and for low-level filtering where you
    /// already know what you're looking for.
    ///
    /// For **verifying a JWS signature against a JWKS** (the common OIDC
    /// ID-token case), use [`super::VerificationJwkSelector`] instead:
    ///
    /// ```no_run
    /// # use jose4rs::jwk::{JsonWebKeySet, VerificationJwkSelector};
    /// # let jwks: JsonWebKeySet = unreachable!();
    /// # let jws_kid: Option<&str> = None;
    /// # let jws_alg: &str = "RS256";
    /// let selector = VerificationJwkSelector::new();
    /// if let Some(jwk) = selector.select(jws_kid, jws_alg, jwks.keys()) {
    ///     // pass `jwk.public_key()` to the JWS verifier
    /// }
    /// ```
    ///
    /// `VerificationJwkSelector` enforces that the key's `kty` matches the
    /// algorithm's required key type (the algorithm-confusion defense),
    /// narrows by curve for EC keys, and matches `use: "sig"` if the JWK
    /// declares one. It does **not** by itself try-verify to disambiguate
    /// when multiple keys share a `kid`; rely on
    /// `JsonWebSignature::verify_signature` for the final go/no-go.
    #[must_use]
    pub fn find_key(
        &self,
        key_id: Option<&str>,
        key_type: Option<&str>,
        key_use: Option<KeyUse>,
        algorithm: Option<&str>,
    ) -> Option<&JsonWebKey> {
        self.keys
            .iter()
            .find(|k| Self::matches(k, key_id, key_type, key_use, algorithm))
    }

    /// Finds all keys matching the criteria (see [`find_key`](Self::find_key)).
    #[must_use]
    pub fn find_keys(
        &self,
        key_id: Option<&str>,
        key_type: Option<&str>,
        key_use: Option<KeyUse>,
        algorithm: Option<&str>,
    ) -> Vec<&JsonWebKey> {
        self.keys
            .iter()
            .filter(|k| Self::matches(k, key_id, key_type, key_use, algorithm))
            .collect()
    }

    fn matches(
        key: &JsonWebKey,
        key_id: Option<&str>,
        key_type: Option<&str>,
        key_use: Option<KeyUse>,
        algorithm: Option<&str>,
    ) -> bool {
        if let Some(want) = key_id
            && key.key_id() != Some(want)
        {
            return false;
        }
        if let Some(want) = key_type
            && key.key_type() != want
        {
            return false;
        }
        if let Some(want) = key_use
            && key.key_use() != Some(want)
        {
            return false;
        }
        if let Some(want) = algorithm
            && key.algorithm() != Some(want)
        {
            return false;
        }
        true
    }

    /// Serializes the set to a JWKS JSON document. Keys are emitted at the
    /// given output control level.
    #[must_use]
    pub fn to_json(&self, level: super::OutputControlLevel) -> String {
        // Each per-key buffer is exactly sized, so wiping `len` bytes wipes it all.
        let keys: Vec<Zeroizing<Vec<u8>>> = self
            .keys
            .iter()
            .map(|key| Zeroizing::new(key.to_json(level).into_bytes()))
            .collect();
        let len = "{\"keys\":[]}".len()
            + keys.len().saturating_sub(1)
            + keys.iter().map(|key| key.len()).sum::<usize>();

        let mut out = JsonWriter::with_len(len);
        out.push_str("{\"keys\":[");
        for (i, key) in keys.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            // SAFETY: the bytes came from `String::into_bytes`.
            out.push_str(unsafe { std::str::from_utf8_unchecked(key) });
        }
        out.push_str("]}");
        out.finish()
    }
}

impl std::fmt::Debug for JsonWebKeySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonWebKeySet")
            .field("len", &self.keys.len())
            .finish()
    }
}

impl<'a> IntoIterator for &'a JsonWebKeySet {
    type Item = &'a JsonWebKey;
    type IntoIter = std::slice::Iter<'a, JsonWebKey>;

    fn into_iter(self) -> Self::IntoIter {
        self.keys.as_slice().iter()
    }
}

impl IntoIterator for JsonWebKeySet {
    type Item = JsonWebKey;
    type IntoIter = std::vec::IntoIter<JsonWebKey>;

    fn into_iter(self) -> Self::IntoIter {
        self.keys.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The two EC P-256 public keys from the JWS cookbook (RFC 7515 apparatus).
    const EC1: &str = r#"{"kty":"EC","use":"sig","kid":"the key","x":"amuk6RkDZi-48mKrzgBN_zUZ_9qupIwTZHJjM03qL-4","y":"ZOESj6_dpPiZZR-fJ-XVszQta28Cjgti7JudooQJ0co","crv":"P-256"}"#;
    const EC2: &str = r#"{"kty":"EC","use":"sig","kid":"other key","x":"eCNZgiEHUpLaCNgYIcvWzfyBlzlaqEaWbt7RFJ4nIBA","y":"UujFME4pNk-nU4B9h4hsetIeSAzhy8DesBgWppiHKPM","crv":"P-256"}"#;

    fn jwks() -> String {
        format!(r#"{{"keys":[{EC1},{EC2}]}}"#)
    }

    #[test]
    fn test_parse_and_find() {
        let set = JsonWebKeySet::from_json(jwks()).unwrap();
        assert_eq!(set.len(), 2);

        // kid lookup.
        let k = set.find_key(Some("the key"), None, None, None).unwrap();
        assert_eq!(k.key_id(), Some("the key"));
        let k = set.find_key(Some("other key"), None, None, None).unwrap();
        assert_eq!(k.key_id(), Some("other key"));
        assert!(set.find_key(Some("nope"), None, None, None).is_none());

        // kty filter.
        assert_eq!(set.find_keys(None, Some("EC"), None, None).len(), 2);
        assert_eq!(set.find_keys(None, Some("RSA"), None, None).len(), 0);

        // use filter (both are "sig").
        assert_eq!(
            set.find_keys(None, None, Some(KeyUse::Signature), None)
                .len(),
            2
        );
        assert_eq!(
            set.find_keys(None, None, Some(KeyUse::Encryption), None)
                .len(),
            0
        );

        // Combined criteria.
        assert!(
            set.find_key(Some("the key"), Some("EC"), Some(KeyUse::Signature), None)
                .is_some()
        );
        assert!(
            set.find_key(Some("the key"), Some("RSA"), None, None)
                .is_none()
        );
    }

    #[test]
    fn test_tolerates_bad_keys() {
        // A JWKS with one good key, one with an unsupported kty, and one
        // malformed entry yields just the good key.
        let json = format!(
            r#"{{"keys":[{EC1},{{"kty":"OKP","crv":"Ed448","x":"dGVzdA"}},{{"not":"a key"}}]}}"#
        );
        let set = JsonWebKeySet::from_json(json).unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set.keys()[0].key_id(), Some("the key"));
    }

    #[test]
    fn retains_symmetric_keys_with_jwe_algorithm_metadata() {
        let json = r#"{"keys":[{"kty":"oct","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","alg":"A256GCMKW","kid":"enc"}]}"#;
        let set = JsonWebKeySet::from_json(json).unwrap();

        assert_eq!(set.len(), 1);
        assert_eq!(set.keys()[0].algorithm(), Some("A256GCMKW"));
        let serialized = set.to_json(super::super::OutputControlLevel::IncludeSymmetric);
        let reparsed = JsonWebKeySet::from_json(serialized).unwrap();
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed.keys()[0].algorithm(), Some("A256GCMKW"));
    }

    #[test]
    fn test_missing_keys_member_is_error() {
        assert!(JsonWebKeySet::from_json(r#"{"notkeys":[]}"#).is_err());
        assert!(JsonWebKeySet::from_json("not json").is_err());
    }

    #[test]
    fn non_array_keys_member_is_error() {
        for value in ["null", "{}", "42", "\"[]\""] {
            assert!(matches!(
                JsonWebKeySet::from_json(format!(r#"{{"keys":{value}}}"#)),
                Err(JoseError::InvalidJson(_))
            ));
        }
    }

    #[test]
    fn malformed_jwk_metadata_is_rejected() {
        for (field, value) in [("alg", "null"), ("use", "[]"), ("kid", "42")] {
            let malformed = format!(r#"{{"kty":"oct","k":"AA","{field}":{value}}}"#);
            assert!(matches!(
                JsonWebKey::from_json(&malformed),
                Err(JoseError::InvalidKey(message)) if message.contains(field)
            ));
            let set = JsonWebKeySet::from_json(format!(
                r#"{{"keys":[{malformed},{{"kty":"oct","k":"AA","extension":{{}}}}]}}"#
            ))
            .unwrap();
            assert_eq!(set.len(), 1, "{field}");
        }
    }

    #[test]
    fn test_empty_keys_is_ok() {
        let set = JsonWebKeySet::from_json(r#"{"keys":[]}"#).unwrap();
        assert!(set.is_empty());
    }

    #[test]
    fn test_to_json_round_trip() {
        let set = JsonWebKeySet::from_json(jwks()).unwrap();
        let json = set.to_json(super::super::OutputControlLevel::PublicOnly);
        let reparsed = JsonWebKeySet::from_json(&json).unwrap();
        assert_eq!(reparsed.len(), 2);
        assert!(
            reparsed
                .find_key(Some("the key"), None, None, None)
                .is_some()
        );
        assert!(
            reparsed
                .find_key(Some("other key"), None, None, None)
                .is_some()
        );
    }
}
