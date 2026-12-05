use std::collections::BTreeMap;

use crate::{
    base64,
    crypto::{
        DigestAlgorithm, hmac,
        mem::{Zeroizing, crypto_memcmp},
    },
    error::JoseError,
};

use super::{
    GetStr, JsonWriter, JwkAlgorithm, escaped_member_len, push_json_string, raw_member_len,
};

#[derive(Clone)]
/// A symmetric (shared-secret) JSON Web Key (`kty: "oct"`), used for HMAC
/// signatures and symmetric JWE key management / direct encryption.
pub struct OctetSequenceJsonWebKey {
    oct_key: Zeroizing<Box<[u8]>>,
    alg: Option<JwkAlgorithm>,
    key_use: Option<super::KeyUse>,
    key_id: Option<String>,
}

// Redacted Debug: shows key metadata but never the symmetric key material.
impl std::fmt::Debug for OctetSequenceJsonWebKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OctetSequenceJsonWebKey")
            .field("kty", &self.key_type())
            .field("size_bits", &self.key_size_bits())
            .field("alg", &self.alg())
            .field("use", &self.key_use())
            .field("kid", &self.key_id())
            .finish()
    }
}

impl OctetSequenceJsonWebKey {
    pub(super) fn new(oct_key: Box<[u8]>, alg: Option<JwkAlgorithm>) -> Self {
        Self {
            oct_key: Zeroizing::new(oct_key),
            alg,
            key_use: None,
            key_id: None,
        }
    }

    /// Builds a symmetric JWK from raw key bytes.
    ///
    /// Algorithm, usage, and key ID metadata are left unset.
    pub fn from_bytes(key: impl AsRef<[u8]>) -> Self {
        Self::new(key.as_ref().into(), None)
    }

    /// The key ID (`kid`), if set.
    #[must_use]
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }

    /// Sets the key ID (`kid`).
    pub fn set_key_id(&mut self, key_id: impl Into<String>) {
        self.key_id = Some(key_id.into());
    }

    /// The key usage (`use`), if set.
    #[must_use]
    pub fn key_use(&self) -> Option<super::KeyUse> {
        self.key_use
    }

    /// Sets the key usage (`use`).
    pub fn set_key_use(&mut self, key_use: super::KeyUse) {
        self.key_use = Some(key_use);
    }

    /// The algorithm (`alg`) designated for this key, if set.
    pub fn alg(&self) -> Option<&str> {
        self.alg.as_ref().map(JwkAlgorithm::name)
    }

    /// The typed algorithm metadata designated for this key, if set.
    #[must_use]
    pub fn jwk_algorithm(&self) -> Option<&JwkAlgorithm> {
        self.alg.as_ref()
    }

    /// Serializes the key to its JWK JSON form, honoring the given output level.
    ///
    /// The symmetric `k` value is only included for
    /// [`super::OutputControlLevel::IncludePrivate`] or
    /// [`super::OutputControlLevel::IncludeSymmetric`].
    #[must_use]
    pub fn to_json(&self, level: super::OutputControlLevel) -> String {
        use super::OutputControlLevel;

        // Exact size: growing after `k` is written would free an unwiped copy.
        let alg_len = self
            .alg
            .as_ref()
            .map_or(0, |a| escaped_member_len("alg", a.name()));
        let use_len = self
            .key_use
            .map_or(0, |u| raw_member_len("use", u.as_str().len()));
        let kid_len = self
            .key_id
            .as_ref()
            .map_or(0, |v| escaped_member_len("kid", v));
        let k_len = match level {
            OutputControlLevel::IncludePrivate | OutputControlLevel::IncludeSymmetric => {
                raw_member_len("k", base64::url_encode_size(self.oct_key.len()))
            }
            OutputControlLevel::PublicOnly => 0,
        };
        let mut out =
            JsonWriter::with_len("{\"kty\":\"oct\"}".len() + alg_len + use_len + kid_len + k_len);

        out.push_str("{\"kty\":\"oct\"");
        if let Some(alg) = &self.alg {
            out.push_str(",\"alg\":");
            push_json_string(&mut out, alg.name());
        }
        if let Some(key_use) = self.key_use {
            out.push_str(",\"use\":\"");
            out.push_str(key_use.as_str());
            out.push('"');
        }
        if let Some(key_id) = &self.key_id {
            out.push_str(",\"kid\":");
            push_json_string(&mut out, key_id);
        }
        match level {
            OutputControlLevel::IncludePrivate | OutputControlLevel::IncludeSymmetric => {
                out.push_str(",\"k\":\"");
                // SAFETY: base64url output is pure ASCII, always valid UTF-8.
                // Bind to a local so the temporary lives for the duration of
                // push_str (edition 2024 enforces this for `&` of owned
                // temporaries).
                let k_b64 = Zeroizing::new(base64::url_encode(&self.oct_key));
                out.push_str(unsafe { std::str::from_utf8_unchecked(&k_b64) });
                out.push('"');
            }
            OutputControlLevel::PublicOnly => {}
        }
        out.push('}');
        out.finish()
    }

    /// The JWK key type: always `"oct"`.
    #[must_use]
    pub fn key_type(&self) -> &'static str {
        "oct"
    }

    /// The size of the symmetric key, in bits.
    #[must_use]
    pub fn key_size_bits(&self) -> usize {
        self.oct_key.len() * 8
    }

    /// The raw symmetric key bytes.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8] {
        &self.oct_key
    }

    /// Computes an HMAC over a message using the given digest.
    ///
    /// # Errors
    /// Returns an error if the key is too short for the digest (the JWS layer
    /// enforces the RFC 7518 minimum up front, so this is defense in depth for
    /// direct callers).
    pub fn sign(&self, message: &[u8], digest: DigestAlgorithm) -> Result<Box<[u8]>, JoseError> {
        hmac::hmac(digest, &self.oct_key, message)
    }

    /// Verifies an HMAC over a message in constant time.
    #[must_use]
    pub fn verify(&self, message: &[u8], digest: DigestAlgorithm, signature: &[u8]) -> bool {
        // An unusable (e.g. too-short) key can never produce a valid
        // signature, so verification simply fails rather than panicking. The
        // JWS layer enforces the RFC 7518 minimum key length up front, so this
        // is defense in depth for direct callers.
        let mut buf = [0u8; crate::crypto::MAX_DIGEST_LEN];
        let Ok(expected) = hmac::hmac_buf(digest, &self.oct_key, message, &mut buf) else {
            return false;
        };
        crypto_memcmp(expected, signature)
    }

    pub(super) fn from_map(value: &impl GetStr) -> Result<Self, JoseError> {
        let alg = value.get("alg")?.map(str::parse).transpose()?;

        let k = match value.get("k")? {
            Some(k) => base64::url_decode(k)?,
            None => return Err(JoseError::InvalidKey("missing 'k' parameter".into())),
        };
        let mut jwk = Self::new(k, alg);
        jwk.key_id = value.get("kid")?.map(str::to_string);
        jwk.key_use = value.get("use")?.map(str::parse).transpose()?;
        Ok(jwk)
    }
}

impl TryFrom<BTreeMap<String, String>> for OctetSequenceJsonWebKey {
    type Error = JoseError;

    fn try_from(value: BTreeMap<String, String>) -> Result<Self, Self::Error> {
        OctetSequenceJsonWebKey::from_map(&value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_bytes_preserves_key_and_leaves_metadata_unset() {
        let bytes = [0x11, 0x22, 0x33, 0x44];
        let key = OctetSequenceJsonWebKey::from_bytes(bytes);

        assert_eq!(key.key_bytes(), bytes);
        assert_eq!(key.key_size_bits(), 32);
        assert_eq!(key.alg(), None);
        assert_eq!(key.key_use(), None);
        assert_eq!(key.key_id(), None);
    }

    #[test]
    fn parses_and_round_trips_jwe_algorithm_metadata() {
        let jwk = OctetSequenceJsonWebKey::from_map(&BTreeMap::from([
            ("kty".into(), "oct".into()),
            (
                "k".into(),
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            ),
            ("alg".into(), "A256GCMKW".into()),
        ]))
        .unwrap();

        assert_eq!(jwk.alg(), Some("A256GCMKW"));
        assert_eq!(
            jwk.jwk_algorithm(),
            Some(&JwkAlgorithm::Jwe(
                crate::jwe::KeyManagementAlgorithm::A256GcmKw
            ))
        );
        assert!(
            jwk.to_json(super::super::OutputControlLevel::IncludeSymmetric)
                .contains("\"alg\":\"A256GCMKW\"")
        );
    }

    #[test]
    fn parses_content_encryption_and_custom_algorithm_metadata() {
        let content_encryption = OctetSequenceJsonWebKey::from_map(&BTreeMap::from([
            (
                "k".into(),
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            ),
            ("alg".into(), "A256GCM".into()),
        ]))
        .unwrap();
        assert_eq!(
            content_encryption.jwk_algorithm(),
            Some(&JwkAlgorithm::ContentEncryption(
                crate::jwe::ContentEncryptionAlgorithm::Aes256Gcm
            ))
        );

        let custom = OctetSequenceJsonWebKey::from_map(&BTreeMap::from([
            ("k".into(), "AA".into()),
            ("alg".into(), "urn:example:custom-alg".into()),
        ]))
        .unwrap();
        assert_eq!(
            custom.jwk_algorithm(),
            Some(&JwkAlgorithm::Custom("urn:example:custom-alg".into()))
        );
        assert!(
            custom
                .to_json(super::super::OutputControlLevel::IncludeSymmetric)
                .contains("\"alg\":\"urn:example:custom-alg\"")
        );
    }

    #[test]
    fn custom_algorithm_metadata_round_trips_json_escaping() {
        let key = super::super::JsonWebKey::from_json(
            r#"{"kty":"oct","k":"AA","alg":"urn:example:\"quoted\""}"#,
        )
        .unwrap();

        let json = key.to_json(super::super::OutputControlLevel::IncludeSymmetric);
        let reparsed = super::super::JsonWebKey::from_json(json).unwrap();
        assert_eq!(reparsed.algorithm(), Some("urn:example:\"quoted\""));
    }
}
