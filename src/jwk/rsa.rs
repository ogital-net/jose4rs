use std::collections::BTreeMap;

use crate::{
    base64,
    crypto::{
        BigNum, DigestAlgorithm, EvpPkey, EvpPkeyType, Rsa, RsaPadding, RsaParam, X509Cert,
        mem::{Zeroizing, ZeroizingVec, cleanse},
    },
    error::JoseError,
};

use super::{
    GetStr, JsonWriter, JwkAlgorithm, OutputControlLevel, escaped_member_len, push_json_string,
    raw_member_len,
};

#[derive(Clone)]
/// An RSA JSON Web Key (`kty: "RSA"`), holding public and optionally private
/// key material.
pub struct RsaJsonWebKey {
    evp_pkey: EvpPkey,
    alg: Option<JwkAlgorithm>,
    key_use: Option<super::KeyUse>,
    key_id: Option<String>,
    x5t: Option<String>,
    x5t_s256: Option<String>,
}

// Redacted Debug: shows key metadata but never the key material.
#[allow(clippy::missing_fields_in_debug)] // intentional: omits key material
impl std::fmt::Debug for RsaJsonWebKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaJsonWebKey")
            .field("kty", &self.key_type())
            .field("size_bits", &self.key_size_bits())
            .field("alg", &self.alg())
            .field("use", &self.key_use())
            .field("kid", &self.key_id())
            .field("x5t", &self.x5t())
            .field("private", &self.evp_pkey.rsa().map(|r| r.is_private()))
            .finish()
    }
}

impl RsaJsonWebKey {
    pub(super) fn new(evp_pkey: EvpPkey, alg: Option<JwkAlgorithm>) -> Self {
        Self {
            evp_pkey,
            alg,
            key_use: None,
            key_id: None,
            x5t: None,
            x5t_s256: None,
        }
    }

    pub(super) fn from_evp_pkey(evp_pkey: EvpPkey) -> Self {
        Self {
            evp_pkey,
            alg: None,
            key_use: None,
            key_id: None,
            x5t: None,
            x5t_s256: None,
        }
    }

    pub(crate) fn evp_pkey(&self) -> &EvpPkey {
        &self.evp_pkey
    }

    /// Sets the key usage (`use`).
    pub fn set_key_use(&mut self, key_use: super::KeyUse) {
        self.key_use = Some(key_use);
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

    /// The algorithm (`alg`) designated for this key, if set.
    pub fn alg(&self) -> Option<&str> {
        self.alg.as_ref().map(JwkAlgorithm::name)
    }

    /// The typed algorithm metadata designated for this key, if set.
    #[must_use]
    pub fn jwk_algorithm(&self) -> Option<&JwkAlgorithm> {
        self.alg.as_ref()
    }

    /// Serializes the key to DER (private PKCS#8 if private material is held,
    /// otherwise public `SubjectPublicKeyInfo`).
    ///
    /// # Panics
    ///
    /// Panics if the underlying key is not an RSA key (only possible if it was
    /// constructed from a non-RSA document).
    #[must_use]
    pub fn to_der(&self) -> Box<[u8]> {
        if self.evp_pkey.rsa().unwrap().is_private() {
            self.evp_pkey.private_key_to_der().unwrap()
        } else {
            self.evp_pkey.public_key_to_der().unwrap()
        }
    }

    /// Serializes the key to PEM.
    ///
    /// `OutputControlLevel::IncludePrivate` produces a PKCS#8 private key PEM
    /// (errors if the key holds no private material); `PublicOnly` produces a
    /// `SubjectPublicKeyInfo` PEM. `IncludeSymmetric` is not meaningful for an
    /// asymmetric key and is treated as `PublicOnly`.
    ///
    /// # Errors
    ///
    /// Returns an error if private output is requested but the key holds no
    /// private material.
    pub fn to_pem(&self, level: OutputControlLevel) -> Result<String, JoseError> {
        match level {
            OutputControlLevel::IncludePrivate => {
                self.evp_pkey.private_key_to_pem().map(str::into_string)
            }
            _ => self.evp_pkey.public_key_to_pem().map(str::into_string),
        }
    }

    /// Parses an RSA JWK from a PEM-encoded private or public key.
    ///
    /// # Errors
    ///
    /// Returns an error if the PEM is malformed or is not an RSA key.
    pub fn from_pem(pem: impl AsRef<str>) -> Result<Self, JoseError> {
        match super::JsonWebKey::from_pem(pem)? {
            super::JsonWebKey::Rsa(jwk) => Ok(jwk),
            _ => Err(JoseError::InvalidKey(
                "PEM does not contain an RSA key".into(),
            )),
        }
    }

    /// Parses an RSA JWK from a DER-encoded private or public key.
    ///
    /// Accepts PKCS#8 or PKCS#1 private keys and SPKI public keys.
    ///
    /// # Errors
    ///
    /// Returns an error if the DER is malformed or is not an RSA key.
    pub fn from_der(der: impl AsRef<[u8]>) -> Result<Self, JoseError> {
        match super::JsonWebKey::from_der(der)? {
            super::JsonWebKey::Rsa(jwk) => Ok(jwk),
            _ => Err(JoseError::InvalidKey(
                "DER does not contain an RSA key".into(),
            )),
        }
    }

    /// Builds an RSA JWK from the subject public key of a DER-encoded X.509
    /// certificate.
    ///
    /// The certificate is not retained or validated; only its public key is
    /// used. Returns an error if the certificate's public key is not RSA.
    ///
    /// # Errors
    ///
    /// Returns an error if the DER is not a valid X.509 certificate or the
    /// certificate's public key is not RSA.
    pub fn from_x509_der(der: &[u8]) -> Result<Self, JoseError> {
        Self::from_x509_cert(&X509Cert::from_der(der)?)
    }

    /// Builds an RSA JWK from the subject public key of a PEM-encoded X.509
    /// certificate.
    ///
    /// The certificate is not retained or validated; only its public key is
    /// used. Returns an error if the certificate's public key is not RSA.
    ///
    /// # Errors
    ///
    /// Returns an error if the PEM is not a valid X.509 certificate or the
    /// certificate's public key is not RSA.
    pub fn from_x509_pem(pem: impl AsRef<str>) -> Result<Self, JoseError> {
        Self::from_x509_cert(&X509Cert::from_pem(pem.as_ref().as_bytes())?)
    }

    fn from_x509_cert(cert: &X509Cert) -> Result<Self, JoseError> {
        let pkey = cert.public_key()?;
        if !matches!(pkey.key_type(), EvpPkeyType::Rsa | EvpPkeyType::RsaPss) {
            return Err(JoseError::InvalidKey(
                "certificate public key is not an RSA key".into(),
            ));
        }
        let mut jwk = Self::from_evp_pkey(pkey);
        jwk.x5t = Some(cert.thumbprint(crate::crypto::DigestAlgorithm::Sha1)?);
        jwk.x5t_s256 = Some(cert.thumbprint(crate::crypto::DigestAlgorithm::Sha256)?);
        Ok(jwk)
    }

    /// The X.509 certificate SHA-1 thumbprint (`x5t`), if this key was built
    /// from a certificate via [`from_x509_pem`](Self::from_x509_pem) or
    /// [`from_x509_der`](Self::from_x509_der).
    #[must_use]
    pub fn x5t(&self) -> Option<&str> {
        self.x5t.as_deref()
    }

    /// The X.509 certificate SHA-256 thumbprint (`x5t#S256`), if this key was
    /// built from a certificate.
    #[must_use]
    pub fn x5t_s256(&self) -> Option<&str> {
        self.x5t_s256.as_deref()
    }

    /// Consumes the key and returns a new key holding only its public
    /// components (`n` and `e`), without a JSON or DER serialization round
    /// trip.
    ///
    /// The returned key keeps all metadata (`alg`, `use`, `kid`, `x5t`,
    /// `x5t#S256`) but can only verify signatures and encrypt; the private
    /// exponent and CRT parameters exist only in the consumed key, which is
    /// freed when this method returns.
    ///
    /// `Clone` on a JWK shares the backend key by reference count, so if this
    /// key was cloned beforehand, the private material remains alive in those
    /// clones until they drop as well.
    ///
    /// # Errors
    ///
    /// Returns an error if the key is missing its modulus or public exponent,
    /// or the crypto backend rejects the public components.
    pub fn into_public(self) -> Result<Self, JoseError> {
        let rsa = self
            .evp_pkey
            .rsa()
            .ok_or_else(|| JoseError::InvalidKey("underlying key is not an RSA key".into()))?;
        let n = rsa
            .n()
            .ok_or_else(|| JoseError::InvalidKey("RSA key is missing its modulus".into()))?
            .to_owned_bignum();
        let e = rsa
            .e()
            .ok_or_else(|| JoseError::InvalidKey("RSA key is missing its public exponent".into()))?
            .to_owned_bignum();
        let mut public_rsa = Rsa::new();
        public_rsa.set_key(n, e, None)?;
        Ok(Self {
            evp_pkey: EvpPkey::from_rsa(public_rsa),
            alg: self.alg,
            key_use: self.key_use,
            key_id: self.key_id,
            x5t: self.x5t,
            x5t_s256: self.x5t_s256,
        })
    }

    /// Serializes the key to its JWK JSON form, honoring the given output level.
    ///
    /// Private CRT parameters are only included for
    /// [`super::OutputControlLevel::IncludePrivate`].
    ///
    /// # Panics
    ///
    /// Panics if the underlying key is not an RSA key (only possible if it was
    /// constructed from a non-RSA document).
    #[must_use]
    pub fn to_json(&self, level: super::OutputControlLevel) -> String {
        use super::OutputControlLevel;

        let rsa = self.evp_pkey.rsa().unwrap();
        let n = rsa.n();
        let e = rsa.e();
        let private_params: [(Option<RsaParam<'_>>, &str); 6] = match level {
            OutputControlLevel::IncludePrivate => [
                (rsa.d(), "d"),
                (rsa.p(), "p"),
                (rsa.q(), "q"),
                (rsa.dp(), "dp"),
                (rsa.dq(), "dq"),
                (rsa.qi(), "qi"),
            ],
            _ => Default::default(),
        };

        // Exact size: growing after private params are written would free an
        // unwiped copy.
        let b64_member_len = |name: &str, v: &Option<RsaParam<'_>>| -> usize {
            v.as_ref().map_or(0, |b| {
                raw_member_len(name, base64::url_encode_size(b.len_bytes()))
            })
        };
        let alg_len = self
            .alg
            .as_ref()
            .map_or(0, |a| escaped_member_len("alg", a.name()));
        let x5t_len = self
            .x5t
            .as_ref()
            .map_or(0, |v| escaped_member_len("x5t", v));
        let x5t_s256_len = self
            .x5t_s256
            .as_ref()
            .map_or(0, |v| escaped_member_len("x5t#S256", v));
        let kid_len = self
            .key_id
            .as_ref()
            .map_or(0, |v| escaped_member_len("kid", v));
        let use_len = self
            .key_use
            .map_or(0, |u| raw_member_len("use", u.as_str().len()));
        let n_len = b64_member_len("n", &n);
        let e_len = b64_member_len("e", &e);
        let priv_len: usize = private_params
            .iter()
            .map(|(v, name)| b64_member_len(name, v))
            .sum();
        let mut out = JsonWriter::with_len(
            "{\"kty\":\"RSA\"}".len()
                + alg_len
                + x5t_len
                + x5t_s256_len
                + kid_len
                + use_len
                + n_len
                + e_len
                + priv_len,
        );

        out.push_str("{\"kty\":\"RSA\"");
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
        if let Some(x5t) = &self.x5t {
            out.push_str(",\"x5t\":");
            push_json_string(&mut out, x5t);
        }
        if let Some(x5t_s256) = &self.x5t_s256 {
            out.push_str(",\"x5t#S256\":");
            push_json_string(&mut out, x5t_s256);
        }
        if let Some(n) = &n {
            out.push_str(",\"n\":\"");
            // SAFETY: base64url output is pure ASCII, always valid UTF-8.
            // Bind to a local so the temporary lives for the duration of
            // push_str (edition 2024 enforces this for `&` of owned
            // temporaries).
            let n_b64 = n.to_b64();
            out.push_str(unsafe { std::str::from_utf8_unchecked(&n_b64) });
            out.push('"');
        }
        if let Some(e) = &e {
            out.push_str(",\"e\":\"");
            let e_b64 = e.to_b64();
            out.push_str(unsafe { std::str::from_utf8_unchecked(&e_b64) });
            out.push('"');
        }
        for (param, name) in &private_params {
            if let Some(v) = param {
                out.push_str(",\"");
                out.push_str(name);
                out.push_str("\":\"");
                let v_b64 = Zeroizing::new(v.to_b64());
                out.push_str(unsafe { std::str::from_utf8_unchecked(&v_b64) });
                out.push('"');
            }
        }
        out.push('}');
        out.finish()
    }

    /// The JWK key type: always `"RSA"`.
    #[must_use]
    pub fn key_type(&self) -> &'static str {
        "RSA"
    }

    /// The modulus size of the key, in bits.
    #[must_use]
    pub fn key_size_bits(&self) -> usize {
        self.evp_pkey.key_size_bits()
    }

    /// Signs a message with RSASSA-PKCS1-v1_5 using the given digest.
    #[must_use]
    pub fn sign(&self, message: &[u8], digest: DigestAlgorithm) -> Box<[u8]> {
        self.evp_pkey.sign(message, digest)
    }

    /// Signs a message with RSASSA-PSS using the given digest.
    #[must_use]
    pub fn sign_rsa_pss(&self, message: &[u8], digest: DigestAlgorithm) -> Box<[u8]> {
        self.evp_pkey.sign_rsa_pss(message, digest)
    }

    /// Verifies an RSASSA-PKCS1-v1_5 signature over a message.
    #[must_use]
    pub fn verify(&self, message: &[u8], digest: DigestAlgorithm, signature: &[u8]) -> bool {
        self.evp_pkey.verify(message, digest, signature)
    }

    /// Verifies an RSASSA-PSS signature over a message.
    #[must_use]
    pub fn verify_rsa_pss(
        &self,
        message: &[u8],
        digest: DigestAlgorithm,
        signature: &[u8],
    ) -> bool {
        self.evp_pkey.verify_rsa_pss(message, digest, signature)
    }

    /// Encrypts with RSAES-PKCS1-v1_5 (JWE `RSA1_5` key management).
    ///
    /// # Panics
    /// Panics if the key or plaintext is unsuitable for the requested encryption.
    #[must_use]
    pub fn encrypt_pcks1_1_5(&self, plaintext: &[u8]) -> Box<[u8]> {
        self.evp_pkey
            .rsa_encrypt(RsaPadding::Pkcs1, DigestAlgorithm::Sha1, plaintext)
            .expect("RSA encryption failed")
    }

    /// Decrypts with RSAES-PKCS1-v1_5 (JWE `RSA1_5` key management).
    ///
    /// # Errors
    /// Returns an error if the ciphertext is malformed or padding is invalid.
    pub fn decrypt_pcks1_1_5(&self, plaintext: &[u8]) -> Result<Box<[u8]>, JoseError> {
        self.evp_pkey
            .rsa_decrypt(RsaPadding::Pkcs1, DigestAlgorithm::Sha1, plaintext)
            .map(|out| Box::from(out.as_slice()))
    }

    /// Encrypts with RSAES-OAEP using the given digest (JWE `RSA-OAEP*` key management).
    ///
    /// # Panics
    /// Panics if the key or plaintext is unsuitable for the requested encryption.
    #[must_use]
    pub fn encrypt_oaep(&self, plaintext: &[u8], digest_alg: DigestAlgorithm) -> Box<[u8]> {
        self.evp_pkey
            .rsa_encrypt(RsaPadding::Pkcs1Oaep, digest_alg, plaintext)
            .expect("RSA encryption failed")
    }

    /// Decrypts with RSAES-OAEP using the given digest (JWE `RSA-OAEP*` key management).
    ///
    /// # Errors
    /// Returns an error if the ciphertext is malformed or OAEP padding is invalid.
    pub fn decrypt_oaep(
        &self,
        plaintext: &[u8],
        digest_alg: DigestAlgorithm,
    ) -> Result<Box<[u8]>, JoseError> {
        self.evp_pkey
            .rsa_decrypt(RsaPadding::Pkcs1Oaep, digest_alg, plaintext)
            .map(|out| Box::from(out.as_slice()))
    }

    pub(super) fn from_map(value: &impl GetStr) -> Result<Self, JoseError> {
        let mut scratch = ZeroizingVec::new(Vec::new());
        let mut decode_param = |key: &str| -> Result<Option<BigNum>, JoseError> {
            value
                .get(key)?
                .map(|encoded| {
                    scratch.append_with(base64::url_decode_size(encoded.len()), |dst| {
                        base64::url_decode_append(encoded, dst)
                    })?;
                    let param = BigNum::from(scratch.as_slice());
                    cleanse(scratch.as_mut_slice());
                    scratch.truncate(0);
                    Ok(param)
                })
                .transpose()
        };
        let n = decode_param("n")?;
        let e = decode_param("e")?;
        let d = decode_param("d")?;
        let p = decode_param("p")?;
        let q = decode_param("q")?;
        let dp = decode_param("dp")?;
        let dq = decode_param("dq")?;
        let qi = decode_param("qi")?;
        drop(scratch);

        let mut rsa = Rsa::new();
        if n.is_none() {
            return Err(JoseError::InvalidKey("missing 'n' parameter".to_string()));
        }
        if e.is_none() {
            return Err(JoseError::InvalidKey("missing 'e' parameter".to_string()));
        }
        let n = n.unwrap();
        let e = e.unwrap();
        // Reject degenerate keys up front: a zero/tiny modulus or an exponent
        // that is even, less than 3, or larger than the modulus is not a usable
        // RSA key (RFC 7518 Section 6.3, jose4j rejects these during key construction).
        if n.is_zero() || n.num_bits() < 8 {
            return Err(JoseError::InvalidKey("invalid 'n' parameter".to_string()));
        }
        if e.is_zero() || !e.is_odd() || e.num_bits() < 2 || e >= n {
            return Err(JoseError::InvalidKey("invalid 'e' parameter".to_string()));
        }
        let private = d.is_some();
        let has_any_factor = p.is_some() || q.is_some();
        let has_any_crt = dp.is_some() || dq.is_some() || qi.is_some();
        if !private && (has_any_factor || has_any_crt) {
            return Err(JoseError::InvalidKey(
                "RSA private factors or CRT parameters require 'd'".into(),
            ));
        }
        if p.is_some() != q.is_some() {
            return Err(JoseError::InvalidKey(
                "RSA key must specify both 'p' and 'q' or neither".into(),
            ));
        }
        if has_any_crt && !(p.is_some() && dp.is_some() && dq.is_some() && qi.is_some()) {
            return Err(JoseError::InvalidKey(
                "RSA CRT parameters 'dp', 'dq', and 'qi' must all be present alongside 'p' and 'q'"
                    .into(),
            ));
        }

        rsa.set_key(n, e, d)?;

        if let (Some(p), Some(q)) = (p, q) {
            rsa.set_factors(p, q)?;
            if let (Some(dp), Some(dq), Some(qi)) = (dp, dq, qi) {
                rsa.set_crt_params(dp, dq, qi)?;
            }
        }
        if private {
            rsa.check_key()?;
        }

        let alg = value.get("alg")?.map(str::parse).transpose()?;

        let mut jwk = Self::new(EvpPkey::from_rsa(rsa), alg);
        jwk.x5t = value.get("x5t")?.map(str::to_string);
        jwk.x5t_s256 = value.get("x5t#S256")?.map(str::to_string);
        jwk.key_id = value.get("kid")?.map(str::to_string);
        jwk.key_use = value.get("use")?.map(str::parse).transpose()?;
        Ok(jwk)
    }
}

impl TryFrom<BTreeMap<String, String>> for RsaJsonWebKey {
    type Error = JoseError;

    fn try_from(value: BTreeMap<String, String>) -> Result<Self, Self::Error> {
        RsaJsonWebKey::from_map(&value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwk::{JsonWebKey, JsonWebKeyGenerator};
    use crate::jws::AlgorithmIdentifier;
    use simd_json::derived::{MutableObject, ValueObjectAccessAsScalar as _};
    use simd_json::prelude::Writable as _;

    #[test]
    fn rejects_exponent_not_less_than_modulus() {
        let mut map = BTreeMap::new();
        map.insert("n".into(), "Aw".into()); // 3
        map.insert("e".into(), "Aw".into()); // 3 == n
        assert!(matches!(
            RsaJsonWebKey::try_from(map),
            Err(JoseError::InvalidKey(_))
        ));
    }

    #[test]
    fn rejects_partial_or_corrupted_crt_parameters() {
        let generated = JsonWebKeyGenerator::for_signature(AlgorithmIdentifier::RsaUsingSha256)
            .generate()
            .unwrap();
        let json = generated.to_json(OutputControlLevel::IncludePrivate);

        // Missing q (partial factors)
        let mut partial_factors =
            simd_json::to_owned_value(&mut json.clone().into_bytes()).unwrap();
        let _ = partial_factors.remove("q");
        assert!(matches!(
            JsonWebKey::from_json(partial_factors.encode()),
            Err(JoseError::InvalidKey(_))
        ));

        // Missing qi (partial CRT)
        let mut partial_crt = simd_json::to_owned_value(&mut json.clone().into_bytes()).unwrap();
        let _ = partial_crt.remove("qi");
        assert!(matches!(
            JsonWebKey::from_json(partial_crt.encode()),
            Err(JoseError::InvalidKey(_))
        ));

        // Factors without d
        let mut no_d = simd_json::to_owned_value(&mut json.clone().into_bytes()).unwrap();
        let _ = no_d.remove("d");
        assert!(matches!(
            JsonWebKey::from_json(no_d.encode()),
            Err(JoseError::InvalidKey(_))
        ));

        // Corrupted dp (fails RSA_check_key)
        let mut corrupted = simd_json::to_owned_value(&mut json.into_bytes()).unwrap();
        let mut dp = base64::url_decode(corrupted.get_str("dp").unwrap())
            .unwrap()
            .into_vec();
        dp[0] ^= 0x01;
        let dp_b64 = String::from_utf8(base64::url_encode(&dp).into_vec()).unwrap();
        corrupted.insert("dp", dp_b64).unwrap();
        assert!(matches!(
            JsonWebKey::from_json(corrupted.encode()),
            Err(JoseError::InvalidKey(_))
        ));
    }
}
