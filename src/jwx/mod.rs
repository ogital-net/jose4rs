//! Shared JOSE header parameters and operations for JWS and JWE.
//!
//! Import [`JsonWebStructure`] to use common methods such as setting algorithm
//! constraints and parsing compact input on JWS and JWE objects.

use crate::{error::JoseError, jwa::AlgorithmConstraints};
use simd_json::{
    base::{ValueAsArray as _, ValueAsScalar as _},
    prelude::{ValueObjectAccess, Writable as _},
};

mod header_param;

pub use header_param::HeaderParameter;

/// The operations common to a JOSE object ([`crate::jws::JsonWebSignature`] and
/// [`crate::jwe::JsonWebEncryption`]).
///
/// The trait is generic over the algorithm type `A` used for algorithm
/// constraints ([`crate::jws::AlgorithmIdentifier`] for JWS,
/// [`crate::jwe::KeyManagementAlgorithm`] for JWE).
///
/// Per-type methods that need a key (signing, verifying, encrypting,
/// decrypting, producing a signed/encrypted serialization) take the key as a
/// method parameter on the concrete type, so the trait does not depend on
/// the key's lifetime. This lets `JsonWebSignature` and `JsonWebEncryption` be
/// stored and shared without dragging the key's lifetime through them. The
/// trait still carries the lifetime of the algorithm constraints reference,
/// which is typically `'static`.
///
/// This trait is sealed; downstream crates cannot implement it.
///
/// ```compile_fail,E0277
/// use jose4rs::jws::AlgorithmIdentifier;
/// use jose4rs::jwx::JsonWebStructure;
///
/// struct CustomStructure;
/// impl<'a> JsonWebStructure<'a, AlgorithmIdentifier> for CustomStructure {
///     fn set_compact_serialization(&mut self, _: &(impl AsRef<[u8]> + ?Sized)) -> Result<(), jose4rs::error::JoseError> { todo!() }
///     fn set_payload(&mut self, _: impl AsRef<[u8]>) { todo!() }
///     fn set_header_name(&mut self, _: impl Into<String>, _: impl Into<String>) { todo!() }
///     fn set_json_header(&mut self, _: impl Into<String>, _: impl AsRef<[u8]>) -> Result<(), jose4rs::error::JoseError> { todo!() }
///     fn header_name(&self, _: impl AsRef<str>) -> Option<&str> { todo!() }
///     fn set_algorithm_constraints(&mut self, _: &'a jose4rs::jwa::AlgorithmConstraints<AlgorithmIdentifier>) { todo!() }
/// }
/// ```
pub trait JsonWebStructure<'a, A>: sealed::Sealed {
    /// Parses and replaces the structure's contents from a compact serialization.
    ///
    /// # Errors
    /// Returns an error if the serialization is malformed.
    fn set_compact_serialization(
        &mut self,
        compact_serialization: &(impl AsRef<[u8]> + ?Sized),
    ) -> Result<(), JoseError>;

    /// Sets the payload to be signed or encrypted.
    /// Replacing a JWS payload invalidates any previously parsed signature
    /// and clears any supplied detached payload.
    fn set_payload(&mut self, payload: impl AsRef<[u8]>);

    /// Sets a typed header parameter to a string value.
    fn set_header(&mut self, param: HeaderParameter, value: impl Into<String>) {
        self.set_header_name(param.name(), value);
    }

    /// Returns the value of a typed header parameter, if present.
    fn header(&self, param: HeaderParameter) -> Option<&str> {
        self.header_name(param.name())
    }

    /// Sets an arbitrary header parameter by name to a string value.
    fn set_header_name(&mut self, name: impl Into<String>, value: impl Into<String>);

    /// Sets an arbitrary header parameter by name from a serialized JSON value.
    ///
    /// Unlike [`set_header_name`](Self::set_header_name) -- which always stores
    /// the value as a JSON string -- this parses `json` and stores the
    /// resulting JSON value as-is, so objects (e.g., an embedded `jwk`),
    /// arrays, booleans, and numbers preserve their JSON types.
    ///
    /// # Errors
    ///
    /// Returns [`JoseError::InvalidJson`] if `json` is not a valid JSON value.
    fn set_json_header(
        &mut self,
        name: impl Into<String>,
        json: impl AsRef<[u8]>,
    ) -> Result<(), JoseError>;

    /// Returns the value of an arbitrary header parameter by name, if present.
    fn header_name(&self, name: impl AsRef<str>) -> Option<&str>;

    /// Embeds a public JWK in the `jwk` header parameter (RFC 7515 Section 4.1.3),
    /// as a JSON object -- the form ACME's `new-account` requires.
    ///
    /// The key is serialized at the public output level, so no private
    /// material is embedded.
    fn set_jwk_header(&mut self, key: &crate::jwk::JsonWebKey) {
        use crate::jwk::OutputControlLevel;
        let json = key.to_json(OutputControlLevel::PublicOnly);
        // A JWK serialization is always a valid JSON object.
        self.set_json_header(HeaderParameter::Jwk.name(), json)
            .expect("JWK JSON is a valid JSON object");
    }

    /// Sets the `alg` header parameter.
    fn set_algorithm_header_value(&mut self, alg: impl Into<String>) {
        self.set_header(HeaderParameter::Algorithm, alg);
    }

    /// Returns the `alg` header parameter value, if present.
    fn algorithm_header_value(&self) -> Option<&str> {
        self.header(HeaderParameter::Algorithm)
    }

    /// Sets the `cty` (content type) header parameter.
    fn set_content_type_header_value(&mut self, cty: impl Into<String>) {
        self.set_header(HeaderParameter::ContentType, cty);
    }

    /// Returns the `cty` (content type) header parameter value, if present.
    fn content_type_header_value(&self) -> Option<&str> {
        self.header(HeaderParameter::ContentType)
    }

    /// Sets the `kid` (key ID) header parameter.
    fn set_key_id_header_value(&mut self, kid: impl Into<String>) {
        self.set_header(HeaderParameter::KeyId, kid);
    }

    /// Returns the `kid` (key ID) header parameter value, if present.
    fn key_id_header_value(&self) -> Option<&str> {
        self.header(HeaderParameter::KeyId)
    }

    /// Restricts which algorithms this structure will accept.
    fn set_algorithm_constraints(&mut self, algorithm_constraints: &'a AlgorithmConstraints<A>);
}

pub(crate) mod sealed {
    pub trait Sealed {}
}

/// Enforces RFC 7515 Section 4.1.11 / RFC 7516 Section 4.1.11: every name listed in the
/// `crit` header parameter must be present, unique, and supported. `supported` lists
/// the extension names this implementation handles (e.g. `"b64"` for RFC 7797
/// in JWS). Any other name in `crit` causes rejection.
///
/// A missing `crit` is fine. A `crit` that is present but not a non-empty
/// array of strings is malformed and rejected.
pub(crate) fn check_crit(
    header: &simd_json::owned::Value,
    supported: &[&str],
) -> Result<(), JoseError> {
    let Some(crit) = header.get("crit") else {
        return Ok(());
    };
    let arr = crit.as_array().ok_or_else(|| {
        JoseError::InvalidHeader("JOSE 'crit' header parameter must be an array".into())
    })?;
    if arr.is_empty() {
        return Err(JoseError::InvalidHeader(
            "JOSE 'crit' header parameter must not be empty".into(),
        ));
    }
    for (index, name) in arr.iter().enumerate() {
        let name = name.as_str().ok_or_else(|| {
            JoseError::InvalidHeader("JOSE 'crit' entries must be strings".into())
        })?;
        if !supported.contains(&name) {
            return Err(JoseError::InvalidHeader(format!(
                "unsupported critical header extension '{name}' listed in 'crit'"
            )));
        }
        if header.get(name).is_none() {
            return Err(JoseError::InvalidHeader(format!(
                "critical header extension '{name}' is missing"
            )));
        }
        if arr[..index]
            .iter()
            .any(|previous| previous.as_str() == Some(name))
        {
            return Err(JoseError::InvalidHeader(format!(
                "duplicate critical header extension '{name}' in 'crit'"
            )));
        }
    }
    Ok(())
}

/// Serializes a JOSE protected header JSON value into a stack buffer for the
/// common case (`<= 256` bytes), spilling to a heap `Vec<u8>` only for larger
/// headers (e.g., headers carrying an embedded `jwk`, `epk`, or `x5c`).
///
/// Avoids `simd_json::Writable::encode()`'s fixed 1024-byte heap allocation on
/// every JWS/JWE serialization.
#[allow(clippy::large_enum_variant)]
pub(crate) enum EncodedHeader {
    Inline { buf: [u8; 256], len: usize },
    Heap(Vec<u8>),
}

impl EncodedHeader {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(vec) => vec,
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => *len,
            Self::Heap(vec) => vec.len(),
        }
    }
}

impl std::io::Write for EncodedHeader {
    fn write(&mut self, src: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Inline { buf, len } => {
                if *len + src.len() <= buf.len() {
                    buf[*len..*len + src.len()].copy_from_slice(src);
                    *len += src.len();
                } else {
                    let mut heap = Vec::with_capacity((*len + src.len()).max(512));
                    heap.extend_from_slice(&buf[..*len]);
                    heap.extend_from_slice(src);
                    *self = Self::Heap(heap);
                }
            }
            Self::Heap(vec) => vec.extend_from_slice(src),
        }
        Ok(src.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn encode_header(header: &simd_json::owned::Value) -> EncodedHeader {
    let mut out = EncodedHeader::Inline {
        buf: [0u8; 256],
        len: 0,
    };
    header
        .write(&mut out)
        .expect("in-memory header write cannot fail");
    out
}
