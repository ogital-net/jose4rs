pub(crate) mod aead;
pub(crate) mod aes;
mod bio;
mod bn;
mod bytestring;
mod cipher;
pub(crate) mod curve25519;
mod digest;
mod ec;
mod evp;
pub(crate) mod hmac;
pub(crate) mod mem;
#[cfg(feature = "pq-ml-dsa")]
pub(crate) mod ml_dsa;
pub(crate) mod pbkdf2;
pub(crate) mod rand;
mod rsa;
mod x509;

pub(crate) use bio::Bio;
pub(crate) use bn::BigNum;
pub(crate) use cipher::Algorithm as CipherAlgorithm;
pub(crate) use cipher::EvpCipherCtx;
pub(crate) use digest::Algorithm as DigestAlgorithm;
pub(crate) use digest::EvpMd as MessageDigest;
pub(crate) use digest::MAX_OUTPUT_LEN as MAX_DIGEST_LEN;
pub(crate) use digest::digest;
pub(crate) use ec::Curve as EcCurve;
pub(crate) use ec::EcKey;
pub(crate) use evp::{EvpPkey, EvpPkeyType};
#[cfg(feature = "pq-ml-dsa")]
pub(crate) use ml_dsa::MlDsaKey;
pub(crate) use rsa::{Rsa, RsaPadding, RsaParam, RsaRef};
pub(crate) use x509::X509Cert;

/// Drains the thread-local AWS-LC / BoringSSL error queue after a failed FFI
/// call so stale errors cannot leak to other callers on the same thread.
pub(crate) fn clear_error_queue() {
    #[cfg(feature = "aws-lc")]
    unsafe {
        aws_lc_sys::ERR_clear_error();
    }
    #[cfg(all(feature = "boring", not(feature = "aws-lc")))]
    unsafe {
        boring_sys::ERR_clear_error();
    }
}
