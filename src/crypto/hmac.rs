use std::mem::MaybeUninit;

#[cfg(feature = "aws-lc")]
use aws_lc_sys::{
    HMAC, HMAC_CTX, HMAC_CTX_cleanup, HMAC_CTX_init, HMAC_Final, HMAC_Init_ex, HMAC_Update,
};
#[cfg(all(feature = "boring", not(feature = "aws-lc")))]
use boring_sys::{
    HMAC, HMAC_CTX, HMAC_CTX_cleanup, HMAC_CTX_init, HMAC_Final, HMAC_Init_ex, HMAC_Update,
};

use crate::error::JoseError;

use super::digest;

pub(crate) fn hmac_buf<'a>(
    md: digest::Algorithm,
    key: &[u8],
    data: &[u8],
    buf: &'a mut [u8; digest::MAX_OUTPUT_LEN],
) -> Result<&'a [u8], JoseError> {
    let len = md.output_len();
    debug_assert!(buf.len() >= len);

    if key.len() < len {
        return Err(JoseError::InvalidKey("key too small".into()));
    }

    let mut out_len: std::ffi::c_uint = 0;
    let ptr = unsafe {
        HMAC(
            md.as_ptr(),
            key.as_ptr().cast(),
            key.len(),
            data.as_ptr(),
            data.len(),
            buf.as_mut_ptr(),
            &raw mut out_len,
        )
    };
    assert!(!ptr.is_null(), "HMAC() failed");
    Ok(&buf[..out_len as usize])
}

#[cfg(test)]
pub(crate) fn hmac(md: digest::Algorithm, key: &[u8], data: &[u8]) -> Result<Box<[u8]>, JoseError> {
    let mut buf = [0u8; digest::MAX_OUTPUT_LEN];
    let hash = hmac_buf(md, key, data, &mut buf)?;
    Ok(hash.into())
}

/// A streaming HMAC context that avoids concatenating the input into a single
/// buffer. Useful for `MACing` several disjoint byte slices (e.g. the JWE
/// AES-CBC-HMAC input `AAD || IV || ciphertext || AL`).
pub(crate) struct HmacCtx(HMAC_CTX);

impl HmacCtx {
    pub(crate) fn init(md: digest::Algorithm, key: &[u8]) -> Result<Self, JoseError> {
        if key.len() < md.output_len() / 2 {
            return Err(JoseError::InvalidKey("key too small".into()));
        }

        let mut ctx = MaybeUninit::<HMAC_CTX>::uninit();
        let mut ctx = unsafe {
            HMAC_CTX_init(ctx.as_mut_ptr());
            Self(ctx.assume_init())
        };

        let res = unsafe {
            HMAC_Init_ex(
                &raw mut ctx.0,
                key.as_ptr().cast(),
                key.len(),
                md.as_ptr(),
                std::ptr::null_mut(),
            )
        };
        assert!(res == 1, "HMAC_Init_ex() failed");
        Ok(ctx)
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let res = unsafe { HMAC_Update(&raw mut self.0, data.as_ptr(), data.len()) };
        assert!(res == 1, "HMAC_Update() failed");
    }

    pub(crate) fn finish_buf(mut self, buf: &mut [u8; digest::MAX_OUTPUT_LEN]) -> &[u8] {
        let mut out_len: std::ffi::c_uint = 0;
        let res = unsafe { HMAC_Final(&raw mut self.0, buf.as_mut_ptr(), &raw mut out_len) };
        assert!(res == 1, "HMAC_Final() failed");
        &buf[..out_len as usize]
    }
}

impl Drop for HmacCtx {
    fn drop(&mut self) {
        unsafe { HMAC_CTX_cleanup(&raw mut self.0) }
    }
}

#[cfg(test)]
mod tests {
    use crate::crypto::rand;

    use super::*;

    #[test]
    fn test_hmac() {
        let data = rand::rand_bytes(64);

        for alg in [
            digest::Algorithm::Sha1,
            digest::Algorithm::Sha256,
            digest::Algorithm::Sha384,
            digest::Algorithm::Sha512,
        ] {
            let key = rand::rand_bytes(alg.output_len());
            let res = hmac(alg, &key, &data).unwrap();
            assert_eq!(res.len(), alg.output_len());
            assert!(!res.starts_with(&[0, 0, 0, 0]));
        }
    }

    #[test]
    fn test_hmac_accepts_keys_over_1024_bytes() {
        let key = rand::rand_bytes(2048);
        let data = b"rfc 2104 allows arbitrary-length hmac keys";
        let oneshot = hmac(digest::Algorithm::Sha256, &key, data).unwrap();
        let mut ctx = HmacCtx::init(digest::Algorithm::Sha256, &key).unwrap();
        ctx.update(data);
        let mut buf = [0u8; digest::MAX_OUTPUT_LEN];
        let streaming = ctx.finish_buf(&mut buf);
        assert_eq!(&*oneshot, streaming);
    }
}
