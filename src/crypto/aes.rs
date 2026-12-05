use std::mem::MaybeUninit;

#[cfg(feature = "aws-lc")]
use aws_lc_sys::{AES_KEY, AES_set_decrypt_key, AES_set_encrypt_key, AES_unwrap_key, AES_wrap_key};
#[cfg(all(feature = "boring", not(feature = "aws-lc")))]
use boring_sys::{AES_KEY, AES_set_decrypt_key, AES_set_encrypt_key, AES_unwrap_key, AES_wrap_key};

use crate::{crypto::mem, error::JoseError};

struct AesKey(AES_KEY);

impl Drop for AesKey {
    fn drop(&mut self) {
        // SAFETY: `self.0` is valid for exactly `size_of::<AES_KEY>()` writable
        // bytes, and cleanse does not retain the slice.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(
                std::ptr::from_mut(&mut self.0).cast(),
                std::mem::size_of::<AES_KEY>(),
            )
        };
        mem::cleanse(bytes);
    }
}

impl AesKey {
    fn as_ptr(&self) -> *const AES_KEY {
        &raw const self.0
    }

    #[allow(clippy::cast_possible_truncation)]
    fn for_encryption(key: &[u8]) -> Self {
        let mut aes_key = MaybeUninit::<AES_KEY>::zeroed();
        unsafe {
            assert!(
                0 == AES_set_encrypt_key(
                    key.as_ptr(),
                    (key.len() * 8) as ::std::os::raw::c_uint,
                    aes_key.as_mut_ptr()
                ),
                "AES_set_encrypt_key() failed"
            );
            Self(aes_key.assume_init())
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn for_decryption(key: &[u8]) -> Self {
        let mut aes_key = MaybeUninit::<AES_KEY>::zeroed();
        unsafe {
            assert!(
                0 == AES_set_decrypt_key(
                    key.as_ptr(),
                    (key.len() * 8) as ::std::os::raw::c_uint,
                    aes_key.as_mut_ptr()
                ),
                "AES_set_decrypt_key() failed"
            );
            Self(aes_key.assume_init())
        }
    }
}

#[cfg(test)]
pub(crate) fn wrap_key(
    aes_key: &[u8],
    iv: Option<&[u8; 8]>,
    src: &[u8],
) -> Result<Box<[u8]>, JoseError> {
    let mut out = Box::<[u8]>::new_uninit_slice(src.len() + 8);
    let written = wrap_key_buf(aes_key, iv, src, &mut out)?;
    debug_assert_eq!(written, out.len());
    Ok(unsafe { out.assume_init() })
}

pub(crate) fn wrap_key_into(
    aes_key: &[u8],
    iv: Option<&[u8; 8]>,
    src: &[u8],
    dst: &mut [u8],
) -> Result<usize, JoseError> {
    // SAFETY: `wrap_key_buf` only writes initialized bytes into `dst`.
    let dst = unsafe {
        std::slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<MaybeUninit<u8>>(), dst.len())
    };
    wrap_key_buf(aes_key, iv, src, dst)
}

fn wrap_key_buf(
    aes_key: &[u8],
    iv: Option<&[u8; 8]>,
    src: &[u8],
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, JoseError> {
    if !src.len().is_multiple_of(8) || dst.len() < src.len() + 8 {
        return Err(JoseError::InvalidKey("invalid key length".into()));
    }

    let aes_key = AesKey::for_encryption(aes_key);
    let len = unsafe {
        AES_wrap_key(
            aes_key.as_ptr(),
            iv.map_or(std::ptr::null(), |iv| iv.as_ptr()),
            dst.as_mut_ptr().cast::<u8>(),
            src.as_ptr(),
            src.len(),
        )
    };
    match len.try_into() {
        Ok(written) if written > 0 => Ok(written),
        _ => {
            super::clear_error_queue();
            Err(JoseError::new("AES key wrap failed"))
        }
    }
}

pub(crate) fn unwrap_key(
    aes_key: &[u8],
    iv: Option<&[u8; 8]>,
    src: &[u8],
) -> Result<mem::Zeroizing<Box<[u8]>>, JoseError> {
    // RFC 3394: the wrapped key is at least one 8-byte block plus the 8-byte
    // integrity check value, and must be a multiple of 8 bytes. Validate the
    // length before allocating to avoid an underflow on `src.len() - 8`.
    if src.len() < 16 || !src.len().is_multiple_of(8) {
        return Err(JoseError::InvalidKey("invalid wrapped key length".into()));
    }
    let out_len = src.len() - 8;
    let mut out = mem::ZeroizingUninit::new(Box::<[u8]>::new_uninit_slice(out_len));
    let written = unwrap_key_buf(aes_key, iv, src, out.as_mut_slice())?;
    debug_assert_eq!(written, out_len);
    Ok(unsafe { out.assume_init() })
}

pub(crate) fn unwrap_key_into(
    aes_key: &[u8],
    iv: Option<&[u8; 8]>,
    src: &[u8],
    dst: &mut [u8],
) -> Result<usize, JoseError> {
    // SAFETY: `unwrap_key_buf` only writes initialized bytes into `dst`.
    let dst = unsafe {
        std::slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<MaybeUninit<u8>>(), dst.len())
    };
    unwrap_key_buf(aes_key, iv, src, dst)
}

fn unwrap_key_buf(
    aes_key: &[u8],
    iv: Option<&[u8; 8]>,
    src: &[u8],
    dst: &mut [MaybeUninit<u8>],
) -> Result<usize, JoseError> {
    if src.len() < 16 || !src.len().is_multiple_of(8) {
        return Err(JoseError::InvalidKey("invalid wrapped key length".into()));
    }
    let out_len = src.len() - 8;
    if dst.len() < out_len {
        return Err(JoseError::InvalidKey("invalid wrapped key length".into()));
    }

    let aes_key = AesKey::for_decryption(aes_key);
    let len = unsafe {
        AES_unwrap_key(
            aes_key.as_ptr(),
            iv.map_or(std::ptr::null(), |iv| iv.as_ptr()),
            dst.as_mut_ptr().cast::<u8>(),
            src.as_ptr(),
            src.len(),
        )
    };
    match len.try_into() {
        Ok(written) if written == out_len => Ok(written),
        Ok(written) if written > 0 => Err(JoseError::new(
            "AES key unwrap returned an unexpected length",
        )),
        _ => {
            super::clear_error_queue();
            Err(JoseError::IntegrityError(
                "AES key unwrap failed (wrapped key integrity check failed)".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::base64;

    use super::*;

    #[test]
    fn test_wrap_key() {
        let aes_key_b64 = "GawgguFyGrWKav7AX4VKUg";
        let aes_key = base64::url_decode(aes_key_b64).unwrap();
        let cek: [u8; 32] = [
            4, 211, 31, 197, 84, 157, 252, 254, 11, 100, 157, 250, 63, 170, 106, 206, 107, 124,
            212, 45, 111, 107, 9, 219, 200, 177, 0, 240, 143, 156, 44, 207,
        ];
        let expected: [u8; 40] = [
            232, 160, 123, 211, 183, 76, 245, 132, 200, 128, 123, 75, 190, 216, 22, 67, 201, 138,
            193, 186, 9, 91, 122, 31, 246, 90, 28, 139, 57, 3, 76, 124, 193, 11, 98, 37, 173, 61,
            104, 57,
        ];
        let out = wrap_key(&aes_key, None, &cek).unwrap();
        assert_eq!(*out, expected);
    }

    #[test]
    fn test_unwrap_key() {
        let aes_key_b64 = "GawgguFyGrWKav7AX4VKUg";
        let aes_key = base64::url_decode(aes_key_b64).unwrap();
        let wrapped: [u8; 40] = [
            232, 160, 123, 211, 183, 76, 245, 132, 200, 128, 123, 75, 190, 216, 22, 67, 201, 138,
            193, 186, 9, 91, 122, 31, 246, 90, 28, 139, 57, 3, 76, 124, 193, 11, 98, 37, 173, 61,
            104, 57,
        ];
        let expected: [u8; 32] = [
            4, 211, 31, 197, 84, 157, 252, 254, 11, 100, 157, 250, 63, 170, 106, 206, 107, 124,
            212, 45, 111, 107, 9, 219, 200, 177, 0, 240, 143, 156, 44, 207,
        ];
        let out = unwrap_key(&aes_key, None, &wrapped).unwrap();
        assert_eq!(*out, expected);
    }

    #[test]
    fn test_wrap_unwrap_key_with_explicit_iv() {
        let aes_key = [0u8; 16];
        let iv = [2u8; 8];
        let key = [3u8; 16];
        let wrapped = wrap_key(&aes_key, Some(&iv), &key).unwrap();
        assert_eq!(*unwrap_key(&aes_key, Some(&iv), &wrapped).unwrap(), key);
        assert!(matches!(
            unwrap_key(&aes_key, Some(&[1u8; 8]), &wrapped),
            Err(JoseError::IntegrityError(_))
        ));
    }

    /// Regression: short or misaligned wrapped-key input must return an error,
    /// not underflow the `src.len() - 8` allocation (attacker-controlled via
    /// the JWE encrypted-key segment).
    #[test]
    fn test_unwrap_key_rejects_short_input() {
        let aes_key = base64::url_decode("GawgguFyGrWKav7AX4VKUg").unwrap();
        for bad in [&[][..], &[0u8; 8][..], &[0u8; 15][..], &[0u8; 17][..]] {
            assert!(
                unwrap_key(&aes_key, None, bad).is_err(),
                "len {}",
                bad.len()
            );
        }
    }
}
