use std::{marker::PhantomData, mem::MaybeUninit, ptr};

#[cfg(feature = "aws-lc")]
use aws_lc_sys::{
    BIO, BIO_free_all, BIO_mem_contents, BIO_new, BIO_new_mem_buf, BIO_s_mem, PEM_read_bio_PUBKEY,
    PEM_read_bio_PrivateKey,
};

#[cfg(all(feature = "boring", not(feature = "aws-lc")))]
use boring_sys::{
    BIO, BIO_free_all, BIO_mem_contents, BIO_new, BIO_new_mem_buf, BIO_s_mem, PEM_read_bio_PUBKEY,
    PEM_read_bio_PrivateKey,
};

use super::{EvpPkey, X509Cert};

pub(crate) struct Bio<'a>(ptr::NonNull<BIO>, PhantomData<&'a [u8]>);

impl Bio<'static> {
    pub(crate) fn new() -> Self {
        let ptr = unsafe { BIO_new(BIO_s_mem()) };
        Self(
            ptr::NonNull::new(ptr).expect("BIO_new() failed"),
            PhantomData,
        )
    }

    /// Cleanses the owned memory buffer of a writable `BIO_s_mem()` before it
    /// is freed (used after serializing private keys to PEM).
    pub(crate) fn cleanse(&mut self) {
        unsafe {
            let mut ptr = MaybeUninit::<*const u8>::uninit();
            let mut len: usize = 0;
            if 1 == BIO_mem_contents(self.as_ptr(), ptr.as_mut_ptr(), &raw mut len) {
                let ptr = ptr.assume_init();
                if len > 0 && !ptr.is_null() {
                    // SAFETY: `Bio::new()` owns a writable `BIO_s_mem()` heap
                    // buffer of `len` bytes.
                    super::mem::cleanse(std::slice::from_raw_parts_mut(ptr.cast_mut(), len));
                }
            }
        }
    }
}

impl<'a> Bio<'a> {
    /// Creates a read-only BIO that borrows the slice without copying it.
    /// The slice length already fits in `isize`, the native length type.
    pub(crate) fn from_slice(slice: &'a [u8]) -> Self {
        let len = slice.len().cast_signed();
        let ptr = unsafe { BIO_new_mem_buf(slice.as_ptr().cast(), len) };
        Self(
            ptr::NonNull::new(ptr).expect("BIO_new_mem_buf() failed to allocate"),
            PhantomData,
        )
    }

    pub(crate) fn as_ptr(&self) -> *const BIO {
        self.0.as_ptr()
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut BIO {
        self.0.as_ptr()
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        unsafe {
            let mut ptr = MaybeUninit::<*const u8>::uninit();
            let mut len: usize = 0;
            assert!(
                1 == BIO_mem_contents(self.as_ptr(), ptr.as_mut_ptr(), &raw mut len),
                "BIO_mem_contents() failed"
            );
            let ptr = ptr.assume_init();
            if len == 0 || ptr.is_null() {
                return &[];
            }
            std::slice::from_raw_parts(ptr, len)
        }
    }

    pub(crate) fn read_pem_private_key(mut self) -> Option<EvpPkey> {
        let ptr = unsafe {
            PEM_read_bio_PrivateKey(
                self.as_mut_ptr(),
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
            )
        };
        if ptr.is_null() {
            super::clear_error_queue();
            None
        } else {
            Some(unsafe { EvpPkey::from_raw_ptr(ptr) })
        }
    }

    pub(crate) fn read_pem_public_key(mut self) -> Option<EvpPkey> {
        let ptr = unsafe {
            PEM_read_bio_PUBKEY(
                self.as_mut_ptr(),
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
            )
        };
        if ptr.is_null() {
            super::clear_error_queue();
            None
        } else {
            Some(unsafe { EvpPkey::from_raw_ptr(ptr) })
        }
    }

    pub(crate) fn read_pem_x509(mut self) -> Option<X509Cert> {
        X509Cert::from_pem_bio(&mut self)
    }
}

impl Drop for Bio<'_> {
    fn drop(&mut self) {
        unsafe {
            BIO_free_all(self.as_mut_ptr());
        }
    }
}
