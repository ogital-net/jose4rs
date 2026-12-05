use std::{mem::MaybeUninit, ptr};

#[cfg(feature = "aws-lc")]
use aws_lc_sys::{CBB, CBB_cleanup, CBB_finish, CBB_init, OPENSSL_free};

#[cfg(all(feature = "boring", not(feature = "aws-lc")))]
use boring_sys::{CBB, CBB_cleanup, CBB_finish, CBB_init, OPENSSL_free};

pub(super) struct Cbb(CBB);

impl Cbb {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        let mut cbb = MaybeUninit::<CBB>::uninit();
        unsafe {
            assert!(
                1 == CBB_init(cbb.as_mut_ptr(), capacity),
                "CBB_init() failed"
            );
            Self(cbb.assume_init())
        }
    }

    pub(super) fn as_mut_ptr(&mut self) -> *mut CBB {
        &raw mut self.0
    }

    pub(super) fn into_boxed_slice(mut self) -> Box<[u8]> {
        let mut out_data = ptr::null_mut::<u8>();
        let mut out_len: usize = 0;

        unsafe {
            assert!(
                1 == CBB_finish(self.as_mut_ptr(), &raw mut out_data, &raw mut out_len),
                "CBB_finish() failed"
            );
            let s = if out_len == 0 || out_data.is_null() {
                &[]
            } else {
                std::slice::from_raw_parts(out_data, out_len)
            };
            let b = Box::from(s);
            if !out_data.is_null() {
                if out_len > 0 {
                    super::mem::cleanse(std::slice::from_raw_parts_mut(out_data, out_len));
                }
                OPENSSL_free(out_data.cast());
            }
            b
        }
    }
}

impl Drop for Cbb {
    fn drop(&mut self) {
        unsafe {
            CBB_cleanup(self.as_mut_ptr());
        }
    }
}
