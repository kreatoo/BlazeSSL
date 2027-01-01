//! PEM blocks, as the session text reads and writes them with libcrypto's PEM functions.

use core::ffi::{c_long, c_uchar, c_void};
use core::{ptr, slice};
use std::ffi::CStr;

use super::bio_ref::BioRef;
use super::mem;
use super::sys::{PEM_bytes_read_bio, PEM_write_bio};

/// A PEM block that libcrypto read. Its bytes are freed on drop.
pub struct PemBlock {
    data: *mut c_uchar,
    len: c_long,
}

impl PemBlock {
    /// Reads the next PEM block of `bio` that is named `name`, as `PEM_bytes_read_bio` does. None if
    /// nothing is read, or if the length is negative.
    ///
    /// # Safety
    /// `cb` and `u` are what `PEM_bytes_read_bio` takes: a password callback and its data, or null.
    pub unsafe fn read(bio: BioRef, name: &CStr, cb: *mut c_void, u: *mut c_void) -> Option<Self> {
        let mut data: *mut c_uchar = ptr::null_mut();
        let mut len: c_long = 0;
        // SAFETY: the outputs are local. `bio` is valid, and `name` is a string that ends with a zero.
        let read = unsafe {
            PEM_bytes_read_bio(
                &mut data,
                &mut len,
                ptr::null_mut(),
                name.as_ptr(),
                bio.as_ptr(),
                cb,
                u,
            )
        };
        // When libcrypto fails, `data` is not freed here.
        if read != 1 || data.is_null() {
            return None;
        }
        let block = Self { data, len };
        // A negative length is refused. The block is freed when it is dropped.
        if block.len < 0 {
            None
        } else {
            Some(block)
        }
    }

    /// The length of the block, which is not negative.
    pub fn length(&self) -> c_long {
        self.len
    }

    /// The first byte of the block.
    pub fn as_ptr(&self) -> *const c_uchar {
        self.data.cast_const()
    }

    /// The bytes of the block, so that they can be wiped.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: the block holds `len` bytes at `data` until it is freed, and `len` is not negative.
        unsafe { slice::from_raw_parts_mut(self.data, self.len as usize) }
    }
}

impl Drop for PemBlock {
    fn drop(&mut self) {
        // SAFETY: the bytes came from libcrypto's allocator, and they are freed once.
        unsafe { mem::free(self.data) };
    }
}

/// Writes `data` as one PEM block named `name`, with no header, as `PEM_write_bio` does. False if the
/// data is too long, or if nothing is written.
pub fn write(bio: BioRef, name: &CStr, data: &[u8]) -> bool {
    let Ok(len) = c_long::try_from(data.len()) else {
        return false;
    };
    // SAFETY: `bio` is valid, `name` is a string that ends with a zero, and `data` has `len` bytes.
    let written = unsafe {
        PEM_write_bio(
            bio.as_ptr(),
            name.as_ptr(),
            c"".as_ptr(),
            data.as_ptr(),
            len,
        )
    };
    written > 0
}
