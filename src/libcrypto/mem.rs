//! Memory from libcrypto's allocator, for what the application frees with `OPENSSL_free`.

use core::ffi::{c_char, c_void};
use core::ptr;

use super::sys;

/// New memory, which is not initialized. Null if there is none, and for a size of zero.
pub fn alloc(size: usize) -> *mut c_void {
    // SAFETY: the file name is a static string.
    unsafe { sys::CRYPTO_malloc(size, FILE, 0) }
}

const FILE: *const c_char = c"BlazeSSL".as_ptr();

/// A copy of `bytes`, or null if there is no memory or there are no bytes.
pub fn copy(bytes: &[u8]) -> *mut u8 {
    let out = alloc(bytes.len()).cast::<u8>();
    if !out.is_null() {
        // SAFETY: the new memory has room for `bytes`.
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    }
    out
}

/// Frees memory from libcrypto's allocator.
///
/// # Safety
/// `pointer` is null, or comes from libcrypto's allocator and is not used again.
pub unsafe fn free<T>(pointer: *mut T) {
    sys::OPENSSL_free(pointer.cast());
}
