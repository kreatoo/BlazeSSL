//! `BIO` handles: a borrowed one, for a BIO that the application or a chain owns, and an owned one.
//!
//! [`BioRef`] does not free its BIO. [`OwnedBio`] owns one reference, and frees it on drop.

use core::ffi::{c_int, c_long, c_void};
use core::{mem, ptr};

use libc::FILE;

use super::sys::{self, BIO_info_cb, BIO, BIO_METHOD};

/// `BIO_NOCLOSE`: the file stays open when the BIO is freed.
const NOCLOSE: c_int = 0;

/// A BIO that someone else owns. The owner keeps it valid while the handle is used.
#[derive(Clone, Copy, Debug)]
pub struct BioRef(*mut BIO);

impl BioRef {
    /// A handle to `bio`.
    ///
    /// # Safety
    /// `bio` is not null. It is a valid BIO, and it stays valid while the handle is used.
    pub unsafe fn new(bio: *mut BIO) -> Self {
        debug_assert!(!bio.is_null());
        Self(bio)
    }

    /// A handle to `bio`, or None if it is null.
    ///
    /// # Safety
    /// `bio` is null, or it is a valid BIO that stays valid while the handle is used.
    pub unsafe fn from_nullable(bio: *mut BIO) -> Option<Self> {
        (!bio.is_null()).then_some(Self(bio))
    }

    /// The raw pointer. It is valid while the BIO is.
    pub fn as_ptr(self) -> *mut BIO {
        self.0
    }

    /// The data pointer of the BIO. Its method sets it.
    pub fn data(self) -> *mut c_void {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_get_data(self.0) }
    }

    pub fn set_data(self, data: *mut c_void) {
        // SAFETY: the handle holds a valid BIO. The data is not read here.
        unsafe { sys::BIO_set_data(self.0, data) };
    }

    pub fn is_init(self) -> bool {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_get_init(self.0) != 0 }
    }

    pub fn set_init(self, init: bool) {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_set_init(self.0, c_int::from(init)) };
    }

    /// The shutdown flag, which `BIO_get_shutdown` gives.
    pub fn shutdown(self) -> c_int {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_get_shutdown(self.0) }
    }

    pub fn set_shutdown(self, shut: c_int) {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_set_shutdown(self.0, shut) };
    }

    pub fn clear_flags(self, flags: c_int) {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_clear_flags(self.0, flags) };
    }

    pub fn set_flags(self, flags: c_int) {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_set_flags(self.0, flags) };
    }

    pub fn test_flags(self, flags: c_int) -> bool {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_test_flags(self.0, flags) != 0 }
    }

    pub fn set_retry_reason(self, reason: c_int) {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_set_retry_reason(self.0, reason) };
    }

    pub fn copy_next_retry(self) {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_copy_next_retry(self.0) };
    }

    pub fn method_type(self) -> c_int {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_method_type(self.0) }
    }

    /// The next BIO of the chain, or None at its end.
    pub fn next(self) -> Option<Self> {
        // SAFETY: the handle holds a valid BIO. The next one is null or valid, and it lives as long as
        // the chain.
        unsafe { Self::from_nullable(sys::BIO_next(self.0)) }
    }

    /// Sets the next BIO of the chain. The chain does not take a reference.
    pub fn set_next(self, next: Self) {
        // SAFETY: both handles hold valid BIOs.
        unsafe { sys::BIO_set_next(self.0, next.0) };
    }

    /// Appends `next` to the chain that starts at this BIO, as `BIO_push` does. The chain does not take
    /// a reference, so the caller still owns `next`, or has given it up with [`OwnedBio::release`].
    pub fn push(self, next: Self) {
        // SAFETY: both handles hold valid BIOs.
        unsafe { sys::BIO_push(self.0, next.0) };
    }

    /// Takes one more reference. False if libcrypto fails.
    #[must_use]
    pub fn up_ref(self) -> bool {
        // SAFETY: the handle holds a valid BIO.
        unsafe { sys::BIO_up_ref(self.0) != 0 }
    }

    /// Writes `bytes`, and returns what `BIO_write` returns. A length that does not fit an `int` is
    /// cut to the largest `int`.
    pub fn write(self, bytes: &[u8]) -> c_int {
        let len = c_int::try_from(bytes.len()).unwrap_or(c_int::MAX);
        // SAFETY: the handle holds a valid BIO, and `bytes` has `len` bytes (or more, if it was cut).
        unsafe { sys::BIO_write(self.0, bytes.as_ptr().cast(), len) }
    }

    /// Writes a hex dump of `bytes`, as `BIO_dump_indent` does. The length is cut as in [`Self::write`].
    pub fn dump_indent(self, bytes: &[u8], indent: c_int) -> c_int {
        let len = c_int::try_from(bytes.len()).unwrap_or(c_int::MAX);
        // SAFETY: the handle holds a valid BIO, and `bytes` has `len` bytes (or more, if it was cut).
        unsafe { sys::BIO_dump_indent(self.0, bytes.as_ptr().cast(), len, indent) }
    }

    /// `BIO_ctrl` on this BIO.
    ///
    /// # Safety
    /// `arg` is what `cmd` takes, as `BIO_ctrl` takes it.
    pub unsafe fn ctrl(self, cmd: c_int, num: c_long, arg: *mut c_void) -> c_long {
        // SAFETY: the caller keeps the rules of `arg`, and the handle holds a valid BIO.
        unsafe { ctrl_opt(Some(self), cmd, num, arg) }
    }
}

/// The BIO of type `typ` in the chain of `bio`, or None. For null, libcrypto gets null and finds none.
///
/// # Safety
/// `bio` is None, or it is a valid BIO.
pub unsafe fn find_type(bio: Option<BioRef>, typ: c_int) -> Option<BioRef> {
    let bio = bio.map_or(ptr::null_mut(), BioRef::as_ptr);
    // SAFETY: `bio` is null or valid, as the caller promises.
    unsafe { BioRef::from_nullable(sys::BIO_find_type(bio, typ)) }
}

/// `BIO_ctrl` for a BIO that may be null. Null goes to libcrypto, which checks it.
///
/// # Safety
/// `arg` is what `cmd` takes, as for `BIO_ctrl`.
pub unsafe fn ctrl_opt(bio: Option<BioRef>, cmd: c_int, num: c_long, arg: *mut c_void) -> c_long {
    let bio = bio.map_or(ptr::null_mut(), BioRef::as_ptr);
    // SAFETY: `bio` is null or valid, and the caller keeps the rules of `arg`.
    unsafe { sys::BIO_ctrl(bio, cmd, num, arg) }
}

/// `BIO_callback_ctrl` for a BIO that may be null. Null goes to libcrypto, as in [`ctrl_opt`].
///
/// # Safety
/// `callback` is what `BIO_callback_ctrl` takes.
pub unsafe fn callback_ctrl_opt(bio: Option<BioRef>, cmd: c_int, callback: BIO_info_cb) -> c_long {
    let bio = bio.map_or(ptr::null_mut(), BioRef::as_ptr);
    // SAFETY: `bio` is null or valid, and the caller keeps the rules of `callback`.
    unsafe { sys::BIO_callback_ctrl(bio, cmd, callback) }
}

/// The method that `BIO_s_connect` gives. It is libcrypto's, and it stays valid.
pub fn connect_method() -> *const BIO_METHOD {
    // SAFETY: no arguments.
    unsafe { sys::BIO_s_connect() }
}

/// The method that `BIO_f_buffer` gives. It is libcrypto's, and it stays valid.
pub fn buffer_method() -> *const BIO_METHOD {
    // SAFETY: no arguments.
    unsafe { sys::BIO_f_buffer() }
}

/// A BIO that this handle owns, with one reference. The reference is freed on drop.
#[derive(Debug)]
pub struct OwnedBio(BioRef);

impl OwnedBio {
    /// A new BIO with `method`, or None if there is no memory.
    ///
    /// # Safety
    /// `method` stays valid as long as the BIO does.
    pub unsafe fn new(method: *const BIO_METHOD) -> Option<Self> {
        // SAFETY: `method` is valid, as the caller promises. BIO_new takes no other pointer.
        unsafe { Self::from_owned(sys::BIO_new(method)) }
    }

    /// A BIO over the file `fp`, which is not closed with the BIO. None if there is no memory.
    ///
    /// # Safety
    /// `fp` is a file that stays open while the BIO is used.
    pub unsafe fn new_file(fp: *mut FILE) -> Option<Self> {
        // SAFETY: `fp` stays open, as the caller promises.
        unsafe { Self::from_owned(sys::BIO_new_fp(fp, NOCLOSE)) }
    }

    /// Takes over one reference that libcrypto gave. Null gives None.
    ///
    /// # Safety
    /// `bio` is null, or it owns one reference. Nothing else frees that reference.
    pub unsafe fn from_owned(bio: *mut BIO) -> Option<Self> {
        // SAFETY: `bio` is null, or it owns one reference, as the caller promises.
        unsafe { BioRef::from_nullable(bio) }.map(Self)
    }

    /// A handle to the BIO. It is valid while `self` is.
    pub fn borrow(&self) -> BioRef {
        self.0
    }

    /// Gives up the reference without freeing it. The caller frees the BIO, or gives it to a chain.
    pub fn release(self) -> BioRef {
        let bio = self.0;
        mem::forget(self);
        bio
    }

    /// Gives up the reference as a raw pointer. See [`Self::release`].
    pub fn into_raw(self) -> *mut BIO {
        self.release().as_ptr()
    }
}

impl Drop for OwnedBio {
    fn drop(&mut self) {
        // SAFETY: the reference is ours, and it is freed once.
        unsafe { sys::BIO_free(self.0.as_ptr()) };
    }
}

#[cfg(test)]
impl OwnedBio {
    /// A memory BIO, or None if there is no memory.
    pub fn mem() -> Option<Self> {
        // SAFETY: the method is libcrypto's, and it stays valid.
        unsafe { Self::new(sys::BIO_s_mem()) }
    }
}

/// The bytes that a memory BIO holds, read as text.
#[cfg(test)]
pub fn mem_text(bio: BioRef) -> String {
    const BIO_CTRL_INFO: c_int = 3;
    let mut data: *mut core::ffi::c_char = ptr::null_mut();
    // SAFETY: BIO_CTRL_INFO on a memory BIO sets `data` to its bytes and returns the length.
    let len = unsafe {
        bio.ctrl(
            BIO_CTRL_INFO,
            0,
            (&mut data as *mut *mut core::ffi::c_char).cast(),
        )
    };
    if len <= 0 || data.is_null() {
        return String::new();
    }
    // SAFETY: the BIO holds `len` bytes at `data` until it is freed.
    let bytes = unsafe { core::slice::from_raw_parts(data.cast::<u8>(), len as usize) };
    String::from_utf8_lossy(bytes).into_owned()
}
