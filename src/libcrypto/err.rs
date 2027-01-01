//! The error queue of the thread.
//!
//! [`crate::error`] decides which errors there are. This module only puts them on the queue, and looks.

use core::ffi::{c_int, c_ulong, CStr};
use core::{mem, ptr};

use super::sys;
pub use super::sys::ReasonText;

/// A mark on the queue. When it is dropped, the errors that came after it are removed. The errors from
/// before stay, because they belong to the application.
pub struct Mark(());

impl Mark {
    pub fn new() -> Self {
        // SAFETY: no arguments. `drop` or `keep` removes the mark.
        unsafe { sys::ERR_set_mark() };
        Self(())
    }

    /// Removes the mark, and keeps the errors that came after it.
    pub fn keep(self) {
        // SAFETY: no arguments. The mark is there, and `drop` does not run.
        unsafe { sys::ERR_clear_last_mark() };
        mem::forget(self);
    }
}

impl Drop for Mark {
    fn drop(&mut self) {
        // SAFETY: no arguments. The mark is there.
        unsafe { sys::ERR_pop_to_mark() };
    }
}

/// Removes all errors.
pub fn clear() {
    // SAFETY: no arguments.
    unsafe { sys::ERR_clear_error() };
}

/// The code of the oldest error, or zero. The error stays.
pub fn oldest() -> c_ulong {
    // SAFETY: no arguments.
    unsafe { sys::ERR_peek_error() }
}

/// The code of the newest error, or zero. The error stays.
pub fn newest() -> c_ulong {
    // SAFETY: no arguments.
    unsafe { sys::ERR_peek_last_error() }
}

/// Adds an error.
pub fn push(lib: c_int, reason: c_int, text: Option<&CStr>) {
    let format = text.map_or(ptr::null(), |_| c"%s".as_ptr());
    let text = text.map_or(ptr::null(), CStr::as_ptr);
    // SAFETY: the format takes one string, which is there. Without a format, nothing reads the text.
    unsafe {
        sys::ERR_new();
        // nb. miri cannot do variadic functions, so we define a miri-only equivalent
        #[cfg(not(miri))]
        sys::ERR_set_error(lib, reason, format, text);
        #[cfg(miri)]
        super::miri::ERR_set_error(
            lib,
            reason,
            if format.is_null() { c"".as_ptr() } else { text },
        );
    }
}

/// Gives libcrypto the text of reason codes. The table ends with a zero.
#[cfg(not(miri))]
pub fn load_strings(reasons: &'static [ReasonText]) {
    assert!(reasons.last().is_some_and(|last| last.code == 0));
    // SAFETY: the table ends with a zero. It is never unloaded, see `build.rs`.
    unsafe { sys::ERR_load_strings_const(reasons.as_ptr()) };
}
