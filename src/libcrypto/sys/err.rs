//! The error queue.

use core::ffi::{c_char, c_int, c_ulong};

/// `ERR_STRING_DATA`
#[repr(C)]
pub struct ReasonText {
    pub code: c_ulong,
    pub text: *const c_char,
}

// SAFETY: these are constants.
unsafe impl Sync for ReasonText {}

extern "C" {
    pub fn ERR_clear_last_mark() -> c_int;
    pub fn ERR_load_strings_const(strings: *const ReasonText) -> c_int;
    pub fn ERR_peek_error() -> c_ulong;
    pub fn ERR_peek_last_error() -> c_ulong;
    pub fn ERR_pop_to_mark() -> c_int;
    pub fn ERR_set_mark() -> c_int;
}
