//! `BIO`: input and output.

use core::ffi::{c_char, c_int, c_long, c_void};
use libc::FILE;

pub use openssl_sys::BIO;

// This is a public interface between libcrypto and libssl, but is
// defined in `internal/bio.h`.  Hmm.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct bio_method_st {
    pub type_: c_int,
    pub name: *const c_char,
    pub bwrite: Option<
        unsafe extern "C" fn(
            arg1: *mut BIO,
            arg2: *const c_char,
            arg3: usize,
            arg4: *mut usize,
        ) -> c_int,
    >,
    pub bwrite_old:
        Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: *const c_char, arg3: c_int) -> c_int>,
    pub bread: Option<
        unsafe extern "C" fn(
            arg1: *mut BIO,
            arg2: *mut c_char,
            arg3: usize,
            arg4: *mut usize,
        ) -> c_int,
    >,
    pub bread_old:
        Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: *mut c_char, arg3: c_int) -> c_int>,
    pub bputs: Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: *const c_char) -> c_int>,
    pub bgets:
        Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: *mut c_char, arg3: c_int) -> c_int>,
    pub ctrl: Option<
        unsafe extern "C" fn(
            arg1: *mut BIO,
            arg2: c_int,
            arg3: c_long,
            arg4: *mut c_void,
        ) -> c_long,
    >,
    pub create: Option<unsafe extern "C" fn(arg1: *mut BIO) -> c_int>,
    pub destroy: Option<unsafe extern "C" fn(arg1: *mut BIO) -> c_int>,
    pub callback_ctrl:
        Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: c_int, arg3: BIO_info_cb) -> c_long>,
    // These are new in 3.2, and not read before that.
    pub bsendmmsg: Option<unsafe extern "C" fn()>,
    pub brecvmmsg: Option<unsafe extern "C" fn()>,
}

unsafe impl Send for bio_method_st {}
unsafe impl Sync for bio_method_st {}

pub type BIO_info_cb =
    Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: c_int, arg3: c_int) -> c_int>;

/// The same as `openssl_sys::BIO_METHOD`, which has no fields there.
pub type BIO_METHOD = bio_method_st;

extern "C" {
    pub fn BIO_callback_ctrl(bio: *mut BIO, cmd: c_int, callback: BIO_info_cb) -> c_long;
    pub fn BIO_clear_flags(b: *mut BIO, flags: c_int);
    pub fn BIO_copy_next_retry(bio: *mut BIO);
    pub fn BIO_ctrl(b: *mut BIO, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    pub fn BIO_dump_indent(bio: *mut BIO, data: *const c_char, len: c_int, indent: c_int) -> c_int;
    #[cfg(ossl_abi = "4")]
    pub fn BIO_eof(b: *mut BIO) -> c_int;
    pub fn BIO_f_buffer() -> *const BIO_METHOD;
    pub fn BIO_find_type(b: *mut BIO, typ: c_int) -> *mut BIO;
    pub fn BIO_free(b: *mut BIO) -> c_int;
    pub fn BIO_get_callback_ex(b: *const BIO) -> Option<unsafe extern "C" fn()>;
    pub fn BIO_get_data(bio: *mut BIO) -> *mut c_void;
    pub fn BIO_get_init(bio: *mut BIO) -> c_int;
    pub fn BIO_get_retry_reason(b: *mut BIO) -> c_int;
    pub fn BIO_get_shutdown(bio: *mut BIO) -> c_int;
    pub fn BIO_method_type(b: *const BIO) -> c_int;
    pub fn BIO_new(meth: *const BIO_METHOD) -> *mut BIO;
    pub fn BIO_new_fp(stream: *mut FILE, close_flag: c_int) -> *mut BIO;
    pub fn BIO_next(bio: *mut BIO) -> *mut BIO;
    pub fn BIO_push(bio: *mut BIO, next: *mut BIO) -> *mut BIO;
    pub fn BIO_read(b: *mut BIO, data: *mut c_void, dlen: c_int) -> c_int;
    #[cfg(ossl_abi = "4")]
    pub fn BIO_read_ex(b: *mut BIO, data: *mut c_void, dlen: usize, readbytes: *mut usize)
        -> c_int;
    pub fn BIO_s_connect() -> *const BIO_METHOD;
    pub fn BIO_s_file() -> *const BIO_METHOD;
    #[cfg(test)]
    pub fn BIO_s_mem() -> *const BIO_METHOD;
    pub fn BIO_s_null() -> *const BIO_METHOD;
    pub fn BIO_s_socket() -> *const BIO_METHOD;
    pub fn BIO_set_data(bio: *mut BIO, data: *mut c_void);
    pub fn BIO_set_flags(b: *mut BIO, flags: c_int);
    pub fn BIO_set_init(bio: *mut BIO, init: c_int);
    pub fn BIO_set_next(bio: *mut BIO, next: *mut BIO);
    pub fn BIO_set_retry_reason(bio: *mut BIO, reason: c_int);
    pub fn BIO_set_shutdown(bio: *mut BIO, shut: c_int);
    pub fn BIO_test_flags(b: *const BIO, flags: c_int) -> c_int;
    pub fn BIO_up_ref(b: *mut BIO) -> c_int;
    pub fn BIO_write_ex(
        b: *mut BIO,
        data: *const c_void,
        dlen: usize,
        written: *mut usize,
    ) -> c_int;
}
