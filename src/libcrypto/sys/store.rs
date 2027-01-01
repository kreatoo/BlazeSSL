//! `OSSL_STORE`: certificates from a URI.

use core::ffi::{c_char, c_int, c_void};

use openssl_sys::X509;

extern "C" {
    pub fn OSSL_STORE_close(ctx: *mut c_void) -> c_int;
    pub fn OSSL_STORE_eof(ctx: *mut c_void) -> c_int;
    pub fn OSSL_STORE_error(ctx: *mut c_void) -> c_int;
    pub fn OSSL_STORE_INFO_free(info: *mut c_void);
    pub fn OSSL_STORE_INFO_get0_CERT(info: *const c_void) -> *mut X509;
    pub fn OSSL_STORE_INFO_get0_NAME(info: *const c_void) -> *const c_char;
    pub fn OSSL_STORE_INFO_get_type(info: *const c_void) -> c_int;
    pub fn OSSL_STORE_load(ctx: *mut c_void) -> *mut c_void;
    pub fn OSSL_STORE_open(
        uri: *const c_char,
        ui_method: *const c_void,
        ui_data: *mut c_void,
        post_process: *const c_void,
        post_process_data: *mut c_void,
    ) -> *mut c_void;
}
