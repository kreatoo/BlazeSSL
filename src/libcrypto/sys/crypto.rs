//! Application data, stacks and other helpers.

use core::ffi::{c_char, c_int, c_long, c_void};

use openssl_sys::OPENSSL_STACK;

/// This has the same layout prefix as `struct crypto_ex_data_st` aka
/// `CRYPTO_EX_DATA` -- just two pointers.  We don't need to know
/// the types of these; the API lets us treat them opaquely.
///
/// This is _not_ owning.
#[repr(C)]
pub struct CRYPTO_EX_DATA {
    pub ctx: *mut c_void,
    pub sk: *mut c_void,
}

extern "C" {
    pub fn COMP_get_name(meth: *const c_void) -> *const c_char;
    pub fn CRYPTO_dup_ex_data(
        class_index: c_int,
        to: *mut CRYPTO_EX_DATA,
        from: *const CRYPTO_EX_DATA,
    ) -> c_int;
    pub fn CRYPTO_free_ex_data(class_index: c_int, obj: *mut c_void, ed: *mut CRYPTO_EX_DATA);
    pub fn CRYPTO_get_ex_data(ed: *const CRYPTO_EX_DATA, index: c_int) -> *mut c_void;
    pub fn CRYPTO_get_ex_new_index(
        class_index: c_int,
        argl: c_long,
        argp: *mut c_void,
        new_func: *mut c_void,
        dup_func: *mut c_void,
        free_func: *mut c_void,
    ) -> c_int;
    pub fn CRYPTO_new_ex_data(
        class_index: c_int,
        obj: *mut c_void,
        ed: *mut CRYPTO_EX_DATA,
    ) -> c_int;
    pub fn CRYPTO_set_ex_data(ed: *mut CRYPTO_EX_DATA, index: c_int, data: *mut c_void) -> c_int;
    pub fn OPENSSL_sk_dup(st: *const OPENSSL_STACK) -> *mut OPENSSL_STACK;
    pub fn OPENSSL_sk_insert(stack: *mut OPENSSL_STACK, data: *const c_void, index: c_int)
        -> c_int;
    pub fn OPENSSL_sk_new(
        comp: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
    ) -> *mut OPENSSL_STACK;
    pub fn OPENSSL_sk_pop(sk: *mut c_void) -> *mut c_void;
    #[cfg(ossl_abi = "3")]
    pub fn OPENSSL_sk_set_cmp_func(
        sk: *mut OPENSSL_STACK,
        cmp: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>,
    ) -> Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_int>;
    #[cfg(ossl_abi = "3")]
    pub fn OPENSSL_sk_sort(sk: *mut OPENSSL_STACK);
    pub fn OPENSSL_sk_pop_free(
        st: *mut OPENSSL_STACK,
        func: Option<unsafe extern "C" fn(arg1: *mut c_void)>,
    );
}
