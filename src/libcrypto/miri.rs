//! Stand-ins for the libcrypto functions that the library calls, for Miri.
//!
//! Miri cannot run the C code of libcrypto. So these are Rust versions of the functions that the library
//! calls, and Miri can check them. Only `cfg(miri)` builds include this module.

use core::ptr;
use std::ffi::{c_char, c_int, c_void, CStr};

/// OpenSSL 3.5.0.
#[no_mangle]
pub extern "C" fn OpenSSL_version_num() -> std::ffi::c_ulong {
    0x3050_0000
}

/// Nothing is initialized under Miri, and every step succeeds.
#[no_mangle]
pub extern "C" fn OPENSSL_init_crypto(_opts: u64, _settings: *const c_void) -> c_int {
    1
}

/// Writes nothing, and says that all was written.
#[no_mangle]
pub extern "C" fn BIO_write(_bio: *mut c_void, _data: *const c_void, len: c_int) -> c_int {
    len
}

/// For null only, as Miri has no function here that allocates.
#[no_mangle]
pub extern "C" fn CRYPTO_free(ptr: *mut c_void, _file: *const c_char, _line: c_int) {
    assert!(ptr.is_null());
}

/// For null only, as above.
#[no_mangle]
pub extern "C" fn X509_free(cert: *mut c_void) {
    assert!(cert.is_null());
}

pub struct CTLOG_STORE(());

#[no_mangle]
pub extern "C" fn CTLOG_STORE_new_ex(_libctx: *mut c_void, _propq: *const c_char) -> *mut c_void {
    Box::into_raw(Box::new(CTLOG_STORE(()))).cast()
}

#[no_mangle]
pub extern "C" fn CTLOG_STORE_free(store: *mut c_void) {
    if store.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(store.cast::<CTLOG_STORE>()) });
}

pub struct X509_STORE(());

#[no_mangle]
pub extern "C" fn X509_STORE_new() -> *mut X509_STORE {
    Box::into_raw(Box::new(X509_STORE(())))
}

pub struct X509_VERIFY_PARAM(());

#[no_mangle]
pub extern "C" fn X509_VERIFY_PARAM_new() -> *mut X509_VERIFY_PARAM {
    Box::into_raw(Box::new(X509_VERIFY_PARAM(())))
}

#[no_mangle]
pub extern "C" fn X509_VERIFY_PARAM_inherit(
    _to: *mut X509_VERIFY_PARAM,
    _from: *const X509_VERIFY_PARAM,
) -> c_int {
    1
}

#[no_mangle]
pub extern "C" fn X509_VERIFY_PARAM_free(ptr: *mut X509_VERIFY_PARAM) {
    if ptr.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(ptr) });
}

#[no_mangle]
pub extern "C" fn X509_STORE_free(ptr: *mut X509_STORE) {
    if ptr.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(ptr) });
}

#[no_mangle]
pub extern "C" fn ERR_new() {
    eprintln!("ERR_new()");
}

#[no_mangle]
pub extern "C" fn ERR_set_error(lib: c_int, reason: c_int, message: *const c_char) {
    eprintln!("ERR_set_error(0x{lib:x}, 0x{reason:x}, {:?})", unsafe {
        CStr::from_ptr(message)
    });
}

#[no_mangle]
pub extern "C" fn CRYPTO_new_ex_data(
    ty: c_int,
    owner: *mut c_void,
    out: *mut [*mut c_void; 2],
) -> c_int {
    eprintln!("CRYPTO_new_ex_data({ty}, {owner:?});");
    let marker = [owner, owner];
    unsafe {
        ptr::write(out, marker);
    };
    1
}

#[no_mangle]
pub extern "C" fn CRYPTO_free_ex_data(_ty: c_int, owner: *mut c_void, ed: *mut [*mut c_void; 2]) {
    let marker: [*mut c_void; 2] = unsafe { ptr::read(ed) };
    assert!(marker[0] == owner);
    assert!(marker[1] == owner);
}

pub struct OPENSSL_STACK(Vec<*const c_void>);

#[no_mangle]
pub extern "C" fn OPENSSL_sk_new_null() -> *mut OPENSSL_STACK {
    Box::into_raw(Box::new(OPENSSL_STACK(Vec::new())))
}

#[no_mangle]
pub extern "C" fn OPENSSL_sk_push(st: *mut OPENSSL_STACK, data: *const c_void) -> c_int {
    let stack = unsafe { &mut *st };
    stack.0.push(data);
    stack.0.len() as c_int
}

/// For empty stacks only, as Miri cannot call what frees the elements.
#[no_mangle]
pub extern "C" fn OPENSSL_sk_pop_free(
    ptr: *mut OPENSSL_STACK,
    _free: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    if ptr.is_null() {
        return;
    }
    let stack = unsafe { Box::from_raw(ptr) };
    assert!(stack.0.is_empty());
}

#[no_mangle]
pub extern "C" fn OPENSSL_sk_free(ptr: *mut OPENSSL_STACK) {
    if ptr.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(ptr) });
}
