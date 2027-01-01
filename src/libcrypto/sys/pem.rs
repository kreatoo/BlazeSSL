//! Objects in PEM.

use core::ffi::{c_char, c_int, c_long, c_uchar, c_void};

use openssl_sys::{EVP_PKEY, RSA, X509};

use super::bio::BIO;

/// `pem_password_cb`: asks the application for the password of a key.
pub type pem_password_cb = Option<
    unsafe extern "C" fn(
        buf: *mut c_char,
        size: c_int,
        rwflag: c_int,
        userdata: *mut c_void,
    ) -> c_int,
>;

extern "C" {
    pub fn PEM_bytes_read_bio(
        pdata: *mut *mut c_uchar,
        plen: *mut c_long,
        pnm: *mut *mut c_char,
        name: *const c_char,
        bp: *mut BIO,
        cb: *mut c_void,
        u: *mut c_void,
    ) -> c_int;
    #[cfg(ossl_abi = "4")]
    pub fn PEM_read_bio(
        bio: *mut BIO,
        name: *mut *mut c_char,
        header: *mut *mut c_char,
        data: *mut *mut u8,
        len: *mut c_long,
    ) -> c_int;
    pub fn PEM_read_bio_PrivateKey(
        bio: *mut BIO,
        out: *mut *mut EVP_PKEY,
        callback: pem_password_cb,
        userdata: *mut c_void,
    ) -> *mut EVP_PKEY;
    #[cfg(ossl_abi = "4")]
    pub fn PEM_read_bio_PrivateKey_ex(
        bio: *mut BIO,
        key: *mut *mut EVP_PKEY,
        cb: *mut c_void,
        u: *mut c_void,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut EVP_PKEY;
    pub fn PEM_read_bio_RSAPrivateKey(
        bio: *mut BIO,
        out: *mut *mut RSA,
        callback: pem_password_cb,
        userdata: *mut c_void,
    ) -> *mut RSA;
    pub fn PEM_read_bio_X509(
        bp: *mut BIO,
        x: *mut *mut X509,
        cb: Option<
            unsafe extern "C" fn(
                buf: *mut c_char,
                size: c_int,
                rwflag: c_int,
                userdata: *mut c_void,
            ) -> c_int,
        >,
        u: *mut c_void,
    ) -> *mut X509;
    pub fn PEM_read_bio_X509_AUX(
        bio: *mut BIO,
        out: *mut *mut X509,
        callback: pem_password_cb,
        userdata: *mut c_void,
    ) -> *mut X509;
    pub fn PEM_write_bio(
        bp: *mut BIO,
        name: *const c_char,
        hdr: *const c_char,
        data: *const c_uchar,
        len: c_long,
    ) -> c_int;
    pub fn PEM_write_bio_X509(bp: *mut BIO, x: *mut X509) -> c_int;
}
