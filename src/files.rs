//! Certificates and private keys from files.
//!
//! libcrypto reads them, so that every format it knows works, and encrypted keys can ask the
//! application for a password.

use core::ffi::{c_int, c_long, c_ulong, c_void};
use core::ptr;
use std::ffi::CStr;

use openssl_sys::{ERR_clear_error, EVP_PKEY, X509};
use rustls::pki_types::CertificateDer;

use crate::bio::{BIO, BIO_METHOD};
use crate::entry::pem_password_cb;
use crate::error::{self, Error};
use crate::evp_pkey::EvpPkey;
use crate::x509::OwnedX509;

pub const FILETYPE_PEM: c_int = 1;
pub const FILETYPE_DER: c_int = 2;

/// `SSL_CTX_set_default_passwd_cb` and its argument.
///
/// Without a callback, libcrypto takes the argument as the password, or else asks on the terminal.
/// The callback runs while a file is read, so take a copy of this first, and borrow nothing.
#[derive(Clone, Copy)]
pub struct Password {
    pub callback: pem_password_cb,
    pub userdata: *mut c_void,
}

impl Default for Password {
    fn default() -> Self {
        Self {
            callback: None,
            userdata: ptr::null_mut(),
        }
    }
}

struct File(*mut BIO);

impl File {
    fn open(path: &CStr) -> Result<Self, Error> {
        const BIO_C_SET_FILENAME: c_int = 108;
        const CLOSE_AND_READ: c_long = 1 | 2;
        let file = Self(unsafe { BIO_new(BIO_s_file()) });
        if file.0.is_null() {
            return Err(Error::ssl(error::from_lib(error::LIB_BUF)));
        }
        let path = path.as_ptr() as *mut c_void;
        match unsafe { BIO_ctrl(file.0, BIO_C_SET_FILENAME, CLOSE_AND_READ, path) } {
            1.. => Ok(file),
            _ => Err(Error::ssl(error::from_lib(error::LIB_SYS))),
        }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        unsafe { BIO_free_all(self.0) };
    }
}

/// The first certificate in a file.
pub fn certificate(
    path: &CStr,
    file_type: c_int,
    password: Password,
) -> Result<CertificateDer<'static>, Error> {
    let file = File::open(path)?;
    let (cert, lib) = match file_type {
        FILETYPE_PEM => (
            unsafe {
                PEM_read_bio_X509(
                    file.0,
                    ptr::null_mut(),
                    password.callback,
                    password.userdata,
                )
            },
            error::LIB_PEM,
        ),
        FILETYPE_DER => (
            unsafe { d2i_X509_bio(file.0, ptr::null_mut()) },
            error::LIB_ASN1,
        ),
        _ => return Err(Error::ssl(error::BAD_SSL_FILETYPE)),
    };
    der(cert).ok_or_else(|| Error::ssl(error::from_lib(lib)))
}

/// Take over a certificate.
fn der(cert: *mut X509) -> Option<CertificateDer<'static>> {
    if cert.is_null() {
        return None;
    }
    Some(CertificateDer::from(OwnedX509::new(cert).der_bytes()))
}

/// A certificate and those that issued it.
pub fn certificate_chain(
    path: &CStr,
    password: Password,
) -> Result<Vec<CertificateDer<'static>>, Error> {
    /// `PEM_R_NO_START_LINE`
    const NO_START_LINE: c_int = 108;

    unsafe { ERR_clear_error() };
    let file = File::open(path)?;
    let mut chain = Vec::new();
    loop {
        let read = match chain.is_empty() {
            // the first may be a "TRUSTED CERTIFICATE"
            true => PEM_read_bio_X509_AUX,
            false => PEM_read_bio_X509,
        };
        let cert = unsafe {
            read(
                file.0,
                ptr::null_mut(),
                password.callback,
                password.userdata,
            )
        };
        match der(cert) {
            Some(cert) => chain.push(cert),
            None => break,
        }
    }
    if chain.is_empty() {
        return Err(Error::ssl(error::from_lib(error::LIB_PEM)));
    }
    match error::lib_and_reason(unsafe { ERR_peek_last_error() }) {
        (error::LIB_PEM, NO_START_LINE) => {
            unsafe { ERR_clear_error() };
            Ok(chain)
        }
        _ => Err(Error::queued()),
    }
}

pub fn private_key(path: &CStr, file_type: c_int, password: Password) -> Result<EvpPkey, Error> {
    let file = File::open(path)?;
    let (key, lib) = match file_type {
        FILETYPE_PEM => (
            unsafe {
                PEM_read_bio_PrivateKey(
                    file.0,
                    ptr::null_mut(),
                    password.callback,
                    password.userdata,
                )
            },
            error::LIB_PEM,
        ),
        FILETYPE_DER => (
            unsafe { d2i_PrivateKey_bio(file.0, ptr::null_mut()) },
            error::LIB_ASN1,
        ),
        _ => return Err(Error::ssl(error::BAD_SSL_FILETYPE)),
    };
    match key.is_null() {
        true => Err(Error::ssl(error::from_lib(lib))),
        false => Ok(EvpPkey::from_donated(key)),
    }
}

extern "C" {
    fn BIO_new(method: *const BIO_METHOD) -> *mut BIO;
    fn BIO_s_file() -> *const BIO_METHOD;
    fn BIO_free_all(bio: *mut BIO);
    fn BIO_ctrl(bio: *mut BIO, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn PEM_read_bio_X509(
        bio: *mut BIO,
        out: *mut *mut X509,
        callback: pem_password_cb,
        userdata: *mut c_void,
    ) -> *mut X509;
    fn PEM_read_bio_X509_AUX(
        bio: *mut BIO,
        out: *mut *mut X509,
        callback: pem_password_cb,
        userdata: *mut c_void,
    ) -> *mut X509;
    fn d2i_X509_bio(bio: *mut BIO, out: *mut *mut X509) -> *mut X509;
    fn PEM_read_bio_PrivateKey(
        bio: *mut BIO,
        out: *mut *mut EVP_PKEY,
        callback: pem_password_cb,
        userdata: *mut c_void,
    ) -> *mut EVP_PKEY;
    fn d2i_PrivateKey_bio(bio: *mut BIO, out: *mut *mut EVP_PKEY) -> *mut EVP_PKEY;
    fn ERR_peek_last_error() -> c_ulong;
}
