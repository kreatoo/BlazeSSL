//! Certificates and private keys from files.
//!
//! libcrypto reads them, so that every format it knows works, and encrypted keys can ask the
//! application for a password.

use core::ffi::{c_int, c_long, c_ulong, c_void};
use core::ptr;
use std::ffi::CStr;

use openssl_sys::{stack_st_X509, ERR_clear_error, EVP_PKEY, RSA, X509};
use rustls::pki_types::CertificateDer;

use crate::bio::{BIO, BIO_METHOD};
use crate::entry::pem_password_cb;
use crate::error::{self, Error};
use crate::evp_pkey::EvpPkey;
use crate::x509::{OwnedX509, OwnedX509Stack};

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

/// `EVP_PKEY_RSA`, which is `NID_rsaEncryption`.
const EVP_PKEY_RSA: c_int = 6;

/// A certificate from DER, as `SSL_use_certificate_ASN1` reads it. The length is the caller's, so
/// libcrypto decides what is wrong with it.
pub fn certificate_asn1(data: *const u8, len: c_long) -> Result<CertificateDer<'static>, Error> {
    if data.is_null() {
        return Err(Error::null_pointer());
    }
    let mut p = data;
    let cert = unsafe { d2i_X509(ptr::null_mut(), &mut p, len) };
    der(cert).ok_or_else(|| Error::ssl(error::from_lib(error::LIB_ASN1)))
}

/// The arguments of `SSL_CTX_use_cert_and_key`, which libssl keeps: the certificate and chain
/// are copied, and the key is referenced. A null key or chain is allowed. A null certificate
/// fails OpenSSL's end-entity key check, and that is the reason it gives.
pub type CertAndKey = (
    OwnedX509,
    Option<EvpPkey>,
    Option<Vec<CertificateDer<'static>>>,
);

pub fn cert_and_key_args(
    cert: *mut X509,
    key: *mut EVP_PKEY,
    chain: *const stack_st_X509,
) -> Result<CertAndKey, Error> {
    if cert.is_null() {
        return Err(Error::ssl(error::EE_KEY_TOO_SMALL));
    }
    let cert = OwnedX509::new_incref(cert);
    let key = (!key.is_null()).then(|| EvpPkey::new_incref(key));
    let chain = (!chain.is_null()).then(|| OwnedX509Stack::new_copy(chain).to_rustls());
    Ok((cert, key, chain))
}

/// A private key of `key_type` from DER, as `SSL_use_PrivateKey_ASN1` reads it.
pub fn private_key_asn1(key_type: c_int, data: *const u8, len: c_long) -> Result<EvpPkey, Error> {
    if data.is_null() {
        return Err(Error::null_pointer());
    }
    let mut p = data;
    let key = unsafe {
        d2i_PrivateKey_ex(
            key_type,
            ptr::null_mut(),
            &mut p,
            len,
            ptr::null_mut(),
            ptr::null(),
        )
    };
    match key.is_null() {
        true => Err(Error::ssl(error::from_lib(error::LIB_ASN1))),
        false => Ok(EvpPkey::from_donated(key)),
    }
}

/// An RSA key of its own, which the caller keeps, as `EVP_PKEY_assign_RSA` makes it.
///
/// This takes a reference to `rsa`, so that the caller still owns what it had.
pub fn key_from_rsa(rsa: *mut RSA) -> Result<EvpPkey, Error> {
    if rsa.is_null() {
        return Err(Error::null_pointer());
    }
    let pkey = unsafe { EVP_PKEY_new() };
    if pkey.is_null() {
        return Err(Error::ssl(error::from_lib(error::LIB_EVP)));
    }
    if unsafe { RSA_up_ref(rsa) } != 1 {
        unsafe { EVP_PKEY_free(pkey) };
        return Err(Error::queued());
    }
    if unsafe { EVP_PKEY_assign(pkey, EVP_PKEY_RSA, rsa.cast()) } <= 0 {
        unsafe {
            RSA_free(rsa);
            EVP_PKEY_free(pkey);
        }
        return Err(Error::queued());
    }
    Ok(EvpPkey::from_donated(pkey))
}

/// An RSA private key from DER, as `SSL_use_RSAPrivateKey_ASN1` reads it.
pub fn rsa_key_asn1(data: *const u8, len: c_long) -> Result<EvpPkey, Error> {
    if data.is_null() {
        return Err(Error::null_pointer());
    }
    let mut p = data;
    let rsa = unsafe { d2i_RSAPrivateKey(ptr::null_mut(), &mut p, len) };
    rsa_key_owned(rsa, error::LIB_ASN1)
}

/// The key of an RSA object that was read, which is freed here whatever happens.
fn rsa_key_owned(rsa: *mut RSA, lib: c_int) -> Result<EvpPkey, Error> {
    if rsa.is_null() {
        return Err(Error::ssl(error::from_lib(lib)));
    }
    let key = key_from_rsa(rsa);
    unsafe { RSA_free(rsa) };
    key
}

/// An RSA private key from a file, in PEM or DER, as `SSL_use_RSAPrivateKey_file` reads it.
pub fn rsa_private_key(
    path: &CStr,
    file_type: c_int,
    password: Password,
) -> Result<EvpPkey, Error> {
    let file = File::open(path)?;
    let (rsa, lib) = match file_type {
        FILETYPE_PEM => (
            unsafe {
                PEM_read_bio_RSAPrivateKey(
                    file.0,
                    ptr::null_mut(),
                    password.callback,
                    password.userdata,
                )
            },
            error::LIB_PEM,
        ),
        FILETYPE_DER => (
            unsafe { d2i_RSAPrivateKey_bio(file.0, ptr::null_mut()) },
            error::LIB_ASN1,
        ),
        _ => return Err(Error::ssl(error::BAD_SSL_FILETYPE)),
    };
    rsa_key_owned(rsa, lib)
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
    fn d2i_X509(cert: *mut *mut X509, pp: *mut *const u8, len: c_long) -> *mut X509;
    fn d2i_PrivateKey_ex(
        key_type: c_int,
        out: *mut *mut EVP_PKEY,
        pp: *mut *const u8,
        len: c_long,
        libctx: *mut c_void,
        propq: *const core::ffi::c_char,
    ) -> *mut EVP_PKEY;
    fn d2i_RSAPrivateKey(rsa: *mut *mut RSA, pp: *mut *const u8, len: c_long) -> *mut RSA;
    fn d2i_RSAPrivateKey_bio(bio: *mut BIO, rsa: *mut *mut RSA) -> *mut RSA;
    fn PEM_read_bio_RSAPrivateKey(
        bio: *mut BIO,
        out: *mut *mut RSA,
        callback: pem_password_cb,
        userdata: *mut c_void,
    ) -> *mut RSA;
    fn RSA_up_ref(rsa: *mut RSA) -> c_int;
    fn RSA_free(rsa: *mut RSA);
    fn EVP_PKEY_new() -> *mut EVP_PKEY;
    fn EVP_PKEY_free(pkey: *mut EVP_PKEY);
    fn EVP_PKEY_assign(pkey: *mut EVP_PKEY, key_type: c_int, key: *mut c_void) -> c_int;
}
