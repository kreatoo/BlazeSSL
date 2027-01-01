//! Certificates and private keys from files.
//!
//! libcrypto reads them, so that every format it knows works, and encrypted keys can ask the
//! application for a password.

use core::ffi::{c_int, c_long, c_void};
use core::ptr;
use std::ffi::CStr;

use rustls::pki_types::CertificateDer;

use crate::entry::pem_password_cb;
use crate::error::{self, Error};
use crate::libcrypto::err;
use crate::libcrypto::evp_pkey::EvpPkey;
use crate::libcrypto::sys::{
    d2i_PrivateKey_bio, d2i_PrivateKey_ex, d2i_RSAPrivateKey, d2i_RSAPrivateKey_bio, d2i_X509,
    d2i_X509_bio, stack_st_X509, BIO_ctrl, BIO_free_all, BIO_new, BIO_s_file, EVP_PKEY_assign,
    EVP_PKEY_free, EVP_PKEY_new, PEM_read_bio_PrivateKey, PEM_read_bio_RSAPrivateKey,
    PEM_read_bio_X509, PEM_read_bio_X509_AUX, RSA_free, RSA_up_ref, BIO, EVP_PKEY, RSA, X509,
};
use crate::libcrypto::x509::{OwnedX509, OwnedX509Stack};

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
    // SAFETY: `cert` is null, or the new reference that libcrypto read from the file.
    unsafe { der(cert) }.ok_or_else(|| Error::ssl(error::from_lib(lib)))
}

/// Take over a certificate.
///
/// # Safety
/// `cert` is null, or a certificate with one reference, which this takes over.
unsafe fn der(cert: *mut X509) -> Option<CertificateDer<'static>> {
    if cert.is_null() {
        return None;
    }
    // SAFETY: `cert` is not null, and it is the reference that this takes over.
    Some(CertificateDer::from(
        unsafe { OwnedX509::new(cert) }.der_bytes(),
    ))
}

/// A certificate and those that issued it.
pub fn certificate_chain(
    path: &CStr,
    password: Password,
) -> Result<Vec<CertificateDer<'static>>, Error> {
    /// `PEM_R_NO_START_LINE`
    const NO_START_LINE: c_int = 108;

    err::clear();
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
        // SAFETY: `cert` is null, or the new reference that libcrypto read from the file.
        match unsafe { der(cert) } {
            Some(cert) => chain.push(cert),
            None => break,
        }
    }
    if chain.is_empty() {
        return Err(Error::ssl(error::from_lib(error::LIB_PEM)));
    }
    match error::lib_and_reason(err::newest()) {
        (error::LIB_PEM, NO_START_LINE) => {
            err::clear();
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
        // SAFETY: `key` is not null, as checked above, and d2i gave a new reference to it.
        false => Ok(unsafe { EvpPkey::from_donated(key) }),
    }
}

/// `EVP_PKEY_RSA`, which is `NID_rsaEncryption`.
const EVP_PKEY_RSA: c_int = 6;

/// A certificate from DER, as `SSL_use_certificate_ASN1` reads it. The length is the caller's, so
/// libcrypto decides what is wrong with it.
///
/// # Safety
/// `data` is null, or points to at least `len` readable bytes for the call.
pub unsafe fn certificate_asn1(
    data: *const u8,
    len: c_long,
) -> Result<CertificateDer<'static>, Error> {
    if data.is_null() {
        return Err(Error::null_pointer());
    }
    let mut p = data;
    let cert = unsafe { d2i_X509(ptr::null_mut(), &mut p, len) };
    // SAFETY: `cert` is null, or the new reference that d2i gave.
    unsafe { der(cert) }.ok_or_else(|| Error::ssl(error::from_lib(error::LIB_ASN1)))
}

/// The arguments of `SSL_CTX_use_cert_and_key`, which libssl keeps: the certificate and chain
/// are copied, and the key is referenced. A null key or chain is allowed. A null certificate
/// fails OpenSSL's end-entity key check, and that is the reason it gives.
pub type CertAndKey = (
    OwnedX509,
    Option<EvpPkey>,
    Option<Vec<CertificateDer<'static>>>,
);

/// # Safety
/// `cert` and `key` are each null or a valid object, and `chain` is null or a valid stack of valid
/// certificates, all valid for the call. Each one that is not null gets one more reference here.
pub unsafe fn cert_and_key_args(
    cert: *mut X509,
    key: *mut EVP_PKEY,
    chain: *const stack_st_X509,
) -> Result<CertAndKey, Error> {
    if cert.is_null() {
        return Err(Error::ssl(error::EE_KEY_TOO_SMALL));
    }
    // SAFETY: `cert` is not null, as checked above, and it is valid.
    let cert = unsafe { OwnedX509::new_incref(cert) };
    // SAFETY: `key` is not null, as `then` checks, and it is valid.
    let key = (!key.is_null()).then(|| unsafe { EvpPkey::new_incref(key) });
    // SAFETY: `chain` is not null, as `then` checks, and it is valid.
    let chain = (!chain.is_null()).then(|| unsafe { OwnedX509Stack::new_copy(chain) }.to_rustls());
    Ok((cert, key, chain))
}

/// A private key of `key_type` from DER, as `SSL_use_PrivateKey_ASN1` reads it.
///
/// # Safety
/// `data` is null, or points to at least `len` readable bytes for the call.
pub unsafe fn private_key_asn1(
    key_type: c_int,
    data: *const u8,
    len: c_long,
) -> Result<EvpPkey, Error> {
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
        // SAFETY: `key` is not null, as checked above, and d2i gave a new reference to it.
        false => Ok(unsafe { EvpPkey::from_donated(key) }),
    }
}

/// An RSA key of its own, which the caller keeps, as `EVP_PKEY_assign_RSA` makes it.
///
/// This takes a reference to `rsa`, so that the caller still owns what it had.
///
/// # Safety
/// `rsa` is null, or a valid RSA that stays valid for the call.
pub unsafe fn key_from_rsa(rsa: *mut RSA) -> Result<EvpPkey, Error> {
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
    // SAFETY: `pkey` is new and not null, as checked above, and its one reference is the one taken.
    Ok(unsafe { EvpPkey::from_donated(pkey) })
}

/// An RSA private key from DER, as `SSL_use_RSAPrivateKey_ASN1` reads it.
///
/// # Safety
/// `data` is null, or points to at least `len` readable bytes for the call.
pub unsafe fn rsa_key_asn1(data: *const u8, len: c_long) -> Result<EvpPkey, Error> {
    if data.is_null() {
        return Err(Error::null_pointer());
    }
    let mut p = data;
    let rsa = unsafe { d2i_RSAPrivateKey(ptr::null_mut(), &mut p, len) };
    // SAFETY: `rsa` is null, or the new reference that d2i gave.
    unsafe { rsa_key_owned(rsa, error::LIB_ASN1) }
}

/// The key of an RSA object that was read, which is freed here whatever happens.
///
/// # Safety
/// `rsa` is null, or an RSA with one reference, which this takes over and frees.
unsafe fn rsa_key_owned(rsa: *mut RSA, lib: c_int) -> Result<EvpPkey, Error> {
    if rsa.is_null() {
        return Err(Error::ssl(error::from_lib(lib)));
    }
    // SAFETY: `rsa` is not null, as checked above. `key_from_rsa` takes its own reference, and the
    // free below drops the one that this function owns.
    let key = unsafe { key_from_rsa(rsa) };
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
    // SAFETY: `rsa` is null, or the new reference that libcrypto read from the file.
    unsafe { rsa_key_owned(rsa, lib) }
}
