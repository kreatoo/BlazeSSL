//! Certificates and names that the trace prints, and the text of verify errors.
//!
//! libcrypto prints the certificates to a BIO, and reads them back from the bytes of a message.

use core::ffi::{c_long, c_ulong};
use core::ptr;
use std::ffi::CStr;

use super::bio_ref::BioRef;
use super::sys::{
    d2i_X509, d2i_X509_NAME, PEM_write_bio_X509, X509_NAME_free, X509_NAME_print_ex, X509_free,
    X509_new_ex, X509_print_ex, X509_verify_cert_error_string, X509, X509_NAME,
};

/// A certificate that `d2i_X509` read. It is freed on drop.
pub struct ReadCert(*mut X509);

/// Reads a certificate from the start of `der`, as the trace does: a new certificate, then `d2i_X509`.
/// Returns the certificate, or None if it does not parse. It also returns how far `d2i_X509` moved
/// through `der`. That can be non-zero even when the certificate does not parse.
pub fn read_cert(der: &[u8]) -> (Option<ReadCert>, usize) {
    let start = der.as_ptr();
    let mut q = start;
    let len = c_long::try_from(der.len()).unwrap_or(0);
    // SAFETY: `q` points into `der`, which lives for the call. `d2i_X509` reads at most `len` bytes.
    let cert = unsafe {
        let mut x = X509_new_ex(ptr::null_mut(), ptr::null());
        if !x.is_null() && d2i_X509(&mut x, &mut q, len).is_null() {
            X509_free(x);
            x = ptr::null_mut();
        }
        if x.is_null() {
            None
        } else {
            Some(ReadCert(x))
        }
    };
    (cert, q as usize - start as usize)
}

impl ReadCert {
    /// Writes the text of the certificate, as `X509_print_ex` does.
    pub fn write_text(&self, bio: BioRef, flags: c_ulong) {
        // SAFETY: the certificate and `bio` are valid.
        unsafe { X509_print_ex(bio.as_ptr(), self.0, flags, 0) };
    }

    /// Writes the certificate in PEM, as `PEM_write_bio_X509` does.
    pub fn write_pem(&self, bio: BioRef) {
        // SAFETY: the certificate and `bio` are valid.
        unsafe { PEM_write_bio_X509(bio.as_ptr(), self.0) };
    }
}

impl Drop for ReadCert {
    fn drop(&mut self) {
        // SAFETY: the certificate is ours, and it is freed once.
        unsafe { X509_free(self.0) };
    }
}

/// A distinguished name that `d2i_X509_NAME` read. It is freed on drop.
pub struct ReadName(*mut X509_NAME);

/// Reads a name from `der`, which is the bytes of the name. Bytes after the name are not checked.
pub fn read_name(der: &[u8]) -> Option<ReadName> {
    let mut p = der.as_ptr();
    let len = c_long::try_from(der.len()).unwrap_or(0);
    // SAFETY: `p` points into `der`, which lives for the call, and `d2i_X509_NAME` reads at most `len`
    // bytes.
    let name = unsafe { d2i_X509_NAME(ptr::null_mut(), &mut p, len) };
    if name.is_null() {
        None
    } else {
        Some(ReadName(name))
    }
}

impl ReadName {
    /// Writes the name in one line, as `X509_NAME_print_ex` does.
    pub fn write_text(&self, bio: BioRef, flags: c_ulong) {
        // SAFETY: the name and `bio` are valid.
        unsafe { X509_NAME_print_ex(bio.as_ptr(), self.0, 0, flags) };
    }
}

impl Drop for ReadName {
    fn drop(&mut self) {
        // SAFETY: the name is ours, and it is freed once.
        unsafe { X509_NAME_free(self.0) };
    }
}

/// The text of a verification error code. libcrypto keeps the strings.
pub fn verify_error(code: c_long) -> &'static CStr {
    // SAFETY: libcrypto gives a string that it keeps for the whole run.
    unsafe { CStr::from_ptr(X509_verify_cert_error_string(code)) }
}
