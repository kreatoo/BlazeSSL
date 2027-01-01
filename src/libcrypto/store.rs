//! Data that comes from the application: bytes and PEM blocks in a BIO, certificates in a PEM file,
//! and the objects of an `OSSL_STORE` URI.
//!
//! The functions that take a BIO, a URI or a stack trust the pointer, as OpenSSL does, so they are
//! `unsafe`. The types here own what they open, and free it when dropped.

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr;
use std::ffi::CStr;

#[cfg(ossl_abi = "4")]
use super::mem;
use super::sys::{
    BIO_ctrl, BIO_free, BIO_new, BIO_s_file, OSSL_STORE_INFO_free, OSSL_STORE_INFO_get0_CERT,
    OSSL_STORE_INFO_get0_NAME, OSSL_STORE_INFO_get_type, OSSL_STORE_close, OSSL_STORE_eof,
    OSSL_STORE_error, OSSL_STORE_load, OSSL_STORE_open, PEM_read_bio_X509, X509_new_ex, BIO, X509,
};
use super::x509::OwnedX509;

/// `BIO_C_SET_FILENAME` from `bio.h`.
const BIO_C_SET_FILENAME: c_int = 108;
/// `BIO_CLOSE | BIO_FP_READ`: open the file for reading, and close it with the BIO.
const BIO_SET_FILENAME_READ: c_long = 0x01 | 0x02;

/// `OSSL_STORE_INFO_NAME` from `store.h`.
const INFO_NAME: c_int = 1;
/// `OSSL_STORE_INFO_CERT` from `store.h`.
const INFO_CERT: c_int = 5;

/// Reads everything that `bio` has, until it reads nothing.
///
/// # Safety
/// `bio` is a live BIO.
#[cfg(ossl_abi = "4")]
pub unsafe fn read_bio(bio: *mut BIO) -> Vec<u8> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut read = 0usize;
        // SAFETY: `bio` is live, and the buffer is `chunk.len()` bytes long.
        let ok = unsafe {
            super::sys::BIO_read_ex(bio, chunk.as_mut_ptr().cast(), chunk.len(), &mut read)
        };
        if ok != 1 || read == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..read]);
    }
    data
}

/// Writes `text` to `bio`. Returns false when the BIO refuses it, or when the text is too long.
///
/// # Safety
/// `bio` is a live BIO.
#[cfg(ossl_abi = "4")]
pub unsafe fn write_bio(bio: *mut BIO, text: &[u8]) -> bool {
    let Ok(len) = c_int::try_from(text.len()) else {
        return false;
    };
    // SAFETY: `bio` is live, and the slice is `len` bytes long.
    unsafe { super::sys::BIO_write(bio, text.as_ptr().cast(), len) == len }
}

/// The next PEM block of `bio`, as `PEM_read_bio` reads it: its label, and its decoded data. The BIO
/// is left after the block. None at the end of the input, or for a block that libcrypto cannot read.
///
/// # Safety
/// `bio` is a live BIO.
#[cfg(ossl_abi = "4")]
pub unsafe fn pem_block(bio: *mut BIO) -> Option<(String, Vec<u8>)> {
    let mut name: *mut c_char = ptr::null_mut();
    let mut header: *mut c_char = ptr::null_mut();
    let mut data: *mut u8 = ptr::null_mut();
    let mut len: c_long = 0;
    // SAFETY: `bio` is live, and libcrypto allocates the three pointers, which are freed below.
    let ok = unsafe { super::sys::PEM_read_bio(bio, &mut name, &mut header, &mut data, &mut len) };
    let result = (ok == 1 && !name.is_null() && !data.is_null()).then(|| {
        // SAFETY: `name` is a string, and `data` holds `len` bytes. Both are from libcrypto.
        let label = unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned();
        let size = usize::try_from(len).unwrap_or(0);
        // SAFETY: as above.
        let bytes = unsafe { core::slice::from_raw_parts(data, size) }.to_vec();
        (label, bytes)
    });
    // SAFETY: each pointer is null or from libcrypto's allocator, and is freed once.
    unsafe {
        mem::free(name);
        mem::free(header);
        mem::free(data);
    }
    result
}

/// Raises `errno` in `lib`, with the text that `SSL_add_dir_cert_subjects_to_stack` gives: the
/// directory is named in the text.
///
/// # Safety
/// `dir` is null, or a string. libcrypto prints null as it prints a null `%s`.
pub unsafe fn raise_dir_read(lib: c_int, errno: c_int, dir: *const c_char) {
    // SAFETY: no arguments. The format takes one string, which is `dir`, as the caller promises.
    unsafe {
        super::sys::ERR_new();
        #[cfg(not(miri))]
        super::sys::ERR_set_error(lib, errno, c"calling OPENSSL_dir_read(%s)".as_ptr(), dir);
        #[cfg(miri)]
        super::miri::ERR_set_error(lib, errno, c"calling OPENSSL_dir_read".as_ptr());
    }
    #[cfg(miri)]
    let _ = dir;
}

/// A new certificate, in `libctx` with the query `propq`. None if there is no memory.
///
/// # Safety
/// `libctx` and `propq` are as `X509_new_ex` takes them: null, or a live library context and a string.
pub unsafe fn new_cert(libctx: *mut c_void, propq: *const c_char) -> Option<OwnedX509> {
    // SAFETY: the arguments are as the caller promises.
    let raw = unsafe { X509_new_ex(libctx, propq) };
    // SAFETY: `raw` is not null, as `then` checks, and it is the new reference from `X509_new_ex`.
    (!raw.is_null()).then(|| unsafe { OwnedX509::new(raw) })
}

/// Why a PEM file could not be opened for reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// libcrypto could not make a BIO.
    NoBio,
    /// libcrypto could not open the file.
    File,
}

/// The certificates of a PEM file, read one at a time. The BIO and the last certificate are freed
/// when the reader is dropped.
pub struct CertFile {
    bio: *mut BIO,
    cert: *mut X509,
}

impl CertFile {
    /// Opens `path` for reading. The reader takes `cert` over, and uses it as the slot that each
    /// certificate is read into. If the file cannot be opened, `cert` is freed now.
    pub fn open(path: &CStr, cert: Option<OwnedX509>) -> Result<Self, OpenError> {
        let cert = match cert {
            Some(cert) => {
                // The reference moves to the reader, so `cert` is not dropped.
                let raw = cert.borrow_ref();
                core::mem::forget(cert);
                raw
            }
            None => ptr::null_mut(),
        };
        // SAFETY: no arguments.
        let bio = unsafe { BIO_new(BIO_s_file()) };
        if bio.is_null() {
            // SAFETY: `cert` is null, or the reference that was moved out of the argument above.
            drop(unsafe { OwnedX509::new(cert) });
            return Err(OpenError::NoBio);
        }
        // SAFETY: `bio` is new, and `path` is a string, which libcrypto reads to open the file.
        let set = unsafe {
            BIO_ctrl(
                bio,
                BIO_C_SET_FILENAME,
                BIO_SET_FILENAME_READ,
                path.as_ptr().cast_mut().cast(),
            )
        };
        if set <= 0 {
            // SAFETY: `bio` is ours, and is freed once.
            unsafe { BIO_free(bio) };
            // SAFETY: `cert` is null, or the reference that was moved out of the argument above.
            drop(unsafe { OwnedX509::new(cert) });
            return Err(OpenError::File);
        }
        Ok(Self { bio, cert })
    }

    /// Reads the next certificate, and returns it. The certificate stays owned by the reader. None at
    /// the end of the file, or for a block that is not a certificate.
    pub fn next_cert(&mut self) -> Option<*mut X509> {
        // SAFETY: `bio` is open, and the slot is a certificate or null, which libcrypto reads into.
        let read = unsafe { PEM_read_bio_X509(self.bio, &mut self.cert, None, ptr::null_mut()) };
        (!read.is_null()).then_some(self.cert)
    }
}

impl Drop for CertFile {
    fn drop(&mut self) {
        // SAFETY: the BIO is ours, and is freed once.
        unsafe { BIO_free(self.bio) };
        // SAFETY: `self.cert` is null, or the last certificate that this reader owns.
        drop(unsafe { OwnedX509::new(self.cert) });
    }
}

/// An open `OSSL_STORE_CTX`. It is closed when dropped.
pub struct UriStore(*mut c_void);

impl UriStore {
    /// Opens `uri`. None if libcrypto cannot open it, or if `uri` is null.
    ///
    /// # Safety
    /// `uri` is null, or a string.
    pub unsafe fn open(uri: *const c_char) -> Option<Self> {
        // SAFETY: `uri` is as the caller promises. The other arguments are null, for the defaults.
        let ctx = unsafe {
            OSSL_STORE_open(
                uri,
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
            )
        };
        if ctx.is_null() {
            None
        } else {
            Some(Self(ctx))
        }
    }

    /// The next object of the store. None at the end, or after an error. Objects that libcrypto
    /// gives as null are skipped.
    pub fn next_info(&mut self) -> Option<Info> {
        loop {
            // SAFETY: the context is open.
            if unsafe { OSSL_STORE_eof(self.0) } != 0 {
                return None;
            }
            // SAFETY: the context is open.
            if unsafe { OSSL_STORE_error(self.0) } != 0 {
                return None;
            }
            // SAFETY: the context is open.
            let info = unsafe { OSSL_STORE_load(self.0) };
            if !info.is_null() {
                return Some(Info(info));
            }
        }
    }
}

impl Drop for UriStore {
    fn drop(&mut self) {
        // SAFETY: the context is ours, and is closed once.
        unsafe { OSSL_STORE_close(self.0) };
    }
}

/// The kinds of object of a store that the readers here tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoKind {
    Name,
    Cert,
    Other,
}

/// An object of a store, as `OSSL_STORE_INFO`. It is freed when dropped.
pub struct Info(*mut c_void);

impl Info {
    /// The kind of the object.
    pub fn kind(&self) -> InfoKind {
        // SAFETY: the object is live.
        match unsafe { OSSL_STORE_INFO_get_type(self.0) } {
            INFO_NAME => InfoKind::Name,
            INFO_CERT => InfoKind::Cert,
            _ => InfoKind::Other,
        }
    }

    /// The name in the object, which the object owns. Null if there is none.
    pub fn name(&self) -> *const c_char {
        // SAFETY: the object is live.
        unsafe { OSSL_STORE_INFO_get0_NAME(self.0) }
    }

    /// The certificate in the object, which the object owns. Null if there is none.
    pub fn cert(&self) -> *mut X509 {
        // SAFETY: the object is live.
        unsafe { OSSL_STORE_INFO_get0_CERT(self.0) }
    }
}

impl Drop for Info {
    fn drop(&mut self) {
        // SAFETY: the object is ours, and is freed once.
        unsafe { OSSL_STORE_INFO_free(self.0) };
    }
}
