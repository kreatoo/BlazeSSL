//! libcrypto, which checks certificates, holds private keys, and keeps the error queue.
//!
//! libcrypto is the system's library. The application has objects of it too, and the two share them.
//! This module is the only part of the library that calls it.
//!
//! # The contract
//!
//! - Nothing outside this module calls a function of libcrypto, or declares one. `admin/check-libcrypto-calls.py`
//!   checks this.
//! - [`sys`] has the declarations. Each function is declared once. It is private.
//! - Everything else here gives these functions a Rust interface. It owns what it must free, and it turns
//!   C results into `bool`, `Option` or `Result`. It does not decide what an error means for a
//!   connection: the caller does.
//! - [`types`] has the types and numbers of libcrypto that the rest of the library needs. It has no functions.
//! - A function may be missing from OpenSSL 3.0 or 4.0. Then it is behind `cfg(ossl_abi)`.

use core::ffi::{c_char, c_int, c_ulong, c_void};

pub mod bio;
pub mod bio_ref;
pub mod cipher;
pub mod conf;
pub mod ct;
pub mod dane;
pub mod err;
pub mod evp_pkey;
pub mod ex_data;
pub mod files;
#[cfg(ossl_abi = "4")]
pub mod hpke;
pub mod mem;
#[cfg(miri)]
#[allow(non_camel_case_types, dead_code)]
mod miri;
pub mod pem;
pub mod stack;
pub mod store;
pub mod store_ctx;
mod sys;
pub mod types;
pub mod x509;
pub mod x509_text;

/// The version of the libcrypto that is loaded, as `OpenSSL_version_num` gives it.
pub fn version() -> c_ulong {
    // SAFETY: no arguments.
    unsafe { sys::OpenSSL_version_num() }
}

/// Fills `out` with random bytes. On failure, do not use `out`.
#[must_use]
pub fn random(out: &mut [u8]) -> bool {
    let Ok(len) = c_int::try_from(out.len()) else {
        return false;
    };
    // SAFETY: `out` has room for `len` bytes.
    unsafe { sys::RAND_bytes(out.as_mut_ptr(), len) == 1 }
}

/// The SHA-256 hash of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    // SAFETY: each pointer goes with its length, and the hash has 32 bytes.
    unsafe { sys::SHA256(data.as_ptr(), data.len(), out.as_mut_ptr()) };
    out
}

/// The name of a compression method.
///
/// # Safety
/// `method` is a `COMP_METHOD` of libcrypto.
pub unsafe fn compression_name(method: *const c_void) -> *const c_char {
    sys::COMP_get_name(method)
}
