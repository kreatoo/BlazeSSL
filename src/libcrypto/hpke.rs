//! HPKE keys, for Encrypted Client Hello. Only OpenSSL 4 has these, so the module is built only for it.
//!
//! [`generate`] makes a pair, and [`key_from_pem`] reads a key from a PEM block. [`write_pem`] writes one.

use core::ffi::{c_int, c_void};
use core::ptr;
use std::ffi::CStr;

use super::evp_pkey::EvpPkey;
use super::mem;
use super::sys::{
    BIO_free_all, BIO_new_mem_buf, EVP_PKEY_get1_encoded_public_key, OSSL_HPKE_keygen,
    OSSL_HPKE_str2suite, OSSL_HPKE_suite_check, PEM_read_bio_PrivateKey_ex,
    PEM_write_bio_PrivateKey, Suite, BIO,
};

/// `OSSL_ECH_CRYPTO_VAR_SIZE`: the largest public key that is read or made.
const MAX_PUBLIC_LEN: usize = 2048;

/// `OSSL_HPKE_suite_check`: whether libcrypto has the suite.
pub fn suite_supported(suite: Suite) -> bool {
    // SAFETY: a plain value in, and no pointers.
    unsafe { OSSL_HPKE_suite_check(suite) == 1 }
}

/// `OSSL_HPKE_str2suite`: a suite from its text, such as `x25519,hkdf-sha256,aes-128-gcm`.
pub fn str2suite(text: &CStr) -> Option<Suite> {
    let mut suite = Suite {
        kem: 0,
        kdf: 0,
        aead: 0,
    };
    // SAFETY: the text is NUL-terminated, and the suite is written only on success.
    let ok = unsafe { OSSL_HPKE_str2suite(text.as_ptr(), &mut suite) };
    (ok == 1).then_some(suite)
}

/// Makes a key pair for `suite`, with the library context `libctx` and the query `propq`. Returns
/// the public key, and the private key. None if libcrypto fails.
///
/// # Safety
/// `libctx` is null, or a live library context.
pub unsafe fn generate(
    suite: Suite,
    libctx: *mut c_void,
    propq: Option<&CStr>,
) -> Option<(Vec<u8>, EvpPkey)> {
    let mut public = vec![0u8; MAX_PUBLIC_LEN];
    let mut public_len = public.len();
    let mut key = ptr::null_mut();
    let propq = propq.map_or(ptr::null(), CStr::as_ptr);
    // SAFETY: the buffers are as long as the lengths say, and `key` receives a new reference.
    let made = unsafe {
        OSSL_HPKE_keygen(
            suite,
            public.as_mut_ptr(),
            &mut public_len,
            &mut key,
            ptr::null(),
            0,
            libctx,
            propq,
        )
    };
    // SAFETY: `key` is not null, as `then` checks. It is the new reference from libcrypto, which
    // nothing else keeps.
    let key = (!key.is_null()).then(|| unsafe { EvpPkey::from_donated(key) })?;
    if made != 1 {
        // `key` is freed here.
        return None;
    }
    public.truncate(public_len);
    Some((public, key))
}

/// Reads a private key from a PEM block, as `PEM_read_bio_PrivateKey` does, with the library
/// context `libctx` and the query `propq`. None if the block does not read as a key.
///
/// # Safety
/// `libctx` is null, or a live library context.
pub unsafe fn key_from_pem(
    block: &[u8],
    libctx: *mut c_void,
    propq: Option<&CStr>,
) -> Option<EvpPkey> {
    let Ok(len) = c_int::try_from(block.len()) else {
        return None;
    };
    // SAFETY: the block is `len` bytes long. The BIO is freed below.
    let bio = unsafe { BIO_new_mem_buf(block.as_ptr().cast(), len) };
    if bio.is_null() {
        return None;
    }
    let propq = propq.map_or(ptr::null(), CStr::as_ptr);
    let mut pkey = ptr::null_mut();
    // SAFETY: the BIO is live, `libctx` is as the caller promises, and `propq` is a string or null.
    let found = unsafe {
        PEM_read_bio_PrivateKey_ex(
            bio,
            &mut pkey,
            ptr::null_mut(),
            ptr::null_mut(),
            libctx,
            propq,
        )
    };
    // SAFETY: the BIO is ours, and is freed once.
    unsafe { BIO_free_all(bio) };
    // SAFETY: `found` is not null, as `then` checks, and it is a new reference from libcrypto.
    (!found.is_null()).then(|| unsafe { EvpPkey::from_donated(found) })
}

/// The encoded public key, as `EVP_PKEY_get1_encoded_public_key` gives it. None if there is none.
pub fn encoded_public(key: &EvpPkey) -> Option<Vec<u8>> {
    let mut out = ptr::null_mut::<u8>();
    // SAFETY: the key is live, and libcrypto allocates `out`, which is freed below.
    let len = unsafe { EVP_PKEY_get1_encoded_public_key(key.borrow_ref(), &mut out) };
    if out.is_null() {
        return None;
    }
    // SAFETY: libcrypto gave `len` bytes at `out`, which are copied before the buffer is freed.
    let bytes = (len > 0).then(|| unsafe { core::slice::from_raw_parts(out, len) }.to_vec());
    // SAFETY: `out` is from libcrypto's allocator, and is freed once.
    unsafe { mem::free(out) };
    bytes
}

/// Writes the private key as PEM, with no encryption, as `PEM_write_bio_PrivateKey` does. False if
/// libcrypto refuses.
///
/// # Safety
/// `bio` is a live BIO.
pub unsafe fn write_pem(bio: *mut BIO, key: &EvpPkey) -> bool {
    // SAFETY: the BIO is live, and the key is live. No cipher and no password are given.
    let ok = unsafe {
        PEM_write_bio_PrivateKey(
            bio,
            key.borrow_ref(),
            ptr::null(),
            ptr::null_mut(),
            0,
            None,
            ptr::null_mut(),
        )
    };
    ok == 1
}
