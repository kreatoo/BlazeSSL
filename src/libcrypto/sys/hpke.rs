//! HPKE, for Encrypted Client Hello. Only OpenSSL 4 has all of this.

use core::ffi::{c_char, c_int, c_void};

use openssl_sys::EVP_PKEY;

/// `OSSL_HPKE_SUITE`: a KEM, a KDF and an AEAD, as their identifiers.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite {
    pub kem: u16,
    pub kdf: u16,
    pub aead: u16,
}

extern "C" {
    #[cfg(ossl_abi = "4")]
    pub fn OSSL_HPKE_keygen(
        suite: Suite,
        pub_key: *mut u8,
        pub_len: *mut usize,
        priv_key: *mut *mut EVP_PKEY,
        ikm: *const u8,
        ikm_len: usize,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> c_int;
    #[cfg(ossl_abi = "4")]
    pub fn OSSL_HPKE_str2suite(text: *const c_char, suite: *mut Suite) -> c_int;
    #[cfg(ossl_abi = "4")]
    pub fn OSSL_HPKE_suite_check(suite: Suite) -> c_int;
}
