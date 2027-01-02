//! Keys, digests, MACs and ciphers.

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void};

use openssl_sys::{EVP_MD, EVP_PKEY, EVP_PKEY_CTX, HMAC_CTX, RSA};

use super::bio::BIO;

extern "C" {
    pub fn d2i_PrivateKey_bio(bio: *mut BIO, out: *mut *mut EVP_PKEY) -> *mut EVP_PKEY;
    pub fn d2i_PrivateKey_ex(
        key_type: c_int,
        out: *mut *mut EVP_PKEY,
        pp: *mut *const u8,
        len: c_long,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut EVP_PKEY;
    pub fn d2i_RSAPrivateKey(rsa: *mut *mut RSA, pp: *mut *const u8, len: c_long) -> *mut RSA;
    pub fn d2i_RSAPrivateKey_bio(bio: *mut BIO, rsa: *mut *mut RSA) -> *mut RSA;
    pub fn EVP_PKEY_assign(pkey: *mut EVP_PKEY, key_type: c_int, key: *mut c_void) -> c_int;
    pub fn EVP_PKEY_copy_parameters(to: *mut EVP_PKEY, from: *const EVP_PKEY) -> c_int;
    #[cfg(ossl_abi = "4")]
    pub fn EVP_PKEY_get1_encoded_public_key(pkey: *mut EVP_PKEY, ppub: *mut *mut u8) -> usize;
    pub fn EVP_PKEY_get_group_name(
        pkey: *const EVP_PKEY,
        name: *mut c_char,
        size: usize,
        len: *mut usize,
    ) -> c_int;
    pub fn EVP_PKEY_CTX_new_from_name(
        libctx: *mut c_void,
        name: *const c_char,
        propq: *const c_char,
    ) -> *mut EVP_PKEY_CTX;
    pub fn EVP_PKEY_CTX_set_group_name(ctx: *mut EVP_PKEY_CTX, name: *const c_char) -> c_int;
    pub fn EVP_PKEY_is_a(pkey: *const EVP_PKEY, name: *const c_char) -> c_int;
    pub fn EVP_PKEY_paramgen(ctx: *mut EVP_PKEY_CTX, ppkey: *mut *mut EVP_PKEY) -> c_int;
    pub fn EVP_PKEY_paramgen_init(ctx: *mut EVP_PKEY_CTX) -> c_int;
    pub fn EVP_PKEY_missing_parameters(pkey: *const EVP_PKEY) -> c_int;
    pub fn EVP_PKEY_new() -> *mut EVP_PKEY;
    pub fn EVP_PKEY_set1_encoded_public_key(
        pkey: *mut EVP_PKEY,
        pubkey: *const u8,
        publen: usize,
    ) -> c_int;
    pub fn HMAC_CTX_free(ctx: *mut HMAC_CTX);
    pub fn HMAC_CTX_new() -> *mut HMAC_CTX;
    pub fn HMAC_Final(ctx: *mut HMAC_CTX, md: *mut c_uchar, len: *mut c_uint) -> c_int;
    pub fn HMAC_Init_ex(
        ctx: *mut HMAC_CTX,
        key: *const c_void,
        len: c_int,
        md: *const EVP_MD,
        impl_: *mut c_void,
    ) -> c_int;
    pub fn HMAC_size(ctx: *const HMAC_CTX) -> usize;
    pub fn HMAC_Update(ctx: *mut HMAC_CTX, data: *const c_uchar, len: usize) -> c_int;
    pub fn RSA_free(rsa: *mut RSA);
    pub fn RSA_up_ref(rsa: *mut RSA) -> c_int;
    pub fn SHA256(data: *const u8, len: usize, out: *mut u8) -> *mut u8;
}
