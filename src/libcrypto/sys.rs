//! The C functions and types of libcrypto that the library uses, as they are.
//!
//! The crate `openssl-sys` declares some of them. The submodules declare the others. Each function is
//! declared once.

#![allow(non_camel_case_types, non_snake_case, clippy::upper_case_acronyms)]

mod bio;
mod conf;
mod crypto;
mod ct;
mod dane;
mod err;
mod evp;
#[cfg(ossl_abi = "4")]
mod hpke;
mod pem;
mod store;
mod x509;

pub use bio::*;
pub use conf::*;
pub use crypto::*;
pub use ct::*;
pub use dane::*;
pub use err::*;
pub use evp::*;
#[cfg(ossl_abi = "4")]
pub use hpke::*;
pub use pem::*;
pub use store::*;
pub use x509::*;

#[cfg(test)]
pub use openssl_sys::{
    d2i_AutoPrivateKey, EVP_PKEY_CTX_new_id, EVP_PKEY_CTX_set_ec_paramgen_curve_nid,
    EVP_PKEY_CTX_set_rsa_keygen_bits, EVP_PKEY_keygen, EVP_PKEY_keygen_init, EVP_PKEY_EC,
    EVP_PKEY_RSA, EVP_PKEY_RSA_PSS,
};
pub use openssl_sys::{
    d2i_PUBKEY, d2i_X509, i2d_PUBKEY, i2d_X509, stack_st_SSL_CIPHER, stack_st_X509,
    stack_st_X509_NAME, stack_st_void, BIO_free_all, BIO_write, CRYPTO_malloc, CRYPTO_memcmp,
    EC_GROUP_get_curve_name, EC_KEY_get0_group, ERR_clear_error, ERR_new, ERR_set_error,
    EVP_CIPHER_CTX_free, EVP_CIPHER_CTX_get_iv_length, EVP_CIPHER_CTX_new, EVP_DecryptFinal_ex,
    EVP_DecryptInit_ex, EVP_DecryptUpdate, EVP_DigestSign, EVP_DigestSignInit, EVP_DigestVerify,
    EVP_DigestVerifyInit, EVP_EncryptFinal_ex, EVP_EncryptInit_ex, EVP_EncryptUpdate,
    EVP_MAC_CTX_free, EVP_MAC_CTX_get_mac_size, EVP_MAC_CTX_new, EVP_MAC_fetch, EVP_MAC_final,
    EVP_MAC_free, EVP_MAC_update, EVP_MD_CTX_free, EVP_MD_CTX_new, EVP_MD_get_size,
    EVP_PKEY_CTX_free, EVP_PKEY_CTX_set_rsa_padding, EVP_PKEY_CTX_set_rsa_pss_saltlen,
    EVP_PKEY_CTX_set_signature_md, EVP_PKEY_eq, EVP_PKEY_free, EVP_PKEY_get_security_bits,
    EVP_PKEY_up_ref, EVP_aes_256_cbc, EVP_get_digestbyname, EVP_get_digestbynid, EVP_sha256,
    EVP_sha384, EVP_sha512, NID_X9_62_id_ecPublicKey, NID_X9_62_prime256v1, NID_aes_128_cbc,
    NID_aes_128_gcm, NID_aes_256_cbc, NID_aes_256_gcm, NID_chacha20_poly1305, NID_md5,
    NID_md5_sha1, NID_rsaEncryption, NID_rsassaPss, NID_secp384r1, NID_secp521r1, NID_sha1,
    NID_sha256, NID_sha384, NID_undef, OPENSSL_free, OPENSSL_malloc, OPENSSL_sk_free,
    OPENSSL_sk_new_null, OPENSSL_sk_num, OPENSSL_sk_push, OPENSSL_sk_value, OpenSSL_version_num,
    RAND_bytes, TLSEXT_NAMETYPE_host_name, X509_STORE_CTX_free, X509_STORE_CTX_get_error,
    X509_STORE_CTX_new, X509_STORE_free, X509_STORE_new, X509_VERIFY_PARAM_set1_host, X509_free,
    X509_verify_cert, EC_KEY, ERR_RFLAGS_OFFSET, ERR_RFLAG_FATAL, EVP_CIPHER_CTX, EVP_MAC_CTX,
    EVP_MD, EVP_MD_CTX, EVP_PKEY, EVP_PKEY_CTX, HMAC_CTX, NID_ED25519, NID_ED448, NID_X25519,
    NID_X448, OPENSSL_NPN_NEGOTIATED, OPENSSL_NPN_NO_OVERLAP, OPENSSL_STACK, RSA,
    RSA_PKCS1_PADDING, RSA_PKCS1_PSS_PADDING, X509, X509_STORE, X509_STORE_CTX, X509_VERIFY_PARAM,
    X509_V_ERR_CERT_CHAIN_TOO_LONG, X509_V_ERR_CERT_HAS_EXPIRED, X509_V_ERR_CERT_REVOKED,
    X509_V_ERR_CERT_SIGNATURE_FAILURE, X509_V_ERR_CRL_HAS_EXPIRED,
    X509_V_ERR_CRL_SIGNATURE_FAILURE, X509_V_ERR_DANE_NO_MATCH,
    X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT, X509_V_ERR_EE_KEY_TOO_SMALL, X509_V_ERR_EMAIL_MISMATCH,
    X509_V_ERR_HOSTNAME_MISMATCH, X509_V_ERR_INVALID_CA, X509_V_ERR_INVALID_CALL,
    X509_V_ERR_INVALID_PURPOSE, X509_V_ERR_IP_ADDRESS_MISMATCH, X509_V_ERR_OUT_OF_MEM,
    X509_V_ERR_PATH_LENGTH_EXCEEDED, X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, X509_V_ERR_STORE_LOOKUP,
    X509_V_ERR_UNABLE_TO_GET_CRL, X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER,
    X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
    X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE, X509_V_ERR_UNSPECIFIED, X509_V_OK,
};
#[cfg(ossl_abi = "4")]
pub use openssl_sys::{BIO_new_mem_buf, PEM_write_bio_PrivateKey};
