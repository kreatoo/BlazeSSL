//! Raw public keys, RFC 7250, as OpenSSL 3.2 offers them: the lists of certificate types, and the
//! libcrypto function that checks a key.
//!
//! libcrypto 3.0 and 3.1 have no `X509_STORE_CTX_init_rpk`. The function is looked up when it is
//! needed, so the library loads on those releases, and the raw key functions refuse there.

use core::ffi::c_int;
use std::sync::OnceLock;

use openssl_sys::{EVP_PKEY, X509_STORE, X509_STORE_CTX};
use rustls::server::CertificateType;

/// `TLSEXT_cert_type_x509`, which is the default.
pub const X509_TYPE: u8 = 0;
/// `TLSEXT_cert_type_rpk`.
pub const RPK_TYPE: u8 = 2;

type InitRpk = unsafe extern "C" fn(*mut X509_STORE_CTX, *mut X509_STORE, *mut EVP_PKEY) -> c_int;

/// The address of `X509_STORE_CTX_init_rpk` in the libcrypto that is loaded, if it has one.
fn init_rpk_address() -> Option<usize> {
    static ADDRESS: OnceLock<Option<usize>> = OnceLock::new();
    *ADDRESS.get_or_init(|| {
        // SAFETY: the name is a NUL-terminated C string. RTLD_DEFAULT is a null handle on glibc
        // and musl, which searches every object loaded before this one.
        let symbol = unsafe {
            libc::dlsym(
                core::ptr::null_mut(),
                c"X509_STORE_CTX_init_rpk".as_ptr().cast(),
            )
        };
        (!symbol.is_null()).then_some(symbol as usize)
    })
}

/// Whether the libcrypto that is loaded can check raw public keys. OpenSSL 3.0 and 3.1 cannot.
pub fn supported() -> bool {
    init_rpk_address().is_some()
}

/// `X509_STORE_CTX_init_rpk`: prepare `ctx` to check the raw key `rpk`, with `store`. Returns false
/// when libcrypto has no such function, or it fails.
///
/// # Safety
/// `ctx` must be a live `X509_STORE_CTX`, `store` a live `X509_STORE` or null, and `rpk` a live
/// `EVP_PKEY`. The `EVP_PKEY` must outlive the context.
pub unsafe fn init_store_ctx(
    ctx: *mut X509_STORE_CTX,
    store: *mut X509_STORE,
    rpk: *mut EVP_PKEY,
) -> bool {
    match init_rpk_address() {
        Some(address) => {
            // SAFETY: the address is `X509_STORE_CTX_init_rpk`, whose signature is `InitRpk`.
            let init: InitRpk = core::mem::transmute::<usize, InitRpk>(address);
            init(ctx, store, rpk) == 1
        }
        None => false,
    }
}

/// `validate_cert_type` in OpenSSL's `ssl/ssl_lib.c`: a non-empty list of distinct types. A type
/// that is not X.509 or raw public key refuses the whole list.
pub fn valid_list(list: &[u8]) -> bool {
    let (mut saw_rpk, mut saw_x509) = (false, false);
    for &cert_type in list {
        match cert_type {
            RPK_TYPE if !saw_rpk => saw_rpk = true,
            X509_TYPE if !saw_x509 => saw_x509 = true,
            _ => return false,
        }
    }
    !list.is_empty()
}

/// The types of a list that `valid_list` accepted, in the same order.
pub fn to_rustls(list: &[u8]) -> Vec<CertificateType> {
    list.iter()
        .filter_map(|&cert_type| match cert_type {
            RPK_TYPE => Some(CertificateType::RawPublicKey),
            X509_TYPE => Some(CertificateType::X509),
            _ => None,
        })
        .collect()
}

/// Whether a list includes raw public keys.
pub fn includes_rpk(list: Option<&[u8]>) -> bool {
    list.is_some_and(|list| list.contains(&RPK_TYPE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_distinct_and_known() {
        assert!(valid_list(&[RPK_TYPE]));
        assert!(valid_list(&[X509_TYPE]));
        assert!(valid_list(&[RPK_TYPE, X509_TYPE]));
        assert!(valid_list(&[X509_TYPE, RPK_TYPE]));
        assert!(!valid_list(&[]));
        assert!(!valid_list(&[RPK_TYPE, RPK_TYPE]));
        assert!(!valid_list(&[X509_TYPE, X509_TYPE]));
        assert!(!valid_list(&[1]));
        assert!(!valid_list(&[RPK_TYPE, 3]));
    }

    #[test]
    fn list_order_is_kept() {
        assert_eq!(
            to_rustls(&[RPK_TYPE, X509_TYPE]),
            vec![CertificateType::RawPublicKey, CertificateType::X509]
        );
        assert!(includes_rpk(Some(&[X509_TYPE, RPK_TYPE])));
        assert!(!includes_rpk(Some(&[X509_TYPE])));
        assert!(!includes_rpk(None));
    }
}
