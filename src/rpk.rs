//! Raw public keys, RFC 7250, as OpenSSL 3.2 offers them: the lists of certificate types.
//!
//! libcrypto checks a key, see [`crate::libcrypto::store_ctx`]. OpenSSL 3.0 and 3.1 cannot, and the raw
//! key functions refuse there.

use rustls::server::CertificateType;

/// `TLSEXT_cert_type_x509`, which is the default.
pub const X509_TYPE: u8 = 0;
/// `TLSEXT_cert_type_rpk`.
pub const RPK_TYPE: u8 = 2;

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
