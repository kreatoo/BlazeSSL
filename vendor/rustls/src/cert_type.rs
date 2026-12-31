//! The choice of an RFC 7250 certificate type from two lists, as OpenSSL's `reconcile_cert_type` makes it.

use crate::enums::CertificateType;

/// The first type of `preferred` that `other` also has. `None` if the lists have no type in common.
pub(crate) fn reconcile(
    preferred: &[CertificateType],
    other: &[CertificateType],
) -> Option<CertificateType> {
    preferred
        .iter()
        .copied()
        .find(|cert_type| other.contains(cert_type))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferred_list_comes_first() {
        let x509 = CertificateType::X509;
        let rpk = CertificateType::RawPublicKey;
        assert_eq!(reconcile(&[rpk, x509], &[x509, rpk]), Some(rpk));
        assert_eq!(reconcile(&[x509, rpk], &[rpk, x509]), Some(x509));
        assert_eq!(reconcile(&[rpk], &[x509]), None);
        assert_eq!(reconcile(&[], &[x509]), None);
    }
}
