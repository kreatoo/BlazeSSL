//! The cryptography that rustls uses.
//!
//! Each backend is a module in `engine/` with the same three items:
//!
//! - `provider`, a function that makes its `CryptoProvider`
//! - `cipher_suites`, a function that lists every cipher suite it has
//! - `GROUPS`, every key exchange group it has
//!
//! To change the backend, add its module and make it the `backend` below. Nothing outside `engine/`
//! may name a backend, or assume that it has a certain suite or group: ask [`cipher_suite`] and
//! [`group`]. What it lacks is then not offered, and the application is told that it is missing.
//!
//! Session tickets, private keys and certificate chains use the system's libcrypto instead.

use std::borrow::Cow;

use rustls::crypto::kx::{NamedGroup, SupportedKxGroup};
use rustls::crypto::{CipherSuite, CryptoProvider};
use rustls::enums::ProtocolVersion;
use rustls::SupportedCipherSuite;

mod aws_lc;
use aws_lc as backend;

/// The provider for a connection that may use these groups and suites.
pub fn provider(
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
    cipher_suites: Vec<SupportedCipherSuite>,
) -> CryptoProvider {
    let mut tls12 = Vec::new();
    let mut tls13 = Vec::new();
    for suite in cipher_suites {
        match suite {
            SupportedCipherSuite::Tls12(s) => tls12.push(s),
            SupportedCipherSuite::Tls13(s) => tls13.push(s),
            _ => {}
        }
    }
    CryptoProvider {
        kx_groups: Cow::Owned(kx_groups),
        tls12_cipher_suites: Cow::Owned(tls12),
        tls13_cipher_suites: Cow::Owned(tls13),
        ..backend::provider()
    }
}

pub fn suite_version(suite: &SupportedCipherSuite) -> ProtocolVersion {
    match suite {
        SupportedCipherSuite::Tls13(_) => ProtocolVersion::TLSv1_3,
        _ => ProtocolVersion::TLSv1_2,
    }
}

pub fn cipher_suite(id: CipherSuite) -> Option<SupportedCipherSuite> {
    backend::cipher_suites().find(|suite| suite.suite() == id)
}

pub fn group(name: NamedGroup) -> Option<&'static dyn SupportedKxGroup> {
    backend::GROUPS
        .iter()
        .copied()
        .find(|group| group.name() == name)
}

/// What the rest of the library needs from any backend.
#[cfg(test)]
mod tests {
    use rustls::crypto::SignatureScheme;

    use super::*;
    use crate::SslCipher;

    #[test]
    fn suites_are_known_to_us() {
        for suite in backend::cipher_suites() {
            let id = suite.suite();
            let cipher = SslCipher::find_by_id(id).unwrap_or_else(|| panic!("{id:?}"));
            assert_eq!(cipher.rustls_suite().unwrap().suite(), id);
        }
    }

    #[test]
    fn has_what_every_peer_can_use() {
        for id in [
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ] {
            assert!(cipher_suite(id).is_some(), "{id:?}");
        }
        for name in [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ] {
            assert!(group(name).is_some(), "{name:?}");
        }
        let schemes = backend::provider()
            .signature_verification_algorithms
            .supported_schemes();
        for scheme in [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ] {
            assert!(schemes.contains(&scheme), "{scheme:?}");
        }
    }

    #[test]
    fn missing_things_are_not_found() {
        assert!(cipher_suite(CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA).is_none());
        assert!(group(NamedGroup::FFDHE2048).is_none());
    }
}
