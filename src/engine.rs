//! The cryptography that rustls uses. One engine is built, chosen by a cargo feature:
//!
//! - `engine-aws-lc`, the default: AWS-LC, through rustls's `aws_lc_rs` provider.
//! - `engine-ring`: ring 0.17, through rustls's `ring` provider.
//!
//! Choose one with `cargo build --no-default-features --features engine-ring`, or `make ENGINE=ring`.
//! Two features, or none, do not compile. The default build does not contain ring, and the ring build
//! does not contain AWS-LC.
//!
//! # The contract of an engine
//!
//! An engine is a module in `engine/`, with these items. Nothing outside `engine/` and this file may
//! name an engine, see `admin/check-engine-names.py`.
//!
//! - `provider()`: a `CryptoProvider` with the engine's random numbers, key loading and signature checks.
//! - `CIPHER_SUITES`: its TLS 1.3 and TLS 1.2 cipher suites, without the pre-shared key suites.
//! - `CBC_CIPHER_SUITES`: its TLS 1.2 ECDHE CBC cipher suites. They are not in the default list, and an
//!   engine may have none (ring has none).
//! - `psk_cipher_suites()`: its TLS 1.2 pre-shared key suites. It may return none.
//! - `GROUPS`: its key exchange groups.
//! - `RECORD_PADDING`: whether its TLS 1.3 encrypters write `OutboundPlainMessage::padding`. The vendored
//!   rustls sets that padding for block sizes and for the padding callback, see `vendor/README.md`.
//! - `hpke_suites()`: its HPKE suites, for Encrypted Client Hello. It may have none.
//!
//! An engine must have these, or the library does not work with the peers that OpenSSL works with:
//!
//! - the TLS 1.3 suite `TLS13_AES_128_GCM_SHA256`, and the TLS 1.2 suites `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`
//!   and `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`;
//! - the groups X25519, secp256r1 and secp384r1;
//! - the verification of ECDSA with P-256 and P-384, and of RSA with PKCS#1 and PSS, in SHA-256;
//! - a `RECORD_PADDING` that says what the encrypters do.
//!
//! An engine may lack anything else. Then the library behaves as follows:
//!
//! - A group that is missing is not offered, and it is not in `SSL_CTX_get0_implemented_groups`. A list
//!   that names only missing groups fails, as it does for a group that OpenSSL has and rustls does not.
//!   The post-quantum groups and P-521 are missing from ring.
//! - A cipher suite that is missing is not selectable. A cipher string that names only missing suites fails
//!   with "no cipher match".
//! - Without pre-shared key suites, a TLS 1.2 pre-shared key callback has no suite to use, and a
//!   list of only those suites has no ciphers.
//! - A signature scheme that the engine cannot verify is left out of the default signature algorithms.
//!   Keys and certificates that need it are not usable with this engine. ring cannot use ECDSA with P-521.
//! - An engine may sign only with some digests for a key. ring cannot sign ECDSA with SHA-512 for a P-256
//!   or P-384 key, so a TLS 1.2 handshake that needs that fails with it.
//! - Without HPKE suites, Encrypted Client Hello is refused with "not supported", and GREASE is sent only
//!   when the application chose a suite that the engine has. The option alone sends nothing then.
//! - Without `RECORD_PADDING`, `SSL_set_block_padding`, `SSL_CTX_set_block_padding` and the record
//!   padding callbacks are refused, with "not supported" on the error queue. A block size of 0 or 1 is
//!   still accepted, because it means no padding.
//!
//! Session tickets, private keys and certificate chains use the system's libcrypto, whatever the engine is.

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{CipherSuite, NamedGroup, SignatureScheme, SupportedCipherSuite};

#[cfg(not(any(feature = "engine-aws-lc", feature = "engine-ring")))]
compile_error!(
    "no crypto engine is chosen: build with the default features, or with `--no-default-features --features engine-ring`"
);

#[cfg(all(feature = "engine-aws-lc", feature = "engine-ring"))]
compile_error!(
    "two crypto engines are chosen: choose one. For ring, use `--no-default-features --features engine-ring`"
);

#[cfg(feature = "engine-aws-lc")]
mod aws_lc;
#[cfg(feature = "engine-aws-lc")]
use aws_lc as backend;

#[cfg(feature = "engine-ring")]
mod ring;
#[cfg(feature = "engine-ring")]
use ring as backend;

/// The provider as the engine makes it, for tests that use rustls directly.
#[cfg(test)]
pub fn default_provider() -> CryptoProvider {
    backend::provider()
}

/// The provider for a connection that may use these groups and suites.
pub fn provider(
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
    cipher_suites: Vec<SupportedCipherSuite>,
) -> CryptoProvider {
    CryptoProvider {
        kx_groups,
        cipher_suites,
        ..backend::provider()
    }
}

pub fn cipher_suite(id: CipherSuite) -> Option<SupportedCipherSuite> {
    backend::CIPHER_SUITES
        .iter()
        .copied()
        .chain(backend::CBC_CIPHER_SUITES.iter().copied())
        .chain(backend::psk_cipher_suites())
        .find(|suite| suite.suite() == id)
}

pub fn group(name: NamedGroup) -> Option<&'static dyn SupportedKxGroup> {
    backend::GROUPS
        .iter()
        .copied()
        .find(|group| group.name() == name)
}

/// The HPKE suites that Encrypted Client Hello uses. An engine may have none, and then ECH is refused.
#[cfg(ossl_abi = "4")]
pub fn hpke_suites() -> &'static [&'static dyn rustls::crypto::hpke::Hpke] {
    backend::hpke_suites()
}

/// Whether the engine's TLS 1.3 encrypters write record padding.
pub fn record_padding() -> bool {
    backend::RECORD_PADDING
}

/// Whether the engine can verify a signature made with `scheme`.
pub fn verifies(scheme: SignatureScheme) -> bool {
    backend::provider()
        .signature_verification_algorithms
        .supported_schemes()
        .contains(&scheme)
}

/// Whether the engine has X25519MLKEM768, the hybrid group that OpenSSL 3.5 offers by default.
#[cfg(test)]
pub fn post_quantum() -> bool {
    group(NamedGroup::X25519MLKEM768).is_some()
}

#[cfg(test)]
mod tests {
    use rustls::SignatureScheme;

    use super::*;
    use crate::SslCipher;

    #[test]
    fn suites_are_known_to_us() {
        let suites = backend::CIPHER_SUITES
            .iter()
            .copied()
            .chain(backend::CBC_CIPHER_SUITES.iter().copied())
            .chain(backend::psk_cipher_suites());
        for suite in suites {
            let id = suite.suite();
            let cipher = SslCipher::find_by_id(id).unwrap_or_else(|| panic!("{id:?}"));
            assert_eq!(cipher.rustls_suite().unwrap().suite(), id);
        }
    }

    #[test]
    fn has_the_pre_shared_key_suites() {
        for id in [
            CipherSuite::TLS_PSK_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
        ] {
            assert!(cipher_suite(id).is_some(), "{id:?}");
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

    #[test]
    fn verifies_only_what_the_provider_lists() {
        assert!(verifies(SignatureScheme::ECDSA_NISTP256_SHA256));
        assert!(!verifies(SignatureScheme::Unknown(0x0809)));
    }
}
