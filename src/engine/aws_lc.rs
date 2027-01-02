//! AWS-LC, through rustls's `aws_lc_rs` provider. It is the default engine. See `engine.rs`.

use rustls::crypto::aws_lc_rs::cipher_suite::{
    TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, TLS_PSK_WITH_AES_128_GCM_SHA256,
    TLS_PSK_WITH_AES_256_GCM_SHA384, TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::SupportedKxGroup;
use rustls::SupportedCipherSuite;

mod cbc;

pub use cbc::CBC_CIPHER_SUITES;
pub use rustls::crypto::aws_lc_rs::{
    default_provider as provider, ALL_CIPHER_SUITES as CIPHER_SUITES,
};

/// The key exchange groups: those of rustls's `ALL_KX_GROUPS`, and P-521, which rustls has in
/// `vendor/rustls/src/crypto/aws_lc_rs/p521.rs`.
pub static GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::SECP384R1MLKEM1024,
    kx_group::SECP384R1,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP521R1,
    kx_group::MLKEM768,
    kx_group::MLKEM1024,
];

/// The vendored rustls writes the record padding in this engine's TLS 1.3 encrypters.
pub const RECORD_PADDING: bool = true;

/// The suites with a pre-shared key. They are not in the provider's defaults, so a connection
/// has them only when it has a PSK callback, see `Ssl::cipher_suites`.
pub fn psk_cipher_suites() -> [SupportedCipherSuite; 4] {
    [
        TLS_PSK_WITH_AES_128_GCM_SHA256,
        TLS_PSK_WITH_AES_256_GCM_SHA384,
        TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
        TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
    ]
}

/// The HPKE suites of ECH: the ones of AWS-LC, which rustls wraps.
#[cfg(ossl_abi = "4")]
pub fn hpke_suites() -> &'static [&'static dyn rustls::crypto::hpke::Hpke] {
    rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES
}

#[cfg(test)]
mod tests {
    use rustls::crypto::SupportedKxGroup;
    use rustls::NamedGroup;

    use super::GROUPS;

    fn group(name: NamedGroup) -> &'static dyn SupportedKxGroup {
        GROUPS
            .iter()
            .copied()
            .find(|group| group.name() == name)
            .expect("the group is in the engine")
    }

    /// Both sides exchange shares of the group, and must get the same secret.
    fn exchange(name: NamedGroup, share_len: usize) {
        let group = group(name);
        let client = group.start().unwrap();
        let client_share = client.pub_key().to_vec();
        assert_eq!(client_share.len(), share_len);

        let server = group.start_and_complete(&client_share).unwrap();
        assert_eq!(server.group, name);
        assert_eq!(server.pub_key.len(), share_len);

        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        assert!(!client_secret.secret_bytes().is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn p521_exchanges_with_itself() {
        // one tag byte and two coordinates of 66 bytes
        exchange(NamedGroup::secp521r1, 133);
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn secp384r1mlkem1024_exchanges_with_itself() {
        // P-384 point (97 bytes) and ML-KEM-1024 key or ciphertext (1568 bytes), in both shares
        exchange(NamedGroup::secp384r1MLKEM1024, 97 + 1568);
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn a_share_of_the_wrong_length_is_refused() {
        let p521 = group(NamedGroup::secp521r1);
        assert!(p521.start_and_complete(&[0x04u8; 132]).is_err());
        assert!(p521.start_and_complete(&[0x04u8; 134]).is_err());
        assert!(p521.start_and_complete(&[]).is_err());

        let hybrid = group(NamedGroup::secp384r1MLKEM1024);
        assert!(hybrid.start_and_complete(&[0u8; 97 + 1567]).is_err());
        assert!(hybrid.start_and_complete(&[0u8; 97 + 1569]).is_err());
        assert!(hybrid.start_and_complete(&[]).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn a_p521_point_that_is_not_uncompressed_or_not_on_the_curve_is_refused() {
        let p521 = group(NamedGroup::secp521r1);
        let share = p521.start().unwrap().pub_key().to_vec();

        let mut compressed = share.clone();
        compressed[0] = 0x02;
        assert!(p521.start_and_complete(&compressed).is_err());

        // A changed last byte is, with overwhelming probability, not on the curve.
        let mut changed = share;
        changed[132] ^= 0x01;
        assert!(p521.start_and_complete(&changed).is_err());
    }

    #[test]
    fn the_groups_have_their_names_and_numbers() {
        assert_eq!(u16::from(NamedGroup::secp521r1), 0x0019);
        assert_eq!(u16::from(NamedGroup::secp384r1MLKEM1024), 0x11ed);
        assert_eq!(group(NamedGroup::secp521r1).name(), NamedGroup::secp521r1);
        assert_eq!(
            group(NamedGroup::secp384r1MLKEM1024).name(),
            NamedGroup::secp384r1MLKEM1024
        );
    }
}
