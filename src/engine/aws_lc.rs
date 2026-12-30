//! AWS-LC, through `aws-lc-rs`.

use rustls::SupportedCipherSuite;

pub use rustls_aws_lc_rs::{
    ALL_KX_GROUPS as GROUPS, ALL_TLS12_CIPHER_SUITES, ALL_TLS13_CIPHER_SUITES, DEFAULT_PROVIDER,
};

pub fn provider() -> rustls::crypto::CryptoProvider {
    DEFAULT_PROVIDER
}

pub fn cipher_suites() -> impl Iterator<Item = SupportedCipherSuite> + 'static {
    ALL_TLS12_CIPHER_SUITES
        .iter()
        .copied()
        .map(SupportedCipherSuite::Tls12)
        .chain(
            ALL_TLS13_CIPHER_SUITES
                .iter()
                .copied()
                .map(SupportedCipherSuite::Tls13),
        )
}
