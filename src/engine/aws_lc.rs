//! AWS-LC, through rustls's `aws_lc_rs` provider. It is the default engine. See `engine.rs`.

use rustls::crypto::aws_lc_rs::cipher_suite::{
    TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, TLS_PSK_WITH_AES_128_GCM_SHA256,
    TLS_PSK_WITH_AES_256_GCM_SHA384, TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
};
use rustls::SupportedCipherSuite;

pub use rustls::crypto::aws_lc_rs::{
    default_provider as provider, ALL_CIPHER_SUITES as CIPHER_SUITES, ALL_KX_GROUPS as GROUPS,
};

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
