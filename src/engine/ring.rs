//! ring 0.17, through rustls's `ring` provider. See `engine.rs`.
//!
//! ring has no post-quantum groups, no P-521 group, and no ECDSA with P-521. Those are missing here,
//! and the library leaves them out. See `docs/manual/compatibility.md`.

use rustls::crypto::ring::cipher_suite::{
    TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, TLS_PSK_WITH_AES_128_GCM_SHA256,
    TLS_PSK_WITH_AES_256_GCM_SHA384, TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
};
use rustls::crypto::CryptoProvider;
use rustls::SupportedCipherSuite;

pub use rustls::crypto::ring::{ALL_CIPHER_SUITES as CIPHER_SUITES, ALL_KX_GROUPS as GROUPS};

/// ring has no TLS 1.2 ECDHE CBC suites, so this engine has none. See `engine.rs`.
pub static CBC_CIPHER_SUITES: &[SupportedCipherSuite] = &[];

/// rustls marks its ring provider as deprecated, because ring has no post-quantum algorithms. This
/// engine offers none, and its suites and groups are the same ones as in the AWS-LC engine.
#[allow(deprecated)]
pub fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// The vendored rustls writes the record padding in this engine's TLS 1.3 encrypters.
pub const RECORD_PADDING: bool = true;

/// The suites with a pre-shared key, see `aws_lc::psk_cipher_suites`.
pub fn psk_cipher_suites() -> [SupportedCipherSuite; 4] {
    [
        TLS_PSK_WITH_AES_128_GCM_SHA256,
        TLS_PSK_WITH_AES_256_GCM_SHA384,
        TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
        TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
    ]
}

/// ring has no HPKE, so Encrypted Client Hello is refused with this engine.
#[cfg(ossl_abi = "4")]
pub fn hpke_suites() -> &'static [&'static dyn rustls::crypto::hpke::Hpke] {
    &[]
}
