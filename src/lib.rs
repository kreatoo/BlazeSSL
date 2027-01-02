//! BlazeSSL is a drop-in replacement for the `libssl.so.3` and `libssl.so.4` libraries of OpenSSL.
//!
//! A program built against OpenSSL can load BlazeSSL instead. It does not need to be rebuilt.
//! rustls runs the TLS protocol. The system's libcrypto still checks certificates and handles private keys.
//!
//! The crate is a `cdylib` named `ssl`. Its exported functions have the names and symbol versions of the
//! OpenSSL libssl that it replaces.
//!
//! # Status
//!
//! BlazeSSL is in early development. Do not use it for anything that matters yet.
//! The source is at [github.com/kreatoo/BlazeSSL](https://github.com/kreatoo/BlazeSSL).
//!
//! # Manual
//!
//! - [`manual::using`]: build the library, run a program with it, and check that BlazeSSL runs.
//! - [`manual::compatibility`]: what differs from OpenSSL, and what does not work.
//! - [`manual::architecture`]: how the parts fit together.
//! - [`manual::contributing`]: how to add a function, and how the tests work.
//! - [`manual::functions`]: the table of functions.
//! - [`manual::programs`]: the TLS tests of real programs.
//! - [`manual::benchmarks`]: speed measurements.
//! - [`manual::plan`]: targets, phases and status.
//! - [`manual::libcrypto`]: the plan for libcrypto.
//!
//! # How it works
//!
//! Each function that BlazeSSL implements is an entry point. The entry points are in [`entry`] and its
//! submodules. Each function that it does not implement is a stub from [`unimplemented`](mod@unimplemented). A stub
//! reports that the feature is missing.
//!
//! An [`Ssl`] is an `SSL` object, and an [`SslContext`] is an `SSL_CTX`. An `SSL` runs one connection. The
//! code that reads, writes and runs the handshake is in [`connection`]. It takes the connection out of the
//! `SSL` while it works. So the application may call back into the library from one of its callbacks.
//!
//! rustls does the protocol work. [`bio`] reads and writes the application's `BIO` objects. Certificate
//! checks, keys and session tickets use libcrypto. The cipher suites and key exchange groups come from
//! [`engine`].
//!
//! # Modules by task
//!
//! | Task | Module |
//! |---|---|
//! | Entry points and their argument checks | [`entry`] |
//! | Reading, writing and the handshake | [`connection`] |
//! | Certificate checks | [`verifier`], [`x509`] |
//! | Private keys and signatures | [`sign`], [`evp_pkey`] |
//! | Certificate and key files | [`files`] |
//! | Session tickets and session caches | [`ticket`], [`cache`], [`session`], [`client_session`] |
//! | External pre-shared keys | [`psk`] |
//! | QUIC handshakes | [`quic`] |
//! | Calls to application callbacks | [`callbacks`] |
//! | Byte streams (`BIO`) | [`bio`] |
//! | The error queue | [`error`], [`err`](libcrypto::err) |
//! | Calls to libcrypto | [`libcrypto`] |
//! | Cipher strings and suites | [`cipher_list`], [`engine`] |
//! | Settings with `SSL_CONF` | [`conf`] |
//! | Settings with `SSL_ctrl` and `SSL_OP_` options | [`ctrl_support`] |
//! | Names and numbers that OpenSSL reports | [`constants`] |
//! | Client hello | [`client_hello`] |
//! | Key logging | [`key_log`] |
//! | Application data | [`ex_data`] |
//! | Pointers from the application | [`ffi`], [`not_thread_safe`] |
//! | Functions that are not written yet | [`unimplemented`](mod@unimplemented) |
// The documentation always includes the private items, because nothing here is public in Rust.
#![allow(rustdoc::private_intra_doc_links)]
#![doc(
    html_logo_url = "https://kreatoo.github.io/BlazeSSL/BlazeSSL-icon.svg",
    html_favicon_url = "https://kreatoo.github.io/BlazeSSL/BlazeSSL-icon.svg"
)]

use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr};
use core::{fmt, mem, ptr};
use std::ffi::CString;
use std::sync::Arc;
use std::sync::Mutex;

use crate::constants::SSL_MODE_AUTO_RETRY;
use crate::libcrypto::types::{BIO, EVP_PKEY, X509, X509_STORE};
use crate::libcrypto::{bio, dane, evp_pkey, ex_data, files, x509};

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::{Accepted, Acceptor};
use rustls::{
    CipherSuite, ClientConnection, CommonState, Connection, HandshakeKind, NamedGroup,
    ProtocolVersion, ServerConfig, SignatureScheme, SupportedProtocolVersion,
};

use libcrypto::x509::{OwnedVerifyParam, OwnedX509NameStack, OwnedX509Stack, OwnedX509Store};
use not_thread_safe::Shared;

#[cfg(doc)]
pub mod manual;

mod cache;
mod callbacks;
mod cert_comp;
mod cipher_list;
mod client_hello;
mod client_session;
mod ct;
mod custom_ext;
#[macro_use]
mod constants;
mod early_data;
#[cfg(ossl_abi = "4")]
mod ech;
mod engine;
#[allow(
    // relax naming convention lints for openssl API
    non_camel_case_types,
    non_snake_case,
    clippy::upper_case_acronyms,
    // false positives on extern entrypoints
    dead_code,
)]
mod entry;
mod error;
#[macro_use]
#[allow(unused_macros, dead_code, unused_imports)]
mod ffi;
mod conf;
mod connection;
mod ctrl_support;
mod key_log;
mod libcrypto;
mod msg_callback;
mod not_thread_safe;
mod peer_sigalg;
mod psk;
mod quic;
mod resumption;
mod rpk;
mod session;
mod sign;
mod ticket;
#[allow(non_snake_case, clippy::upper_case_acronyms, dead_code)]
mod unimplemented;
mod verifier;

/// `SSL_METHOD` underlying type.
///
/// # Lifetime
/// Functions that return SSL_METHOD, like `TLS_method()`, give static-lifetime pointers.
#[derive(Debug)]
pub struct SslMethod {
    client_versions: &'static [&'static SupportedProtocolVersion],
    server_versions: &'static [&'static SupportedProtocolVersion],
    /// It is for one version, so the application's bounds are ignored.
    fixed: bool,
}

impl SslMethod {
    fn mode(&self) -> ConnMode {
        match (
            self.client_versions.is_empty(),
            self.server_versions.is_empty(),
        ) {
            (true, false) => ConnMode::Server,
            (false, true) => ConnMode::Client,
            (_, _) => ConnMode::Unknown,
        }
    }
}

static TLS_CLIENT_METHOD: SslMethod = SslMethod {
    client_versions: rustls::ALL_VERSIONS,
    server_versions: &[],
    fixed: false,
};
static TLS_SERVER_METHOD: SslMethod = SslMethod {
    client_versions: &[],
    server_versions: rustls::ALL_VERSIONS,
    fixed: false,
};
static TLS_METHOD: SslMethod = SslMethod {
    client_versions: rustls::ALL_VERSIONS,
    server_versions: rustls::ALL_VERSIONS,
    fixed: false,
};

static ONLY_TLS1_2: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
static TLS1_2_CLIENT_METHOD: SslMethod = SslMethod {
    client_versions: ONLY_TLS1_2,
    server_versions: &[],
    fixed: true,
};
static TLS1_2_SERVER_METHOD: SslMethod = SslMethod {
    client_versions: &[],
    server_versions: ONLY_TLS1_2,
    fixed: true,
};
static TLS1_2_METHOD: SslMethod = SslMethod {
    client_versions: ONLY_TLS1_2,
    server_versions: ONLY_TLS1_2,
    fixed: true,
};

/// `SSL_CIPHER` underlying type.
///
/// # Lifetime
/// Functions that return `SSL_CIPHER` give static-lifetime pointers.
pub struct SslCipher {
    pub bits: usize,
    pub auth: i32,
    pub kx: i32,
    pub openssl_name: &'static CStr,
    pub standard_name: &'static CStr,
    pub version: &'static CStr,
    pub description: &'static CStr,
    protocol_id: u16,
}

impl SslCipher {
    pub fn find_by_id(id: CipherSuite) -> Option<&'static Self> {
        match id {
            CipherSuite::TLS_PSK_WITH_AES_128_GCM_SHA256 => Some(&TLS_PSK_WITH_AES_128_GCM_SHA256),
            CipherSuite::TLS_PSK_WITH_AES_256_GCM_SHA384 => Some(&TLS_PSK_WITH_AES_256_GCM_SHA384),
            CipherSuite::TLS_PSK_WITH_CHACHA20_POLY1305_SHA256 => {
                Some(&TLS_PSK_WITH_CHACHA20_POLY1305_SHA256)
            }
            CipherSuite::TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256 => {
                Some(&TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256)
            }
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => {
                Some(&TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
            }
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => {
                Some(&TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
            }
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
                Some(&TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
            }
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
                Some(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
            }
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
                Some(&TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
            }
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
                Some(&TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
            }
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA => {
                Some(&TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA)
            }
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA => {
                Some(&TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA)
            }
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA => {
                Some(&TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
            }
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA => {
                Some(&TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA)
            }
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 => {
                Some(&TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256)
            }
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 => {
                Some(&TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384)
            }
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 => {
                Some(&TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
            }
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 => {
                Some(&TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384)
            }
            CipherSuite::TLS13_AES_128_GCM_SHA256 => Some(&TLS13_AES_128_GCM_SHA256),
            CipherSuite::TLS13_AES_256_GCM_SHA384 => Some(&TLS13_AES_256_GCM_SHA384),
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => Some(&TLS13_CHACHA20_POLY1305_SHA256),
            CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV => {
                Some(&TLS_EMPTY_RENEGOTIATION_INFO_SCSV)
            }
            _ => None,
        }
    }

    pub fn find_by_protocol_id(id: u16) -> Option<&'static Self> {
        match id {
            0x00ff => Some(&TLS_EMPTY_RENEGOTIATION_INFO_SCSV),
            0x5600 => Some(&TLS_FALLBACK_SCSV),
            _ => Self::find_by_id(CipherSuite::from(id)),
        }
    }

    pub fn protocol_id(&self) -> u16 {
        self.protocol_id
    }

    pub fn openssl_id(&self) -> u32 {
        0x03000000u32 | (self.protocol_id as u32)
    }

    /// What rustls does this with, unless the engine lacks it.
    pub fn rustls_suite(&self) -> Option<rustls::SupportedCipherSuite> {
        engine::cipher_suite(CipherSuite::from(self.protocol_id))
    }

    /// Whether a cipher list may name this. The signalling values are not real suites.
    fn is_selectable(&self) -> bool {
        self.is_scsv() || self.rustls_suite().is_some()
    }

    pub fn is_tls13(&self) -> bool {
        (self.protocol_id >> 8) == 0x13
    }

    /// The TLS 1.2 suites whose key is a pre-shared key. Only a PSK callback allows them.
    pub fn is_psk(&self) -> bool {
        matches!(self.protocol_id, 0x00a8 | 0x00a9 | 0xccab | 0xccac)
    }

    pub fn is_scsv(&self) -> bool {
        self.protocol_id == 0x00ff || self.protocol_id == 0x5600
    }

    /// The CBC suites that only an exact name selects. No alias adds them, and DEFAULT does not.
    /// OpenSSL's aliases do add them: this is a documented difference.
    pub fn is_cbc_opt_in(&self) -> bool {
        matches!(
            self.protocol_id,
            0xc009 | 0xc00a | 0xc013 | 0xc014 | 0xc023 | 0xc024 | 0xc027 | 0xc028
        )
    }
}

static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SslCipher = SslCipher {
    protocol_id: 0xc02b,
    auth: constants::NID_AUTH_ECDSA,
    kx: constants::NID_KX_ECDHE,
    bits: 128,
    openssl_name: c"ECDHE-ECDSA-AES128-GCM-SHA256",
    standard_name: c"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    version: c"TLSv1.2",
    description: c"ECDHE-ECDSA-AES128-GCM-SHA256  TLSv1.2 Kx=ECDH     Au=ECDSA Enc=AESGCM(128)            Mac=AEAD\n",
};

static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: SslCipher = SslCipher {
    protocol_id: 0xc02c,
    auth: constants::NID_AUTH_ECDSA,
    kx: constants::NID_KX_ECDHE,
    bits: 256,
    openssl_name: c"ECDHE-ECDSA-AES256-GCM-SHA384",
    standard_name: c"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    version: c"TLSv1.2",
    description: c"ECDHE-ECDSA-AES256-GCM-SHA384  TLSv1.2 Kx=ECDH     Au=ECDSA Enc=AESGCM(256)            Mac=AEAD\n",
};

static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SslCipher = SslCipher {
    protocol_id: 0xcca9,
    auth: constants::NID_AUTH_ECDSA,
    kx: constants::NID_KX_ECDHE,
    bits: 256,
    openssl_name: c"ECDHE-ECDSA-CHACHA20-POLY1305",
    standard_name: c"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    version: c"TLSv1.2",
    description: c"ECDHE-ECDSA-CHACHA20-POLY1305  TLSv1.2 Kx=ECDH     Au=ECDSA Enc=CHACHA20/POLY1305(256) Mac=AEAD\n",
};

static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SslCipher = SslCipher {
    protocol_id: 0xc02f,
    auth: constants::NID_AUTH_RSA,
    kx: constants::NID_KX_ECDHE,
    bits: 128,
    openssl_name: c"ECDHE-RSA-AES128-GCM-SHA256",
    standard_name: c"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    version: c"TLSv1.2",
    description: c"ECDHE-RSA-AES128-GCM-SHA256    TLSv1.2 Kx=ECDH     Au=RSA   Enc=AESGCM(128)            Mac=AEAD\n",
};

static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: SslCipher = SslCipher {
    protocol_id: 0xc030,
    auth: constants::NID_AUTH_RSA,
    kx: constants::NID_KX_ECDHE,
    bits: 256,
    openssl_name: c"ECDHE-RSA-AES256-GCM-SHA384",
    standard_name: c"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    version: c"TLSv1.2",
    description: c"ECDHE-RSA-AES256-GCM-SHA384    TLSv1.2 Kx=ECDH     Au=RSA   Enc=AESGCM(256)            Mac=AEAD\n",
};

static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SslCipher = SslCipher {
    protocol_id: 0xcca8,
    auth: constants::NID_AUTH_RSA,
    kx: constants::NID_KX_ECDHE,
    bits: 256,
    openssl_name: c"ECDHE-RSA-CHACHA20-POLY1305",
    standard_name: c"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    version: c"TLSv1.2",
    description: c"ECDHE-RSA-CHACHA20-POLY1305    TLSv1.2 Kx=ECDH     Au=RSA   Enc=CHACHA20/POLY1305(256) Mac=AEAD\n",
};

static TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: SslCipher = SslCipher {
    protocol_id: 0xc009,
    auth: constants::NID_AUTH_ECDSA,
    kx: constants::NID_KX_ECDHE,
    bits: 128,
    openssl_name: c"ECDHE-ECDSA-AES128-SHA",
    standard_name: c"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    version: c"TLSv1.0",
    description: c"ECDHE-ECDSA-AES128-SHA         TLSv1   Kx=ECDH     Au=ECDSA Enc=AES(128)               Mac=SHA1\n",
};

static TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: SslCipher = SslCipher {
    protocol_id: 0xc00a,
    auth: constants::NID_AUTH_ECDSA,
    kx: constants::NID_KX_ECDHE,
    bits: 256,
    openssl_name: c"ECDHE-ECDSA-AES256-SHA",
    standard_name: c"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    version: c"TLSv1.0",
    description: c"ECDHE-ECDSA-AES256-SHA         TLSv1   Kx=ECDH     Au=ECDSA Enc=AES(256)               Mac=SHA1\n",
};

static TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: SslCipher = SslCipher {
    protocol_id: 0xc013,
    auth: constants::NID_AUTH_RSA,
    kx: constants::NID_KX_ECDHE,
    bits: 128,
    openssl_name: c"ECDHE-RSA-AES128-SHA",
    standard_name: c"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    version: c"TLSv1.0",
    description: c"ECDHE-RSA-AES128-SHA           TLSv1   Kx=ECDH     Au=RSA   Enc=AES(128)               Mac=SHA1\n",
};

static TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: SslCipher = SslCipher {
    protocol_id: 0xc014,
    auth: constants::NID_AUTH_RSA,
    kx: constants::NID_KX_ECDHE,
    bits: 256,
    openssl_name: c"ECDHE-RSA-AES256-SHA",
    standard_name: c"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    version: c"TLSv1.0",
    description: c"ECDHE-RSA-AES256-SHA           TLSv1   Kx=ECDH     Au=RSA   Enc=AES(256)               Mac=SHA1\n",
};

static TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: SslCipher = SslCipher {
    protocol_id: 0xc023,
    auth: constants::NID_AUTH_ECDSA,
    kx: constants::NID_KX_ECDHE,
    bits: 128,
    openssl_name: c"ECDHE-ECDSA-AES128-SHA256",
    standard_name: c"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    version: c"TLSv1.2",
    description: c"ECDHE-ECDSA-AES128-SHA256      TLSv1.2 Kx=ECDH     Au=ECDSA Enc=AES(128)               Mac=SHA256\n",
};

static TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384: SslCipher = SslCipher {
    protocol_id: 0xc024,
    auth: constants::NID_AUTH_ECDSA,
    kx: constants::NID_KX_ECDHE,
    bits: 256,
    openssl_name: c"ECDHE-ECDSA-AES256-SHA384",
    standard_name: c"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    version: c"TLSv1.2",
    description: c"ECDHE-ECDSA-AES256-SHA384      TLSv1.2 Kx=ECDH     Au=ECDSA Enc=AES(256)               Mac=SHA384\n",
};

static TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: SslCipher = SslCipher {
    protocol_id: 0xc027,
    auth: constants::NID_AUTH_RSA,
    kx: constants::NID_KX_ECDHE,
    bits: 128,
    openssl_name: c"ECDHE-RSA-AES128-SHA256",
    standard_name: c"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    version: c"TLSv1.2",
    description: c"ECDHE-RSA-AES128-SHA256        TLSv1.2 Kx=ECDH     Au=RSA   Enc=AES(128)               Mac=SHA256\n",
};

static TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384: SslCipher = SslCipher {
    protocol_id: 0xc028,
    auth: constants::NID_AUTH_RSA,
    kx: constants::NID_KX_ECDHE,
    bits: 256,
    openssl_name: c"ECDHE-RSA-AES256-SHA384",
    standard_name: c"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    version: c"TLSv1.2",
    description: c"ECDHE-RSA-AES256-SHA384        TLSv1.2 Kx=ECDH     Au=RSA   Enc=AES(256)               Mac=SHA384\n",
};

static TLS_PSK_WITH_AES_128_GCM_SHA256: SslCipher = SslCipher {
    protocol_id: 0x00a8,
    auth: constants::NID_AUTH_PSK,
    kx: constants::NID_KX_PSK,
    bits: 128,
    openssl_name: c"PSK-AES128-GCM-SHA256",
    standard_name: c"TLS_PSK_WITH_AES_128_GCM_SHA256",
    version: c"TLSv1.2",
    description: c"PSK-AES128-GCM-SHA256          TLSv1.2 Kx=PSK      Au=PSK   Enc=AESGCM(128)            Mac=AEAD\n",
};

static TLS_PSK_WITH_AES_256_GCM_SHA384: SslCipher = SslCipher {
    protocol_id: 0x00a9,
    auth: constants::NID_AUTH_PSK,
    kx: constants::NID_KX_PSK,
    bits: 256,
    openssl_name: c"PSK-AES256-GCM-SHA384",
    standard_name: c"TLS_PSK_WITH_AES_256_GCM_SHA384",
    version: c"TLSv1.2",
    description: c"PSK-AES256-GCM-SHA384          TLSv1.2 Kx=PSK      Au=PSK   Enc=AESGCM(256)            Mac=AEAD\n",
};

static TLS_PSK_WITH_CHACHA20_POLY1305_SHA256: SslCipher = SslCipher {
    protocol_id: 0xccab,
    auth: constants::NID_AUTH_PSK,
    kx: constants::NID_KX_PSK,
    bits: 256,
    openssl_name: c"PSK-CHACHA20-POLY1305",
    standard_name: c"TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
    version: c"TLSv1.2",
    description: c"PSK-CHACHA20-POLY1305          TLSv1.2 Kx=PSK      Au=PSK   Enc=CHACHA20/POLY1305(256) Mac=AEAD\n",
};

static TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256: SslCipher = SslCipher {
    protocol_id: 0xccac,
    auth: constants::NID_AUTH_PSK,
    kx: constants::NID_KX_ECDHE_PSK,
    bits: 256,
    openssl_name: c"ECDHE-PSK-CHACHA20-POLY1305",
    standard_name: c"TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
    version: c"TLSv1.2",
    description: c"ECDHE-PSK-CHACHA20-POLY1305    TLSv1.2 Kx=ECDHEPSK Au=PSK   Enc=CHACHA20/POLY1305(256) Mac=AEAD\n",
};

static TLS13_AES_128_GCM_SHA256: SslCipher = SslCipher {
    protocol_id: 0x1301,
    auth: constants::NID_AUTH_ANY,
    kx: constants::NID_KX_ANY,
    bits: 128,
    openssl_name: c"TLS_AES_128_GCM_SHA256",
    standard_name: c"TLS_AES_128_GCM_SHA256",
    version: c"TLSv1.3",
    description: c"TLS_AES_128_GCM_SHA256         TLSv1.3 Kx=any      Au=any   Enc=AESGCM(128)            Mac=AEAD\n",
};

static TLS13_AES_256_GCM_SHA384: SslCipher = SslCipher {
    protocol_id: 0x1302,
    auth: constants::NID_AUTH_ANY,
    kx: constants::NID_KX_ANY,
    bits: 256,
    openssl_name: c"TLS_AES_256_GCM_SHA384",
    standard_name: c"TLS_AES_256_GCM_SHA384",
    version: c"TLSv1.3",
    description: c"TLS_AES_256_GCM_SHA384         TLSv1.3 Kx=any      Au=any   Enc=AESGCM(256)            Mac=AEAD\n",
};

static TLS13_CHACHA20_POLY1305_SHA256: SslCipher = SslCipher {
    protocol_id: 0x1303,
    auth: constants::NID_AUTH_ANY,
    kx: constants::NID_KX_ANY,
    bits: 256,
    openssl_name: c"TLS_CHACHA20_POLY1305_SHA256",
    standard_name: c"TLS_CHACHA20_POLY1305_SHA256",
    version: c"TLSv1.3",
    description: c"TLS_CHACHA20_POLY1305_SHA256   TLSv1.3 Kx=any      Au=any   Enc=CHACHA20/POLY1305(256) Mac=AEAD\n",
};

static TLS_EMPTY_RENEGOTIATION_INFO_SCSV: SslCipher = SslCipher {
    bits: 0,
    auth: constants::NID_AUTH_ANY,
    kx: constants::NID_KX_ANY,
    openssl_name: c"TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    standard_name: c"TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    version: c"unknown",
    description: c"TLS_EMPTY_RENEGOTIATION_INFO_SCSV unknown Kx=any      Au=any   Enc=unknown                Mac=unknown\n",
    protocol_id: 0x00ff,
};

static TLS_FALLBACK_SCSV: SslCipher = SslCipher {
    bits: 0,
    auth: constants::NID_AUTH_ANY,
    kx: constants::NID_KX_ANY,
    openssl_name: c"TLS_FALLBACK_SCSV",
    standard_name: c"TLS_FALLBACK_SCSV",
    version: c"unknown",
    description: c"TLS_FALLBACK_SCSV              unknown Kx=any      Au=any   Enc=unknown                Mac=unknown\n",
    protocol_id: 0x5600,
};

/// The cipher suites that a list can select by name.
pub(crate) fn selectable_ciphers() -> impl Iterator<Item = &'static SslCipher> {
    ALL_CIPHERS
        .iter()
        .copied()
        .filter(|cipher| cipher.is_selectable())
}

/// The TLS 1.2 suites that the engine has, in OpenSSL's preference order.
pub(crate) fn tls12_ciphers() -> impl Iterator<Item = &'static SslCipher> {
    TLS12_PREFERENCE_ORDER
        .iter()
        .copied()
        .filter(|cipher| cipher.is_selectable())
}

static ALL_CIPHERS: &[&SslCipher] = &[
    &TLS13_AES_128_GCM_SHA256,
    &TLS13_AES_256_GCM_SHA384,
    &TLS13_CHACHA20_POLY1305_SHA256,
    &TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    &TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    &TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    &TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    &TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    &TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    &TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    &TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    &TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    &TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    &TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    &TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
    &TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    &TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
    &TLS_PSK_WITH_AES_128_GCM_SHA256,
    &TLS_PSK_WITH_AES_256_GCM_SHA384,
    &TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
    &TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
    &TLS_EMPTY_RENEGOTIATION_INFO_SCSV,
    &TLS_FALLBACK_SCSV,
];

/// OpenSSL's order. The ECDHE suites with AEAD come first, then the ECDHE CBC suites, each with 256 bits before
/// 128 bits. The PSK suites follow, and those with a plain PSK key exchange are last. The CBC suites are not in
/// the default list, see `SslCipher::is_cbc_opt_in`.
static TLS12_PREFERENCE_ORDER: &[&SslCipher] = &[
    &TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    &TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    &TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    &TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    &TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    &TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    &TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    &TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    &TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
    &TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
    &TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    &TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    &TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    &TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    &TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
    &TLS_PSK_WITH_AES_256_GCM_SHA384,
    &TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
    &TLS_PSK_WITH_AES_128_GCM_SHA256,
];

/// An `SSL_SESSION`: what a connection needs to resume a session later.
///
/// A server keeps these in its cache. A client keeps its rustls values in [`client_session`].
pub struct SslSession {
    id: Vec<u8>,
    value: Vec<u8>,
    context: Vec<u8>,
    creation_time: cache::TimeBase,
    time_out: u64,
    extra: session::SessionExtra,
}

/// Wraps `body` in a DER SEQUENCE.
fn der_sequence(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    match body.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len => {
            let bytes = len.to_be_bytes();
            let digits = &bytes[bytes.iter().take_while(|&&b| b == 0).count()..];
            out.push(0x80 | digits.len() as u8);
            out.extend_from_slice(digits);
        }
    }
    out.extend_from_slice(body);
    out
}

/// The body of the DER SEQUENCE at the front of `slice`, and what follows it.
fn der_sequence_front(slice: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = slice.split_first()?;
    if tag != 0x30 {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > size_of::<usize>() {
            return None;
        }
        let digits = rest.get(..count)?;
        let len = digits.iter().try_fold(0usize, |len, &b| {
            len.checked_mul(256)?.checked_add(usize::from(b))
        })?;
        (len, &rest[count..])
    };
    (rest.len() >= len).then(|| rest.split_at(len))
}

impl SslSession {
    /// A magic number for the start of SslSession encodings.
    ///
    /// Aims to avoid confusion with other SSL_SESSION encodings (eg, from openssl).
    /// We are not compatible with these.
    const MAGIC: &'static [u8] = b"rustlsv3";

    const MAX_ID_LEN: usize = 32;

    pub fn new(
        id: Vec<u8>,
        value: Vec<u8>,
        context: Vec<u8>,
        creation_time: cache::TimeBase,
        time_out: u64,
    ) -> Self {
        Self {
            id,
            value,
            context,
            creation_time,
            time_out,
            extra: session::SessionExtra::default(),
        }
    }

    /// Encode this session to an opaque binary format.
    ///
    /// The encoding is a DER SEQUENCE, as OpenSSL's is, but its body is ad hoc.
    pub fn encode(&self) -> Vec<u8> {
        let id_len = self.id.len().to_le_bytes();
        let value_len = self.value.len().to_le_bytes();
        let context_len = self.context.len().to_le_bytes();
        let creation_time = self.creation_time.0.to_le_bytes();
        let time_out = self.time_out.to_le_bytes();
        let version = self.extra.version.to_le_bytes();
        let cipher = match unsafe { self.extra.cipher.as_ref() } {
            Some(cipher) => cipher.protocol_id(),
            None => 0,
        }
        .to_le_bytes();

        let mut ret = Vec::with_capacity(
            Self::MAGIC.len()
                + id_len.len()
                + self.id.len()
                + value_len.len()
                + self.value.len()
                + context_len.len()
                + self.context.len()
                + creation_time.len()
                + time_out.len()
                + version.len()
                + cipher.len(),
        );
        ret.extend_from_slice(Self::MAGIC);
        ret.extend_from_slice(&id_len);
        ret.extend_from_slice(&self.id);
        ret.extend_from_slice(&value_len);
        ret.extend_from_slice(&self.value);
        ret.extend_from_slice(&context_len);
        ret.extend_from_slice(&self.context);
        ret.extend_from_slice(&creation_time);
        ret.extend_from_slice(&time_out);
        ret.extend_from_slice(&version);
        ret.extend_from_slice(&cipher);
        ret.extend_from_slice(&(self.extra.verify_result as i32).to_le_bytes());
        let mut blob = |data: &[u8]| {
            ret.extend_from_slice(&data.len().to_le_bytes());
            ret.extend_from_slice(data);
        };
        blob(
            self.extra
                .hostname
                .as_ref()
                .map_or(&[][..], |name| name.to_bytes()),
        );
        blob(&self.extra.alpn);
        // The peer's certificate, then its chain. Either may be empty.
        blob(
            &self
                .extra
                .peer
                .as_ref()
                .map(x509::OwnedX509::der_bytes)
                .unwrap_or_default(),
        );
        let chain = self
            .extra
            .peer_chain
            .as_ref()
            .map(OwnedX509Stack::to_rustls)
            .unwrap_or_default();
        ret.extend_from_slice(&chain.len().to_le_bytes());
        for cert in chain {
            ret.extend_from_slice(&cert.len().to_le_bytes());
            ret.extend_from_slice(&cert);
        }
        ret.extend_from_slice(&self.extra.max_early_data.to_le_bytes());
        ret.extend_from_slice(&self.extra.ticket_lifetime_hint.to_le_bytes());
        ret.extend_from_slice(&self.extra.ticket.len().to_le_bytes());
        ret.extend_from_slice(&self.extra.ticket);
        let appdata = self.extra.ticket_appdata.as_deref().unwrap_or_default();
        ret.extend_from_slice(&appdata.len().to_le_bytes());
        ret.extend_from_slice(appdata);
        der_sequence(&ret)
    }

    /// Decodes from the front of `slice`, which holds one encoding. Returns the remainder.
    ///
    /// An encoding that does not start with a SEQUENCE is read in the format of earlier builds.
    pub fn decode(slice: &[u8]) -> Option<(Self, &[u8])> {
        match der_sequence_front(slice) {
            Some((body, rest)) => {
                let (session, leftover) = Self::decode_body(body)?;
                leftover.is_empty().then_some((session, rest))
            }
            None => Self::decode_body(slice),
        }
    }

    /// Decodes the body of an encoding from the front of `slice`. Returns the remainder.
    fn decode_body(slice: &[u8]) -> Option<(Self, &[u8])> {
        fn split_at(slice: &[u8], mid: usize) -> Option<(&[u8], &[u8])> {
            if mid <= slice.len() {
                Some(slice.split_at(mid))
            } else {
                None
            }
        }

        fn slice_to_usize(slice: &[u8]) -> usize {
            // unwrap: `slice` must be `usize_len` in length
            usize::from_le_bytes(slice.try_into().unwrap())
        }

        fn slice_to_u64(slice: &[u8]) -> u64 {
            // unwrap: `slice` must be `u64_len` in length
            u64::from_le_bytes(slice.try_into().unwrap())
        }

        let usize_len = size_of::<usize>();
        let u64_len = size_of::<u64>();

        let (magic, slice) = split_at(slice, Self::MAGIC.len())?;
        if magic != Self::MAGIC {
            return None;
        }
        let (id_len, slice) = split_at(slice, usize_len)?;
        let (id, slice) = split_at(slice, slice_to_usize(id_len))?;
        let (value_len, slice) = split_at(slice, usize_len)?;
        let (value, slice) = split_at(slice, slice_to_usize(value_len))?;
        let (context_len, slice) = split_at(slice, usize_len)?;
        let (context, slice) = split_at(slice, slice_to_usize(context_len))?;
        let (creation_time, slice) = split_at(slice, u64_len)?;
        let (time_out, slice) = split_at(slice, u64_len)?;
        let (version, slice) = split_at(slice, size_of::<c_int>())?;
        let (cipher, slice) = split_at(slice, size_of::<u16>())?;
        if id.len() > Self::MAX_ID_LEN || context.len() > Self::MAX_ID_LEN {
            return None;
        }
        let mut session = Self::new(
            id.to_vec(),
            value.to_vec(),
            context.to_vec(),
            cache::TimeBase(slice_to_u64(creation_time)),
            slice_to_u64(time_out),
        );
        session.extra.version = c_int::from_le_bytes(version.try_into().ok()?);
        let cipher = CipherSuite::from(u16::from_le_bytes(cipher.try_into().ok()?));
        if let Some(cipher) = SslCipher::find_by_id(cipher) {
            session.extra.cipher = cipher;
        }

        let (verify_result, slice) = split_at(slice, size_of::<i32>())?;
        session.extra.verify_result =
            c_long::from(i32::from_le_bytes(verify_result.try_into().ok()?));
        let blob = |slice| {
            let (len, slice) = split_at(slice, usize_len)?;
            split_at(slice, slice_to_usize(len))
        };
        let (hostname, slice) = blob(slice)?;
        if !hostname.is_empty() {
            session.extra.hostname = Some(CString::new(hostname).ok()?);
        }
        let (alpn, slice) = blob(slice)?;
        session.extra.alpn = alpn.to_vec();
        let (peer, slice) = blob(slice)?;
        if !peer.is_empty() {
            session.extra.peer = Some(x509::OwnedX509::parse_der(peer)?);
        }
        let (count, mut slice) = split_at(slice, usize_len)?;
        let mut chain = OwnedX509Stack::empty();
        for _ in 0..slice_to_usize(count) {
            let (cert, rest) = blob(slice)?;
            chain.push(&x509::OwnedX509::parse_der(cert)?);
            slice = rest;
        }
        if session.extra.peer.is_some() {
            session.extra.peer_chain = Some(chain);
        }
        let (max_early_data, slice) = split_at(slice, size_of::<u32>())?;
        session.extra.max_early_data = u32::from_le_bytes(max_early_data.try_into().ok()?);
        let (lifetime_hint, slice) = split_at(slice, size_of::<c_ulong>())?;
        session.extra.ticket_lifetime_hint = c_ulong::from_le_bytes(lifetime_hint.try_into().ok()?);
        let (ticket, slice) = blob(slice)?;
        session.extra.ticket = ticket.to_vec();
        let (appdata, slice) = blob(slice)?;
        session.extra.ticket_appdata = (!appdata.is_empty()).then(|| appdata.to_vec());
        Some((session, slice))
    }

    pub fn get_id(&self) -> &[u8] {
        &self.id
    }

    pub fn set_id(&mut self, new_value: &[u8]) -> Result<(), error::Error> {
        match new_value.len() {
            0..=Self::MAX_ID_LEN => {
                self.id = new_value.to_vec();
                Ok(())
            }
            _ => Err(error::Error::bad_data("excess SSL_SESSION id length")),
        }
    }

    pub fn get_creation_time(&self) -> u64 {
        self.creation_time.0
    }

    pub fn set_creation_time(&mut self, new_time: u64) {
        self.creation_time = cache::TimeBase(new_time);
    }

    pub fn get_time_out(&self) -> u64 {
        self.time_out
    }

    pub fn set_time_out(&mut self, time_out_secs: u64) {
        self.time_out = time_out_secs;
    }

    pub fn set_context(&mut self, new_context: &[u8]) {
        self.context = new_context.to_vec();
    }

    /// Whether there is anything to encode: OpenSSL encodes no session without a cipher.
    fn is_encodable(&self) -> bool {
        !self.value.is_empty() || !self.extra.cipher.is_null()
    }

    pub fn expired(&self, at_time: cache::TimeBase) -> bool {
        cache::ExpiryTime::calculate(self.creation_time, self.time_out).in_past(at_time)
    }
}

impl fmt::Debug for SslSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        f.debug_struct("SslSession")
            .field("id", &self.id)
            .field("creation_time", &self.creation_time)
            .field("time_out", &self.time_out)
            .finish_non_exhaustive()
    }
}

/// The state of one `SSL_CTX`.
///
/// It holds the settings that [`Ssl::new`] copies, the session cache and the ticket keys. Its
/// users share it through a `Shared` cell from [`not_thread_safe`].
pub struct SslContext {
    method: &'static SslMethod,
    /// The Encrypted Client Hello settings that new connections copy.
    #[cfg(ossl_abi = "4")]
    ech: ech::client::Settings,
    ex_data: ex_data::ExData,
    versions: EnabledVersions,
    caches: cache::SessionCaches,
    /// Whether connections may issue session tickets.
    tickets: bool,
    ticket_state: Arc<Mutex<ticket::TicketKeyState>>,
    num_tickets: usize,
    /// From `SSL_CTX_set_post_handshake_auth`. New connections copy it.
    pha_enabled: bool,
    /// From `SSL_CTX_set_not_resumable_session_callback`, and `SSL_CTX_set_generate_session_id`.
    not_resumable_cb: resumption::NotResumableCb,
    generate_session_id_cb: resumption::GenerateSessionIdCb,
    raw_options: u64,
    modes: c_long,
    read_ahead: c_long,
    max_cert_list: c_long,
    /// The algorithms of certificate compression, in preference order. See `cert_comp.rs`.
    cert_comp_prefs: Vec<u16>,
    max_send_fragment: usize,
    split_send_fragment: usize,
    /// From `SSL_set_tlsext_max_fragment_length`: 0 for none, or a code from 1 to 4.
    max_fragment_mode: u8,
    /// The block sizes for TLS 1.3 records, from `SSL_set_block_padding_ex`.
    block_padding: usize,
    handshake_padding: usize,
    /// Stored and returned, as in OpenSSL. The callback that would use it refuses the handshake.
    record_padding_arg: *mut c_void,
    max_pipelines: c_long,
    cert_flags: u32,
    verify_mode: VerifyMode,
    verify_callback: entry::SSL_verify_cb,
    chain_callback: verifier::ChainCallback,
    verify_param: OwnedVerifyParam,
    cert_store: OwnedX509Store,
    /// Set by the `VerifyCAFile` and `VerifyCAPath` configuration commands. Used instead of
    /// `cert_store` if present.
    verify_store: Option<OwnedX509Store>,
    chain_store: Option<OwnedX509Store>,
    extra_chain_certs: Option<OwnedX509Stack>,
    /// The generic CA list, used when no non-empty client CA list is set.
    ca_names: Option<OwnedX509NameStack>,
    /// The client CA list, sent when requesting a client certificate.
    client_ca_names: Option<OwnedX509NameStack>,
    security_level: c_int,
    sec_cb: Option<entry::security::SecCallback>,
    sec_ex: *mut c_void,
    alpn: Vec<Vec<u8>>,
    /// The same list as the application gave it.
    alpn_wire: Vec<u8>,
    alpn_callback: callbacks::AlpnCallbackConfig,
    cert_callback: callbacks::CertCallbackConfig,
    client_cert_callback: entry::SSL_client_cert_cb_func,
    servername_callback: callbacks::ServerNameCallbackConfig,
    info_callback: callbacks::InfoCallbackConfig,
    client_hello_callback: callbacks::ClientHelloCallbackConfig,
    /// From `SSL_CTX_set_psk_client_callback` and its relatives. Copied into each `SSL`.
    psk_client: psk::ClientCallbacks,
    psk_server: psk::ServerCallbacks,
    /// From `SSL_CTX_use_psk_identity_hint`. Copied into each `SSL`.
    psk_hint: Option<CString>,
    auth_keys: sign::CertifiedKeySet,
    groups: Vec<&'static dyn SupportedKxGroup>,
    group_tuples: Vec<usize>,
    group_shares: Vec<usize>,
    sigalgs: Option<Vec<SignatureScheme>>,
    client_sigalgs: Option<Vec<SignatureScheme>>,
    client_cert_types: Option<Vec<u8>>,
    server_cert_types: Option<Vec<u8>>,
    status_type: c_int,
    status_cb: ctrl_support::StatusCb,
    status_arg: *mut c_void,
    msg_callback: entry::SSL_CTX_msg_cb_func,
    msg_callback_arg: *mut c_void,
    record_padding_cb: entry::SSL_CTX_record_padding_cb_func,
    max_early_data: u32,
    recv_max_early_data: u32,
    allow_early_data: early_data::Allow,
    refused_settings: RefusedSettings,
    ciphers: cipher_list::CipherConfig,
    password: files::Password,
    keylog_callback: entry::SSL_CTX_keylog_cb_func,
    quiet_shutdown: c_int,
    /// The DANE settings of the context, from `SSL_CTX_dane_enable` and its relatives.
    dane: dane::DaneCtx,
    /// The CT validation callback and its argument, from `SSL_CTX_set_ct_validation_callback`.
    ct_cb: ct::ValidationCb,
    ct_arg: *mut c_void,
    /// The logs that CT trusts, from `SSL_CTX_set0_ctlog_store` and the loading functions. Shared, so a
    /// check in progress keeps the logs it reads.
    ctlog: Arc<ct::CtlogStore>,
    /// The registrations of extension 18 that the server sends. See `custom_ext.rs`.
    custom_exts: Vec<custom_ext::Registration>,
}

impl SslContext {
    fn new(method: &'static SslMethod) -> Self {
        // Only a method that can be a server issues tickets. Creating the keys calls
        // libcrypto's `RAND_bytes`, which miri cannot.
        let tickets = !method.server_versions.is_empty() && cfg!(not(miri));
        let ticket_state = Arc::new(Mutex::new(ticket::TicketKeyState::new()));
        let parsed_groups = ctrl_support::default_parsed_groups();
        Self {
            method,
            ex_data: ex_data::ExData::default(),
            versions: EnabledVersions::default(),
            caches: cache::SessionCaches::default(),
            tickets,
            ticket_state,
            num_tickets: 2, // match OpenSSL default: see `man SSL_CTX_set_num_tickets`
            pha_enabled: false,
            not_resumable_cb: None,
            generate_session_id_cb: None,
            raw_options: DEFAULT_OPTIONS,
            modes: SSL_MODE_AUTO_RETRY,
            read_ahead: 0,
            max_cert_list: 100 * 1024,
            cert_comp_prefs: cert_comp::default_prefs(),
            max_send_fragment: 16384,
            split_send_fragment: 16384,
            max_fragment_mode: 0,
            block_padding: 0,
            handshake_padding: 0,
            record_padding_arg: ptr::null_mut(),
            max_pipelines: 1,
            cert_flags: 0,
            verify_mode: VerifyMode::default(),
            verify_callback: None,
            chain_callback: verifier::ChainCallback::default(),
            verify_param: OwnedVerifyParam::default(),
            cert_store: OwnedX509Store::default(),
            verify_store: None,
            chain_store: None,
            extra_chain_certs: None,
            ca_names: Some(OwnedX509NameStack::empty()),
            client_ca_names: Some(OwnedX509NameStack::empty()),
            security_level: DEFAULT_SECURITY_LEVEL,
            sec_cb: None,
            sec_ex: ptr::null_mut(),
            #[cfg(ossl_abi = "4")]
            ech: Default::default(),
            alpn: vec![],
            alpn_wire: vec![],
            alpn_callback: callbacks::AlpnCallbackConfig::default(),
            cert_callback: callbacks::CertCallbackConfig::default(),
            client_cert_callback: None,
            servername_callback: callbacks::ServerNameCallbackConfig::default(),
            info_callback: callbacks::InfoCallbackConfig::default(),
            client_hello_callback: callbacks::ClientHelloCallbackConfig::default(),
            psk_client: psk::ClientCallbacks::default(),
            psk_server: psk::ServerCallbacks::default(),
            psk_hint: None,
            auth_keys: sign::CertifiedKeySet::default(),
            groups: parsed_groups.groups,
            group_tuples: parsed_groups.tuples,
            group_shares: parsed_groups.shares,
            sigalgs: None,
            client_sigalgs: None,
            client_cert_types: None,
            server_cert_types: None,
            status_type: -1,
            ct_cb: None,
            ct_arg: ptr::null_mut(),
            ctlog: Arc::new(ct::CtlogStore::new()),
            custom_exts: Vec::new(),
            status_cb: None,
            status_arg: ptr::null_mut(),
            msg_callback: None,
            msg_callback_arg: ptr::null_mut(),
            record_padding_cb: None,
            max_early_data: 0,
            recv_max_early_data: early_data::DEFAULT_RECV_MAX,
            allow_early_data: early_data::Allow::default(),
            refused_settings: RefusedSettings::default(),
            ciphers: cipher_list::CipherConfig::default_config(),
            password: files::Password::default(),
            keylog_callback: None,
            quiet_shutdown: 0,
            dane: dane::DaneCtx::new(),
        }
    }

    /// Finish construction, now that the application's pointer to this object is known.
    fn complete_construction(&mut self, pointer: *mut Self, ex_data: ex_data::ExData) {
        self.caches.set_pointer_to_owning_ssl_ctx(pointer);
        self.ex_data = ex_data;
    }

    fn set_ex_data(&mut self, idx: c_int, data: *mut c_void) -> Result<(), error::Error> {
        self.ex_data.set(idx, data)
    }

    fn get_ex_data(&self, idx: c_int) -> *mut c_void {
        self.ex_data.get(idx)
    }

    fn get_options(&self) -> u64 {
        self.raw_options
    }

    fn set_options(&mut self, set: u64) -> u64 {
        self.raw_options |= set;
        self.raw_options
    }

    fn get_num_tickets(&self) -> usize {
        self.num_tickets
    }

    fn set_num_tickets(&mut self, num: usize) {
        self.num_tickets = num
    }

    fn clear_options(&mut self, clear: u64) -> u64 {
        self.raw_options &= !clear;
        self.raw_options
    }

    fn set_min_protocol_version(&mut self, ver: u16) {
        if ver != 0 && self.method.fixed {
            return;
        }
        self.versions.min = match ver {
            0 => None,
            _ => Some(ProtocolVersion::from(ver)),
        };
    }

    fn get_min_protocol_version(&self) -> u16 {
        self.versions
            .min
            .as_ref()
            .map(|v| u16::from(*v))
            .unwrap_or_default()
    }

    fn set_max_protocol_version(&mut self, ver: u16) {
        if ver != 0 && self.method.fixed {
            return;
        }
        self.versions.max = match ver {
            0 => None,
            _ => Some(ProtocolVersion::from(ver)),
        };
    }

    fn get_max_protocol_version(&self) -> u16 {
        self.versions
            .max
            .as_ref()
            .map(|v| u16::from(*v))
            .unwrap_or_default()
    }

    fn get_session_cache_size(&self) -> usize {
        self.caches.size()
    }

    fn set_session_cache_size(&mut self, size: usize) -> usize {
        self.caches.set_size(size)
    }

    fn set_session_cache_mode(&mut self, mode: u32) -> u32 {
        self.caches.set_mode(mode)
    }

    fn set_session_id_context(&mut self, context: &[u8]) {
        self.caches.set_context(context);
    }

    fn set_session_new_cb(&mut self, callback: entry::SSL_CTX_new_session_cb) {
        self.caches.set_new_callback(callback);
    }

    fn set_session_get_cb(&mut self, callback: entry::SSL_CTX_sess_get_cb) {
        self.caches.set_get_callback(callback);
    }

    fn set_session_remove_cb(&mut self, callback: entry::SSL_CTX_sess_remove_cb) {
        self.caches.set_remove_callback(callback);
    }

    fn get_session_timeout(&self) -> u64 {
        self.caches.get_timeout()
    }

    fn set_session_timeout(&mut self, timeout: u64) -> u64 {
        self.caches.set_timeout(timeout)
    }

    fn set_info_callback(&mut self, callback: entry::SSL_CTX_info_callback_func) {
        self.info_callback.cb = callback;
    }

    fn set_client_hello_callback(
        &mut self,
        callback: entry::SSL_client_hello_cb_func,
        arg: *mut c_void,
    ) {
        self.client_hello_callback.cb = callback;
        self.client_hello_callback.context = arg;
    }

    fn set_max_early_data(&mut self, max: u32) {
        self.max_early_data = max;
    }

    fn get_max_early_data(&self) -> u32 {
        self.max_early_data
    }

    fn set_verify(&mut self, mode: VerifyMode) {
        self.verify_mode = mode;
    }

    fn get_verify_mode(&self) -> VerifyMode {
        self.verify_mode
    }

    fn set_verify_callback(&mut self, callback: entry::SSL_verify_cb) {
        self.verify_callback = callback;
    }

    fn get_verify_callback(&self) -> entry::SSL_verify_cb {
        self.verify_callback
    }

    fn set_security_level(&mut self, level: c_int) {
        self.security_level = level;
    }

    fn get_x509_store(&self) -> *mut X509_STORE {
        self.cert_store.pointer()
    }

    /// Uses `store` as the certificate store, or none if it is null.
    ///
    /// # Safety
    /// `store` is null, or a store that the caller gives to us.
    unsafe fn set_x509_store(&mut self, store: *mut X509_STORE) {
        self.cert_store = match store.is_null() {
            true => OwnedX509Store::default(),
            // SAFETY: `store` is not null here, and the caller gives it to us.
            false => unsafe { OwnedX509Store::new(store) },
        };
    }

    /// The store for the configuration commands to add to.
    fn configured_verify_store(&mut self) -> &OwnedX509Store {
        self.verify_store.get_or_insert_with(Default::default)
    }

    /// The chain store for the configuration commands to add to.
    fn configured_chain_store(&mut self) -> &OwnedX509Store {
        self.chain_store.get_or_insert_with(Default::default)
    }

    fn set_alpn_offer(&mut self, alpn: Vec<Vec<u8>>, wire: &[u8]) {
        self.alpn = alpn;
        self.alpn_wire = wire.to_vec();
    }

    fn set_alpn_select_cb(&mut self, cb: entry::SSL_CTX_alpn_select_cb_func, context: *mut c_void) {
        self.alpn_callback = callbacks::AlpnCallbackConfig { cb, context };
    }

    fn set_cert_cb(&mut self, cb: entry::SSL_CTX_cert_cb_func, context: *mut c_void) {
        self.cert_callback = callbacks::CertCallbackConfig { cb, context };
    }

    fn stage_certificate_end_entity(
        &mut self,
        end: CertificateDer<'static>,
    ) -> Result<(), error::Error> {
        self.auth_keys.stage_certificate_end_entity(end)
    }

    fn stage_certificate_x509(
        &mut self,
        end: CertificateDer<'static>,
        cert: x509::OwnedX509,
    ) -> Result<(), error::Error> {
        self.auth_keys.stage_certificate_x509(end, cert)
    }

    fn stage_certificate_full_chain(
        &mut self,
        chain: Vec<CertificateDer<'static>>,
    ) -> Result<(), error::Error> {
        self.auth_keys.stage_certificate_full_chain(chain)
    }

    fn commit_private_key(&mut self, key: evp_pkey::EvpPkey) -> Result<(), error::Error> {
        self.auth_keys.commit_private_key(key)
    }

    fn check_private_key(&self) -> Result<(), error::Error> {
        self.auth_keys.check_private_key()
    }

    fn get_certificate(&self) -> *mut X509 {
        self.auth_keys.borrow_current_cert()
    }

    fn get_privatekey(&self) -> *mut EVP_PKEY {
        self.auth_keys.borrow_current_key()
    }

    fn set_servername_callback(&mut self, cb: entry::SSL_CTX_servername_callback_func) {
        self.servername_callback.cb = cb;
    }

    fn set_servername_callback_context(&mut self, context: *mut c_void) {
        self.servername_callback.context = context;
    }
}

/// `SSL_OP_NO_TLSv1_2` / `SSL_OP_NO_TLSv1_3` really disable the version.
fn version_disabled(v: ProtocolVersion, options: u64) -> bool {
    match v {
        ProtocolVersion::TLSv1_2 => options & SSL_OP_NO_TLSV1_2 != 0,
        ProtocolVersion::TLSv1_3 => options & SSL_OP_NO_TLSV1_3 != 0,
        _ => false,
    }
}

/// Narrow `ours` to the one group OpenSSL would choose for a client offering `theirs`.
///
/// rustls servers ignore the order of their group list and use a fixed ranking, so the
/// choice has to be made here, for the version that will be negotiated.
///
/// In TLS1.3 the first of our `tuples` with a shared group wins, as in OpenSSL 3.5, and in
/// it a group the client sent a key share for. After that, and in TLS1.2, the client's
/// order decides, unless the application set `SSL_OP_CIPHER_SERVER_PREFERENCE`.
///
/// With nothing in common it returns `ours`, leaving rustls to reject the handshake.
fn groups_for_client(
    ours: &[&'static dyn SupportedKxGroup],
    tuples: &[usize],
    theirs: &[NamedGroup],
    key_shares: &[u16],
    prefer_ours: bool,
    version: ProtocolVersion,
) -> Vec<&'static dyn SupportedKxGroup> {
    let mut shared: Vec<_> = ours
        .iter()
        .copied()
        .zip(tuples.iter().copied())
        .filter(|(group, _)| theirs.contains(&group.name()) && group.usable_for_version(version))
        .collect();
    if !prefer_ours {
        shared.sort_by_key(|(group, _)| theirs.iter().position(|name| *name == group.name()));
    }

    let chosen = if version == ProtocolVersion::TLSv1_3 {
        // `min_by_key` returns the first of equal elements
        shared
            .iter()
            .min_by_key(|(group, tuple)| (*tuple, !key_shares.contains(&u16::from(group.name()))))
    } else {
        shared.first()
    };

    match chosen {
        Some((group, _)) => vec![*group],
        None => ours.to_vec(),
    }
}

fn crypto_provider(
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
    cipher_suites: Vec<rustls::SupportedCipherSuite>,
) -> Arc<CryptoProvider> {
    Arc::new(engine::provider(kx_groups, cipher_suites))
}

/// Parse the ALPN wire format (which is used in the openssl API)
/// to rustls's internal representation.
///
/// For an empty `slice`, returns `Some(vec![])`.
/// For a slice with invalid contents, returns `None`.
pub fn parse_alpn(slice: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = vec![];

    for item in iter_alpn(slice) {
        out.push(item?.to_vec());
    }

    Some(out)
}

pub fn iter_alpn(mut slice: &[u8]) -> impl Iterator<Item = Option<&[u8]>> {
    std::iter::from_fn(move || {
        // None => end iteration
        // Some(None) => error
        // Some(_) => an item

        let len = match slice.first() {
            None => {
                return None;
            }
            Some(len) => *len as usize,
        };

        if len == 0 {
            return Some(None);
        }

        match slice.get(1..1 + len) {
            None => Some(None),
            Some(body) => {
                slice = &slice[1 + len..];
                Some(Some(body))
            }
        }
    })
}

/// A reference to an `SSL_CTX`.
///
/// Dropping the last one tells the application, whose callbacks may still use the object. So that
/// has to happen while there is a reference.
pub(crate) struct ContextRef(Arc<Shared<SslContext>>);

impl Clone for ContextRef {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl core::ops::Deref for ContextRef {
    type Target = Arc<Shared<SslContext>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ContextRef {
    fn drop(&mut self) {
        if Arc::strong_count(&self.0) == 1 {
            let sessions = self.get().caches.server_storage();
            sessions.flush_all();
            let ex_data = mem::take(&mut self.get_mut().ex_data);
            drop(ex_data);
        }
    }
}

/// Security settings the application made that we cannot honour yet.
///
/// The functions that make them return nothing, so the application cannot be told. Refusing to
/// connect is safer than connecting with less protection than it asked for.
#[derive(Clone, Default)]
struct RefusedSettings(Vec<&'static str>);

impl RefusedSettings {
    fn set(&mut self, name: &'static str, in_use: bool) {
        self.0.retain(|other| *other != name);
        if in_use {
            self.0.push(name);
        }
    }

    fn merge(&mut self, other: &Self) {
        for name in &other.0 {
            self.set(name, true);
        }
    }

    fn check(&self) -> Result<(), error::Error> {
        match self.0.first() {
            Some(name) => Err(error::Error::not_supported(name)),
            None => Ok(()),
        }
    }
}

/// The state of one `SSL`: its settings, its `BIO` objects and its connection.
///
/// [`connection`] takes the connection out of this while a call uses it.
struct Ssl {
    ctx: ContextRef,
    /// The Encrypted Client Hello settings of this connection, copied from the context by `SSL_new`.
    #[cfg(ossl_abi = "4")]
    ech: ech::client::Settings,
    /// Set from the context by `SSL_new`, and by `SSL_set_ssl_method` afterwards.
    method: &'static SslMethod,
    /// The context the `SSL` was made with. Its session cache, callbacks, counters and ticket
    /// keys are used even after `SSL_set_SSL_CTX`, as in OpenSSL.
    session_ctx: ContextRef,
    ex_data: ex_data::ExData,
    versions: EnabledVersions,
    raw_options: u64,
    modes: c_long,
    read_ahead: c_long,
    max_cert_list: c_long,
    /// Copied from the context by `SSL_new`, and set by `SSL_set1_cert_comp_preference`.
    cert_comp_prefs: Vec<u16>,
    max_send_fragment: usize,
    split_send_fragment: usize,
    /// From `SSL_set_tlsext_max_fragment_length`: 0 for none, or a code from 1 to 4.
    max_fragment_mode: u8,
    /// The block sizes for TLS 1.3 records, from `SSL_set_block_padding_ex`.
    block_padding: usize,
    handshake_padding: usize,
    /// Stored and returned, as in OpenSSL. The callback that would use it refuses the handshake.
    record_padding_arg: *mut c_void,
    max_pipelines: c_long,
    cert_flags: u32,
    num_tickets: usize,
    /// Copied from the `SSL_CTX` by `SSL_new`, and set by `SSL_set_*`, as in OpenSSL.
    not_resumable_cb: resumption::NotResumableCb,
    generate_session_id_cb: resumption::GenerateSessionIdCb,
    mode: ConnMode,
    /// The pointer the application has for this object.
    pointer: *mut Self,
    verify_mode: VerifyMode,
    verify_callback: entry::SSL_verify_cb,
    verify_param: OwnedVerifyParam,
    /// From `SSL_add1_ipaddr`.
    added_ips: Vec<Vec<u8>>,
    ca_names: Option<OwnedX509NameStack>,
    client_ca_names: Option<OwnedX509NameStack>,
    peer_ca_names: Option<OwnedX509NameStack>,
    verify_state: Arc<verifier::VerifyState>,
    verify_store: Option<OwnedX509Store>,
    chain_store: Option<OwnedX509Store>,
    security_level: c_int,
    refusals: entry::security::Refusals,
    /// The reason when a certificate chain that the callback refused was chosen.
    chain_failure: Arc<Mutex<Option<c_int>>>,
    sec_cb: Option<entry::security::SecCallback>,
    sec_ex: *mut c_void,
    alpn: Vec<Vec<u8>>,
    /// The same list as the application gave it.
    alpn_wire: Vec<u8>,
    cert_callback: callbacks::CertCallbackConfig,
    info_callback: callbacks::InfoCallbackConfig,
    psk_client: psk::ClientCallbacks,
    psk_server: psk::ServerCallbacks,
    /// Kept as `SSL_use_psk_identity_hint` sets it. A TLS 1.2 PSK server sends it.
    psk_hint: Option<CString>,
    /// The offer that the next client connection makes, see `prepare_client_psk`.
    psk_offer: Option<Arc<dyn rustls::psk::OffersExternalPsk>>,
    /// The identity and the hint of the last TLS 1.2 PSK handshake, copied when they are asked for,
    /// see `psk_text_pointer`.
    psk_identity_text: Option<CString>,
    psk_hint_text: Option<CString>,
    sni_server_name: Option<ServerName<'static>>,
    /// The SNI name as the application gave it, which is kept even when rustls cannot hold it.
    sni_host: Option<Vec<u8>>,
    /// A bad record after data. The data is read first, and then this error is reported.
    deferred_error: Option<rustls::Error>,
    server_name: Option<CString>,
    bio: Option<bio::Bio>,
    /// While `bio` is taken out by `connection::Io`, its read and write pointers. Out of date once the connection is not `Busy`.
    busy_bio: (*mut BIO, *mut BIO),
    /// The thread that uses the connection, while `conn` is `Busy`. Otherwise the last one that did.
    busy_thread: usize,
    /// More than one thread has used the connection.
    shared: bool,
    /// What can be read of the connection while it is `Busy` with the callbacks of QUIC.
    busy_view: Option<*const CommonState>,
    /// The thread that reads from the application's `BIO` while the connection is given back, see
    /// `connection::Io::fetch`. Zero for none. Its callbacks may not use the `SSL`, and other readers wait.
    reader: usize,
    conn: ConnState,
    peer_cert: Option<x509::OwnedX509>,
    peer_cert_chain: Option<OwnedX509Stack>,
    shutdown_flags: ShutdownFlags,
    status: connection::Status,
    auth_keys: sign::CertifiedKeySet,
    groups: Vec<&'static dyn SupportedKxGroup>,
    group_tuples: Vec<usize>,
    group_shares: Vec<usize>,
    sigalgs: Option<Vec<SignatureScheme>>,
    client_sigalgs: Option<Vec<SignatureScheme>>,
    client_cert_types: Option<Vec<u8>>,
    server_cert_types: Option<Vec<u8>>,
    status_type: c_int,
    msg_callback: entry::SSL_CTX_msg_cb_func,
    msg_callback_arg: *mut c_void,
    record_padding_cb: entry::SSL_CTX_record_padding_cb_func,
    status_exts: *mut c_void,
    status_ids: *mut c_void,
    debug_arg: *mut c_void,
    local_sig: sign::ChosenScheme,
    ocsp_resp: ctrl_support::OwnedOsslBuf,
    peer_groups: Vec<NamedGroup>,
    /// What `SSL_get0_group_name` gave.
    group_name: Option<(NamedGroup, WritableName)>,
    /// The bytes of a client hello, until it is complete.
    hello_bytes: Vec<u8>,
    hello: client_hello::HelloInfo,
    /// The signature algorithms in the CertificateRequest of a client, as rustls gives them.
    certreq_sigalgs: Vec<u16>,
    /// The last CertificateRequest was one of TLS 1.3.
    certreq_is_tls13: bool,
    /// Only there until the client hello callback is done.
    raw_hello: Option<client_hello::ClientHello>,
    /// The server's OCSP callback asked to abort the handshake.
    status_failed: bool,
    peer_group_ids: Vec<u16>,
    raw_client_ciphers: Vec<u8>,
    max_early_data: u32,
    recv_max_early_data: u32,
    allow_early_data: early_data::Allow,
    /// The state of `SSL_read_early_data` and `SSL_write_early_data`.
    early: early_data::State,
    refused_settings: RefusedSettings,
    cipher_tls13: Vec<&'static SslCipher>,
    cipher_override: Option<cipher_list::CipherConfig>,
    peer_ciphers: Option<cipher_list::CipherStack>,
    session_state: client_session::SslSessionState,
    /// Set if the application does QUIC, and only needs us for the handshake.
    quic: Option<quic::Quic>,
    password: files::Password,
    quiet_shutdown: c_int,
    /// The DANE state of the connection, from `SSL_dane_enable` and its relatives.
    pub(crate) dane: dane::SslDane,
    /// The CT validation callback and its argument. `SSL_new` copies them from the context.
    pub(crate) ct_cb: ct::ValidationCb,
    pub(crate) ct_arg: *mut c_void,
    /// The SCTs of the peer, which the client's configuration also receives. See `ct.rs`.
    ct: Arc<ct::CtState>,
    /// The `KeyUpdate` that `SSL_key_update` asked for, which is sent by the next operation.
    key_update: c_int,
    /// Whether rustls has a `KeyUpdate` that answers the peer, and has not written it.
    peer_key_update: bool,
    randoms: connection::Randoms,
    /// The negotiated cipher suite, kept for the callbacks that run while the connection is busy.
    suite_snapshot: Option<CipherSuite>,
    /// The handshake is over, so `randoms` and `suite_snapshot` do not change any more.
    snapshot_is_final: bool,
    /// The message or the record padding callback was set when rustls last ran.
    hooks_installed: bool,
    /// The message callback's events that have not been called yet, in order.
    msg_events: std::collections::VecDeque<rustls::MessageEvent>,
    /// Whether a call is already passing `msg_events` to the callback.
    msg_draining: bool,
    /// From `SSL_set_post_handshake_auth`. `SSL_new` copies it from the context.
    pha_enabled: bool,
    /// The state of a post-handshake client authentication that the server asked for.
    post_auth: PostAuth,
    /// How many post-handshake authentications rustls had when `put_back` last looked.
    post_auth_count: u32,
    /// The number of CertificateRequests that this SSL has sent, as OpenSSL's `certreqs_sent`. It is
    /// not reset by `SSL_clear`, as OpenSSL does not reset it.
    certreqs_sent: u32,
    /// A client is in its client certificate callback after the handshake, so it is in its handshake.
    client_answering: bool,
    /// Whether the record layer that is in use takes the message callback, so it gives the record header
    /// events. OpenSSL 3.2 and later give a record layer the callback when the layer is made: at the start
    /// of the handshake, at its end, and at each key change.
    header_traced: bool,
}

/// The state of a post-handshake client authentication that a server asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum PostAuth {
    /// Nothing is asked for.
    #[default]
    Idle,
    /// `SSL_verify_client_post_handshake` has prepared a request. The next operation sends it.
    Prepared,
    /// The request is queued, and the client's answer is not processed yet.
    Sent,
}

/// A string on the heap that the application may change. OpenSSL's names are like that, and HAProxy changes
/// the one from `SSL_get0_group_name` to upper case in place, although it is `const`.
struct WritableName(*mut c_char);

impl WritableName {
    fn new(name: &CStr) -> Self {
        Self(name.to_owned().into_raw())
    }
}

impl Drop for WritableName {
    fn drop(&mut self) {
        // SAFETY: this is the pointer of `into_raw`. The application may change letters, but not the length.
        drop(unsafe { CString::from_raw(self.0) });
    }
}

/// The connection of an `SSL`, in the state that the next call needs.
///
/// It is small, because every call takes it out of the `SSL` and puts it back.
enum ConnState {
    Nothing,
    /// The connection is taken out by `connection::Io`, and application code may be running.
    Busy,
    Client(quic::Transport),
    Accepting(Box<Acceptor>),
    Accepted(Box<Accepted>),
    Server(quic::Transport, Arc<cache::SingleServerCache>),
}

const SSL_IN_USE: &str = "SSL is already in use, further up the call stack";

/// Whether a group is a key encapsulation mechanism, as OpenSSL 3.5 and later have them: the ML-KEM
/// groups and their hybrids with X25519 or a NIST curve.
fn is_kem_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
            | NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::secp384r1MLKEM1024
    )
}

impl Ssl {
    fn new(ctx: ContextRef) -> Self {
        let inner = ctx.get();
        Self {
            refusals: entry::security::Refusals::default(),
            chain_failure: Default::default(),
            sec_cb: None,
            sec_ex: ptr::null_mut(),
            #[cfg(ossl_abi = "4")]
            ech: Default::default(),
            ctx: ctx.clone(),
            method: inner.method,
            session_ctx: ctx.clone(),
            ex_data: ex_data::ExData::default(),
            versions: inner.versions.clone(),
            raw_options: inner.raw_options,
            modes: inner.modes,
            read_ahead: inner.read_ahead,
            max_cert_list: inner.max_cert_list,
            cert_comp_prefs: inner.cert_comp_prefs.clone(),
            max_send_fragment: inner.max_send_fragment,
            split_send_fragment: inner.split_send_fragment,
            max_fragment_mode: inner.max_fragment_mode,
            block_padding: inner.block_padding,
            handshake_padding: inner.handshake_padding,
            record_padding_arg: inner.record_padding_arg,
            max_pipelines: inner.max_pipelines,
            cert_flags: inner.cert_flags,
            num_tickets: inner.num_tickets,
            not_resumable_cb: inner.not_resumable_cb,
            generate_session_id_cb: inner.generate_session_id_cb,
            mode: inner.method.mode(),
            pointer: ptr::null_mut(),
            verify_mode: inner.verify_mode,
            verify_callback: inner.verify_callback,
            verify_param: OwnedVerifyParam::inherit(&inner.verify_param),
            added_ips: Vec::new(),
            ca_names: None,
            client_ca_names: None,
            peer_ca_names: None,
            verify_state: Arc::default(),
            verify_store: inner.verify_store.clone(),
            chain_store: inner.chain_store.clone(),
            security_level: inner.security_level,
            alpn: inner.alpn.clone(),
            alpn_wire: inner.alpn_wire.clone(),
            cert_callback: inner.cert_callback.clone(),
            // As in OpenSSL, the context's callback is used while this one is not set.
            info_callback: callbacks::InfoCallbackConfig::default(),
            psk_client: inner.psk_client,
            psk_server: inner.psk_server,
            psk_hint: inner.psk_hint.clone(),
            psk_offer: None,
            psk_identity_text: None,
            psk_hint_text: None,
            sni_server_name: None,
            sni_host: None,
            deferred_error: None,
            server_name: None,
            bio: None,
            busy_bio: (ptr::null_mut(), ptr::null_mut()),
            busy_thread: 0,
            shared: false,
            busy_view: None,
            reader: 0,
            conn: ConnState::Nothing,
            peer_cert: None,
            group_name: None,
            peer_cert_chain: None,
            shutdown_flags: ShutdownFlags::new(inner.quiet_shutdown != 0),
            status: connection::Status::default(),
            auth_keys: inner.auth_keys.clone(),
            groups: inner.groups.clone(),
            group_tuples: inner.group_tuples.clone(),
            group_shares: inner.group_shares.clone(),
            sigalgs: inner.sigalgs.clone(),
            client_sigalgs: inner.client_sigalgs.clone(),
            client_cert_types: inner.client_cert_types.clone(),
            server_cert_types: inner.server_cert_types.clone(),
            // `SSL_new` sets a CT callback on the new `SSL`, which asks for an OCSP response.
            status_type: if inner.ct_cb.is_some() {
                TLSEXT_STATUSTYPE_OCSP
            } else {
                inner.status_type
            },
            ct_cb: inner.ct_cb,
            ct_arg: inner.ct_arg,
            ct: Arc::default(),
            msg_callback: inner.msg_callback,
            msg_callback_arg: inner.msg_callback_arg,
            record_padding_cb: inner.record_padding_cb,
            status_exts: ptr::null_mut(),
            status_ids: ptr::null_mut(),
            debug_arg: ptr::null_mut(),
            local_sig: Arc::new(Mutex::new(None)),
            ocsp_resp: ctrl_support::OwnedOsslBuf::default(),
            peer_groups: Vec::new(),
            hello_bytes: Vec::new(),
            hello: client_hello::HelloInfo::default(),
            certreq_sigalgs: Vec::new(),
            certreq_is_tls13: false,
            raw_hello: None,
            status_failed: false,
            peer_group_ids: Vec::new(),
            raw_client_ciphers: Vec::new(),
            max_early_data: inner.max_early_data,
            recv_max_early_data: inner.recv_max_early_data,
            allow_early_data: inner.allow_early_data,
            early: early_data::State::default(),
            refused_settings: inner.refused_settings.clone(),
            cipher_tls13: inner.ciphers.tls13.clone(),
            cipher_override: None,
            peer_ciphers: None,
            session_state: client_session::SslSessionState::new(inner.caches.context()),
            quic: None,
            password: inner.password,
            quiet_shutdown: inner.quiet_shutdown,
            dane: dane::SslDane::new(inner.dane.flags()),
            key_update: connection::SSL_KEY_UPDATE_NONE,
            peer_key_update: false,
            randoms: connection::Randoms::default(),
            suite_snapshot: None,
            snapshot_is_final: false,
            hooks_installed: false,
            msg_events: std::collections::VecDeque::new(),
            msg_draining: false,
            pha_enabled: inner.pha_enabled,
            post_auth: PostAuth::Idle,
            post_auth_count: 0,
            certreqs_sent: 0,
            client_answering: false,
            header_traced: false,
        }
    }

    /// Finish construction, now that the application's pointer to this object is known.
    fn complete_construction(&mut self, pointer: *mut Self, ex_data: ex_data::ExData) {
        self.pointer = pointer;
        self.ex_data = ex_data;
    }

    fn set_ex_data(&mut self, idx: c_int, data: *mut c_void) -> Result<(), error::Error> {
        self.ex_data.set(idx, data)
    }

    fn get_ex_data(&self, idx: c_int) -> *mut c_void {
        self.ex_data.get(idx)
    }

    fn set_ctx(&mut self, ctx: ContextRef) {
        // there are no docs for `SSL_set_SSL_CTX`.  it seems the only
        // meaningful reason to use this is key/certificate switching
        // (eg, based on SNI).  So only bother updating `auth_keys`, and the session id context
        // if it is still the old context's.
        if Arc::ptr_eq(&self.ctx, &ctx) {
            return;
        }
        if self.session_state.sid_ctx == self.ctx.get().caches.context() {
            self.session_state.sid_ctx = ctx.get().caches.context();
        }
        self.ctx = ctx.clone();
        self.auth_keys = ctx.get().auth_keys.clone();
        self.cert_comp_prefs.clone_from(&ctx.get().cert_comp_prefs);
        {
            // these are part of the certificate settings, in OpenSSL's terms
            let ctx = ctx.get();
            // As ssl_cert_dup does: the callback and the level come with the context.
            self.security_level = ctx.security_level;
            self.sec_cb = ctx.sec_cb;
            self.sec_ex = ctx.sec_ex;
            // As ssl_cert_dup does: the certificate callback comes with the context.
            self.cert_callback.clone_from(&ctx.cert_callback);
            self.sigalgs.clone_from(&ctx.sigalgs);
            self.client_sigalgs.clone_from(&ctx.client_sigalgs);
            self.client_cert_types.clone_from(&ctx.client_cert_types);
            self.server_cert_types.clone_from(&ctx.server_cert_types);
            self.cert_flags = ctx.cert_flags;
            self.verify_store.clone_from(&ctx.verify_store);
            self.chain_store.clone_from(&ctx.chain_store);
            self.psk_hint.clone_from(&ctx.psk_hint);
        }
        self.refused_settings.merge(&ctx.get().refused_settings);
    }

    fn get_options(&self) -> u64 {
        self.raw_options
    }

    fn set_options(&mut self, set: u64) -> u64 {
        self.raw_options |= set;
        self.raw_options
    }

    fn get_groups(&self) -> Vec<&'static dyn SupportedKxGroup> {
        self.filter_groups(self.groups.clone())
    }

    /// `SSL_set_max_send_fragment`, as rustls wants it: including the record header, and
    /// `None` for the default, so that records carry 16384 bytes.
    fn record_size_limit(&self) -> Option<usize> {
        (self.max_send_fragment < 16384).then_some(self.max_send_fragment + 5)
    }

    /// Give a connection that is already made the record size that is set now, as OpenSSL does.
    fn apply_record_size(&mut self) {
        let size = self.record_size_limit();
        if let ConnState::Client(quic::Transport::Tls(conn))
        | ConnState::Server(quic::Transport::Tls(conn), _) = &mut self.conn
        {
            // The caller has checked the size, so rustls does not refuse it.
            let _ = conn.set_max_fragment_size(size);
        }
    }

    /// The maximum fragment length code that the client offers, if it offers one.
    fn max_fragment_length(&self) -> Option<u8> {
        (self.max_fragment_mode != 0).then_some(self.max_fragment_mode)
    }

    /// Cipher suites in the order the connection should prefer them.
    fn cipher_suites(&self) -> Vec<rustls::SupportedCipherSuite> {
        self.cipher_suites_for(self.psk_suites_allowed())
    }

    fn cipher_suites_for(&self, psk: bool) -> Vec<rustls::SupportedCipherSuite> {
        let mut suites = match &self.cipher_override {
            Some(ciphers) => ciphers.rustls_suites(psk),
            None => self.ctx.get().ciphers.rustls_suites(psk),
        };
        suites.retain(|suite| !self.cipher_refused(u16::from(suite.suite())));
        suites
    }

    /// Whether this connection may use the PSK suites. As in OpenSSL, a client needs a client
    /// callback, and a server a server callback. A role that is not known yet allows either.
    fn psk_suites_allowed(&self) -> bool {
        match self.mode {
            ConnMode::Client => self.psk_client.client.is_some(),
            ConnMode::Server => self.psk_server.server.is_some(),
            ConnMode::Unknown => {
                self.psk_client.client.is_some() || self.psk_server.server.is_some()
            }
        }
    }

    /// The application made a client with a method for servers, or the other way around.
    fn method_lacks_role(&self) -> bool {
        let method = self.method;
        match self.mode {
            ConnMode::Server => method.server_versions.is_empty(),
            ConnMode::Client => method.client_versions.is_empty(),
            ConnMode::Unknown => false,
        }
    }

    /// The version rustls will choose for the client hello we have.
    fn server_version(&self) -> ProtocolVersion {
        let ours = self
            .versions
            .reduce_versions(self.method.server_versions, self.raw_options);
        let tls13 = self.hello.offers_tls13
            && ours.is_ok_and(|versions| {
                versions
                    .iter()
                    .any(|v| v.version == ProtocolVersion::TLSv1_3)
            });
        match tls13 {
            true => ProtocolVersion::TLSv1_3,
            false => ProtocolVersion::TLSv1_2,
        }
    }

    /// The error for the client whose hello we read, when no certificate fits.
    ///
    /// OpenSSL looks at the cipher suites of TLS 1.3 first, then at the signature algorithms the client
    /// offers, and only then at the certificates. The first of these that fails is the reason.
    fn why_no_certificate_fits(&self, config: &ServerConfig) -> c_int {
        let version = self.server_version();
        let shared_tls13 = config.crypto_provider().cipher_suites.iter().any(|suite| {
            suite.version().version == ProtocolVersion::TLSv1_3
                && self.hello.ciphers.contains(&u16::from(suite.suite()))
        });
        if version == ProtocolVersion::TLSv1_3 && !shared_tls13 {
            return error::NO_SHARED_CIPHER;
        }
        let offered: Vec<SignatureScheme> = self
            .hello
            .signature_algorithms
            .iter()
            .map(|scheme| SignatureScheme::from(*scheme))
            .collect();
        // Only a client that sent the extension is checked, as OpenSSL checks only then.
        if !offered.is_empty() {
            let allowed = self
                .sigalgs
                .clone()
                .unwrap_or_else(ctrl_support::default_sigalgs);
            if !offered.iter().any(|scheme| allowed.contains(scheme)) {
                return error::NO_SHARED_SIGNATURE_ALGORITHMS;
            }
        }
        let rsa_suites = config
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|suite| u16::from(suite.suite()))
            .any(|suite| {
                sign::signed_by_rsa(suite) == Some(true) && self.hello.ciphers.contains(&suite)
            });
        // As `is_tls13_capable`: a server without a certificate does not use TLS 1.3, unless a callback may
        // still give it one, or a key. Then the reason is the one of TLS 1.2.
        let may_change = self.servername_callback().cb.is_some()
            || self.cert_callback.cb.is_some()
            || self.psk_server.is_set();
        self.auth_keys
            .why_none_fits(version, rsa_suites, &offered, may_change)
    }

    /// Keep what the client hello says that rustls does not show.
    fn read_hello(&mut self) {
        self.raw_hello = client_hello::ClientHello::parse(&mem::take(&mut self.hello_bytes));
        self.hello = match &self.raw_hello {
            Some(hello) => client_hello::HelloInfo::new(hello),
            None => client_hello::HelloInfo::default(),
        };
        // on a server, this reports what the client asked for
        self.status_type = match self.hello.wants_ocsp {
            true => TLSEXT_STATUSTYPE_OCSP,
            false => -1,
        };
        // The certificate_authorities extension of a TLS 1.3 ClientHello.
        let peer_names = if self.server_version() == ProtocolVersion::TLSv1_3 {
            match &self.conn {
                ConnState::Accepted(accepted) => accepted
                    .client_hello()
                    .certificate_authorities()
                    .map(|names| {
                        names
                            .iter()
                            .map(|name| name.as_ref().to_vec())
                            .collect::<Vec<_>>()
                    }),
                _ => None,
            }
        } else {
            None
        };
        self.peer_ca_names = match peer_names {
            Some(names) => {
                let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
                entry::ca_lists::names_from_der(&refs)
            }
            None => None,
        };
    }

    /// The verify store of this SSL, for the configuration commands to add to.
    fn configured_verify_store(&mut self) -> &OwnedX509Store {
        self.verify_store.get_or_insert_with(Default::default)
    }

    /// The chain store of this SSL, for the configuration commands to add to.
    fn configured_chain_store(&mut self) -> &OwnedX509Store {
        self.chain_store.get_or_insert_with(Default::default)
    }

    /// Where to build a chain from, for a certificate configured without one.
    fn auto_chain_store(&self) -> Option<OwnedX509Store> {
        let ctx = self.ctx.get();
        // `extra_chain_certs` count as a configured chain.
        if self.modes & SSL_MODE_NO_AUTO_CHAIN != 0 || ctx.extra_chain_certs.is_some() {
            return None;
        }
        Some(self.chain_store.as_ref().unwrap_or(&ctx.cert_store).clone())
    }

    /// The rustls crypto provider for a new client connection, with its configured groups.
    fn client_crypto_provider(&self) -> Arc<CryptoProvider> {
        let mut suites = self.cipher_suites();
        // rustls offers every suite it is given, also those for versions that are switched off.
        suites.retain(|suite| {
            let version = suite.version().version;
            self.versions.satisfies(version) && !version_disabled(version, self.raw_options)
        });
        crypto_provider(self.get_groups(), suites)
    }

    /// The rustls crypto provider for answering the client hello we just accepted.
    fn server_crypto_provider(&mut self) -> Arc<CryptoProvider> {
        let (client_groups, client_group_ids, client_ciphers) = match &self.conn {
            ConnState::Accepted(accepted) => {
                let hello = accepted.client_hello();
                let groups = hello.named_groups().map(|g| g.to_vec()).unwrap_or_default();
                let ids = groups.iter().map(|g| u16::from(*g)).collect::<Vec<u16>>();
                (
                    groups,
                    ids,
                    hello
                        .cipher_suites()
                        .iter()
                        .flat_map(|suite| u16::from(*suite).to_be_bytes())
                        .collect::<Vec<u8>>(),
                )
            }
            _ => (Vec::new(), Vec::new(), Vec::new()),
        };
        self.peer_groups = client_groups.clone();
        self.peer_group_ids = client_group_ids;
        self.raw_client_ciphers = client_ciphers;
        let groups = groups_for_client(
            &self.server_groups(self.server_version() == ProtocolVersion::TLSv1_3),
            &self.group_tuples,
            &self.peer_groups,
            &self.hello.key_shares,
            self.raw_options & SSL_OP_CIPHER_SERVER_PREFERENCE != 0,
            self.server_version(),
        );
        crypto_provider(groups, self.cipher_suites())
    }

    /// Remember what the client offered, for `SSL_get_client_ciphers`. Suites that rustls does not
    /// know are left out.
    fn record_peer_ciphers(&mut self, accepted: &Accepted) {
        if self.peer_ciphers.is_none() {
            let offered: Vec<&'static SslCipher> = accepted
                .client_hello()
                .cipher_suites()
                .iter()
                .filter_map(|&id| SslCipher::find_by_id(id))
                .filter(|cipher| !cipher.is_scsv())
                .collect();
            self.peer_ciphers = Some(cipher_list::CipherStack::from_ciphers(&offered));
        }
    }

    /// The client's offer, which the application may ask for from the callbacks that run before
    /// we answer it.
    fn client_ciphers(&mut self) -> Option<&cipher_list::CipherStack> {
        if let ConnState::Accepted(_) = self.conn {
            if let ConnState::Accepted(accepted) = mem::replace(&mut self.conn, ConnState::Busy) {
                self.record_peer_ciphers(&accepted);
                self.conn = ConnState::Accepted(accepted);
            }
        }
        self.peer_ciphers.as_ref()
    }

    /// OpenSSL treats a method that supports accepting connections as a server,
    /// even before its role is made explicit.
    fn is_server_like(&self) -> bool {
        self.mode != ConnMode::Client
    }

    fn get_num_tickets(&self) -> usize {
        self.num_tickets
    }

    fn set_num_tickets(&mut self, num: usize) {
        self.num_tickets = num
    }

    fn set_max_early_data(&mut self, max: u32) {
        self.max_early_data = max;
    }

    fn get_early_data_status(&mut self) -> EarlyDataStatus {
        // The client's status is by its own state: it was attempted, and rustls stops offering the
        // data once the server refuses it. The server knows whether the client offered it.
        let attempted = self.early.attempted;
        let (ConnState::Client(quic::Transport::Tls(conn))
        | ConnState::Server(quic::Transport::Tls(conn), _)) = &mut self.conn
        else {
            return EarlyDataStatus::NotSent;
        };
        match &mut **conn {
            Connection::Server(server) => match (
                server.is_early_data_accepted(),
                server.is_early_data_offered(),
            ) {
                (true, _) => EarlyDataStatus::Accepted,
                (false, true) => EarlyDataStatus::Rejected,
                (false, false) => EarlyDataStatus::NotSent,
            },
            Connection::Client(client) => {
                let accepted = client.is_early_data_accepted();
                // As OpenSSL, the status is Rejected from the first write until the server accepts it.
                match (accepted, attempted) {
                    (true, _) => EarlyDataStatus::Accepted,
                    (false, false) => EarlyDataStatus::NotSent,
                    (false, true) => EarlyDataStatus::Rejected,
                }
            }
        }
    }

    fn clear_options(&mut self, clear: u64) -> u64 {
        self.raw_options &= !clear;
        self.raw_options
    }

    fn set_min_protocol_version(&mut self, ver: u16) {
        if ver != 0 && self.method.fixed {
            return;
        }
        self.versions.min = match ver {
            0 => None,
            _ => Some(ProtocolVersion::from(ver)),
        };
    }

    fn get_min_protocol_version(&self) -> u16 {
        self.versions
            .min
            .as_ref()
            .map(|v| u16::from(*v))
            .unwrap_or_default()
    }

    fn set_max_protocol_version(&mut self, ver: u16) {
        if ver != 0 && self.method.fixed {
            return;
        }
        self.versions.max = match ver {
            0 => None,
            _ => Some(ProtocolVersion::from(ver)),
        };
    }

    fn get_max_protocol_version(&self) -> u16 {
        self.versions
            .max
            .as_ref()
            .map(|v| u16::from(*v))
            .unwrap_or_default()
    }

    fn set_info_callback(&mut self, cb: entry::SSL_CTX_info_callback_func) {
        self.info_callback.cb = cb;
    }

    fn set_alpn_offer(&mut self, alpn: Vec<Vec<u8>>, wire: &[u8]) {
        self.alpn = alpn;
        self.alpn_wire = wire.to_vec();
    }

    fn set_client_mode(&mut self) {
        // nb. don't fill in `conn` until the last minute.
        // SSL_set_connect_state() .. SSL_set1_host() .. SSL_connect() is a valid
        // sequence of calls.
        self.set_role(ConnMode::Client);
    }

    fn set_server_mode(&mut self) {
        self.set_role(ConnMode::Server);
    }

    fn set_role(&mut self, mode: ConnMode) {
        self.mode = mode;
        self.status.role_chosen = true;
        self.shutdown_flags.set(0);
    }

    fn is_server(&self) -> bool {
        self.mode == ConnMode::Server
    }

    fn stage_certificate_full_chain(
        &mut self,
        chain: Vec<CertificateDer<'static>>,
    ) -> Result<(), error::Error> {
        self.auth_keys.stage_certificate_full_chain(chain)
    }

    fn stage_certificate_end_entity(
        &mut self,
        end: CertificateDer<'static>,
    ) -> Result<(), error::Error> {
        self.auth_keys.stage_certificate_end_entity(end)
    }

    fn stage_certificate_x509(
        &mut self,
        end: CertificateDer<'static>,
        cert: x509::OwnedX509,
    ) -> Result<(), error::Error> {
        self.auth_keys.stage_certificate_x509(end, cert)
    }

    fn commit_private_key(&mut self, key: evp_pkey::EvpPkey) -> Result<(), error::Error> {
        self.auth_keys.commit_private_key(key)
    }

    fn check_private_key(&self) -> Result<(), error::Error> {
        self.auth_keys.check_private_key()
    }

    fn set_verify(&mut self, mode: VerifyMode) {
        self.verify_mode = mode;
    }

    fn get_verify_mode(&self) -> VerifyMode {
        self.verify_mode
    }

    fn set_verify_callback(&mut self, callback: entry::SSL_verify_cb) {
        self.verify_callback = callback;
    }

    fn get_verify_callback(&self) -> entry::SSL_verify_cb {
        self.verify_callback
    }

    fn set_security_level(&mut self, level: c_int) {
        self.security_level = level;
    }

    /// The CT check of a client connection, from the callback and the logs as they are now. OpenSSL
    /// reads them when it checks, not when the connection starts, so `verifier::check_ct` asks at the
    /// check. The time is the session's, as in OpenSSL's `ssl_validate_ct`.
    pub(crate) fn ct_policy(&self) -> Option<ct::Policy> {
        let callback = self.ct_cb?;
        if self.is_server() {
            return None;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let seconds = self
            .session_state
            .current
            .as_ref()
            .map_or(now, |session| session.get().get_creation_time());
        Some(ct::Policy {
            callback,
            arg: self.ct_arg,
            store: self.ctx.get().ctlog.clone(),
            time_ms: seconds.saturating_mul(1000),
            state: self.ct.clone(),
        })
    }

    fn verifier(
        &self,
        provider: Arc<CryptoProvider>,
        post_handshake: bool,
    ) -> Arc<verifier::Verifier> {
        let root_hint_subjects = if self.is_server() {
            entry::ca_lists::root_hint_subjects(self)
        } else {
            Vec::new()
        };
        let ctx = self.ctx.get();
        let store = self
            .verify_store
            .as_ref()
            .or(ctx.verify_store.as_ref())
            .unwrap_or(&ctx.cert_store)
            .clone();
        // The handshake's request is offered by the version, and the one after it always is.
        let offer_client_auth = match post_handshake {
            true => self.verify_mode.server_must_attempt_client_auth(),
            false => self.verify_mode.asks_in_handshake(
                !self.is_server() || self.server_version() == ProtocolVersion::TLSv1_3,
            ),
        };
        let policy = verifier::VerifyPolicy {
            ssl: self.pointer,
            peer_is_client: self.is_server(),
            mode: self.verify_mode,
            store,
            param: self.verify_param.pointer(),
            security_level: self.security_level,
            callback: self.verify_callback,
            dane: self.dane.ptr(),
            chain_callback: ctx.chain_callback,
            sigalgs: self.sigalgs.clone(),
            client_sigalgs: self.client_sigalgs.clone(),
            refused_schemes: self.refused_schemes(),
            refused_offers: self.signing_refused_schemes(),
            groups: self
                .groups
                .iter()
                .map(|group| u16::from(group.name()))
                .collect(),
            peer_groups: match self.is_server() {
                true => self.peer_group_ids.clone(),
                false => Vec::new(),
            },
            max_cert_list: self.max_cert_list,
            root_hint_subjects,
            strict: self.cert_flags & conf::CERT_FLAG_TLS_STRICT != 0,
            offer_client_auth,
            #[cfg(ossl_abi = "4")]
            only_name: ech::client::name_after_rejection(self),
            #[cfg(not(ossl_abi = "4"))]
            only_name: None,
            accepted_cert_types: if self.is_server() {
                self.client_cert_types.clone()
            } else {
                self.server_cert_types.clone()
            },
            status: (!self.is_server() && self.status_type == TLSEXT_STATUSTYPE_OCSP).then_some(
                ctrl_support::StatusCallback {
                    cb: ctx.status_cb,
                    arg: ctx.status_arg,
                },
            ),
        };
        Arc::new(verifier::Verifier::new(
            policy,
            self.verify_state.clone(),
            provider,
        ))
    }

    #[cfg(ossl_abi = "4")]
    fn clear_sni_hostname(&mut self) {
        self.sni_server_name = None;
        self.sni_host = None;
    }

    fn set_sni_hostname(&mut self, hostname: &str) -> bool {
        // As in OpenSSL, the name is kept as it was given. rustls refuses some names, such as one
        // whose last label is all digits, and those are still sent.
        // `TLSEXT_MAXLEN_host_name`
        if hostname.is_empty() || hostname.len() > 255 {
            return false;
        }
        self.sni_host = Some(hostname.as_bytes().to_vec());
        self.sni_server_name = ServerName::try_from(hostname)
            .ok()
            .map(|server_name| server_name.to_owned());
        true
    }

    fn server_name_pointer(&mut self) -> *const c_char {
        // This does double duty (see `SSL_get_servername`):
        //
        // for clients, it is just `sni_server_name`
        //   (filled in here, lazily)
        //
        // for servers, it is the client's offered SNI name
        //   (filled in below in `invoke_accepted_callbacks`)
        //
        // the remaining annoyance is that the returned pointer has to NUL-terminated.

        match self.mode {
            ConnMode::Server => self.server_name.as_ref().map(|cstr| cstr.as_ptr()),
            ConnMode::Client | ConnMode::Unknown => match &self.server_name {
                Some(existing) => Some(existing.as_ptr()),
                None => {
                    self.server_name = match &self.sni_server_name {
                        Some(name) => CString::new(name.to_str().as_bytes()).ok(),
                        None => self
                            .sni_host
                            .as_ref()
                            .and_then(|host| CString::new(host.as_slice()).ok()),
                    };
                    self.server_name.as_ref().map(|cstr| cstr.as_ptr())
                }
            },
        }
        .unwrap_or_else(ptr::null)
    }

    fn get_rbio(&self) -> *mut BIO {
        match &self.bio {
            Some(bio) => bio.borrow_read(),
            None if matches!(self.conn, ConnState::Busy) => self.busy_bio.0,
            None => ptr::null_mut(),
        }
    }

    fn get_wbio(&self) -> *mut BIO {
        match &self.bio {
            Some(bio) => bio.borrow_write(),
            None if matches!(self.conn, ConnState::Busy) => self.busy_bio.1,
            None => ptr::null_mut(),
        }
    }

    fn init_client_conn(&mut self) -> Result<(), error::Error> {
        self.refused_settings.check()?;

        let (config, server_name, schemes) = client_session::client_config(self)?;
        #[cfg(ossl_abi = "4")]
        {
            let inner_name = self
                .sni_server_name
                .as_ref()
                .map(|name| name.to_str().into_owned());
            self.ech.begin(config.ech_mode.as_ref(), inner_name);
        }
        // Early data is offered only after `SSL_write_early_data`, as OpenSSL offers it. The
        // post-handshake authentication extension is not sent over QUIC.
        let pha = self.pha_enabled && self.quic.is_none();
        let config = match (self.early.attempted, pha) {
            (false, false) => config,
            (early, pha) => {
                let mut enabled = (*config).clone();
                enabled.enable_early_data |= early;
                enabled.post_handshake_auth = pha;
                Arc::new(enabled)
            }
        };
        let params = self.quic.as_mut().map(quic::Quic::send_params);
        let types = client_session::CertTypeLists {
            server: self.server_cert_types.as_deref().map(rpk::to_rustls),
            client: self.client_cert_types.as_deref().map(rpk::to_rustls),
        };
        let mut transport = client_session::offering(schemes, types, || match params {
            None => {
                ClientConnection::new(config, server_name).map(|conn| Connection::from(conn).into())
            }
            Some(params) => rustls::quic::ClientConnection::new(
                config,
                rustls::quic::Version::V1,
                server_name,
                params,
            )
            .map(|conn| rustls::quic::Connection::from(conn).into()),
        })
        .map_err(error::Error::from_rustls)?;

        if let quic::Transport::Tls(conn) = &mut transport {
            conn.set_message_trace_version(self.highest_client_version());
        }
        self.conn = ConnState::Client(transport);
        Ok(())
    }

    /// The highest version that the client offers. OpenSSL reports it before a version is negotiated.
    fn highest_client_version(&self) -> u16 {
        let versions = self
            .versions
            .reduce_versions(self.method.client_versions, self.raw_options);
        versions
            .ok()
            .and_then(|versions| versions.iter().map(|v| u16::from(v.version)).max())
            .unwrap_or(0x0303)
    }

    /// What `SSL_version` reports. Before a version is negotiated, OpenSSL has the version of the method, then
    /// the highest one that the client offers. A server has its choice as soon as it has read the hello, so
    /// callbacks can ask for it.
    fn current_version(&self) -> u16 {
        // While the connection is busy, a callback sees the suite from the last snapshot.
        let negotiated = match self.conn {
            ConnState::Busy => self
                .suite_snapshot
                .and_then(SslCipher::find_by_id)
                .map(|cipher| match cipher.version == c"TLSv1.3" {
                    true => 0x0304,
                    false => 0x0303,
                }),
            _ => self
                .conn()
                .and_then(|conn| conn.protocol_version())
                .map(u16::from),
        };
        if let Some(version) = negotiated {
            return version;
        }
        let started = matches!(self.conn, ConnState::Busy | ConnState::Client(_));
        match self.is_server() {
            true if self.status.callbacks_done >= 1 => u16::from(self.server_version()),
            false if started => self.highest_client_version(),
            _ if self.method.fixed => 0x0303,
            _ => 0x0304,
        }
    }

    /// Take out the accepted client hello, with what is needed to answer it.
    fn prepare_server_conn(
        &mut self,
    ) -> Result<(Box<Accepted>, ServerConfig, Arc<cache::SingleServerCache>), error::Error> {
        self.refused_settings.check()?;

        let provider = self.server_crypto_provider();
        if provider.kx_groups.is_empty() {
            return Err(error::Error::ssl(match self.server_version() {
                ProtocolVersion::TLSv1_3 => error::NO_SUITABLE_KEY_SHARE,
                _ => error::NO_SHARED_CIPHER,
            }));
        }
        let verifier = self.verifier(provider.clone(), false);

        // Asked for before the context is borrowed below. A second borrow of it can deadlock.
        let has_servername_callback = self.servername_callback().cb.is_some();
        let extra_chain: Vec<CertificateDer<'static>> = self
            .ctx
            .get()
            .extra_chain_certs
            .as_ref()
            .map(|s| s.to_rustls())
            .unwrap_or_default();
        let mut policy = sign::SigningPolicy::new(
            self.sigalgs.clone(),
            self.raw_options & SSL_OP_CIPHER_SERVER_PREFERENCE != 0,
            self.local_sig.clone(),
        );
        policy.version = Some(self.server_version());
        policy.send_types = self.server_cert_types.clone();
        policy.refused = self.signing_refused_schemes();
        policy.failure = self.chain_failure.clone();
        if policy.prefer_server {
            policy.suites = self
                .cipher_suites()
                .iter()
                .map(|suite| u16::from(suite.suite()))
                .collect();
        }
        policy.chain_store = self.auto_chain_store();
        let status = self.hello.wants_ocsp.then(|| {
            let ctx = self.ctx.get();
            ctrl_support::StatusCallback {
                cb: ctx.status_cb,
                arg: ctx.status_arg,
            }
        });
        let resolver = self
            .auth_keys
            .server_resolver_with(&extra_chain, policy, status)
            .ok_or_else(|| error::Error::ssl(error::NO_SHARED_CIPHER))?;

        let mut versions = self
            .versions
            .reduce_versions(self.method.server_versions, self.raw_options)?;
        versions.retain(|v| !self.version_refused(u16::from(v.version)));
        // Such as a list of PSK suites without a callback for them.
        let has_suite = provider.cipher_suites.iter().any(|suite| {
            versions
                .iter()
                .any(|version| version.version == suite.version().version)
        });
        if !has_suite {
            return Err(error::Error::ssl(error::NO_SHARED_CIPHER));
        }

        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&versions)
            .map_err(error::Error::from_rustls)?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver);

        config.alpn_protocols.clone_from(&self.alpn);
        // The registrations of extension 18 send the timestamps, see `custom_ext.rs`.
        let registrations = self.ctx.get().custom_exts.clone();
        if !registrations.is_empty() {
            config.sct_source = Some(Arc::new(custom_ext::Source::new(registrations)));
        }
        config.max_fragment_size = self.record_size_limit();
        config.block_padding = self.block_padding;
        config.handshake_padding = self.handshake_padding;
        cert_comp::configure_server(
            &mut config,
            &self.cert_comp_prefs,
            self.raw_options,
            self.max_cert_list,
        );

        let cache = self
            .session_ctx
            .get()
            .caches
            .get_server(cache::ResumeSettings {
                replay_checked: self.max_early_data > 0
                    && self.raw_options & SSL_OP_NO_ANTI_REPLAY == 0,
                verify_state: self.verify_state.clone(),
                context: self.session_state.sid_ctx.clone(),
                verify_peer: self.verify_mode.server_must_attempt_client_auth(),
                require_client_cert: self
                    .verify_mode
                    .asks_in_handshake(self.server_version() == ProtocolVersion::TLSv1_3)
                    && self.verify_mode.server_must_verify_client(),
                has_servername_callback,
            });

        // With raw public keys, nothing is resumed. A session would carry a key of other settings.
        let raw_keys = self.raw_keys_configured();
        // Early data needs a connection that resumes, so QUIC and raw keys have none. OpenSSL
        // accepts it only while `SSL_read_early_data` runs, which `early.reads()` says.
        let early = early_data::server_settings(
            self.max_early_data,
            self.recv_max_early_data,
            self.early.reads(),
            self.raw_options & SSL_OP_NO_ANTI_REPLAY != 0,
        );
        let early_allowed = self.quic.is_none() && !raw_keys;
        config.max_early_data_size = match early_allowed {
            true => early.max,
            false => 0,
        };
        config.early_data_read = early_allowed && early.read;
        config.recv_max_early_data = early.recv_max;
        config.early_data_replayable = early.replayable;
        // With SSL_OP_NO_TICKET, OpenSSL sends stateful tickets, as it does for anti-replay. Without
        // them, rustls sends none.
        let no_ticket = self.raw_options & SSL_OP_NO_TICKET != 0;
        config.stateful_tls13_tickets = match no_ticket {
            true => self.quic.is_none() && !raw_keys,
            false => early_allowed && early.stateful,
        };
        // 0.5-RTT data is written after SSL_read_early_data, and only then, as OpenSSL allows it.
        config.send_half_rtt_data = early_allowed && early.read;
        // A stateful ticket lives as long as the session timeout, at most a week, as OpenSSL's
        // `create_ticket_prequel` gives it.
        const ONE_WEEK_SEC: u64 = 7 * 24 * 60 * 60;
        config.stateful_ticket_lifetime = self
            .session_ctx
            .get()
            .get_session_timeout()
            .min(ONE_WEEK_SEC) as u32;
        // The security callback decides about tickets. The default refuses them from level 3.
        if self.raw_options & SSL_OP_NO_TICKET == 0 && !self.ticket_refused() && !raw_keys {
            // As in OpenSSL, the keys and the timeout are not changed by `SSL_set_SSL_CTX`.
            let ctx = self.session_ctx.get();
            if ctx.tickets {
                config.ticketer = Arc::new(ticket::OpenSslTicketer::new(
                    ctx.ticket_state.clone(),
                    cache.clone(),
                    ctx.get_session_timeout(),
                ));
            }
        }

        config.send_tls13_tickets = self.num_tickets;
        config.ignore_client_order = self.raw_options & SSL_OP_CIPHER_SERVER_PREFERENCE != 0;
        config.session_storage = match raw_keys {
            true => Arc::new(rustls::server::NoServerSessionStorage {}),
            false => cache.clone(),
        };
        // As in OpenSSL, the callback of the `SSL` is used if it has one, else that of the `SSL_CTX`.
        let generate = self
            .generate_session_id_cb
            .or(self.session_ctx.get().generate_session_id_cb);
        config.resumption = Some(Arc::new(resumption::ServerHooks::new(
            cache.clone(),
            self.not_resumable_cb,
            generate,
            self.allow_early_data,
        )));
        // Without a certificate, a PSK is the only way to authenticate. See `psk::ServerCallbacks`.
        let hint = self.psk_hint.as_ref().map(|hint| hint.to_bytes().to_vec());
        config.external_psk = self
            .psk_server
            .finder(!self.auth_keys.has_certificate(), hint);
        if let Some(log) = self.key_log() {
            config.key_log = log;
        }
        cache::SessionStats::count(&self.session_ctx.get().caches.stats().accept);

        match mem::replace(&mut self.conn, ConnState::Busy) {
            ConnState::Accepted(accepted) => {
                self.record_peer_ciphers(&accepted);
                Ok((accepted, config, cache))
            }
            other => {
                self.conn = other;
                Err(error::Error::bad_data("no client hello to answer"))
            }
        }
    }

    /// Everything that is known only because of a connection.
    fn forget_peer(&mut self) {
        self.server_name = None;
        self.deferred_error = None;
        self.peer_cert = None;
        self.peer_cert_chain = None;
        self.peer_groups.clear();
        self.peer_group_ids.clear();
        self.peer_ciphers = None;
        self.psk_identity_text = None;
        self.psk_hint_text = None;
        self.raw_client_ciphers.clear();
        self.hello_bytes.clear();
        self.certreq_sigalgs.clear();
        self.hello = client_hello::HelloInfo::default();
        self.raw_hello = None;
        self.status_failed = false;
        if let Some(quic) = &mut self.quic {
            quic.reset();
        }
    }

    fn key_log(&self) -> Option<Arc<dyn rustls::KeyLog>> {
        let quic = self.quic.as_ref().map(|quic| quic.secrets.clone());
        key_log::Log::for_connection(
            self.ctx.get().keylog_callback,
            quic,
            self.early.reads() || self.early.attempted,
        )
    }

    /// Returns nothing if there is no connection.
    fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Option<Result<(), error::Error>> {
        let (ConnState::Client(conn) | ConnState::Server(conn, _)) = &self.conn else {
            return None;
        };
        const RESERVED: [&[u8]; 5] = [
            b"client finished",
            b"server finished",
            b"master secret",
            b"extended master secret",
            b"key expansion",
        ];
        if conn.protocol_version() == Some(ProtocolVersion::TLSv1_2)
            && RESERVED.iter().any(|reserved| label.starts_with(reserved))
        {
            return Some(Err(error::Error::ssl(error::TLS_ILLEGAL_EXPORTER_LABEL)));
        }
        let result = match conn {
            quic::Transport::Tls(conn) => conn.export_keying_material(out, label, context),
            quic::Transport::Quic(conn) => conn.export_keying_material(out, label, context),
        };
        Some(result.map(drop).map_err(error::Error::from_rustls))
    }

    fn conn(&self) -> Option<&CommonState> {
        match &self.conn {
            ConnState::Client(conn) | ConnState::Server(conn, _) => Some(conn),
            // SAFETY: rustls lends this to `server_hello_made` and does not change it until that returns. By
            // then `busy_view` is `None` again. Setting that needs this `Ssl` mutably, so no reference from
            // here is left at that time.
            ConnState::Busy => self.busy_view.map(|common| unsafe { &*common }),
            _ => None,
        }
    }

    /// `SSL_get_psk_identity` and `SSL_get_psk_identity_hint`. The text is copied once, so that the
    /// pointer lives as long as the connection. Empty hints are NULL, as in OpenSSL.
    fn psk_text_pointer(&mut self, hint: bool) -> *const c_char {
        // OpenSSL's server does not keep the hint that it sent.
        if hint && self.is_server() {
            return ptr::null();
        }
        let text: Option<Vec<u8>> = self.conn().and_then(|conn| match hint {
            true => conn.tls12_psk_hint().map(<[u8]>::to_vec),
            false => conn.tls12_psk_identity().map(<[u8]>::to_vec),
        });
        let kept = match hint {
            true => &self.psk_hint_text,
            false => &self.psk_identity_text,
        };
        if let (None, Some(text)) = (kept, text) {
            self.keep_psk_text(hint, &text);
        }
        let kept = match hint {
            true => &self.psk_hint_text,
            false => &self.psk_identity_text,
        };
        kept.as_ref().map_or(ptr::null(), |text| text.as_ptr())
    }

    /// Keep the identity or the hint of a TLS 1.2 PSK. The application's callback may ask for it
    /// already, when the connection is not here to answer.
    pub(crate) fn keep_psk_text(&mut self, hint: bool, bytes: &[u8]) {
        // These are C strings, as OpenSSL keeps them.
        let len = bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(bytes.len());
        let text = CString::new(&bytes[..len])
            .ok()
            .filter(|text| !(hint && text.is_empty()));
        match hint {
            true => self.psk_hint_text = text,
            false => self.psk_identity_text = text,
        }
    }

    fn get_shutdown(&self) -> i32 {
        self.shutdown_flags.get()
    }

    fn set_shutdown(&mut self, flags: i32) {
        self.shutdown_flags.set(flags);
    }

    fn get_agreed_alpn(&self) -> Option<&[u8]> {
        let conn = self.conn()?;
        // rustls settles the protocol with its ServerHello. The application's callback has chosen it by then, and
        // OpenSSL gives that choice from then on, also while a server asks for another key share.
        conn.alpn_protocol().or_else(|| {
            let choice = self.alpn.first().filter(|_| self.is_server());
            choice.filter(|_| conn.is_handshaking()).map(Vec::as_slice)
        })
    }

    fn init_peer_cert(&mut self) {
        let Some(conn) = self.conn() else {
            return;
        };

        let Some(certs) = conn.peer_certificates().map(<[_]>::to_vec) else {
            return;
        };

        self.set_peer_certs(&certs, true);
    }

    /// What `SSL_get0_peer_certificate` and `SSL_get_peer_cert_chain` report.
    fn set_peer_certs(&mut self, certs: &[CertificateDer<'_>], with_leaf: bool) {
        let mut stack = OwnedX509Stack::empty();
        let mut peer_cert = None;

        for (i, cert) in certs.iter().enumerate() {
            let Some(converted) = x509::OwnedX509::parse_der(cert.as_ref()) else {
                return;
            };

            if i == 0 {
                if !self.is_server() {
                    // See docs for `SSL_get_peer_cert_chain`:
                    // "If called on the client side, the stack also contains
                    // the peer's certificate; if called on the server side, the peer's
                    // certificate must be obtained separately"
                    stack.push(&converted);
                }
                peer_cert = Some(converted);
            } else {
                stack.push(&converted);
            }
        }

        self.peer_cert = peer_cert.filter(|_| with_leaf);
        // A ticket of OpenSSL holds the certificate of the client, but not its chain.
        self.peer_cert_chain = (!self.resumed_from_ticket()).then_some(stack);
    }

    /// For `SSL_get0_group_name`: null without a key exchange. The pointer stays valid as long as the
    /// connection has this group.
    fn negotiated_group_name(&mut self) -> *const c_char {
        let Some(group) = self.get_negotiated_key_exchange_group() else {
            return ptr::null();
        };
        let group = group.name();
        if self
            .group_name
            .as_ref()
            .is_none_or(|(named, _)| *named != group)
        {
            let Some(name) = constants::named_group_to_tls_name(group) else {
                return ptr::null();
            };
            self.group_name = Some((group, WritableName::new(name)));
        }
        match &self.group_name {
            Some((_, name)) => name.0,
            None => ptr::null(),
        }
    }

    /// Whether this server resumed a session from a ticket.
    fn resumed_from_ticket(&self) -> bool {
        // After an authentication, the chain is the client's new one, as in OpenSSL.
        if self.post_auth_count > 0 {
            return false;
        }
        let ConnState::Server(conn, cache) = &self.conn else {
            return false;
        };
        conn.handshake_kind() == Some(HandshakeKind::Resumed) && cache.resumed_a_ticket()
    }

    fn get_peer_cert(&mut self) -> Option<&x509::OwnedX509> {
        if self.peer_cert.is_none() {
            self.init_peer_cert();
        }
        self.peer_cert.as_ref()
    }

    fn get_peer_cert_chain(&mut self) -> Option<&OwnedX509Stack> {
        if self.peer_cert_chain.is_none() {
            self.init_peer_cert();
        }
        self.peer_cert_chain.as_ref()
    }

    /// The RFC 7250 type of a certificate that was negotiated, for `SSL_get_negotiated_*_cert_type`:
    /// the server's when `server` is true. X.509 while the connection is busy, and before it is made.
    fn negotiated_cert_type(&self, server: bool) -> u8 {
        if let ConnState::Busy = self.conn {
            return rpk::X509_TYPE;
        }
        let Some(common) = self.conn() else {
            return rpk::X509_TYPE;
        };
        let cert_type = match server {
            true => common.negotiated_server_certificate_type(),
            false => common.negotiated_client_certificate_type(),
        };
        match cert_type {
            rustls::server::CertificateType::RawPublicKey => rpk::RPK_TYPE,
            _ => rpk::X509_TYPE,
        }
    }

    /// Whether RFC 7250 raw public keys are configured, in either direction. Resumption is off for
    /// such connections, so that a session never carries a key of other settings.
    pub(crate) fn raw_keys_configured(&self) -> bool {
        rpk::includes_rpk(self.client_cert_types.as_deref())
            || rpk::includes_rpk(self.server_cert_types.as_deref())
    }

    fn get_negotiated_cipher_suite_id(&self) -> Option<CipherSuite> {
        // While the connection is busy, a callback sees the suite from the last snapshot.
        if let ConnState::Busy = self.conn {
            return self.suite_snapshot;
        }
        self.conn()
            .and_then(|conn| conn.negotiated_cipher_suite())
            .map(|suite| suite.suite())
    }

    fn get_negotiated_key_exchange_group(&self) -> Option<&'static dyn SupportedKxGroup> {
        self.conn()
            .and_then(|conn| conn.negotiated_key_exchange_group())
    }

    /// The group and the public key share of one side of the key exchange, for `SSL_get_tmp_key`
    /// (`own`) and `SSL_get_peer_tmp_key`. None before a key exchange, and after a resumption that
    /// makes none. As in OpenSSL, a key encapsulation group has no key on the side that
    /// encapsulates: the server for its own share, and the client for the peer's share.
    fn key_share(&self, own: bool) -> Option<(NamedGroup, Vec<u8>)> {
        let conn = self.conn()?;
        let conn_is_tls13 = conn.protocol_version() == Some(ProtocolVersion::TLSv1_3);
        let (group, share) = match own {
            true => conn.own_key_share()?,
            false => conn.peer_key_share()?,
        };
        if is_kem_group(group) && own == self.is_server() {
            return None;
        }
        // In TLS 1.2, OpenSSL only keeps the server's key, on the client.
        if !conn_is_tls13 && (own || self.is_server()) {
            return None;
        }
        Some((group, share.to_vec()))
    }

    fn get_certificate(&self) -> *mut X509 {
        self.auth_keys.borrow_current_cert()
    }

    fn get_privatekey(&self) -> *mut EVP_PKEY {
        self.auth_keys.borrow_current_key()
    }

    /// The server name callback. OpenSSL looks at the context that the connection has now, then at its first
    /// one. Like the callbacks for the client hello and ALPN, it may be set after `SSL_new`.
    fn servername_callback(&self) -> callbacks::ServerNameCallbackConfig {
        let current = self.ctx.get().servername_callback.clone();
        match current.cb {
            Some(_) => current,
            None => self.session_ctx.get().servername_callback.clone(),
        }
    }

    /// The info callback of this connection, or else the one of its context.
    fn info_callback(&self) -> callbacks::InfoCallbackConfig {
        match self.info_callback.cb {
            Some(_) => self.info_callback.clone(),
            None => self.ctx.get().info_callback.clone(),
        }
    }

    fn was_session_reused(&self) -> bool {
        match self.conn() {
            Some(conn) => conn.handshake_kind() == Some(HandshakeKind::Resumed),
            None => false,
        }
    }
}

/// Encode rustls's internal representation in the wire format.
fn encode_alpn<'a>(iter: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut out = vec![];

    for item in iter {
        out.push(item.len() as u8);
        out.extend_from_slice(item);
    }

    out
}

/// This is a reduced-fidelity version of `OSSL_HANDSHAKE_STATE`.
///
/// We don't track all the individual message states (rustls doesn't expose that detail).
#[derive(Debug, PartialEq, Clone, Copy)]
enum HandshakeState {
    Before,
    Finished,
    Error,
    ClientAwaitingServerHello,
    ServerAwaitingClientHello,
    /// A client that answers a request after the handshake, while its callbacks run. OpenSSL is in
    /// `TLS_ST_CR_CERT_REQ` then.
    ClientReadingCertRequest,
    /// A server whose answer to a request after the handshake failed in its certificate.
    FailedCert,
    /// The same, when it was a compressed one.
    FailedCompressedCert,
    /// The same, for the certificate verify message.
    FailedCertVerify,
}

impl HandshakeState {
    fn in_init(&self) -> bool {
        match self {
            // nb.
            // 1. openssl 3 behaviour for SSL_in_before or SSL_in_init does not match docs
            // 2. SSL_in_init becomes 1 on sending a fatal alert
            Self::Before
            | Self::Error
            | Self::ClientAwaitingServerHello
            | Self::ServerAwaitingClientHello
            | Self::ClientReadingCertRequest
            | Self::FailedCert
            | Self::FailedCompressedCert
            | Self::FailedCertVerify => true,
            _ => false,
        }
    }
}

/// The numbers of `OSSL_HANDSHAKE_STATE` that `SSL_get_state` gives, from the `ssl.h` of each release. They
/// are not the same in all releases: 3.0 has fewer states before the certificate than 3.5, 4.0 and 4.1.
/// The headers of 3.0.22, 3.5.10, 3.6.5, 4.0.4 and 4.1.1 were compared. Releases 3.2 to 3.4 have no header
/// here, and they are taken to be like 3.5, as the change is from 3.2 on.
#[derive(Clone, Copy)]
struct StateNumbers {
    sr_clnt_hello: c_uint,
    cr_cert_req: c_uint,
    sr_cert: c_uint,
    sr_cert_vrfy: c_uint,
}

const STATES_3_0: StateNumbers = StateNumbers {
    sr_clnt_hello: 20,
    cr_cert_req: 7,
    sr_cert: 27,
    sr_cert_vrfy: 29,
};

const STATES_3_2: StateNumbers = StateNumbers {
    sr_clnt_hello: 22,
    cr_cert_req: 8,
    sr_cert: 30,
    sr_cert_vrfy: 33,
};

/// The numbers of the libcrypto that runs, which is what the application's `SSL_get_state` compares with.
fn state_numbers() -> StateNumbers {
    let version = libcrypto::version();
    let (major, minor) = ((version >> 28) & 0xf, (version >> 20) & 0xff);
    match (major, minor) {
        (3, 0 | 1) => STATES_3_0,
        _ => STATES_3_2,
    }
}

impl From<HandshakeState> for c_uint {
    fn from(hs: HandshakeState) -> Self {
        let numbers = state_numbers();
        match hs {
            HandshakeState::Before => 0,
            HandshakeState::Finished => 1,
            // error resets openssl state machine to the start, in its own states; see `FailedCert`
            HandshakeState::Error => 1,
            // aka OSSL_HANDSHAKE_STATE_TLS_ST_CR_SRVR_HELLO
            HandshakeState::ClientAwaitingServerHello => 3,
            HandshakeState::ServerAwaitingClientHello => numbers.sr_clnt_hello,
            HandshakeState::ClientReadingCertRequest => numbers.cr_cert_req,
            HandshakeState::FailedCert => numbers.sr_cert,
            // It comes right after `TLS_ST_SR_CERT`, in the releases that have compression.
            HandshakeState::FailedCompressedCert => numbers.sr_cert + 1,
            HandshakeState::FailedCertVerify => numbers.sr_cert_vrfy,
        }
    }
}

#[derive(PartialEq, Debug, Clone, Copy)]
enum ConnMode {
    Unknown,
    Client,
    Server,
}

#[derive(Default)]
struct ShutdownFlags(i32);

impl ShutdownFlags {
    fn new(quiet: bool) -> Self {
        let mut flags = Self::default();
        flags.set_quiet(quiet);
        flags
    }

    const SENT: i32 = 1;
    const RECEIVED: i32 = 2;
    const PUBLIC: i32 = Self::SENT | Self::RECEIVED;

    const PRIV_QUIET: i32 = 4;

    fn is_sent(&self) -> bool {
        self.0 & Self::SENT == Self::SENT
    }

    fn is_received(&self) -> bool {
        self.0 & Self::RECEIVED == Self::RECEIVED
    }

    fn set_sent(&mut self) {
        self.0 |= Self::SENT;
    }

    fn set_received(&mut self) {
        self.0 |= Self::RECEIVED;
    }

    fn set(&mut self, flags: i32) {
        self.0 = (self.0 & !Self::PUBLIC) | (flags & Self::PUBLIC);
    }

    fn get(&self) -> i32 {
        self.0 & Self::PUBLIC
    }

    fn set_quiet(&mut self, enabled: bool) {
        if enabled {
            self.0 |= Self::PRIV_QUIET;
        } else {
            self.0 &= !Self::PRIV_QUIET;
        }
    }

    fn quiet(&self) -> bool {
        self.0 & Self::PRIV_QUIET == Self::PRIV_QUIET
    }
}

#[derive(Default, Debug, Clone, Copy)]
pub struct VerifyMode(i32);

impl VerifyMode {
    const NONE: i32 = 0x0;
    const PEER: i32 = 0x1;
    const FAIL_IF_NO_PEER_CERT: i32 = 0x2;
    const CLIENT_ONCE: i32 = 0x4;
    const POST_HANDSHAKE: i32 = 0x8;
    // other flags not mentioned here are not implemented.

    /// `SSL_VERIFY_CLIENT_ONCE`: a server asks for a client certificate only once per connection.
    pub fn client_once(&self) -> bool {
        self.0 & Self::CLIENT_ONCE != 0
    }

    /// Whether the server asks for a client certificate in the handshake, for a connection of the given
    /// version. `SSL_VERIFY_POST_HANDSHAKE` leaves the request to `SSL_verify_client_post_handshake`
    /// with TLS 1.3 only, as `send_certificate_request` does.
    pub fn asks_in_handshake(&self, tls13: bool) -> bool {
        self.server_must_attempt_client_auth() && !(self.0 & Self::POST_HANDSHAKE != 0 && tls13)
    }

    pub fn client_must_verify_server(&self) -> bool {
        self.0 != Self::NONE
    }

    pub fn server_must_attempt_client_auth(&self) -> bool {
        self.0 & Self::PEER == Self::PEER
    }

    pub fn server_must_verify_client(&self) -> bool {
        let bitmap = Self::PEER | Self::FAIL_IF_NO_PEER_CERT;
        self.0 & bitmap == bitmap
    }
}

impl From<i32> for VerifyMode {
    fn from(i: i32) -> Self {
        Self(i)
    }
}

impl From<VerifyMode> for i32 {
    fn from(v: VerifyMode) -> Self {
        v.0
    }
}

#[derive(Debug, Default, Clone)]
struct EnabledVersions {
    min: Option<ProtocolVersion>,
    max: Option<ProtocolVersion>,
}

impl EnabledVersions {
    fn reduce_versions(
        &self,
        method_versions: &'static [&'static SupportedProtocolVersion],
        options: u64,
    ) -> Result<Vec<&'static SupportedProtocolVersion>, error::Error> {
        let acceptable: Vec<&'static SupportedProtocolVersion> = method_versions
            .iter()
            .cloned()
            .filter(|v| self.satisfies(v.version) && !version_disabled(v.version, options))
            .collect();

        if acceptable.is_empty() {
            Err(error::Error::ssl(error::NO_PROTOCOLS_AVAILABLE))
        } else {
            Ok(acceptable)
        }
    }

    fn satisfies(&self, v: ProtocolVersion) -> bool {
        let min = self.min.map(u16::from).unwrap_or(0);
        let max = self.max.map(u16::from).unwrap_or(0xffff);
        let v = u16::from(v);
        min <= v && v <= max
    }
}

#[derive(Debug)]
enum EarlyDataStatus {
    NotSent,
    Rejected,
    Accepted,
}

impl From<EarlyDataStatus> for c_int {
    fn from(e: EarlyDataStatus) -> Self {
        // refer to OpenSSL SSL_EARLY_DATA_NOT_SENT et al.
        match e {
            EarlyDataStatus::NotSent => 0,
            EarlyDataStatus::Rejected => 1,
            EarlyDataStatus::Accepted => 2,
        }
    }
}

pub(crate) const SSL_OP_NO_TICKET: u64 = 1 << 14; // See ssl.h
pub(crate) const SSL_OP_NO_ANTI_REPLAY: u64 = 1 << 24; // See ssl.h
pub(crate) const SSL_OP_NO_COMPRESSION: u64 = 1 << 17;
pub(crate) const SSL_OP_ENABLE_MIDDLEBOX_COMPAT: u64 = 1 << 20;
pub(crate) const SSL_OP_CIPHER_SERVER_PREFERENCE: u64 = 1 << 22;
pub(crate) const SSL_OP_NO_TLSV1_2: u64 = 1 << 27;
pub(crate) const SSL_OP_NO_TLSV1_3: u64 = 1 << 29;
/// The option bits returned by `SSL_CTX_get_options` on a fresh context.
pub(crate) const DEFAULT_OPTIONS: u64 = SSL_OP_NO_COMPRESSION | SSL_OP_ENABLE_MIDDLEBOX_COMPAT;

/// `OPENSSL_TLS_SECURITY_LEVEL`, which distributions set to 2 for OpenSSL 3.0 as well.
const DEFAULT_SECURITY_LEVEL: c_int = 2;
const TLSEXT_STATUSTYPE_OCSP: c_int = 1;
const SSL_MODE_NO_AUTO_CHAIN: c_long = 0x8;

#[cfg(test)]
mod tests {
    use super::*;

    fn names(groups: &[&'static dyn SupportedKxGroup]) -> Vec<NamedGroup> {
        groups.iter().map(|group| group.name()).collect()
    }

    /// Whether the default list has the hybrid group: OpenSSL 3.5 and later, with an engine that has it.
    fn default_has_post_quantum() -> bool {
        #[cfg(ossl_abi = "4")]
        let openssl = true;
        #[cfg(not(ossl_abi = "4"))]
        let openssl = libcrypto::version() >= 0x3050_0000;
        openssl && engine::post_quantum()
    }

    /// Whether the default list has preference tuples: OpenSSL 3.5 and later. Before that it is one list.
    fn default_has_tuples() -> bool {
        cfg!(ossl_abi = "4") || libcrypto::version() >= 0x3050_0000
    }

    #[test]
    fn default_groups_follow_openssl_order() {
        let mut expected = match default_has_tuples() {
            true => vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
                NamedGroup::secp521r1,
            ],
            false => vec![
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp521r1,
                NamedGroup::secp384r1,
            ],
        };
        // OpenSSL 3.5 has one hybrid group in the list, and 4.0 has two.
        expected.retain(|name| match *name {
            NamedGroup::X25519MLKEM768 => default_has_post_quantum(),
            NamedGroup::secp256r1MLKEM768 => cfg!(ossl_abi = "4") && default_has_post_quantum(),
            NamedGroup::secp521r1 => engine::group(NamedGroup::secp521r1).is_some(),
            _ => true,
        });
        assert_eq!(
            names(&ctrl_support::default_parsed_groups().groups),
            expected
        );
    }

    fn choose(theirs: &[NamedGroup], prefer_ours: bool) -> Vec<&'static dyn SupportedKxGroup> {
        choose_for(theirs, prefer_ours, ProtocolVersion::TLSv1_3)
    }

    fn choose_for(
        theirs: &[NamedGroup],
        prefer_ours: bool,
        version: ProtocolVersion,
    ) -> Vec<&'static dyn SupportedKxGroup> {
        let ours = ctrl_support::default_parsed_groups();
        groups_for_client(
            &ours.groups,
            &ours.tuples,
            theirs,
            &[],
            prefer_ours,
            version,
        )
    }

    #[test]
    fn server_follows_the_clients_group_order_within_a_tuple() {
        let theirs = [NamedGroup::secp256r1, NamedGroup::X25519];
        let chosen = choose(&theirs, false);
        assert_eq!(names(&chosen), [NamedGroup::secp256r1]);
    }

    #[test]
    fn server_preference_overrides_the_clients_group_order() {
        let theirs = [
            NamedGroup::secp384r1,
            NamedGroup::secp256r1,
            NamedGroup::X25519,
        ];
        // P-384 is in a later tuple. Without tuples, the client's order counts.
        let first = match default_has_tuples() {
            true => NamedGroup::secp256r1,
            false => NamedGroup::secp384r1,
        };
        assert_eq!(names(&choose(&theirs, false)), [first]);
        assert_eq!(names(&choose(&theirs, true)), [NamedGroup::X25519]);
    }

    #[test]
    fn server_takes_a_group_with_a_key_share_within_a_tuple() {
        let theirs = [NamedGroup::secp256r1, NamedGroup::X25519];
        let ours = ctrl_support::default_parsed_groups();
        let shares = [u16::from(NamedGroup::secp256r1)];
        for prefer_ours in [false, true] {
            let chosen = groups_for_client(
                &ours.groups,
                &ours.tuples,
                &theirs,
                &shares,
                prefer_ours,
                ProtocolVersion::TLSv1_3,
            );
            assert_eq!(names(&chosen), [NamedGroup::secp256r1]);
        }
    }

    #[test]
    fn server_chooses_for_the_version() {
        let theirs = [NamedGroup::X25519MLKEM768, NamedGroup::secp384r1];
        let chosen = choose_for(&theirs, false, ProtocolVersion::TLSv1_3);
        let pq = default_has_post_quantum();
        let expected = match pq {
            true => [NamedGroup::X25519MLKEM768],
            false => [NamedGroup::secp384r1],
        };
        assert_eq!(names(&chosen), expected);
        let chosen = choose_for(&theirs, false, ProtocolVersion::TLSv1_2);
        assert_eq!(names(&chosen), [NamedGroup::secp384r1]);
    }

    #[test]
    fn server_offers_everything_when_no_group_is_shared() {
        let chosen = choose(&[NamedGroup::X448], false);
        assert_eq!(
            names(&chosen),
            names(&ctrl_support::default_parsed_groups().groups)
        );
    }

    #[test]
    fn an_earlier_tuple_beats_the_clients_order() {
        let theirs = [NamedGroup::secp384r1, NamedGroup::X25519];
        let chosen = choose(&theirs, false);
        let expected = match default_has_tuples() {
            true => NamedGroup::X25519,
            false => NamedGroup::secp384r1,
        };
        assert_eq!(names(&chosen)[0], expected);
    }

    #[test]
    fn group_lists() {
        let parsed = ctrl_support::parse_group_list("X448:*p-256 / ?nonsense:x25519").unwrap();
        assert_eq!(
            names(&parsed.groups),
            [NamedGroup::secp256r1, NamedGroup::X25519]
        );
        assert_eq!(parsed.tuples, [0, 1]);
        assert_eq!(parsed.shares, [0]);
        let parsed = ctrl_support::parse_group_list("DEFAULT:-x25519").unwrap();
        assert!(!names(&parsed.groups).contains(&NamedGroup::X25519));
        for empty in ["", "?nonsense", "-x25519"] {
            let parsed = ctrl_support::parse_group_list(empty).unwrap();
            assert!(parsed.groups.is_empty(), "{empty}");
        }
        for bad in ["nonsense", "X448", "x25519::x25519", "x25519/"] {
            assert!(ctrl_support::parse_group_list(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_parse_alpn() {
        assert_eq!(Some(vec![]), parse_alpn(&[]));
        assert_eq!(Some(vec![b"hi".to_vec()]), parse_alpn(&b"\x02hi"[..]));
        assert_eq!(
            Some(vec![b"hi".to_vec(), b"world".to_vec()]),
            parse_alpn(&b"\x02hi\x05world"[..])
        );

        assert_eq!(None, parse_alpn(&[0]));
        assert_eq!(None, parse_alpn(&[1]));
        assert_eq!(None, parse_alpn(&[1, 1, 1]));
        assert_eq!(None, parse_alpn(&[255]));
    }
}

#[cfg(test)]
mod early_alpn_test;

#[cfg(test)]
mod der_tests {
    use super::*;

    #[test]
    fn an_encoding_is_a_sequence_and_round_trips() {
        for len in [0, 1, 200, 70_000] {
            let session =
                SslSession::new(vec![1; 32], vec![7; len], vec![], cache::TimeBase(1), 300);
            let encoded = session.encode();
            assert_eq!(encoded[0], 0x30);
            let (decoded, rest) = SslSession::decode(&encoded).expect("decodes");
            assert!(rest.is_empty());
            assert_eq!(decoded.value, vec![7; len]);
        }
    }

    #[test]
    fn a_truncated_or_foreign_encoding_is_refused() {
        let session = SslSession::new(vec![1; 32], vec![7; 10], vec![], cache::TimeBase(1), 300);
        let encoded = session.encode();
        assert!(SslSession::decode(&encoded[..encoded.len() - 1]).is_none());
        let mut foreign = encoded.clone();
        foreign[0] = 0x31;
        assert!(SslSession::decode(&foreign).is_none());
    }
}
