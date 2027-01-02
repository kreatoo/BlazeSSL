//! The OpenSSL cipher string and ciphersuite list languages.
//!
//! The rule evaluation follows `ssl/ssl_ciph.c` but only contains the suites
//! rustls implements. Anything else OpenSSL might match is absent, so a rule
//! that matches only suites we lack leaves an empty TLS 1.2 list.

// The masks keep OpenSSL's names, so that the two sources can be compared.
#![allow(non_upper_case_globals)]

use core::ffi::c_void;
use core::mem;

use crate::libcrypto::stack;
use crate::libcrypto::types::stack_st_SSL_CIPHER;
use crate::SslCipher;

pub(crate) const DEFAULT_CIPHER_LIST: &str = "ALL:!COMPLEMENTOFDEFAULT:!eNULL";

pub(crate) const SSL_R_ERROR_IN_RECEIVED_CIPHER_LIST: i32 = 151;
pub(crate) const SSL_R_NO_CIPHERS_SPECIFIED: i32 = 183;
pub(crate) const SSL_R_NO_CIPHER_MATCH: i32 = 185;
pub(crate) const SSL_R_INVALID_COMMAND: i32 = 280;

const CASE_INSENSITIVE: bool = cfg!(ossl_abi = "4");

// OpenSSL's cipher algorithm bitmasks (ssl/ssl_local.h).
const SSL_kRSA: u32 = 1 << 0;
const SSL_kDHE: u32 = 1 << 1;
const SSL_kECDHE: u32 = 1 << 2;
const SSL_kPSK: u32 = 1 << 3;
const SSL_kGOST: u32 = 1 << 4;
const SSL_kSRP: u32 = 1 << 5;
const SSL_kRSAPSK: u32 = 1 << 6;
const SSL_kECDHEPSK: u32 = 1 << 7;
const SSL_kDHEPSK: u32 = 1 << 8;
const SSL_kGOST18: u32 = 1 << 9;
const SSL_PSK: u32 = SSL_kPSK | SSL_kRSAPSK | SSL_kECDHEPSK | SSL_kDHEPSK;

const SSL_aRSA: u32 = 1 << 0;
const SSL_aDSS: u32 = 1 << 1;
const SSL_aNULL: u32 = 1 << 2;
const SSL_aECDSA: u32 = 1 << 3;
const SSL_aPSK: u32 = 1 << 4;
const SSL_aGOST01: u32 = 1 << 5;
const SSL_aSRP: u32 = 1 << 6;
const SSL_aGOST12: u32 = 1 << 7;

const SSL_DES: u32 = 1 << 0;
const SSL_3DES: u32 = 1 << 1;
const SSL_RC4: u32 = 1 << 2;
const SSL_RC2: u32 = 1 << 3;
const SSL_IDEA: u32 = 1 << 4;
const SSL_eNULL: u32 = 1 << 5;
const SSL_AES128: u32 = 1 << 6;
const SSL_AES256: u32 = 1 << 7;
const SSL_CAMELLIA128: u32 = 1 << 8;
const SSL_CAMELLIA256: u32 = 1 << 9;
const SSL_eGOST: u32 = 1 << 10;
const SSL_SEED: u32 = 1 << 11;
const SSL_AES128GCM: u32 = 1 << 12;
const SSL_AES256GCM: u32 = 1 << 13;
const SSL_AES128CCM: u32 = 1 << 14;
const SSL_AES256CCM: u32 = 1 << 15;
const SSL_AES128CCM8: u32 = 1 << 16;
const SSL_AES256CCM8: u32 = 1 << 17;
const SSL_eGOST12: u32 = 1 << 18;
const SSL_CHACHA20: u32 = 1 << 19;
const SSL_ARIA128GCM: u32 = 1 << 20;
const SSL_ARIA256GCM: u32 = 1 << 21;
const SSL_MAGMA: u32 = 1 << 22;
const SSL_KUZNYECHIK: u32 = 1 << 23;

const SSL_AESGCM: u32 = SSL_AES128GCM | SSL_AES256GCM;
const SSL_AESCCM: u32 = SSL_AES128CCM | SSL_AES256CCM | SSL_AES128CCM8 | SSL_AES256CCM8;
const SSL_AES: u32 = SSL_AES128 | SSL_AES256 | SSL_AESGCM | SSL_AESCCM;
const SSL_CAMELLIA: u32 = SSL_CAMELLIA128 | SSL_CAMELLIA256;
const SSL_ARIA: u32 = SSL_ARIA128GCM | SSL_ARIA256GCM;
const SSL_CBC: u32 = SSL_DES
    | SSL_3DES
    | SSL_RC2
    | SSL_IDEA
    | SSL_AES128
    | SSL_AES256
    | SSL_CAMELLIA128
    | SSL_CAMELLIA256
    | SSL_SEED;

const SSL_MD5: u32 = 1 << 0;
const SSL_SHA1: u32 = 1 << 1;
const SSL_GOST94: u32 = 1 << 2;
const SSL_GOST89MAC: u32 = 1 << 3;
const SSL_SHA256: u32 = 1 << 4;
const SSL_SHA384: u32 = 1 << 5;
const SSL_AEAD: u32 = 1 << 6;
const SSL_GOST12_256: u32 = 1 << 7;
const SSL_GOST89MAC12: u32 = 1 << 8;

const SSL_STRONG_MASK: u32 = 0x1f;
const SSL_DEFAULT_MASK: u32 = 0x20;
const SSL_LOW: u32 = 1 << 1;
const SSL_MEDIUM: u32 = 1 << 2;
const SSL_HIGH: u32 = 1 << 3;
const SSL_FIPS: u32 = 1 << 4;
const SSL_NOT_DEFAULT: u32 = 1 << 5;

const SSL3_VERSION: u16 = 0x0300;
const TLS1_VERSION: u16 = 0x0301;
const TLS1_2_VERSION: u16 = 0x0303;

#[derive(Clone, Copy)]
struct SuiteRules {
    id: u32,
    mkey: u32,
    auth: u32,
    enc: u32,
    mac: u32,
    min_tls: u16,
    algo_strength: u32,
    strength_bits: i32,
}

fn suite_rules(cipher: &SslCipher) -> Option<SuiteRules> {
    let id = cipher.protocol_id();
    // OpenSSL 4 drops the FIPS flag from these suites. Earlier builds keep it.
    let fips = if CASE_INSENSITIVE { 0 } else { SSL_FIPS };
    let (mkey, auth, enc, mac, algo_strength, strength_bits) = match id {
        0xc02b => (
            SSL_kECDHE,
            SSL_aECDSA,
            SSL_AES128GCM,
            SSL_AEAD,
            SSL_HIGH | fips,
            128,
        ),
        0xc02c => (
            SSL_kECDHE,
            SSL_aECDSA,
            SSL_AES256GCM,
            SSL_AEAD,
            SSL_HIGH | fips,
            256,
        ),
        0xcca9 => (
            SSL_kECDHE,
            SSL_aECDSA,
            SSL_CHACHA20,
            SSL_AEAD,
            SSL_HIGH,
            256,
        ),
        0xc02f => (
            SSL_kECDHE,
            SSL_aRSA,
            SSL_AES128GCM,
            SSL_AEAD,
            SSL_HIGH | fips,
            128,
        ),
        0xc030 => (
            SSL_kECDHE,
            SSL_aRSA,
            SSL_AES256GCM,
            SSL_AEAD,
            SSL_HIGH | fips,
            256,
        ),
        0xcca8 => (SSL_kECDHE, SSL_aRSA, SSL_CHACHA20, SSL_AEAD, SSL_HIGH, 256),
        0x00a8 => (
            SSL_kPSK,
            SSL_aPSK,
            SSL_AES128GCM,
            SSL_AEAD,
            SSL_HIGH | fips,
            128,
        ),
        0x00a9 => (
            SSL_kPSK,
            SSL_aPSK,
            SSL_AES256GCM,
            SSL_AEAD,
            SSL_HIGH | fips,
            256,
        ),
        0xccab => (SSL_kPSK, SSL_aPSK, SSL_CHACHA20, SSL_AEAD, SSL_HIGH, 256),
        0xccac => (
            SSL_kECDHEPSK,
            SSL_aPSK,
            SSL_CHACHA20,
            SSL_AEAD,
            SSL_HIGH,
            256,
        ),
        // The CBC suites. The MAC is the HMAC of the suite name.
        0xc009 => (
            SSL_kECDHE,
            SSL_aECDSA,
            SSL_AES128,
            SSL_SHA1,
            SSL_HIGH | fips,
            128,
        ),
        0xc00a => (
            SSL_kECDHE,
            SSL_aECDSA,
            SSL_AES256,
            SSL_SHA1,
            SSL_HIGH | fips,
            256,
        ),
        0xc013 => (
            SSL_kECDHE,
            SSL_aRSA,
            SSL_AES128,
            SSL_SHA1,
            SSL_HIGH | fips,
            128,
        ),
        0xc014 => (
            SSL_kECDHE,
            SSL_aRSA,
            SSL_AES256,
            SSL_SHA1,
            SSL_HIGH | fips,
            256,
        ),
        0xc023 => (
            SSL_kECDHE,
            SSL_aECDSA,
            SSL_AES128,
            SSL_SHA256,
            SSL_HIGH | fips,
            128,
        ),
        0xc024 => (
            SSL_kECDHE,
            SSL_aECDSA,
            SSL_AES256,
            SSL_SHA384,
            SSL_HIGH | fips,
            256,
        ),
        0xc027 => (
            SSL_kECDHE,
            SSL_aRSA,
            SSL_AES128,
            SSL_SHA256,
            SSL_HIGH | fips,
            128,
        ),
        0xc028 => (
            SSL_kECDHE,
            SSL_aRSA,
            SSL_AES256,
            SSL_SHA384,
            SSL_HIGH | fips,
            256,
        ),
        _ => return None,
    };
    Some(SuiteRules {
        id: cipher.openssl_id(),
        mkey,
        auth,
        enc,
        mac,
        // The SHA-1 suites came with TLS 1.0. BlazeSSL uses them with TLS 1.2 only.
        min_tls: match mac {
            SSL_SHA1 => TLS1_VERSION,
            _ => TLS1_2_VERSION,
        },
        algo_strength,
        strength_bits,
    })
}

#[derive(Clone, Copy)]
struct Alias {
    name: &'static str,
    mkey: u32,
    auth: u32,
    enc: u32,
    mac: u32,
    min_tls: u16,
    strength: u32,
}

macro_rules! alias {
    ($name:literal, $mkey:expr, $auth:expr, $enc:expr, $mac:expr, $min_tls:expr, $strength:expr) => {
        Alias {
            name: $name,
            mkey: $mkey,
            auth: $auth,
            enc: $enc,
            mac: $mac,
            min_tls: $min_tls,
            strength: $strength,
        }
    };
}

const NOT: u32 = u32::MAX;

static ALIASES: &[Alias] = &[
    alias!("ALL", 0, 0, NOT & !SSL_eNULL, 0, 0, 0),
    alias!("COMPLEMENTOFALL", 0, 0, SSL_eNULL, 0, 0, 0),
    alias!("COMPLEMENTOFDEFAULT", 0, 0, 0, 0, 0, SSL_NOT_DEFAULT),
    alias!("kRSA", SSL_kRSA, 0, 0, 0, 0, 0),
    alias!("kEDH", SSL_kDHE, 0, 0, 0, 0, 0),
    alias!("kDHE", SSL_kDHE, 0, 0, 0, 0, 0),
    alias!("DH", SSL_kDHE, 0, 0, 0, 0, 0),
    alias!("kEECDH", SSL_kECDHE, 0, 0, 0, 0, 0),
    alias!("kECDHE", SSL_kECDHE, 0, 0, 0, 0, 0),
    alias!("ECDH", SSL_kECDHE, 0, 0, 0, 0, 0),
    alias!("kPSK", SSL_kPSK, 0, 0, 0, 0, 0),
    alias!("kRSAPSK", SSL_kRSAPSK, 0, 0, 0, 0, 0),
    alias!("kECDHEPSK", SSL_kECDHEPSK, 0, 0, 0, 0, 0),
    alias!("kDHEPSK", SSL_kDHEPSK, 0, 0, 0, 0, 0),
    alias!("kSRP", SSL_kSRP, 0, 0, 0, 0, 0),
    alias!("kGOST", SSL_kGOST, 0, 0, 0, 0, 0),
    alias!("kGOST18", SSL_kGOST18, 0, 0, 0, 0, 0),
    alias!("aRSA", 0, SSL_aRSA, 0, 0, 0, 0),
    alias!("aDSS", 0, SSL_aDSS, 0, 0, 0, 0),
    alias!("DSS", 0, SSL_aDSS, 0, 0, 0, 0),
    alias!("aNULL", 0, SSL_aNULL, 0, 0, 0, 0),
    alias!("aECDSA", 0, SSL_aECDSA, 0, 0, 0, 0),
    alias!("ECDSA", 0, SSL_aECDSA, 0, 0, 0, 0),
    alias!("aPSK", 0, SSL_aPSK, 0, 0, 0, 0),
    alias!("aGOST01", 0, SSL_aGOST01, 0, 0, 0, 0),
    alias!("aGOST12", 0, SSL_aGOST12, 0, 0, 0, 0),
    alias!("aGOST", 0, SSL_aGOST01 | SSL_aGOST12, 0, 0, 0, 0),
    alias!("aSRP", 0, SSL_aSRP, 0, 0, 0, 0),
    alias!("EDH", SSL_kDHE, NOT & !SSL_aNULL, 0, 0, 0, 0),
    alias!("DHE", SSL_kDHE, NOT & !SSL_aNULL, 0, 0, 0, 0),
    alias!("EECDH", SSL_kECDHE, NOT & !SSL_aNULL, 0, 0, 0, 0),
    alias!("ECDHE", SSL_kECDHE, NOT & !SSL_aNULL, 0, 0, 0, 0),
    alias!("NULL", 0, 0, SSL_eNULL, 0, 0, 0),
    alias!("RSA", SSL_kRSA, SSL_aRSA, 0, 0, 0, 0),
    alias!("ADH", SSL_kDHE, SSL_aNULL, 0, 0, 0, 0),
    alias!("AECDH", SSL_kECDHE, SSL_aNULL, 0, 0, 0, 0),
    alias!("PSK", SSL_PSK, 0, 0, 0, 0, 0),
    alias!("SRP", SSL_kSRP, 0, 0, 0, 0, 0),
    alias!("3DES", 0, 0, SSL_3DES, 0, 0, 0),
    alias!("RC4", 0, 0, SSL_RC4, 0, 0, 0),
    alias!("RC2", 0, 0, SSL_RC2, 0, 0, 0),
    alias!("IDEA", 0, 0, SSL_IDEA, 0, 0, 0),
    alias!("SEED", 0, 0, SSL_SEED, 0, 0, 0),
    alias!("eNULL", 0, 0, SSL_eNULL, 0, 0, 0),
    alias!(
        "GOST89",
        0,
        0,
        SSL_eGOST | SSL_eGOST12 | SSL_MAGMA | SSL_KUZNYECHIK,
        0,
        0,
        0
    ),
    alias!(
        "AES128",
        0,
        0,
        SSL_AES128 | SSL_AES128GCM | SSL_AES128CCM | SSL_AES128CCM8,
        0,
        0,
        0
    ),
    alias!(
        "AES256",
        0,
        0,
        SSL_AES256 | SSL_AES256GCM | SSL_AES256CCM | SSL_AES256CCM8,
        0,
        0,
        0
    ),
    alias!("AES", 0, 0, SSL_AES, 0, 0, 0),
    alias!("AESGCM", 0, 0, SSL_AESGCM, 0, 0, 0),
    alias!("AESCCM", 0, 0, SSL_AESCCM, 0, 0, 0),
    alias!("AESCCM8", 0, 0, SSL_AES128CCM8 | SSL_AES256CCM8, 0, 0, 0),
    alias!("CAMELLIA128", 0, 0, SSL_CAMELLIA128, 0, 0, 0),
    alias!("CAMELLIA256", 0, 0, SSL_CAMELLIA256, 0, 0, 0),
    alias!("CAMELLIA", 0, 0, SSL_CAMELLIA, 0, 0, 0),
    alias!("CHACHA20", 0, 0, SSL_CHACHA20, 0, 0, 0),
    alias!("GOST2012-GOST8912-GOST8912", 0, 0, SSL_eGOST12, 0, 0, 0),
    alias!("ARIA", 0, 0, SSL_ARIA, 0, 0, 0),
    alias!("ARIAGCM", 0, 0, SSL_ARIA, 0, 0, 0),
    alias!("ARIA128", 0, 0, SSL_ARIA128GCM, 0, 0, 0),
    alias!("ARIA256", 0, 0, SSL_ARIA256GCM, 0, 0, 0),
    alias!("CBC", 0, 0, SSL_CBC, 0, 0, 0),
    alias!("MD5", 0, 0, 0, SSL_MD5, 0, 0),
    alias!("SHA1", 0, 0, 0, SSL_SHA1, 0, 0),
    alias!("SHA", 0, 0, 0, SSL_SHA1, 0, 0),
    alias!("GOST94", 0, 0, 0, SSL_GOST94, 0, 0),
    alias!("GOST89MAC", 0, 0, 0, SSL_GOST89MAC | SSL_GOST89MAC12, 0, 0),
    alias!("SHA256", 0, 0, 0, SSL_SHA256, 0, 0),
    alias!("SHA384", 0, 0, 0, SSL_SHA384, 0, 0),
    alias!("GOST12", 0, 0, 0, SSL_GOST12_256, 0, 0),
    alias!("SSLv3", 0, 0, 0, 0, SSL3_VERSION, 0),
    alias!("TLSv1", 0, 0, 0, 0, TLS1_VERSION, 0),
    alias!("TLSv1.0", 0, 0, 0, 0, TLS1_VERSION, 0),
    alias!("TLSv1.2", 0, 0, 0, 0, TLS1_2_VERSION, 0),
    alias!("LOW", 0, 0, 0, 0, 0, SSL_LOW),
    alias!("MEDIUM", 0, 0, 0, 0, 0, SSL_MEDIUM),
    alias!("HIGH", 0, 0, 0, 0, 0, SSL_HIGH),
    alias!("FIPS", 0, 0, NOT & !SSL_eNULL, 0, 0, SSL_FIPS),
    alias!(
        "EDH-DSS-DES-CBC3-SHA",
        SSL_kDHE,
        SSL_aDSS,
        SSL_3DES,
        SSL_SHA1,
        0,
        SSL_HIGH | SSL_FIPS
    ),
    alias!(
        "EDH-RSA-DES-CBC3-SHA",
        SSL_kDHE,
        SSL_aRSA,
        SSL_3DES,
        SSL_SHA1,
        0,
        SSL_HIGH | SSL_FIPS
    ),
];

fn bytes_eq_name(candidate: &str, token: &[u8], case_insensitive: bool) -> bool {
    let c = candidate.as_bytes();
    c.len() == token.len()
        && if case_insensitive {
            c.eq_ignore_ascii_case(token)
        } else {
            c == token
        }
}

/// A stack of cipher pointers allocated by libcrypto.
pub(crate) struct CipherStack {
    raw: *mut stack_st_SSL_CIPHER,
}

impl CipherStack {
    pub(crate) fn new() -> Self {
        Self { raw: stack::new() }
    }

    pub(crate) fn from_ciphers(ciphers: &[&'static SslCipher]) -> Self {
        let mut out = Self::new();
        for cipher in ciphers {
            out.push(cipher);
        }
        out
    }

    pub(crate) fn push(&mut self, cipher: &'static SslCipher) {
        if !self.raw.is_null() {
            unsafe {
                let _ = stack::push(self.raw, cipher as *const SslCipher as *const c_void);
            }
        }
    }

    pub(crate) fn raw(&self) -> *mut stack_st_SSL_CIPHER {
        self.raw
    }

    pub(crate) fn into_raw(self) -> *mut stack_st_SSL_CIPHER {
        let raw = self.raw;
        mem::forget(self);
        raw
    }
}

impl Drop for CipherStack {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { stack::free(self.raw) };
        }
    }
}

pub(crate) fn free_raw_stack(raw: *mut stack_st_SSL_CIPHER) {
    if !raw.is_null() {
        unsafe { stack::free(raw) };
    }
}

/// The cipher suites selected for an SSL_CTX or SSL object.
pub(crate) struct CipherConfig {
    pub(crate) tls13: Vec<&'static SslCipher>,
    pub(crate) tls12: Vec<&'static SslCipher>,
    stack: CipherStack,
}

impl CipherConfig {
    pub(crate) fn new(tls13: Vec<&'static SslCipher>, tls12: Vec<&'static SslCipher>) -> Self {
        let mut stack = CipherStack::new();
        for cipher in tls13.iter().chain(tls12.iter()) {
            stack.push(cipher);
        }
        Self {
            tls13,
            tls12,
            stack,
        }
    }

    pub(crate) fn default_config() -> Self {
        let tls13 = [0x1302u16, 0x1303, 0x1301]
            .into_iter()
            .filter_map(SslCipher::find_by_protocol_id)
            .filter(|cipher| cipher.is_selectable())
            .collect();
        // The opt-in suites are left out. See `SslCipher::is_cbc_opt_in`.
        let tls12 = crate::tls12_ciphers()
            .filter(|cipher| !cipher.is_cbc_opt_in())
            .collect();
        Self::new(tls13, tls12)
    }

    pub(crate) fn stack_ptr(&self) -> *mut stack_st_SSL_CIPHER {
        self.stack.raw()
    }

    /// The suites that rustls gets, in order. The PSK suites are only among them if `psk` is set.
    pub(crate) fn rustls_suites(&self, psk: bool) -> Vec<rustls::SupportedCipherSuite> {
        self.tls13
            .iter()
            .chain(self.tls12.iter())
            .filter(|cipher| psk || !cipher.is_psk())
            .filter_map(|cipher| cipher.rustls_suite())
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseError {
    InvalidCommand,
}

pub(crate) struct ParsedCipherList {
    pub(crate) tls12: Vec<&'static SslCipher>,
    pub(crate) security_level: Option<u8>,
    pub(crate) error: Option<ParseError>,
}

pub(crate) fn parse_cipher_list(rule: &[u8]) -> ParsedCipherList {
    let mut state = ParseState::new();
    let mut result = state.run(rule);
    if !state.ok {
        result = Err(ParseError::InvalidCommand);
    }
    ParsedCipherList {
        tls12: match result {
            Ok(()) => state.active_ciphers(),
            Err(_) => Vec::new(),
        },
        security_level: state.security_level,
        error: result.err(),
    }
}

fn starts_with_default(text: &[u8]) -> bool {
    text.len() >= 7
        && if CASE_INSENSITIVE {
            text[..7].eq_ignore_ascii_case(b"DEFAULT")
        } else {
            &text[..7] == b"DEFAULT"
        }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    Add,
    Kill,
    Del,
    Ord,
    Special,
}

#[derive(Clone, Copy)]
enum Hit {
    Real(SuiteRules),
    Alias(&'static Alias),
}

/// What one item of a cipher string selects: a suite must match every part that is set.
#[derive(Default)]
struct Selector {
    id: u32,
    mkey: u32,
    auth: u32,
    enc: u32,
    mac: u32,
    min_tls: u16,
    algo_strength: u32,
    /// Used by `@STRENGTH` alone, instead of everything above.
    strength_bits: Option<i32>,
}

impl Selector {
    /// Add one part of an item. Returns false if nothing can match any more.
    fn narrow(&mut self, hit: &Hit) -> bool {
        fn combine(mask: &mut u32, other: u32) -> bool {
            if other == 0 {
                return true;
            }
            *mask = match *mask {
                0 => other,
                mask => mask & other,
            };
            *mask != 0
        }

        let (mkey, auth, enc, mac, strength) = match hit {
            Hit::Real(r) => {
                // A suite's protocol version is not part of the pattern.
                self.id = r.id;
                (r.mkey, r.auth, r.enc, r.mac, r.algo_strength)
            }
            Hit::Alias(a) => {
                if a.min_tls != 0 {
                    if self.min_tls != 0 && self.min_tls != a.min_tls {
                        return false;
                    }
                    self.min_tls = a.min_tls;
                }
                (a.mkey, a.auth, a.enc, a.mac, a.strength)
            }
        };
        if !(combine(&mut self.mkey, mkey)
            && combine(&mut self.auth, auth)
            && combine(&mut self.enc, enc)
            && combine(&mut self.mac, mac))
        {
            return false;
        }
        // The strength classes and "not default" share a word but combine separately.
        for part in [SSL_STRONG_MASK, SSL_DEFAULT_MASK] {
            if strength & part == 0 {
                continue;
            }
            if self.algo_strength & part == 0 {
                self.algo_strength |= strength & part;
            } else {
                self.algo_strength &= strength | !part;
                if self.algo_strength & part == 0 {
                    return false;
                }
            }
        }
        true
    }

    fn matches(&self, suite: &SuiteRules) -> bool {
        if let Some(bits) = self.strength_bits {
            return bits == suite.strength_bits;
        }
        let any = |mask: u32, of: u32| mask == 0 || mask & of != 0;
        let strength = |part: u32| {
            self.algo_strength & part == 0 || self.algo_strength & part & suite.algo_strength != 0
        };
        (self.id == 0 || self.id == suite.id)
            && any(self.mkey, suite.mkey)
            && any(self.auth, suite.auth)
            && any(self.enc, suite.enc)
            && any(self.mac, suite.mac)
            && (self.min_tls == 0 || self.min_tls == suite.min_tls)
            && strength(SSL_STRONG_MASK)
            && strength(SSL_DEFAULT_MASK)
    }
}

struct Node {
    cipher: &'static SslCipher,
    rules: SuiteRules,
    active: bool,
    prev: Option<usize>,
    next: Option<usize>,
}

struct ParseState {
    nodes: Vec<Node>,
    head: Option<usize>,
    tail: Option<usize>,
    security_level: Option<u8>,
    ok: bool,
}

impl ParseState {
    fn new() -> Self {
        let mut nodes = Vec::new();
        for cipher in crate::tls12_ciphers() {
            let Some(rules) = suite_rules(cipher) else {
                continue;
            };
            let index = nodes.len();
            nodes.push(Node {
                cipher,
                rules,
                active: false,
                prev: index.checked_sub(1),
                next: None,
            });
        }
        let len = nodes.len();
        for (i, node) in nodes.iter_mut().enumerate() {
            if i + 1 < len {
                node.next = Some(i + 1);
            }
        }
        Self {
            nodes,
            head: if len == 0 { None } else { Some(0) },
            tail: len.checked_sub(1),
            security_level: None,
            ok: true,
        }
    }

    fn append_tail(&mut self, curr: usize) {
        if Some(curr) == self.tail {
            return;
        }
        if Some(curr) == self.head {
            self.head = self.nodes[curr].next;
        }
        let prev = self.nodes[curr].prev;
        let next = self.nodes[curr].next;
        if let Some(p) = prev {
            self.nodes[p].next = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        }
        let tail = self.tail.expect("node is in list");
        self.nodes[tail].next = Some(curr);
        self.nodes[curr].prev = Some(tail);
        self.nodes[curr].next = None;
        self.tail = Some(curr);
    }

    fn append_head(&mut self, curr: usize) {
        if Some(curr) == self.head {
            return;
        }
        if Some(curr) == self.tail {
            self.tail = self.nodes[curr].prev;
        }
        let prev = self.nodes[curr].prev;
        let next = self.nodes[curr].next;
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        }
        if let Some(p) = prev {
            self.nodes[p].next = next;
        }
        let head = self.head.expect("node is in list");
        self.nodes[head].prev = Some(curr);
        self.nodes[curr].next = Some(head);
        self.nodes[curr].prev = None;
        self.head = Some(curr);
    }

    fn lookup(&self, token: &[u8]) -> Option<Hit> {
        for cipher in crate::tls12_ciphers() {
            let Some(rules) = suite_rules(cipher) else {
                continue;
            };
            if bytes_eq_name(
                cipher.openssl_name.to_str().unwrap(),
                token,
                CASE_INSENSITIVE,
            ) || bytes_eq_name(
                cipher.standard_name.to_str().unwrap(),
                token,
                CASE_INSENSITIVE,
            ) {
                return Some(Hit::Real(rules));
            }
        }
        for alias in ALIASES {
            if CASE_INSENSITIVE && (alias.name == "SSLv3" || alias.name == "FIPS") {
                continue;
            }
            if bytes_eq_name(alias.name, token, CASE_INSENSITIVE) {
                return Some(Hit::Alias(alias));
            }
        }
        None
    }

    fn apply(&mut self, rule: Rule, selector: &Selector) {
        let reverse = rule == Rule::Del;
        let mut curr: Option<usize> = None;
        let last = if reverse { self.head } else { self.tail };
        let mut next = if reverse { self.tail } else { self.head };
        loop {
            if curr == last {
                break;
            }
            curr = next;
            let Some(c) = curr else {
                break;
            };
            next = if reverse {
                self.nodes[c].prev
            } else {
                self.nodes[c].next
            };
            if !selector.matches(&self.nodes[c].rules) {
                continue;
            }
            match rule {
                Rule::Add => {
                    // An opt-in suite is added only when the selector names it exactly.
                    let by_name_only = self.nodes[c].cipher.is_cbc_opt_in() && selector.id == 0;
                    if !self.nodes[c].active && !by_name_only {
                        self.append_tail(c);
                        self.nodes[c].active = true;
                    }
                }
                Rule::Ord => {
                    if self.nodes[c].active {
                        self.append_tail(c);
                    }
                }
                Rule::Del => {
                    if self.nodes[c].active {
                        self.append_head(c);
                        self.nodes[c].active = false;
                    }
                }
                Rule::Kill => {
                    let prev = self.nodes[c].prev;
                    let nxt = self.nodes[c].next;
                    if self.head == Some(c) {
                        self.head = nxt;
                    } else if let Some(p) = prev {
                        self.nodes[p].next = nxt;
                    }
                    if self.tail == Some(c) {
                        self.tail = prev;
                    }
                    if let Some(n) = nxt {
                        self.nodes[n].prev = prev;
                    }
                    if let Some(p) = prev {
                        self.nodes[p].next = nxt;
                    }
                    self.nodes[c].active = false;
                    self.nodes[c].prev = None;
                    self.nodes[c].next = None;
                }
                Rule::Special => {}
            }
        }
    }

    fn strength_sort(&mut self) {
        let mut used = [false; 513];
        let mut max = 0usize;
        let mut idx = self.head;
        while let Some(i) = idx {
            if self.nodes[i].active {
                let bits = self.nodes[i].rules.strength_bits as usize;
                if bits < used.len() {
                    used[bits] = true;
                    if bits > max {
                        max = bits;
                    }
                }
            }
            idx = self.nodes[i].next;
        }
        for bits in (0..=max).rev() {
            if used.get(bits).copied().unwrap_or(false) {
                let selector = Selector {
                    strength_bits: Some(bits as i32),
                    ..Selector::default()
                };
                self.apply(Rule::Ord, &selector);
            }
        }
    }

    fn active_ciphers(&self) -> Vec<&'static SslCipher> {
        let mut out = Vec::new();
        let mut idx = self.head;
        while let Some(i) = idx {
            if self.nodes[i].active {
                out.push(self.nodes[i].cipher);
            }
            idx = self.nodes[i].next;
        }
        out
    }

    /// Apply a whole cipher string, which may start with `DEFAULT`.
    fn run(&mut self, mut text: &[u8]) -> Result<(), ParseError> {
        if starts_with_default(text) {
            self.process(DEFAULT_CIPHER_LIST.as_bytes())?;
            text = &text[7..];
            text = text.strip_prefix(b":").unwrap_or(text);
        }
        self.process(text)
    }

    fn process(&mut self, b: &[u8]) -> Result<(), ParseError> {
        let mut l = 0;
        while l < b.len() {
            let ch = b[l];
            if is_sep(ch) {
                l += 1;
                continue;
            }
            let rule = match ch {
                b'-' => Rule::Del,
                b'+' => Rule::Ord,
                b'!' => Rule::Kill,
                b'@' => Rule::Special,
                _ => Rule::Add,
            };
            if rule != Rule::Add {
                l += 1;
            }

            if rule == Rule::Special {
                let token = take_name(b, &mut l);
                if token.is_empty() {
                    return Err(ParseError::InvalidCommand);
                }
                // A command OpenSSL does not know fails the call, but the rest still applies.
                if !self.command(token) {
                    self.ok = false;
                }
                skip_item(b, &mut l);
                continue;
            }

            // The parts of `A+B+C` must all match.
            let mut selector = Selector::default();
            let matched = loop {
                let token = take_name(b, &mut l);
                if token.is_empty() {
                    return Err(ParseError::InvalidCommand);
                }
                let multi = b.get(l) == Some(&b'+');
                if multi {
                    l += 1;
                }
                if !self.lookup(token).is_some_and(|hit| selector.narrow(&hit)) {
                    break false;
                }
                if !multi {
                    break true;
                }
            };
            if matched {
                self.apply(rule, &selector);
            } else {
                skip_item(b, &mut l);
            }
        }
        Ok(())
    }

    /// Run an `@` command. Returns false if it is not one, or has a bad value.
    fn command(&mut self, token: &[u8]) -> bool {
        if bytes_eq_name("STRENGTH", token, CASE_INSENSITIVE) {
            self.strength_sort();
            return true;
        }
        match token.split_at_checked(9) {
            Some((name, &[level @ b'0'..=b'5']))
                if bytes_eq_name("SECLEVEL=", name, CASE_INSENSITIVE) =>
            {
                self.security_level = Some(level - b'0');
                true
            }
            _ => false,
        }
    }
}

fn take_name<'a>(b: &'a [u8], l: &mut usize) -> &'a [u8] {
    let start = *l;
    while b.get(*l).is_some_and(|&c| is_name(c)) {
        *l += 1;
    }
    &b[start..*l]
}

/// Skip what is left of an item that selects nothing.
fn skip_item(b: &[u8], l: &mut usize) {
    while b.get(*l).is_some_and(|&c| !is_sep(c)) {
        *l += 1;
    }
}

fn is_sep(c: u8) -> bool {
    matches!(c, b':' | b' ' | b';' | b',')
}

fn is_name(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'=')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CipherSuitesError {
    NoCipherMatch,
}

pub(crate) fn parse_ciphersuites(
    input: &[u8],
) -> Result<Vec<&'static SslCipher>, CipherSuitesError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<&'static SslCipher> = Vec::new();
    for elem in input.split(|&c| c == b':') {
        let mut start = 0;
        let mut end = elem.len();
        while start < end && elem[start].is_ascii_whitespace() {
            start += 1;
        }
        while end > start && elem[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        let name = &elem[start..end];
        if name.is_empty() || name.len() > 79 {
            continue;
        }
        let found = crate::selectable_ciphers().find(|cipher| {
            if cfg!(ossl_abi = "4") && !cipher.is_tls13() {
                return false;
            }
            bytes_eq_name(
                cipher.standard_name.to_str().unwrap(),
                name,
                CASE_INSENSITIVE,
            )
        });
        let Some(cipher) = found else {
            continue;
        };
        if cfg!(ossl_abi = "4") && out.iter().any(|c| c.protocol_id() == cipher.protocol_id()) {
            continue;
        }
        out.push(cipher);
    }
    if out.is_empty() {
        Err(CipherSuitesError::NoCipherMatch)
    } else {
        Ok(out)
    }
}

pub(crate) fn find_cipher_by_std_name(bytes: &[u8]) -> Option<&'static SslCipher> {
    crate::selectable_ciphers().find(|cipher| {
        bytes_eq_name(
            cipher.standard_name.to_str().unwrap(),
            bytes,
            CASE_INSENSITIVE,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&'static SslCipher]) -> Vec<&'static str> {
        list.iter()
            .map(|c| c.openssl_name.to_str().unwrap())
            .collect()
    }

    fn parse_names(rule: &str) -> Vec<&'static str> {
        let parsed = parse_cipher_list(rule.as_bytes());
        assert!(parsed.error.is_none(), "{rule}: {:?}", parsed.error);
        names(&parsed.tls12)
    }

    #[test]
    fn default_selection_follows_openssl_order() {
        let cfg = CipherConfig::default_config();
        assert_eq!(
            names(&cfg.tls13),
            [
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_GCM_SHA256"
            ]
        );
        assert_eq!(
            names(&cfg.tls12),
            [
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "ECDHE-ECDSA-CHACHA20-POLY1305",
                "ECDHE-RSA-CHACHA20-POLY1305",
                "ECDHE-ECDSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "ECDHE-PSK-CHACHA20-POLY1305",
                "PSK-AES256-GCM-SHA384",
                "PSK-CHACHA20-POLY1305",
                "PSK-AES128-GCM-SHA256"
            ]
        );
    }

    #[test]
    fn ecdhe_psk_chacha_names_parse() {
        assert_eq!(
            parse_names("ECDHE-PSK-CHACHA20-POLY1305"),
            ["ECDHE-PSK-CHACHA20-POLY1305"]
        );
        assert_eq!(parse_names("kECDHEPSK"), ["ECDHE-PSK-CHACHA20-POLY1305"]);
    }

    #[test]
    fn rule_ordering() {
        assert_eq!(
            parse_names("AES128:AES256"),
            [
                "ECDHE-ECDSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "PSK-AES128-GCM-SHA256",
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "PSK-AES256-GCM-SHA384"
            ]
        );
        assert_eq!(
            parse_names("AES256:+AES128"),
            [
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "PSK-AES256-GCM-SHA384"
            ]
        );
        assert_eq!(
            parse_names("ALL:+AES128"),
            [
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "ECDHE-ECDSA-CHACHA20-POLY1305",
                "ECDHE-RSA-CHACHA20-POLY1305",
                "ECDHE-PSK-CHACHA20-POLY1305",
                "PSK-AES256-GCM-SHA384",
                "PSK-CHACHA20-POLY1305",
                "ECDHE-ECDSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "PSK-AES128-GCM-SHA256"
            ]
        );
        assert_eq!(
            parse_names("AES128:AES256:-AES128"),
            [
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "PSK-AES256-GCM-SHA384"
            ]
        );
        assert_eq!(
            parse_names("ALL:!CHACHA20"),
            [
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "ECDHE-ECDSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "PSK-AES256-GCM-SHA384",
                "PSK-AES128-GCM-SHA256"
            ]
        );
        assert_eq!(
            parse_names("AES128:AES256:@STRENGTH"),
            [
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "PSK-AES256-GCM-SHA384",
                "ECDHE-ECDSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "PSK-AES128-GCM-SHA256"
            ]
        );
    }

    #[test]
    fn rule_matching_and_errors() {
        assert_eq!(
            parse_names("ECDHE+ECDSA+AESGCM"),
            [
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-ECDSA-AES128-GCM-SHA256"
            ]
        );
        assert_eq!(
            parse_names("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
            ["ECDHE-RSA-AES128-GCM-SHA256"]
        );
        assert_eq!(
            parse_names("DEFAULT:!AES128"),
            [
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "ECDHE-ECDSA-CHACHA20-POLY1305",
                "ECDHE-RSA-CHACHA20-POLY1305",
                "ECDHE-PSK-CHACHA20-POLY1305",
                "PSK-AES256-GCM-SHA384",
                "PSK-CHACHA20-POLY1305"
            ]
        );
        assert_eq!(
            parse_names("PSK"),
            [
                "ECDHE-PSK-CHACHA20-POLY1305",
                "PSK-AES256-GCM-SHA384",
                "PSK-CHACHA20-POLY1305",
                "PSK-AES128-GCM-SHA256"
            ]
        );
        assert!(parse_names("SHA256").is_empty());
        assert!(parse_names("eNULL").is_empty());
        assert!(parse_names("").is_empty());
        assert!(parse_names("junk").is_empty());

        let parsed = parse_cipher_list(b"DEFAULT:@SECLEVEL=3:@BOGUS");
        assert_eq!(parsed.error, Some(ParseError::InvalidCommand));
        assert_eq!(parsed.security_level, Some(3));

        let parsed = parse_cipher_list(b"DEFAULT:@SECLEVEL=6");
        assert_eq!(parsed.error, Some(ParseError::InvalidCommand));
        assert_eq!(parsed.security_level, None);

        assert_eq!(parse_cipher_list(b"@SECLEVEL=2").security_level, Some(2));
        assert_eq!(
            parse_cipher_list(b"AES128:@SECLEVEL=5").security_level,
            Some(5)
        );
    }

    #[test]
    fn case_sensitivity_matches_abi() {
        if CASE_INSENSITIVE {
            assert_eq!(parse_names("default"), parse_names("DEFAULT"));
            assert_eq!(parse_names("aes128"), parse_names("AES128"));
            assert_eq!(
                parse_names("tls_ecdhE_rsa_with_aes_128_gcm_sha256"),
                ["ECDHE-RSA-AES128-GCM-SHA256"]
            );
            let parsed = parse_cipher_list(b"default:@seclevel=2");
            assert_eq!(parsed.error, None);
            assert_eq!(parsed.security_level, Some(2));
        } else {
            assert!(parse_names("default").is_empty());
            assert!(parse_names("aes128").is_empty());
            assert!(parse_names("tls_ecdhE_rsa_with_aes_128_gcm_sha256").is_empty());
            let parsed = parse_cipher_list(b"DEFAULT:@seclevel=2");
            assert_eq!(parsed.error, Some(ParseError::InvalidCommand));
            assert_eq!(parsed.security_level, None);
        }
    }

    /// Whether the engine has the CBC suites. With the ring backend it has none.
    fn cbc_available() -> bool {
        SslCipher::find_by_protocol_id(0xc013).is_some_and(|c| c.rustls_suite().is_some())
    }

    fn expect_cbc(names: &[&'static str]) -> Vec<&'static str> {
        if cbc_available() {
            names.to_vec()
        } else {
            Vec::new()
        }
    }

    const CBC_NAMES: [&str; 8] = [
        "ECDHE-ECDSA-AES128-SHA",
        "ECDHE-ECDSA-AES256-SHA",
        "ECDHE-RSA-AES128-SHA",
        "ECDHE-RSA-AES256-SHA",
        "ECDHE-ECDSA-AES128-SHA256",
        "ECDHE-ECDSA-AES256-SHA384",
        "ECDHE-RSA-AES128-SHA256",
        "ECDHE-RSA-AES256-SHA384",
    ];

    #[test]
    fn cbc_suites_need_their_exact_name() {
        assert_eq!(
            parse_names("ECDHE-RSA-AES128-SHA"),
            expect_cbc(&["ECDHE-RSA-AES128-SHA"])
        );
        assert_eq!(
            parse_names("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
            expect_cbc(&["ECDHE-RSA-AES128-SHA"])
        );
        assert_eq!(
            parse_names("ECDHE-ECDSA-AES256-SHA384"),
            expect_cbc(&["ECDHE-ECDSA-AES256-SHA384"])
        );
        assert_eq!(
            parse_names("ECDHE-ECDSA-AES256-SHA384:ECDHE-ECDSA-AES128-SHA256"),
            expect_cbc(&["ECDHE-ECDSA-AES256-SHA384", "ECDHE-ECDSA-AES128-SHA256"])
        );
        assert_eq!(
            parse_names("ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256"),
            if cbc_available() {
                vec!["ECDHE-RSA-AES128-SHA", "ECDHE-RSA-AES128-GCM-SHA256"]
            } else {
                vec!["ECDHE-RSA-AES128-GCM-SHA256"]
            }
        );
    }

    #[test]
    fn cbc_suites_are_not_added_by_aliases() {
        let rules = [
            "ALL",
            "DEFAULT",
            "HIGH",
            "MEDIUM",
            "FIPS",
            "CBC",
            "AES",
            "AES128",
            "AES256",
            "SHA1",
            "SHA",
            "SHA256",
            "SHA384",
            "ECDHE",
            "ECDH",
            "kECDHE",
            "EECDH",
            "aECDSA",
            "aRSA",
            "ECDSA",
            "RSA",
            "COMPLEMENTOFDEFAULT",
            "ECDHE+AES",
            "ECDHE+SHA",
            "AES128+SHA256",
            "ECDHE+ECDSA+AES128+SHA256",
            "!CHACHA20",
        ];
        for rule in rules {
            let names = parse_names(rule);
            for cbc in CBC_NAMES {
                assert!(!names.contains(&cbc), "{rule} adds {cbc}");
            }
        }
        let default = CipherConfig::default_config();
        assert!(!default.tls12.iter().any(|c| c.is_cbc_opt_in()));
    }

    #[test]
    fn cbc_suites_are_removed_by_kill_and_del_rules() {
        assert!(parse_names("ECDHE-RSA-AES128-SHA:!SHA1").is_empty());
        assert!(parse_names("ECDHE-RSA-AES128-SHA:-AES").is_empty());
        assert!(parse_names("ECDHE-RSA-AES128-SHA:-SHA1").is_empty());
        assert!(parse_names("ECDHE-ECDSA-AES256-SHA384:!SHA384").is_empty());
        assert_eq!(
            parse_names("ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256:!SHA1"),
            ["ECDHE-RSA-AES128-GCM-SHA256"]
        );
        assert_eq!(
            parse_names("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA:-AES128"),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn cbc_suites_keep_their_order_in_a_list() {
        // A named suite goes after the ones before it, as with any other name.
        assert_eq!(
            parse_names("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA"),
            if cbc_available() {
                vec!["ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA"]
            } else {
                vec!["ECDHE-RSA-AES128-GCM-SHA256"]
            }
        );
        // `@STRENGTH` sorts by strength and keeps the order within a strength.
        assert_eq!(
            parse_names(
                "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:@STRENGTH"
            ),
            if cbc_available() {
                vec![
                    "ECDHE-RSA-AES256-SHA",
                    "ECDHE-RSA-AES256-GCM-SHA384",
                    "ECDHE-RSA-AES128-SHA",
                    "ECDHE-RSA-AES128-GCM-SHA256",
                ]
            } else {
                vec!["ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256"]
            }
        );
    }

    #[test]
    fn tls12_order_puts_cbc_like_openssl() {
        // The full table order, with the PSK suites in their places. Without the engine's CBC
        // suites, only the AEAD suites remain.
        let all = [
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-ECDSA-CHACHA20-POLY1305",
            "ECDHE-RSA-CHACHA20-POLY1305",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            "ECDHE-RSA-AES128-GCM-SHA256",
            "ECDHE-ECDSA-AES256-SHA",
            "ECDHE-RSA-AES256-SHA",
            "ECDHE-ECDSA-AES256-SHA384",
            "ECDHE-RSA-AES256-SHA384",
            "ECDHE-ECDSA-AES128-SHA",
            "ECDHE-RSA-AES128-SHA",
            "ECDHE-ECDSA-AES128-SHA256",
            "ECDHE-RSA-AES128-SHA256",
        ];
        let expected: Vec<&str> = all
            .into_iter()
            .filter(|n| cbc_available() || !CBC_NAMES.contains(n))
            .chain(["ECDHE-PSK-CHACHA20-POLY1305"])
            .chain(["PSK-AES256-GCM-SHA384", "PSK-CHACHA20-POLY1305"])
            .chain(["PSK-AES128-GCM-SHA256"])
            .collect();
        let got: Vec<&str> = crate::tls12_ciphers()
            .map(|c| c.openssl_name.to_str().unwrap())
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn ciphersuites_parsing() {
        assert_eq!(names(&parse_ciphersuites(b"").unwrap()), Vec::<&str>::new());
        assert_eq!(
            names(&parse_ciphersuites(b"TLS_AES_128_GCM_SHA256").unwrap()),
            ["TLS_AES_128_GCM_SHA256"]
        );
        assert_eq!(
            names(&parse_ciphersuites(b" TLS_AES_128_GCM_SHA256 : junk ").unwrap()),
            ["TLS_AES_128_GCM_SHA256"]
        );
        assert_eq!(
            parse_ciphersuites(b"junk").err(),
            Some(CipherSuitesError::NoCipherMatch)
        );
        assert_eq!(
            names(&parse_ciphersuites(b"TLS_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256").unwrap()),
            if cfg!(ossl_abi = "4") {
                vec!["TLS_AES_128_GCM_SHA256"]
            } else {
                vec!["TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"]
            }
        );
        let tls12 = b"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        if cfg!(ossl_abi = "4") {
            assert_eq!(
                parse_ciphersuites(tls12).err(),
                Some(CipherSuitesError::NoCipherMatch)
            );
        } else {
            assert_eq!(
                names(&parse_ciphersuites(tls12).unwrap()),
                ["ECDHE-RSA-AES128-GCM-SHA256"]
            );
        }
    }
}
