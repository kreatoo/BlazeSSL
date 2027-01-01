//! The DANE structs that libcrypto reads and writes while it checks a chain.

use core::ffi::{c_int, c_uint, c_ulong};
use core::mem::{offset_of, size_of};

use openssl_sys::{EVP_MD, EVP_PKEY, OPENSSL_STACK, X509};

/// One TLSA record, `danetls_record` in OpenSSL. The stack holds pointers to these.
#[repr(C)]
pub struct DanetlsRecord {
    pub usage: u8,
    pub selector: u8,
    pub mtype: u8,
    pub data: *mut u8,
    pub dlen: usize,
    pub spki: *mut EVP_PKEY,
}

/// The settings shared by the connections of one `SSL_CTX`, `struct dane_ctx_st` in OpenSSL.
#[repr(C)]
pub struct DaneCtxSt {
    /// Digest for each matching type, indexed by the type. Null for a type that is not enabled.
    pub mdevp: *mut *const EVP_MD,
    /// Preference order of each matching type.
    pub mdord: *mut u8,
    /// The highest matching type that has an entry in the arrays above.
    pub mdmax: u8,
    pub flags: c_ulong,
}

/// The DANE state of one connection, `struct ssl_dane_st` in OpenSSL. libcrypto writes `mdpth`,
/// `pdpth`, `mcert` and `mtlsa` while it verifies.
#[repr(C)]
pub struct SslDaneSt {
    pub dctx: *mut DaneCtxSt,
    pub trecs: *mut OPENSSL_STACK,
    /// Full certificates of usages PKIX-TA(0) and DANE-TA(2), added to the chain.
    pub certs: *mut OPENSSL_STACK,
    pub mtlsa: *mut DanetlsRecord,
    pub mcert: *mut X509,
    pub umask: c_uint,
    pub mdpth: c_int,
    pub pdpth: c_int,
    pub flags: c_ulong,
}

// The layout that libcrypto expects, on 64-bit systems. A change of any of these fails the build.
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<DanetlsRecord>() == 32);
    assert!(offset_of!(DanetlsRecord, selector) == 1);
    assert!(offset_of!(DanetlsRecord, mtype) == 2);
    assert!(offset_of!(DanetlsRecord, data) == 8);
    assert!(offset_of!(DanetlsRecord, dlen) == 16);
    assert!(offset_of!(DanetlsRecord, spki) == 24);
    assert!(size_of::<DaneCtxSt>() == 32);
    assert!(offset_of!(DaneCtxSt, mdord) == 8);
    assert!(offset_of!(DaneCtxSt, mdmax) == 16);
    assert!(offset_of!(DaneCtxSt, flags) == 24);
    assert!(size_of::<SslDaneSt>() == 64);
    assert!(offset_of!(SslDaneSt, trecs) == 8);
    assert!(offset_of!(SslDaneSt, certs) == 16);
    assert!(offset_of!(SslDaneSt, mtlsa) == 24);
    assert!(offset_of!(SslDaneSt, mcert) == 32);
    assert!(offset_of!(SslDaneSt, umask) == 40);
    assert!(offset_of!(SslDaneSt, mdpth) == 44);
    assert!(offset_of!(SslDaneSt, pdpth) == 48);
    assert!(offset_of!(SslDaneSt, flags) == 56);
};
