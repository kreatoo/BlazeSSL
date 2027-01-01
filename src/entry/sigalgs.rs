//! The signature algorithms that OpenSSL reports: the ones the peer offered, the ones that both
//! sides share, and their names.
//!
//! The table is OpenSSL's `sigalg_lookup_tbl` in `ssl/t1_lib.c`, in the same order. It leaves out
//! the GOST schemes, and the brainpool TLS 1.3 schemes that OpenSSL 3.5 and later have, which
//! rustls does not know. A codepoint that is not in the table is reported as unknown, as OpenSSL
//! does for one it does not know.

use core::ffi::CStr;

use rustls::ProtocolVersion;

use super::*;
use crate::constants::sig_scheme_to_type_nid;
use crate::ctrl_support::default_sigalgs;
use crate::libcrypto;
use crate::{ConnMode, Ssl, SSL_OP_CIPHER_SERVER_PREFERENCE};

/// One entry of OpenSSL's table, which is its `SIGALG_LOOKUP`.
struct SigAlg {
    codepoint: u16,
    /// The TLS 1.3 name, which `SSL_get0_sigalg` gives.
    name: &'static CStr,
    /// The key type, as the `EVP_PKEY_*` numbers give it.
    sig: c_int,
    /// The digest's NID, or `NID_undef` for none.
    hash: c_int,
    /// The NID of the signature and digest together, or `NID_undef` for none.
    sigandhash: c_int,
    /// The security bits that a security level compares with its minimum.
    secbits: c_int,
    /// Whether our signer and verifier do this scheme. The others are known by name only.
    supported: bool,
}

const fn alg(
    codepoint: u16,
    name: &'static CStr,
    sig: c_int,
    hash: c_int,
    sigandhash: c_int,
    secbits: c_int,
    supported: bool,
) -> SigAlg {
    SigAlg {
        codepoint,
        name,
        sig,
        hash,
        sigandhash,
        secbits,
        supported,
    }
}

// The NIDs, from OpenSSL's `obj_mac.h`.
const NID_UNDEF: c_int = 0;
const NID_SHA1: c_int = 64;
const NID_SHA224: c_int = 675;
const NID_SHA256: c_int = 672;
const NID_SHA384: c_int = 673;
const NID_SHA512: c_int = 674;
const NID_SHA1_WITH_RSA: c_int = 65;
const NID_SHA224_WITH_RSA: c_int = 671;
const NID_SHA256_WITH_RSA: c_int = 668;
const NID_SHA384_WITH_RSA: c_int = 669;
const NID_SHA512_WITH_RSA: c_int = 670;
const NID_ECDSA_WITH_SHA1: c_int = 416;
const NID_ECDSA_WITH_SHA224: c_int = 793;
const NID_ECDSA_WITH_SHA256: c_int = 794;
const NID_ECDSA_WITH_SHA384: c_int = 795;
const NID_ECDSA_WITH_SHA512: c_int = 796;
const NID_DSA_WITH_SHA1: c_int = 113;
const NID_DSA_WITH_SHA256: c_int = 803;

// The key types, which OpenSSL's `EVP_PKEY_*` names for NIDs.
const KEY_RSA: c_int = 6;
const KEY_DSA: c_int = 116;
const KEY_EC: c_int = 408;
const KEY_RSA_PSS: c_int = 912;
const KEY_ED25519: c_int = 1087;
const KEY_ED448: c_int = 1088;

/// The table, in OpenSSL's order. `secbits` is half the digest size, and 64 for SHA-1, as
/// `sigalg_security_bits` has it.
const SIGALGS: &[SigAlg] = &[
    alg(
        0x0403,
        c"ecdsa_secp256r1_sha256",
        KEY_EC,
        NID_SHA256,
        NID_ECDSA_WITH_SHA256,
        128,
        true,
    ),
    alg(
        0x0503,
        c"ecdsa_secp384r1_sha384",
        KEY_EC,
        NID_SHA384,
        NID_ECDSA_WITH_SHA384,
        192,
        true,
    ),
    alg(
        0x0603,
        c"ecdsa_secp521r1_sha512",
        KEY_EC,
        NID_SHA512,
        NID_ECDSA_WITH_SHA512,
        256,
        true,
    ),
    alg(
        0x0807,
        c"ed25519",
        KEY_ED25519,
        NID_UNDEF,
        NID_UNDEF,
        128,
        true,
    ),
    alg(
        0x0808, c"ed448", KEY_ED448, NID_UNDEF, NID_UNDEF, 224, false,
    ),
    alg(
        0x0303,
        c"ecdsa_sha224",
        KEY_EC,
        NID_SHA224,
        NID_ECDSA_WITH_SHA224,
        112,
        false,
    ),
    alg(
        0x0203,
        c"ecdsa_sha1",
        KEY_EC,
        NID_SHA1,
        NID_ECDSA_WITH_SHA1,
        64,
        false,
    ),
    alg(
        0x0804,
        c"rsa_pss_rsae_sha256",
        KEY_RSA_PSS,
        NID_SHA256,
        NID_UNDEF,
        128,
        true,
    ),
    alg(
        0x0805,
        c"rsa_pss_rsae_sha384",
        KEY_RSA_PSS,
        NID_SHA384,
        NID_UNDEF,
        192,
        true,
    ),
    alg(
        0x0806,
        c"rsa_pss_rsae_sha512",
        KEY_RSA_PSS,
        NID_SHA512,
        NID_UNDEF,
        256,
        true,
    ),
    alg(
        0x0809,
        c"rsa_pss_pss_sha256",
        KEY_RSA_PSS,
        NID_SHA256,
        NID_UNDEF,
        128,
        true,
    ),
    alg(
        0x080a,
        c"rsa_pss_pss_sha384",
        KEY_RSA_PSS,
        NID_SHA384,
        NID_UNDEF,
        192,
        true,
    ),
    alg(
        0x080b,
        c"rsa_pss_pss_sha512",
        KEY_RSA_PSS,
        NID_SHA512,
        NID_UNDEF,
        256,
        true,
    ),
    alg(
        0x0401,
        c"rsa_pkcs1_sha256",
        KEY_RSA,
        NID_SHA256,
        NID_SHA256_WITH_RSA,
        128,
        true,
    ),
    alg(
        0x0501,
        c"rsa_pkcs1_sha384",
        KEY_RSA,
        NID_SHA384,
        NID_SHA384_WITH_RSA,
        192,
        true,
    ),
    alg(
        0x0601,
        c"rsa_pkcs1_sha512",
        KEY_RSA,
        NID_SHA512,
        NID_SHA512_WITH_RSA,
        256,
        true,
    ),
    alg(
        0x0301,
        c"rsa_pkcs1_sha224",
        KEY_RSA,
        NID_SHA224,
        NID_SHA224_WITH_RSA,
        112,
        false,
    ),
    alg(
        0x0201,
        c"rsa_pkcs1_sha1",
        KEY_RSA,
        NID_SHA1,
        NID_SHA1_WITH_RSA,
        64,
        false,
    ),
    alg(
        0x0402,
        c"dsa_sha256",
        KEY_DSA,
        NID_SHA256,
        NID_DSA_WITH_SHA256,
        128,
        false,
    ),
    alg(
        0x0502,
        c"dsa_sha384",
        KEY_DSA,
        NID_SHA384,
        NID_UNDEF,
        192,
        false,
    ),
    alg(
        0x0602,
        c"dsa_sha512",
        KEY_DSA,
        NID_SHA512,
        NID_UNDEF,
        256,
        false,
    ),
    alg(
        0x0302,
        c"dsa_sha224",
        KEY_DSA,
        NID_SHA224,
        NID_UNDEF,
        112,
        false,
    ),
    alg(
        0x0202,
        c"dsa_sha1",
        KEY_DSA,
        NID_SHA1,
        NID_DSA_WITH_SHA1,
        64,
        false,
    ),
];

/// `TLS1_2_VERSION`, which OpenSSL puts in the legacy version of every hello of TLS 1.3 too.
const TLS1_2_VERSION: u16 = 0x0303;
/// `TLS_ANY_VERSION`, the version of a method that is not for one version.
const TLS_ANY_VERSION: c_int = 0x10000;

/// The entry for a codepoint that the table has, as `tls1_lookup_sigalg` finds it.
fn find_alg(codepoint: u16) -> Option<&'static SigAlg> {
    SIGALGS.iter().find(|alg| alg.codepoint == codepoint)
}

/// A list length as the C `int` that the functions return.
fn list_len(list: &[u16]) -> c_int {
    c_int::try_from(list.len()).unwrap_or(c_int::MAX)
}

/// Stores `value` where the caller asked for it. OpenSSL leaves a NULL pointer alone, and so do we.
fn store<T>(out: *mut T, value: T) {
    if let Some(out) = unsafe { out.as_mut() } {
        *out = value;
    }
}

/// The security bits and digest NID of a scheme that the table has, for the security callback.
/// A scheme that the table lacks has none.
pub(super) fn security_of(codepoint: u16) -> (c_int, c_int) {
    find_alg(codepoint).map_or((0, NID_UNDEF), |alg| (alg.secbits, alg.hash))
}

/// The signature algorithms that the peer offered: the client's hello for a server, and the
/// server's CertificateRequest for a client.
fn peer_list(ssl: &Ssl) -> Vec<u16> {
    match ssl.mode {
        ConnMode::Server => ssl.hello.signature_algorithms.clone(),
        _ => ssl.certreq_sigalgs.clone(),
    }
}

/// Our own list in preference order. A client uses its client list if it has one.
pub(super) fn configured_list(ssl: &Ssl) -> Vec<u16> {
    let list = match ssl.mode {
        ConnMode::Client => ssl.client_sigalgs.as_ref().or(ssl.sigalgs.as_ref()),
        _ => ssl.sigalgs.as_ref(),
    };
    match list {
        Some(list) => list.iter().map(|scheme| u16::from(*scheme)).collect(),
        None => default_sigalgs().into_iter().map(u16::from).collect(),
    }
}

/// The part of `tls12_sigalg_allowed` for the shared list that does not come from the security
/// callback. The callback's answer is kept by the connection, see `Ssl::sigalg_refused`.
fn allowed_when_shared(alg: &SigAlg, tls13: bool, tls13_only_client: bool) -> bool {
    let dsa = alg.sig == KEY_DSA;
    let old_digest = alg.hash == NID_SHA1 || alg.hash == NID_SHA224;
    !(tls13 && dsa) && !(tls13_only_client && (dsa || old_digest))
}

/// The signature algorithms that both sides have, in the order that the preferred side names,
/// as `tls1_set_shared_sigalgs` has them.
fn shared_list(ssl: &Ssl) -> Vec<u16> {
    let peer = peer_list(ssl);
    let is_server = matches!(ssl.mode, ConnMode::Server);
    // OpenSSL does not look at the list again for a resumed server, so it keeps none.
    if peer.is_empty() || (is_server && ssl.was_session_reused()) {
        return Vec::new();
    }
    let tls13 = match ssl.conn().and_then(|conn| conn.protocol_version()) {
        Some(version) => version == ProtocolVersion::TLSv1_3,
        None => is_server && ssl.server_version() == ProtocolVersion::TLSv1_3,
    };
    // A client that allows only TLS 1.3 does not use DSA, SHA-1 or SHA-224 either.
    let tls13_only_client = !is_server
        && ssl
            .versions
            .reduce_versions(ssl.method.client_versions, ssl.raw_options)
            .is_ok_and(|versions| {
                !versions.is_empty()
                    && versions
                        .iter()
                        .all(|version| version.version == ProtocolVersion::TLSv1_3)
            });
    let configured = configured_list(ssl);
    let (preferred, allowed) = match ssl.raw_options & SSL_OP_CIPHER_SERVER_PREFERENCE != 0 {
        true => (&configured, &peer),
        false => (&peer, &configured),
    };
    preferred
        .iter()
        .copied()
        .filter(|codepoint| {
            find_alg(*codepoint)
                .is_some_and(|alg| allowed_when_shared(alg, tls13, tls13_only_client))
                && !ssl.sigalg_refused(*codepoint)
                && allowed.contains(codepoint)
        })
        .collect()
}

/// What `SSL_client_version` reports, as `ssl->client_version`.
fn client_version_of(ssl: &Ssl) -> c_int {
    // A server keeps the legacy_version of the client's hello.
    if ssl.hello.legacy_version != 0 {
        return c_int::from(ssl.hello.legacy_version);
    }
    // A client sends the highest version it allows, and at most TLS 1.2 in legacy_version.
    if ssl.conn().is_some() {
        let highest = ssl
            .versions
            .reduce_versions(ssl.method.client_versions, ssl.raw_options)
            .ok()
            .and_then(|versions| versions.iter().map(|v| u16::from(v.version)).max());
        return highest.map_or(0, |version| c_int::from(version.min(TLS1_2_VERSION)));
    }
    // Before a hello, OpenSSL has the version of the method that was made.
    match ssl.method.fixed {
        true => {
            let versions = match ssl.mode {
                ConnMode::Server => ssl.method.server_versions,
                _ => ssl.method.client_versions,
            };
            versions
                .first()
                .map_or(0, |v| c_int::from(u16::from(v.version)))
        }
        false => TLS_ANY_VERSION,
    }
}

entry! {
    pub fn _SSL_client_version(ssl: *const SSL) -> c_int {
        let inner = try_clone_arc!(ssl);
        let ssl = inner.get();
        client_version_of(&ssl)
    }
}

entry! {
    pub fn _SSL_get_sigalgs(
        ssl: *mut SSL,
        idx: c_int,
        psign: *mut c_int,
        phash: *mut c_int,
        psignhash: *mut c_int,
        rsig: *mut c_uchar,
        rhash: *mut c_uchar,
    ) -> c_int {
        let inner = try_clone_arc!(ssl);
        let ssl = inner.get();
        let peer = peer_list(&ssl);
        if peer.is_empty() || idx >= list_len(&peer) {
            return 0;
        }
        if idx < 0 {
            return list_len(&peer);
        }
        let Some(&codepoint) = peer.get(idx as usize) else {
            return 0;
        };
        let alg = find_alg(codepoint);
        store(rhash, (codepoint >> 8) as c_uchar);
        store(rsig, (codepoint & 0xff) as c_uchar);
        store(psign, alg.map_or(NID_UNDEF, |alg| alg.sig));
        store(phash, alg.map_or(NID_UNDEF, |alg| alg.hash));
        store(psignhash, alg.map_or(NID_UNDEF, |alg| alg.sigandhash));
        list_len(&peer)
    }
}

entry! {
    pub fn _SSL_get_shared_sigalgs(
        ssl: *mut SSL,
        idx: c_int,
        psign: *mut c_int,
        phash: *mut c_int,
        psignhash: *mut c_int,
        rsig: *mut c_uchar,
        rhash: *mut c_uchar,
    ) -> c_int {
        let inner = try_clone_arc!(ssl);
        let ssl = inner.get();
        let shared = shared_list(&ssl);
        let Some(alg) = usize::try_from(idx)
            .ok()
            .and_then(|i| shared.get(i))
            .and_then(|codepoint| find_alg(*codepoint))
        else {
            return 0;
        };
        store(psign, alg.sig);
        store(phash, alg.hash);
        store(psignhash, alg.sigandhash);
        store(rsig, (alg.codepoint & 0xff) as c_uchar);
        store(rhash, (alg.codepoint >> 8) as c_uchar);
        list_len(&shared)
    }
}

#[cfg(ossl_abi = "4")]
entry! {
    pub fn _SSL_get0_sigalg(
        ssl: *mut SSL,
        idx: c_int,
        codepoint: *mut c_uint,
        name: *mut *const c_char,
    ) -> c_int {
        let inner = try_clone_arc!(ssl);
        let ssl = inner.get();
        let peer = peer_list(&ssl);
        if peer.is_empty() || idx >= list_len(&peer) {
            return 0;
        }
        if idx < 0 {
            return list_len(&peer);
        }
        let Some(&value) = peer.get(idx as usize) else {
            return 0;
        };
        store(codepoint, c_uint::from(value));
        store(
            name,
            find_alg(value).map_or(ptr::null(), |alg| alg.name.as_ptr()),
        );
        list_len(&peer)
    }
}

#[cfg(ossl_abi = "4")]
entry! {
    pub fn _SSL_get0_shared_sigalg(
        ssl: *mut SSL,
        idx: c_int,
        codepoint: *mut c_uint,
        name: *mut *const c_char,
    ) -> c_int {
        let inner = try_clone_arc!(ssl);
        let ssl = inner.get();
        let shared = shared_list(&ssl);
        if shared.is_empty() || idx >= list_len(&shared) {
            return 0;
        }
        if idx < 0 {
            return list_len(&shared);
        }
        let Some(alg) = usize::try_from(idx)
            .ok()
            .and_then(|i| shared.get(i))
            .and_then(|value| find_alg(*value))
        else {
            return 0;
        };
        store(codepoint, c_uint::from(alg.codepoint));
        store(name, alg.name.as_ptr());
        list_len(&shared)
    }
}

entry! {
    pub fn _SSL_get_signature_type_nid(ssl: *const SSL, pnid: *mut c_int) -> c_int {
        let inner = try_clone_arc!(ssl);
        // The scheme that we signed with, which is none until we sign something.
        let scheme = inner.get().local_sig.lock().ok().and_then(|scheme| *scheme);
        match scheme.and_then(sig_scheme_to_type_nid) {
            Some(nid) if !pnid.is_null() => {
                store(pnid, nid);
                1
            }
            _ => 0,
        }
    }
}

entry! {
    pub fn _SSL_get1_builtin_sigalgs(_libctx: *mut c_void) -> *mut c_char {
        // The names that we do, which OpenSSL would list with the ones it also has.
        let mut text: Vec<u8> = Vec::new();
        for alg in SIGALGS.iter().filter(|alg| alg.supported) {
            if !text.is_empty() {
                text.push(b':');
            }
            text.extend_from_slice(alg.name.to_bytes());
        }
        text.push(0);
        // The caller frees it with OPENSSL_free, so it comes from the same allocator.
        let out = libcrypto::mem::alloc(text.len()).cast::<u8>();
        if out.is_null() {
            return ptr::null_mut();
        }
        unsafe { ptr::copy_nonoverlapping(text.as_ptr(), out, text.len()) };
        out.cast::<c_char>()
    }
}
