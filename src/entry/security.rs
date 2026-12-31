//! The security callback, `SSL_CTX_set_security_callback` and `SSL_set_security_callback`, and the
//! questions that BlazeSSL asks it.
//!
//! OpenSSL asks the callback before it uses a cipher, a group, a signature algorithm, a TLS version,
//! or a session ticket, and before it accepts a certificate. Without an application callback, the
//! default one answers from the security level. BlazeSSL asks the same questions, with the same
//! `op`, `bits`, `nid` and `other`, and with the same default answers.
//!
//! rustls chooses the cipher suite, the group and the signature while the connection is borrowed,
//! and the application cannot be called then. So the questions come earlier: a client asks before
//! its first message, and a server asks after it reads the client hello, before it answers. A
//! refused item is taken out of what rustls may use, so rustls never chooses it. The verifier
//! refuses the peer's signature scheme too. The answers are kept for one handshake.

use core::ffi::c_void;

use rustls::crypto::SupportedKxGroup;
use rustls::{NamedGroup, SignatureScheme};

use super::*;
use crate::constants::named_group_to_nid;
use crate::not_thread_safe::NotThreadSafe;
use crate::{ConnState, Ssl, SslCipher};
use openssl_sys::{OpenSSL_version_num, X509};

extern "C" {
    fn X509_get_extension_flags(x: *const X509) -> u32;
    fn X509_get_signature_info(
        x: *const X509,
        mdnid: *mut c_int,
        pknid: *mut c_int,
        secbits: *mut c_int,
        flags: *mut u32,
    ) -> c_int;
}

/// `EXFLAG_SS`: the certificate is self-signed.
const EXFLAG_SS: u32 = 0x10;

/// The error for a refused version at the first message of a handshake. OpenSSL sends no alert.
pub(crate) fn start_refusal() -> Error {
    Error::ssl(error::ERR_R_INTERNAL_ERROR)
}

/// The type of the callback, as `SSL_CTX_set_security_callback` declares it.
pub type SecCallback = unsafe extern "C" fn(
    *const SSL,
    *const SSL_CTX,
    c_int,
    c_int,
    c_int,
    *mut c_void,
    *mut c_void,
) -> c_int;

// The operations, from OpenSSL's `ssl.h`. The `OTHER` part gives the kind of `other`.
const OTHER_CIPHER: c_int = 1 << 16;
const OTHER_CURVE: c_int = 2 << 16;
const OTHER_PKEY: c_int = 4 << 16;
const OTHER_SIGALG: c_int = 5 << 16;
const OTHER_CERT: c_int = 6 << 16;
pub(crate) const CIPHER_SUPPORTED: c_int = 1 | OTHER_CIPHER;
pub(crate) const CIPHER_SHARED: c_int = 2 | OTHER_CIPHER;
pub(crate) const CIPHER_CHECK: c_int = 3 | OTHER_CIPHER;
pub(crate) const CURVE_SUPPORTED: c_int = 4 | OTHER_CURVE;
pub(crate) const CURVE_SHARED: c_int = 5 | OTHER_CURVE;
pub(crate) const CURVE_CHECK: c_int = 6 | OTHER_CURVE;
pub(crate) const TMP_DH: c_int = 7 | OTHER_PKEY;
pub(crate) const VERSION: c_int = 9;
pub(crate) const TICKET: c_int = 10;
pub(crate) const SIGALG_SUPPORTED: c_int = 11 | OTHER_SIGALG;
pub(crate) const SIGALG_SHARED: c_int = 12 | OTHER_SIGALG;
pub(crate) const SIGALG_CHECK: c_int = 13 | OTHER_SIGALG;
pub(crate) const COMPRESSION: c_int = 15;
pub(crate) const EE_KEY: c_int = 16 | OTHER_CERT;
pub(crate) const CA_KEY: c_int = 17 | OTHER_CERT;
pub(crate) const CA_MD: c_int = 18 | OTHER_CERT;
pub(crate) const SIGALG_MASK: c_int = 14 | OTHER_SIGALG;

/// `SSL_R_EE_KEY_TOO_SMALL` and `SSL_R_CA_KEY_TOO_SMALL`.
const EE_KEY_TOO_SMALL: c_int = 399;
const CA_KEY_TOO_SMALL: c_int = 397;
/// `SSL_R_CA_MD_TOO_WEAK`, which OpenSSL 3.0 gives for a weak digest in a certificate.
const CA_MD_TOO_WEAK: c_int = 398;

/// The two kinds of signature keys that a cipher suite's authentication can need, as OpenSSL's
/// `ssl_set_sig_mask` has them. They are stored as the ids of the `SIGALG_MASK` refusals.
const AUTH_RSA: u16 = 1;
const AUTH_ECDSA: u16 = 2;

const CIPHER_OPS: [c_int; 2] = [CIPHER_SUPPORTED, CIPHER_SHARED];
const GROUP_OPS: [c_int; 3] = [CURVE_SUPPORTED, CURVE_SHARED, CURVE_CHECK];
const SIGALG_OPS: [c_int; 3] = [SIGALG_SUPPORTED, SIGALG_SHARED, SIGALG_CHECK];

/// `TLS1_1_VERSION`, the last version that only the level 0 allows.
const TLS1_1_VERSION: c_int = 0x0302;

/// The least security bits that each level allows, as `ssl_get_security_level_bits` has them.
const MIN_BITS: [c_int; 6] = [0, 80, 112, 128, 192, 256];

/// The ECDHE suites, which are forward secret. At level 3 only these and TLS 1.3 are allowed.
const FORWARD_SECRET_IDS: [u16; 7] = [0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xccac];

pub(crate) fn min_bits(level: c_int) -> c_int {
    MIN_BITS[level.clamp(0, 5) as usize]
}

/// The default answers of OpenSSL's `ssl_security_default_callback`, for the operations that
/// BlazeSSL asks. `has_ssl` says whether an `SSL` was given, as the version check needs one.
pub(crate) fn default_allows(
    level: c_int,
    has_ssl: bool,
    op: c_int,
    bits: c_int,
    nid: c_int,
    other: *const c_void,
) -> bool {
    let level = level.clamp(0, 5);
    if level == 0 {
        return !(op == TMP_DH && bits < 80);
    }
    let minbits = min_bits(level);
    match op {
        CIPHER_SUPPORTED | CIPHER_SHARED | CIPHER_CHECK => {
            let Some(cipher) = (unsafe { other.cast::<SslCipher>().as_ref() }) else {
                return false;
            };
            // Every suite that BlazeSSL has is an AEAD suite, so there is no NULL authentication,
            // MD5 or SHA-1 MAC to refuse.
            let tls13 = (0x1301..=0x1305).contains(&cipher.protocol_id());
            bits >= minbits
                && (level < 3 || tls13 || FORWARD_SECRET_IDS.contains(&cipher.protocol_id()))
        }
        // OpenSSL 3.0 itself refuses TLS 1.0 from level 3 and TLS 1.1 from level 4 only, and later
        // releases, and 3.0 in Ubuntu, from level 1. BlazeSSL has neither version.
        VERSION => has_ssl && (level == 0 || nid > TLS1_1_VERSION),
        COMPRESSION => level < 2,
        TICKET => level < 3,
        _ => bits >= minbits,
    }
}

/// OpenSSL's default callback. It takes the level from the context if one is given, and from the
/// `SSL` otherwise.
extern "C" fn default_callback(
    ssl: *const SSL,
    ctx: *const SSL_CTX,
    op: c_int,
    bits: c_int,
    nid: c_int,
    other: *mut c_void,
    _ex: *mut c_void,
) -> c_int {
    // Given neither object, the default answers no.
    if ctx.is_null() && ssl.is_null() {
        return 0;
    }
    let level = match clone_arc(ctx) {
        Some(ctx) => ctx.get().security_level,
        None => clone_arc(ssl).map_or(0, |ssl| ssl.get().security_level),
    };
    c_int::from(default_allows(level, !ssl.is_null(), op, bits, nid, other))
}

const DEFAULT_CALLBACK: SecCallback = default_callback;

/// The getters give NULL when they fail, as `entry!` needs for an error.
impl From<Error> for Option<SecCallback> {
    fn from(_: Error) -> Self {
        None
    }
}

/// One question: the operation, and the `bits`, `nid` and `other` that OpenSSL gives with it.
#[derive(Clone, Copy)]
struct Query {
    op: c_int,
    bits: c_int,
    nid: c_int,
    other: *mut c_void,
}

/// Ask `cb`, or the default when there is none. The caller must not hold a borrow of the `SSL` or
/// the context, because the application may call back into the library.
fn call(
    hook: (Option<SecCallback>, *mut c_void),
    targets: (*const SSL, *const SSL_CTX),
    query: Query,
) -> bool {
    let (cb, ex) = hook;
    let (ssl, ctx) = targets;
    let f: SecCallback = cb.unwrap_or(DEFAULT_CALLBACK);
    // SAFETY: the function has the type that the application gave it, and the arguments are
    // the ones OpenSSL would pass.
    unsafe { f(ssl, ctx, query.op, query.bits, query.nid, query.other, ex) != 0 }
}

entry! {
    pub fn _SSL_CTX_set_security_callback(ctx: *mut SSL_CTX, cb: Option<SecCallback>) {
        // A NULL callback gives the default, which OpenSSL would call through a NULL pointer.
        if let Some(ctx) = clone_arc(ctx) {
            ctx.get_mut().sec_cb = cb;
        }
    }
}

entry! {
    pub fn _SSL_CTX_get_security_callback(ctx: *const SSL_CTX) -> Option<SecCallback> {
        clone_arc(ctx).map(|ctx| {
            let cb = ctx.get().sec_cb;
            cb.unwrap_or(DEFAULT_CALLBACK)
        })
    }
}

entry! {
    pub fn _SSL_set_security_callback(ssl: *mut SSL, cb: Option<SecCallback>) {
        if let Some(ssl) = clone_arc(ssl) {
            ssl.get_mut().sec_cb = cb;
        }
    }
}

entry! {
    pub fn _SSL_get_security_callback(ssl: *const SSL) -> Option<SecCallback> {
        clone_arc(ssl).map(|ssl| {
            let cb = ssl.get().sec_cb;
            cb.unwrap_or(DEFAULT_CALLBACK)
        })
    }
}

entry! {
    pub fn _SSL_CTX_set0_security_ex_data(ctx: *mut SSL_CTX, ex: *mut c_void) {
        if let Some(ctx) = clone_arc(ctx) {
            ctx.get_mut().sec_ex = ex;
        }
    }
}

entry! {
    pub fn _SSL_CTX_get0_security_ex_data(ctx: *const SSL_CTX) -> *mut c_void {
        clone_arc(ctx).map_or(ptr::null_mut(), |ctx| ctx.get().sec_ex)
    }
}

entry! {
    pub fn _SSL_set0_security_ex_data(ssl: *mut SSL, ex: *mut c_void) {
        if let Some(ssl) = clone_arc(ssl) {
            ssl.get_mut().sec_ex = ex;
        }
    }
}

entry! {
    pub fn _SSL_get0_security_ex_data(ssl: *const SSL) -> *mut c_void {
        clone_arc(ssl).map_or(ptr::null_mut(), |ssl| ssl.get().sec_ex)
    }
}

/// The items that one handshake refused, by operation.
#[derive(Clone, Default)]
pub(crate) struct Refusals {
    items: Vec<(c_int, u16)>,
}

impl Refusals {
    fn refuse(&mut self, op: c_int, id: u16) {
        if !self.items.contains(&(op, id)) {
            self.items.push((op, id));
        }
    }

    fn refused(&self, ops: &[c_int], id: u16) -> bool {
        ops.iter().any(|op| self.items.contains(&(*op, id)))
    }

    pub(crate) fn clear(&mut self) {
        self.items.clear();
    }
}

/// One item that a question is about. The `other` argument points at it, as OpenSSL gives it.
#[derive(Clone, Copy)]
enum Item {
    Cipher(&'static SslCipher),
    Group(u16),
    Sigalg(u16),
    Version(u16),
    /// Tickets and compression have no item.
    Plain,
}

impl Item {
    fn id(self) -> u16 {
        match self {
            Self::Cipher(cipher) => cipher.protocol_id(),
            Self::Group(id) | Self::Sigalg(id) | Self::Version(id) => id,
            Self::Plain => 0,
        }
    }

    /// The `bits`, `nid` and `other` that OpenSSL gives for this item. `codepoint` holds the
    /// bytes that `other` points at, when there are some.
    fn args(self, codepoint: &mut [u8; 2]) -> (c_int, c_int, *mut c_void) {
        match self {
            Self::Cipher(cipher) => (
                cipher.bits as c_int,
                0,
                (cipher as *const SslCipher).cast_mut().cast(),
            ),
            Self::Group(id) => {
                *codepoint = id.to_be_bytes();
                // A group without a NID of its own is 0 in OpenSSL, not the unknown-group NID.
                let nid = named_group_to_nid(NamedGroup::from(id))
                    .filter(|nid| nid & 0x0100_0000 == 0)
                    .unwrap_or(0);
                (group_secbits(id), nid, codepoint.as_mut_ptr().cast())
            }
            Self::Sigalg(id) => {
                *codepoint = id.to_be_bytes();
                let (bits, hash) = sigalgs::security_of(id);
                (bits, hash, codepoint.as_mut_ptr().cast())
            }
            Self::Version(version) => (0, c_int::from(version), ptr::null_mut()),
            Self::Plain => (0, 0, ptr::null_mut()),
        }
    }
}

/// The security bits of a group, as OpenSSL's group table has them (`providers/common/capabilities.c`
/// in 4.1, where ML-KEM-768 has 192 bits and ML-KEM-1024 has 256). A group that is not listed has
/// none, so the default callback refuses it above level 0.
fn group_secbits(id: u16) -> c_int {
    match id {
        0x0017 | 0x001d => 128,
        0x0018 | 0x11eb | 0x11ec | 0x0201 => 192,
        0x0019 | 0x11ed | 0x0202 => 256,
        0x001e => 224,
        0x0200 => 128,
        _ => 0,
    }
}

/// The suites that we offer, and that have no entry in our table. They are refused.
fn unknown_suites(ssl: &Ssl) -> Vec<u16> {
    ssl.cipher_suites()
        .iter()
        .filter(|suite| SslCipher::find_by_id(suite.suite()).is_none())
        .map(|suite| u16::from(suite.suite()))
        .collect()
}

/// What a client asks before its first message: every item it may offer.
fn client_queries(ssl: &Ssl) -> Vec<(c_int, Item)> {
    let mut queries = Vec::new();
    // Every version of the method, not only those up to the maximum: the first message is the
    // highest version of the method, as in OpenSSL.
    queries.extend(
        ssl.method
            .client_versions
            .iter()
            .map(|v| (VERSION, Item::Version(u16::from(v.version)))),
    );
    for suite in ssl.cipher_suites() {
        if let Some(cipher) = SslCipher::find_by_id(suite.suite()) {
            queries.push((CIPHER_SUPPORTED, Item::Cipher(cipher)));
            queries.push((CIPHER_CHECK, Item::Cipher(cipher)));
        }
    }
    for group in ssl.get_groups() {
        let id = u16::from(group.name());
        queries.push((CURVE_SUPPORTED, Item::Group(id)));
        queries.push((CURVE_CHECK, Item::Group(id)));
    }
    for id in sigalgs::configured_list(ssl) {
        queries.push((SIGALG_SUPPORTED, Item::Sigalg(id)));
        queries.push((SIGALG_SHARED, Item::Sigalg(id)));
        queries.push((SIGALG_CHECK, Item::Sigalg(id)));
    }
    queries.push((TICKET, Item::Plain));
    for id in sigalgs::configured_list(ssl) {
        queries.push((SIGALG_MASK, Item::Sigalg(id)));
    }
    queries.push((COMPRESSION, Item::Plain));
    queries
}

/// What a server asks after it reads the client hello. The shared items are the ones that both
/// sides have, as OpenSSL asks about them.
fn server_queries(
    ssl: &Ssl,
    peer_ciphers: &[u16],
    peer_groups: &[u16],
    peer_sigalgs: &[u16],
) -> Vec<(c_int, Item)> {
    let mut queries = Vec::new();
    if let Ok(versions) = ssl
        .versions
        .reduce_versions(ssl.method.server_versions, ssl.raw_options)
    {
        queries.extend(
            versions
                .iter()
                .map(|v| (VERSION, Item::Version(u16::from(v.version)))),
        );
    }
    for suite in ssl.cipher_suites() {
        let id = u16::from(suite.suite());
        if let (true, Some(cipher)) = (
            peer_ciphers.contains(&id),
            SslCipher::find_by_id(suite.suite()),
        ) {
            queries.push((CIPHER_SHARED, Item::Cipher(cipher)));
        }
    }
    for group in ssl.get_groups() {
        let id = u16::from(group.name());
        queries.push((CURVE_SUPPORTED, Item::Group(id)));
        if peer_groups.contains(&id) {
            queries.push((CURVE_SHARED, Item::Group(id)));
        }
    }
    for id in sigalgs::configured_list(ssl) {
        queries.push((SIGALG_SUPPORTED, Item::Sigalg(id)));
        if peer_sigalgs.contains(&id) {
            queries.push((SIGALG_SHARED, Item::Sigalg(id)));
        }
        // For the signature of a client certificate, which can use any that we list.
        queries.push((SIGALG_CHECK, Item::Sigalg(id)));
    }
    queries.push((TICKET, Item::Plain));
    for id in sigalgs::configured_list(ssl) {
        queries.push((SIGALG_MASK, Item::Sigalg(id)));
    }
    queries.push((COMPRESSION, Item::Plain));
    queries
}

impl Ssl {
    pub(crate) fn cipher_refused(&self, id: u16) -> bool {
        // The TLS 1.2 suites whose authentication has no allowed signature algorithm are out.
        let masked = match id {
            0xc02f | 0xc030 | 0xcca8 => self.refusals.refused(&[SIGALG_MASK], AUTH_RSA),
            0xc02b | 0xc02c | 0xcca9 => self.refusals.refused(&[SIGALG_MASK], AUTH_ECDSA),
            _ => false,
        };
        masked || self.refusals.refused(&CIPHER_OPS, id)
    }

    /// Whether the first message of a client would be a version that the callback refused.
    /// OpenSSL checks the highest version of the method, as `s->version` is at the start.
    pub(crate) fn start_version_refused(&self) -> bool {
        // The highest version of the method, not of the maximum that the application set.
        let versions = match self.is_server() {
            true => self.method.server_versions,
            false => self.method.client_versions,
        };
        let highest = versions.iter().map(|v| u16::from(v.version)).max();
        highest.is_some_and(|version| self.version_refused(version))
    }

    pub(crate) fn group_refused(&self, id: u16) -> bool {
        self.refusals.refused(&GROUP_OPS, id)
    }

    pub(crate) fn sigalg_refused(&self, id: u16) -> bool {
        self.refusals.refused(&SIGALG_OPS, id)
    }

    pub(crate) fn version_refused(&self, id: u16) -> bool {
        self.refusals.refused(&[VERSION], id)
    }

    /// Whether the callback refused `id` as the cipher suite that the server chose.
    pub(crate) fn cipher_check_refused(&self, id: u16) -> bool {
        self.refusals.refused(&[CIPHER_CHECK], id)
    }

    pub(crate) fn ticket_refused(&self) -> bool {
        self.refusals.refused(&[TICKET], 0)
    }

    /// The groups that a server may choose, for TLS 1.2 (`CURVE_SHARED` applies, as in OpenSSL's
    /// `tls1_shared_group`) or for TLS 1.3 (only `CURVE_SUPPORTED` and `CURVE_CHECK` apply to key
    /// shares, as in OpenSSL's extension parsing).
    pub(crate) fn server_groups(&self, tls13: bool) -> Vec<&'static dyn SupportedKxGroup> {
        let ops: &[c_int] = if tls13 {
            &[CURVE_SUPPORTED, CURVE_CHECK]
        } else {
            &GROUP_OPS
        };
        self.server_groups_for(self.groups.clone(), ops)
    }

    fn server_groups_for(
        &self,
        groups: Vec<&'static dyn SupportedKxGroup>,
        ops: &[c_int],
    ) -> Vec<&'static dyn SupportedKxGroup> {
        groups
            .into_iter()
            .filter(|group| !self.refusals.refused(ops, u16::from(group.name())))
            .collect()
    }

    /// The groups that the callback did not refuse, in the same order.
    pub(crate) fn filter_groups(
        &self,
        groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> Vec<&'static dyn SupportedKxGroup> {
        groups
            .into_iter()
            .filter(|group| !self.group_refused(u16::from(group.name())))
            .collect()
    }

    /// The signature schemes that the callback refused, for the verifier: what we accept from the
    /// peer, and what we offer.
    pub(crate) fn refused_schemes(&self) -> Vec<SignatureScheme> {
        self.scheme_refusals(&SIGALG_OPS)
    }

    /// The schemes that we must not sign with. `SIGALG_CHECK` is only about the peer's signature,
    /// so it does not stop us from signing, as in OpenSSL.
    pub(crate) fn signing_refused_schemes(&self) -> Vec<SignatureScheme> {
        self.scheme_refusals(&[SIGALG_SUPPORTED, SIGALG_SHARED])
    }

    fn scheme_refusals(&self, ops: &[c_int]) -> Vec<SignatureScheme> {
        self.refusals
            .items
            .iter()
            .filter(|(op, _)| ops.contains(op))
            .map(|(_, id)| SignatureScheme::from(*id))
            .collect()
    }
}

impl NotThreadSafe<Ssl> {
    /// Ask the questions for a client, before its first message is made.
    pub(crate) fn plan_client_security(&self) {
        if let Ok(mut failure) = self.get().chain_failure.lock() {
            *failure = None;
        }
        self.get_mut().refusals.clear();
        let queries = client_queries(&self.get());
        let unknown = unknown_suites(&self.get());
        self.ask_and_keep(queries);
        self.refuse_all(CIPHER_SUPPORTED, unknown);
    }

    /// Ask about the versions of a server's method before its first message, as OpenSSL checks the
    /// highest one at the start.
    pub(crate) fn plan_server_start(&self) {
        self.get_mut().refusals.clear();
        let queries: Vec<(c_int, Item)> = self
            .get()
            .method
            .server_versions
            .iter()
            .map(|v| (VERSION, Item::Version(u16::from(v.version))))
            .collect();
        self.ask_and_keep(queries);
    }

    /// Ask the questions for a server, after the client hello is read and before it is answered.
    pub(crate) fn plan_server_security(&self) {
        let (ciphers, groups) = match &self.get().conn {
            ConnState::Accepted(accepted) => {
                let hello = accepted.client_hello();
                let ciphers: Vec<u16> = hello
                    .cipher_suites()
                    .iter()
                    .map(|suite| u16::from(*suite))
                    .collect();
                let groups: Vec<u16> = hello
                    .named_groups()
                    .map(|groups| groups.iter().map(|g| u16::from(*g)).collect())
                    .unwrap_or_default();
                (ciphers, groups)
            }
            _ => return,
        };
        let sigalgs = self.get().hello.signature_algorithms.clone();
        self.get_mut().refusals.clear();
        let queries = server_queries(&self.get(), &ciphers, &groups, &sigalgs);
        let unknown = unknown_suites(&self.get());
        self.ask_and_keep(queries);
        self.refuse_all(CIPHER_SUPPORTED, unknown);
    }

    /// Refuse each of `ids` for `op`.
    fn refuse_all(&self, op: c_int, ids: Vec<u16>) {
        let mut ssl = self.get_mut();
        for id in ids {
            ssl.refusals.refuse(op, id);
        }
    }

    /// Ask each question with no borrow held, then keep the refused answers.
    fn ask_and_keep(&self, queries: Vec<(c_int, Item)>) {
        let (cb, ex, ssl, level) = {
            let ssl = self.get();
            (ssl.sec_cb, ssl.sec_ex, ssl.pointer, ssl.security_level)
        };
        let mask_ids: Vec<u16> = queries
            .iter()
            .filter(|(op, _)| *op == SIGALG_MASK)
            .map(|(_, item)| item.id())
            .collect();
        let mut refused = Vec::new();
        for (op, item) in queries {
            let mut codepoint = [0u8; 2];
            let (bits, nid, other) = item.args(&mut codepoint);
            let query = Query {
                op,
                bits,
                nid,
                other,
            };
            let allowed = match cb {
                Some(_) => call((cb, ex), (ssl.cast_const(), ptr::null()), query),
                None => default_allows(level, true, op, bits, nid, other),
            };
            if !allowed {
                refused.push((op, item.id()));
            }
        }
        // As in OpenSSL's `ssl_set_sig_mask`: an authentication type is off unless some
        // configured signature algorithm of that type is allowed.
        let allowed_for = |auth: u16| {
            mask_ids
                .iter()
                .filter(|id| auth_type(**id) == Some(auth))
                .any(|id| !refused.contains(&(SIGALG_MASK, *id)))
        };
        let masked: Vec<u16> = [AUTH_RSA, AUTH_ECDSA]
            .into_iter()
            .filter(|auth| !allowed_for(*auth))
            .collect();
        let mut ssl = self.get_mut();
        for (op, id) in refused {
            ssl.refusals.refuse(op, id);
        }
        for auth in masked {
            ssl.refusals.refuse(SIGALG_MASK, auth);
        }
    }
}

/// The authentication type of a signature algorithm, for `ssl_set_sig_mask`.
fn auth_type(codepoint: u16) -> Option<u16> {
    match codepoint {
        0x0201 | 0x0301 | 0x0401 | 0x0501 | 0x0601 | 0x0804 | 0x0805 | 0x0806 | 0x0809 | 0x080a
        | 0x080b => Some(AUTH_RSA),
        0x0203 | 0x0303 | 0x0403 | 0x0503 | 0x0603 | 0x0807 | 0x0808 => Some(AUTH_ECDSA),
        _ => None,
    }
}

/// The candidates that the security callback allows as `SSL_SECOP_CIPHER_SUPPORTED`, in order.
pub(crate) fn supported_ciphers(
    object: &NotThreadSafe<Ssl>,
    candidates: Vec<&'static SslCipher>,
) -> Vec<&'static SslCipher> {
    let (cb, ex, ssl) = {
        let ssl = object.get();
        (ssl.sec_cb, ssl.sec_ex, ssl.pointer)
    };
    candidates
        .into_iter()
        .filter(|cipher| {
            let mut codepoint = [0u8; 2];
            let (bits, nid, other) = Item::Cipher(cipher).args(&mut codepoint);
            call(
                (cb, ex),
                (ssl.cast_const(), ptr::null()),
                Query {
                    op: CIPHER_SUPPORTED,
                    bits,
                    nid,
                    other,
                },
            )
        })
        .collect()
}

/// Where a certificate is loaded.
#[derive(Clone, Copy)]
pub(crate) enum LoadTarget {
    Ctx(*const SSL_CTX),
    Ssl(*const SSL),
}

/// A parsed certificate, with the security bits of its key. A key and its chain keep these, because
/// parsing takes longer than the rest of a resumed handshake.
#[derive(Debug)]
pub(crate) struct CheckedCert {
    x509: OwnedX509,
    bits: c_int,
}

// SAFETY: we only read the certificate, and libcrypto's reference counts and caches are thread safe.
// The application's callback gets it too. As in OpenSSL, that is one object for all connections.
unsafe impl Send for CheckedCert {}
unsafe impl Sync for CheckedCert {}

impl CheckedCert {
    pub(crate) fn new(x509: OwnedX509) -> Self {
        let bits = match x509.public_key() {
            // SAFETY: the key is ours.
            Some(key) => unsafe { openssl_sys::EVP_PKEY_get_security_bits(key.borrow_ref()) },
            None => -1,
        };
        Self { x509, bits }
    }

    /// None if it does not parse.
    pub(crate) fn parse(der: &[u8]) -> Option<Self> {
        OwnedX509::parse_der(der).map(Self::new)
    }
}

/// The reason for which the callback refuses `cert`, if it does.
fn refusal_of(hook: Hook, targets: Targets, cert: &CheckedCert, is_ee: bool) -> Option<c_int> {
    let (op, reason) = match is_ee {
        true => (EE_KEY, EE_KEY_TOO_SMALL),
        false => (CA_KEY, CA_KEY_TOO_SMALL),
    };
    let x509 = cert.x509.borrow_ref().cast();
    let query = Query {
        op,
        bits: cert.bits,
        nid: 0,
        other: x509,
    };
    if !call(hook, targets, query) {
        return Some(reason);
    }
    // SAFETY: no arguments.
    if unsafe { OpenSSL_version_num() } < 0x3050_0000 {
        return check_digest(hook.0, hook.1, targets, x509);
    }
    None
}

/// The first certificate of `ders` that the callback refuses, with OpenSSL's reason. The first
/// is the end entity when `ee_first` is set, and every other one is a CA certificate. A certificate
/// that does not parse is an error.
fn first_refusal(
    hook: Hook,
    targets: Targets,
    ders: &[&[u8]],
    ee_first: bool,
) -> Result<Option<c_int>, Error> {
    for (index, der) in ders.iter().enumerate() {
        let cert =
            CheckedCert::parse(der).ok_or_else(|| Error::ssl(error::from_lib(error::LIB_ASN1)))?;
        if let Some(reason) = refusal_of(hook, targets, &cert, index == 0 && ee_first) {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}

/// `ssl_security_cert_chain`, for a chain that `ssl` is about to send: OpenSSL's reason if the
/// callback refuses it. The callback, or the level, is the one of this moment. The caller must hold
/// no borrow of the `SSL`.
///
/// `known` has the certificates that are parsed already, with their encodings. Others, such as those
/// of an extra chain, are parsed here.
pub(crate) fn refusal_of_chain(
    ssl: *const SSL,
    chain: &[CertificateDer<'_>],
    known: &[(CertificateDer<'static>, CheckedCert)],
) -> Option<c_int> {
    // Without the object nothing can be asked, so nothing is allowed.
    let Ok((hook, targets)) = targets_of(LoadTarget::Ssl(ssl)) else {
        return Some(EE_KEY_TOO_SMALL);
    };
    for (index, der) in chain.iter().enumerate() {
        let parsed;
        let cert = match known.iter().find(|(known, _)| known == der) {
            Some((_, cert)) => cert,
            None => match CheckedCert::parse(der.as_ref()) {
                Some(cert) => {
                    parsed = cert;
                    &parsed
                }
                // A chain that cannot be checked is refused, not let through.
                None => return Some(error::from_lib(error::LIB_ASN1)),
            },
        };
        if let Some(reason) = refusal_of(hook, targets, cert, index == 0) {
            return Some(reason);
        }
    }
    None
}

/// The callback and its extra data, and the `SSL` and context that are given to it.
type Hook = (Option<SecCallback>, *mut c_void);
type Targets = (*const SSL, *const SSL_CTX);

fn targets_of(target: LoadTarget) -> Result<(Hook, Targets), Error> {
    match target {
        LoadTarget::Ctx(ctx) => {
            let object = clone_arc(ctx).ok_or_else(Error::null_pointer)?;
            let (cb, ex) = {
                let object = object.get();
                (object.sec_cb, object.sec_ex)
            };
            Ok(((cb, ex), (ptr::null(), ctx)))
        }
        LoadTarget::Ssl(ssl) => {
            let object = clone_arc(ssl).ok_or_else(Error::null_pointer)?;
            let (cb, ex) = {
                let object = object.get();
                (object.sec_cb, object.sec_ex)
            };
            Ok(((cb, ex), (ssl, ptr::null())))
        }
    }
}

/// Check the certificates an application loads, as OpenSSL's `ssl_security_cert` does. The first
/// is the end entity, and the others are CA certificates. A refusal is an error.
pub(crate) fn check_certs(target: LoadTarget, certs: &[&[u8]]) -> Result<(), Error> {
    let (hook, targets) = targets_of(target)?;
    match first_refusal(hook, targets, certs, true)? {
        Some(reason) => Err(Error::ssl(reason)),
        None => Ok(()),
    }
}

/// Check certificates that are added as CA certificates of a chain, as `ssl_cert_add0_chain_cert`
/// and `ssl_cert_set0_chain` do.
pub(crate) fn check_ca(target: LoadTarget, certs: &[&[u8]]) -> Result<(), Error> {
    let (hook, targets) = targets_of(target)?;
    match first_refusal(hook, targets, certs, false)? {
        Some(reason) => Err(Error::ssl(reason)),
        None => Ok(()),
    }
}

/// `ssl_security_cert_sig`: the digest of a certificate's signature, as OpenSSL 3.0 asks for it.
/// A self-signed certificate is not checked.
fn check_digest(
    cb: Option<SecCallback>,
    ex: *mut c_void,
    targets: (*const SSL, *const SSL_CTX),
    cert: *mut c_void,
) -> Option<c_int> {
    let x509 = cert.cast::<X509>();
    // SAFETY: `cert` is the certificate that the caller holds.
    if unsafe { X509_get_extension_flags(x509) } & EXFLAG_SS != 0 {
        return None;
    }
    let (mut mdnid, mut pknid, mut secbits, mut flags) = (0, 0, 0, 0u32);
    let found =
        unsafe { X509_get_signature_info(x509, &mut mdnid, &mut pknid, &mut secbits, &mut flags) };
    if found != 1 {
        secbits = -1;
    }
    // A digest that is not defined leaves the signature's own NID.
    let nid = if mdnid == 0 { pknid } else { mdnid };
    let query = Query {
        op: CA_MD,
        bits: secbits,
        nid,
        other: cert,
    };
    match call((cb, ex), targets, query) {
        true => None,
        false => Some(CA_MD_TOO_WEAK),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{_SSL_CTX_free, _SSL_CTX_new, _SSL_free, _SSL_new, _TLS_method};
    use rustls::CipherSuite;

    #[test]
    fn level_zero_allows_everything_but_weak_dh() {
        let cipher = SslCipher::find_by_id(CipherSuite::TLS_PSK_WITH_AES_128_GCM_SHA256).unwrap();
        let other = (cipher as *const SslCipher).cast();
        assert!(default_allows(0, false, CIPHER_SHARED, 128, 0, other));
        assert!(default_allows(0, false, VERSION, 0, 0x0301, ptr::null()));
        assert!(!default_allows(0, false, TMP_DH, 79, 0, ptr::null()));
        assert!(default_allows(0, false, TMP_DH, 80, 0, ptr::null()));
    }

    #[test]
    fn levels_set_the_least_bits() {
        assert_eq!(min_bits(2), 112);
        assert_eq!(min_bits(-1), 0);
        assert_eq!(min_bits(9), 256);
        assert!(!default_allows(2, false, EE_KEY, 80, 0, ptr::null()));
        assert!(default_allows(2, false, EE_KEY, 112, 0, ptr::null()));
    }

    #[test]
    fn version_needs_an_ssl_above_level_zero() {
        assert!(!default_allows(2, false, VERSION, 0, 0x0303, ptr::null()));
        assert!(default_allows(2, true, VERSION, 0, 0x0303, ptr::null()));
        assert!(!default_allows(1, true, VERSION, 0, 0x0301, ptr::null()));
        assert!(default_allows(0, true, VERSION, 0, 0x0301, ptr::null()));
    }

    #[test]
    fn tickets_and_compression_stop_at_their_levels() {
        assert!(default_allows(2, false, TICKET, 0, 0, ptr::null()));
        assert!(!default_allows(3, false, TICKET, 0, 0, ptr::null()));
        assert!(default_allows(1, false, COMPRESSION, 0, 0, ptr::null()));
        assert!(!default_allows(2, false, COMPRESSION, 0, 0, ptr::null()));
    }

    #[test]
    fn level_three_needs_forward_secrecy_for_tls12() {
        let rsa = SslCipher::find_by_id(CipherSuite::TLS_PSK_WITH_AES_128_GCM_SHA256).unwrap();
        let ecdhe =
            SslCipher::find_by_id(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256).unwrap();
        let tls13 = SslCipher::find_by_id(CipherSuite::TLS13_AES_128_GCM_SHA256).unwrap();
        assert!(!default_allows(
            3,
            false,
            CIPHER_SHARED,
            128,
            0,
            (rsa as *const SslCipher).cast()
        ));
        assert!(default_allows(
            3,
            false,
            CIPHER_SHARED,
            128,
            0,
            (ecdhe as *const SslCipher).cast()
        ));
        assert!(default_allows(
            3,
            false,
            CIPHER_SHARED,
            128,
            0,
            (tls13 as *const SslCipher).cast()
        ));
        // no cipher at all is refused, which is not a crash
        assert!(!default_allows(
            3,
            false,
            CIPHER_SHARED,
            128,
            0,
            ptr::null()
        ));
    }

    #[test]
    fn refusals_are_kept_once_per_item() {
        let mut refusals = Refusals::default();
        refusals.refuse(CURVE_SHARED, 0x001d);
        refusals.refuse(CURVE_SHARED, 0x001d);
        assert_eq!(refusals.items.len(), 1);
        assert!(refusals.refused(&GROUP_OPS, 0x001d));
        assert!(!refusals.refused(&GROUP_OPS, 0x0017));
        refusals.clear();
        assert!(!refusals.refused(&GROUP_OPS, 0x001d));
    }

    #[test]
    #[cfg(not(miri))]
    fn the_getter_gives_a_callable_default() {
        let ctx = _SSL_CTX_new(_TLS_method());
        let cb = _SSL_CTX_get_security_callback(ctx).expect("a default");
        // level 2 is the default: a 1024-bit key is refused, a 2048-bit key is not
        let null = ptr::null_mut();
        assert_eq!(
            unsafe { cb(ptr::null(), ctx, EE_KEY, 80, 0, null, null) },
            0
        );
        assert_eq!(
            unsafe { cb(ptr::null(), ctx, EE_KEY, 112, 0, null, null) },
            1
        );
        assert!(_SSL_CTX_get_security_callback(ptr::null()).is_none());
        _SSL_CTX_free(ctx);
    }

    #[test]
    #[cfg(not(miri))]
    fn a_callback_that_is_set_is_the_one_returned() {
        unsafe extern "C" fn refuse(
            _: *const SSL,
            _: *const SSL_CTX,
            _: c_int,
            _: c_int,
            _: c_int,
            _: *mut c_void,
            _: *mut c_void,
        ) -> c_int {
            0
        }
        let ctx = _SSL_CTX_new(_TLS_method());
        let ssl = _SSL_new(ctx);
        let refuse_addr = refuse as SecCallback as usize;
        _SSL_CTX_set_security_callback(ctx, Some(refuse));
        _SSL_set_security_callback(ssl, Some(refuse));
        let is_refuse = |cb: Option<SecCallback>| cb.is_some_and(|cb| cb as usize == refuse_addr);
        assert!(is_refuse(_SSL_CTX_get_security_callback(ctx)));
        assert!(is_refuse(_SSL_get_security_callback(ssl)));
        // a NULL callback is the default again
        _SSL_set_security_callback(ssl, None);
        assert!(_SSL_get_security_callback(ssl).is_some());
        assert!(!is_refuse(_SSL_get_security_callback(ssl)));
        _SSL_free(ssl);
        _SSL_CTX_free(ctx);
    }

    #[test]
    #[cfg(not(miri))]
    fn ex_data_round_trips_and_null_is_ignored() {
        let mut value = 7u32;
        let ptr_value = ptr::addr_of_mut!(value).cast::<c_void>();
        let ctx = _SSL_CTX_new(_TLS_method());
        _SSL_CTX_set0_security_ex_data(ctx, ptr_value);
        assert_eq!(_SSL_CTX_get0_security_ex_data(ctx), ptr_value);
        _SSL_CTX_set0_security_ex_data(ptr::null_mut(), ptr_value);
        assert!(_SSL_CTX_get0_security_ex_data(ptr::null()).is_null());
        assert_eq!(_SSL_get0_security_ex_data(ptr::null()), ptr::null_mut());
        assert!(_SSL_get_security_callback(ptr::null()).is_none());
        _SSL_CTX_free(ctx);
    }
}
