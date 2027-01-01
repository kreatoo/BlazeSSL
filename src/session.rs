//! What an `SSL_SESSION` holds, beyond what the server's cache needs.
//!
//! A client's rustls session values are opaque and cannot be serialised in 0.23, but they can be
//! kept in memory, here. They have no accessors for the ticket and the TLS 1.2 session id, which
//! OpenSSL shows, so those are read from their `Debug` output.

use core::ffi::{c_char, c_int, c_long, c_ulong, c_void};
use core::fmt::{self, Write};
use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};
use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::sync::{Arc, Mutex, OnceLock};

use rustls::client::{Tls12ClientSessionValue, Tls13ClientSessionValue};

use crate::cache::TimeBase;
use crate::libcrypto;
use crate::libcrypto::evp_pkey::EvpPkey;
use crate::libcrypto::ex_data::ExData;
use crate::libcrypto::types;
use crate::libcrypto::x509::{OwnedX509, OwnedX509Stack};
use crate::not_thread_safe::Shared;
use crate::{SslCipher, SslSession};

pub(crate) const TLS1_2: c_int = 0x0303;
pub(crate) const TLS1_3: c_int = 0x0304;

/// A TLS 1.3 ticket, which rustls lets us offer once.
///
/// Copies of a session share it.
pub type Ticket13 = Arc<Mutex<Option<Tls13ClientSessionValue>>>;

/// What a client needs to resume.
#[derive(Clone)]
pub enum ClientValue {
    Tls12(Tls12ClientSessionValue),
    Tls13(Ticket13),
}

impl ClientValue {
    pub(crate) fn spent(&self) -> bool {
        match self {
            Self::Tls12(_) => false,
            Self::Tls13(slot) => slot.lock().map(|slot| slot.is_none()).unwrap_or(true),
        }
    }

    pub fn version(&self) -> c_int {
        match self {
            Self::Tls12(_) => TLS1_2,
            Self::Tls13(_) => TLS1_3,
        }
    }
}

/// The names a connection asked for and checked. A session is only offered for the same ones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    pub sni: Option<String>,
    /// From `SSL_set1_host` and friends.
    pub expected: Vec<Vec<u8>>,
    /// From `X509_VERIFY_PARAM_set1_email`.
    pub email: Option<Vec<u8>>,
    /// From `SSL_set_hostflags`.
    pub host_flags: u32,
    /// The TLSA records of DANE, as `SslDane::fingerprint` gives them. Empty when DANE is off, so
    /// that a session made with other records, or without DANE, is not offered.
    pub dane: Vec<u8>,
}

/// The fields of an `SSL_SESSION` that the server's cache does not use.
pub struct SessionExtra {
    pub version: c_int,
    pub cipher: *const SslCipher,
    /// An `X509_V_*` value.
    pub verify_result: c_long,
    pub not_resumable: bool,
    pub hostname: Option<CString>,
    pub ticket: Vec<u8>,
    pub ticket_lifetime_hint: c_ulong,
    pub alpn: Vec<u8>,
    pub max_early_data: u32,
    pub peer: Option<OwnedX509>,
    pub peer_chain: Option<OwnedX509Stack>,
    /// The raw public key of the peer, when it sent one instead of a certificate.
    pub peer_rpk: Option<EvpPkey>,
    /// Made when the application first gets to see the session, because that calls it.
    pub ex_data: ExData,
    pub client: Option<ClientValue>,
    pub names: Names,
    /// Made by a client for a handshake that has not finished.
    pub fresh: bool,
    /// Made by or for a client.
    pub is_client: bool,
    /// What names it in the encoding of a client's session.
    pub token: Option<[u8; 32]>,
    /// Whether a client's TLS 1.2 session used the extended master secret. A server's is in its
    /// encoding, where `extended_master_secret` reads it.
    pub extended_ms: bool,
    /// From `SSL_SESSION_set1_master_key`. It is what `master_key` returns, and the secret when the
    /// session is used as an external PSK.
    pub application_master_key: Option<Vec<u8>>,
    /// From `SSL_SESSION_set1_ticket_appdata`, or the callback of a ticket. It is in the ticket.
    pub ticket_appdata: Option<Vec<u8>>,
    /// The maximum fragment length code of the client's connection that made the session, or 0.
    pub max_fragment: u8,
}

impl Default for SessionExtra {
    fn default() -> Self {
        Self {
            version: 0,
            cipher: ptr::null(),
            verify_result: 0,
            not_resumable: false,
            hostname: None,
            ticket: Vec::new(),
            ticket_lifetime_hint: 0,
            alpn: Vec::new(),
            max_early_data: 0,
            peer: None,
            peer_chain: None,
            peer_rpk: None,
            ex_data: ExData::default(),
            client: None,
            names: Names::default(),
            fresh: false,
            is_client: false,
            token: None,
            extended_ms: false,
            application_master_key: None,
            ticket_appdata: None,
            max_fragment: 0,
        }
    }
}

impl SslSession {
    /// An empty session, as `SSL_SESSION_new` makes.
    pub(crate) fn empty(context: Vec<u8>, time_out: u64) -> Self {
        Self::new(Vec::new(), Vec::new(), context, TimeBase::now(), time_out)
    }

    pub(crate) fn is_resumable(&self) -> bool {
        !self.extra.not_resumable
            && (!self.id.is_empty() || !self.extra.ticket.is_empty())
            && !self.extra.client.as_ref().is_some_and(ClientValue::spent)
    }

    /// The TLS 1.2 master secret, which OpenSSL calls the master key. Only a server's session has
    /// it: rustls keeps a client's secret where nothing can read it.
    pub(crate) fn master_key(&self) -> Option<Vec<u8>> {
        if let Some(key) = &self.extra.application_master_key {
            return Some(key.clone());
        }
        if self.extra.is_client {
            return None;
        }
        let parsed = ServerValue::parse(&self.value);
        let is_tls12 = c_int::from(parsed.version) == TLS1_2;
        (is_tls12 && !parsed.master_secret.is_empty()).then(|| parsed.master_secret.to_vec())
    }

    /// The master key and the hash of the cipher, which is what the session is as an external PSK.
    /// OpenSSL takes both from the session. Without a key there is nothing, because anyone could
    /// use an empty one. OpenSSL allows that.
    pub(crate) fn psk_parts(&self) -> Option<(Vec<u8>, rustls::crypto::hash::HashAlgorithm)> {
        let cipher = unsafe { self.extra.cipher.as_ref() }?;
        let hash = crate::psk::hash_of(cipher)?;
        // Only one that was set, and not the secret of a TLS 1.2 session.
        let key = self.extra.application_master_key.clone();
        let key = key.filter(|key| !key.is_empty())?;
        Some((key, hash))
    }

    pub(crate) fn extended_master_secret(&self) -> bool {
        match self.extra.is_client {
            true => self.extra.extended_ms,
            false => ServerValue::parse(&self.value).extended_ms,
        }
    }

    /// Everything but the application's data.
    pub(crate) fn duplicate(&self) -> Self {
        let extra = &self.extra;
        let mut copy = Self::new(
            self.id.clone(),
            self.value.clone(),
            self.context.clone(),
            self.creation_time,
            self.time_out,
        );
        copy.extra = SessionExtra {
            version: extra.version,
            cipher: extra.cipher,
            verify_result: extra.verify_result,
            not_resumable: extra.not_resumable,
            hostname: extra.hostname.clone(),
            ticket: extra.ticket.clone(),
            ticket_lifetime_hint: extra.ticket_lifetime_hint,
            alpn: extra.alpn.clone(),
            max_early_data: extra.max_early_data,
            peer: extra.peer.as_ref().map(|peer| {
                // SAFETY: `peer` is a certificate that we hold, so its pointer is valid here.
                unsafe { OwnedX509::new_incref(peer.borrow_ref()) }
            }),
            peer_chain: extra.peer_chain.clone(),
            peer_rpk: extra.peer_rpk.clone(),
            ex_data: ExData::default(),
            client: extra.client.clone(),
            names: extra.names.clone(),
            fresh: extra.fresh,
            is_client: extra.is_client,
            token: None,
            extended_ms: extra.extended_ms,
            application_master_key: extra.application_master_key.clone(),
            ticket_appdata: extra.ticket_appdata.clone(),
            max_fragment: extra.max_fragment,
        };
        copy
    }

    /// Keep the peer's certificates, leaf first, as OpenSSL stores them.
    pub(crate) fn set_peer(&mut self, chain: &[Vec<u8>], peer_is_client: bool) {
        let Some(leaf) = chain.first().and_then(|der| OwnedX509::parse_der(der)) else {
            return;
        };
        // A server's chain leaves out the client's certificate itself.
        let skip = usize::from(peer_is_client);
        let mut stack = OwnedX509Stack::empty();
        for der in chain.iter().skip(skip) {
            if let Some(cert) = OwnedX509::parse_der(der) {
                stack.push(&cert);
            }
        }
        self.extra.peer = Some(leaf);
        self.extra.peer_chain = Some(stack);
    }

    pub(crate) fn hostname_pointer(&self) -> *const c_char {
        self.extra
            .hostname
            .as_ref()
            .map(|name| name.as_ptr())
            .unwrap_or_else(ptr::null)
    }
}

/// Make the application's data for `session`, if it has none yet.
///
/// This calls the application, so nothing may be locked or borrowed.
pub(crate) fn ensure_ex_data(session: &Arc<Shared<SslSession>>) -> bool {
    if session.get().extra.ex_data.is_initialised() {
        return true;
    }
    // SAFETY: the pointer is to `session`, which holds the ExData, so it is valid while that is.
    let owner = Arc::as_ptr(session) as *mut c_void;
    let Some(ex_data) = (unsafe { ExData::new_ssl_session(owner) }) else {
        return false;
    };
    let spare = {
        let mut inner = session.get_mut();
        match inner.extra.ex_data.is_initialised() {
            true => Some(ex_data),
            false => {
                inner.extra.ex_data = ex_data;
                None
            }
        }
    };
    drop(spare);
    true
}

/// `SSL_SESSION_dup`, and the copies made for each TLS 1.3 ticket.
///
/// This calls the application, so nothing may be locked or borrowed.
pub(crate) fn duplicate(session: &Arc<Shared<SslSession>>) -> Option<Arc<Shared<SslSession>>> {
    let (copy, data) = {
        let inner = session.get();
        let data = &inner.extra.ex_data;
        (inner.duplicate(), data.is_initialised().then(|| data.raw()))
    };
    let copy = shared(copy);
    if !ensure_ex_data(&copy) {
        return None;
    }
    if let Some(data) = data {
        if !copy.get_mut().extra.ex_data.dup_from(data) {
            return None;
        }
    }
    Some(copy)
}

/// What `SSL_SESSION` shows of a session that a rustls server serialised.
#[derive(Debug, Default, PartialEq, Eq)]
struct ServerValue<'a> {
    sni: Option<&'a [u8]>,
    version: u16,
    cipher: u16,
    master_secret: &'a [u8],
    extended_ms: bool,
    client_certificates: Vec<&'a [u8]>,
    alpn: &'a [u8],
    max_fragment: u8,
}

impl<'a> ServerValue<'a> {
    /// The format is `ServerSessionValue` of rustls 0.23, in `msgs/persist.rs`. What cannot be
    /// read is left empty.
    fn parse(value: &'a [u8]) -> Self {
        let mut parsed = Self::default();
        let _ = parsed.read(&mut Reader(value));
        parsed
    }

    fn read(&mut self, r: &mut Reader<'a>) -> Option<()> {
        if r.number(1)? == 1 {
            self.sni = Some(r.vector(1)?);
        }
        self.version = r.number(2)? as u16;
        self.cipher = r.number(2)? as u16;
        self.master_secret = r.vector(1)?;
        self.extended_ms = r.number(1)? == 1;
        if r.number(1)? == 1 {
            let mut chain = Reader(r.vector(3)?);
            while !chain.0.is_empty() {
                self.client_certificates.push(chain.vector(3)?);
            }
        }
        if r.number(1)? == 1 {
            self.alpn = r.vector(1)?;
        }
        // The fields after the ALPN protocol are not needed, except the fragment length code.
        r.vector(2)?; // application data
        r.bytes(8)?; // creation time
        r.bytes(4)?; // age obfuscation offset
        self.max_fragment = r.number(1)? as u8;
        Some(())
    }
}

/// Reads the integers and vectors of the TLS encoding.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = (self.0.get(..len)?, self.0.get(len..)?);
        self.0 = rest;
        Some(head)
    }

    fn number(&mut self, len: usize) -> Option<usize> {
        Some(
            self.bytes(len)?
                .iter()
                .fold(0, |n, b| (n << 8) | usize::from(*b)),
        )
    }

    /// A vector whose length takes `len` bytes.
    fn vector(&mut self, len: usize) -> Option<&'a [u8]> {
        let len = self.number(len)?;
        self.bytes(len)
    }
}

pub(crate) fn is_tls12_value(value: &[u8]) -> bool {
    c_int::from(ServerValue::parse(value).version) == TLS1_2
}

pub(crate) fn has_client_certificate(value: &[u8]) -> bool {
    !ServerValue::parse(value).client_certificates.is_empty()
}

impl SslSession {
    /// The maximum fragment length code of the session, or 0 for none.
    pub(crate) fn max_fragment_code(&self) -> u8 {
        if self.extra.max_fragment != 0 || self.extra.client.is_some() {
            return self.extra.max_fragment;
        }
        ServerValue::parse(&self.value).max_fragment
    }

    /// Fill in what a server's `value` says, so that a new-session callback can see it.
    pub(crate) fn describe_server_value(&mut self, keep_server_name: bool) {
        let value = std::mem::take(&mut self.value);
        let parsed = ServerValue::parse(&value);
        self.extra.version = parsed.version.into();
        self.extra.cipher = SslCipher::find_by_id(rustls::CipherSuite::from(parsed.cipher))
            .map_or_else(ptr::null, |cipher| cipher as *const SslCipher);
        self.extra.alpn = parsed.alpn.to_vec();
        self.extra.hostname = parsed
            .sni
            .filter(|_| keep_server_name)
            .and_then(|name| CString::new(name).ok());
        let chain: Vec<Vec<u8>> = parsed
            .client_certificates
            .iter()
            .map(|der| der.to_vec())
            .collect();
        self.set_peer(&chain, true);
        self.value = value;
    }
}

/// Overwrite a secret, in a way that the compiler does not remove.
pub(crate) fn wipe(secret: &mut [u8]) {
    for byte in secret.iter_mut() {
        // SAFETY: a reference is valid to write through.
        unsafe { ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

impl Drop for SslSession {
    fn drop(&mut self) {
        wipe(&mut self.value);
        if let Some(key) = self.extra.application_master_key.as_mut() {
            wipe(key);
        }
    }
}

/// A new `SSL_SESSION`. All are made with this.
pub(crate) fn shared(session: SslSession) -> Arc<Shared<SslSession>> {
    Arc::new(Shared::with_last(session, free_moved))
}

/// `SSL_SESSION_free`.
pub(crate) fn release(session: Arc<Shared<SslSession>>) {
    // If this is the only reference, no other thread can make another one.
    if Arc::strong_count(&session) == 1 {
        free_application_data(&session);
    }
}

/// Let the application free its data while the session can still be used: its callback may call
/// `SSL_SESSION` functions, which take and release references.
fn free_application_data(session: &Arc<Shared<SslSession>>) {
    // The callbacks can still read the data, so it stays where it is until they are done.
    let data = session.get().extra.ex_data.raw();
    let initialised = session.get().extra.ex_data.is_initialised();
    if initialised {
        // SAFETY: the session keeps its data until `forget`, which does not free it again.
        unsafe { ExData::free_session_data(Arc::as_ptr(session) as *mut c_void, data) };
        session.get_mut().extra.ex_data.forget();
    }
}

/// The same, when the last reference was released in some other way.
///
/// The memory of the session is going away, and references to it cannot be taken again. So the
/// callbacks get the session at a new address.
fn free_moved(session: &mut SslSession) {
    if !session.extra.ex_data.is_initialised() {
        return;
    }
    let moved = std::mem::replace(session, SslSession::empty(Vec::new(), 0));
    free_application_data(&Arc::new(Shared::new(moved)));
}

/// The start of the encoding of a client's session.
const CLIENT_MAGIC: &[u8] = b"rustlscl";
/// The most client sessions that `i2d_SSL_SESSION` keeps, as many as a server's cache holds.
const ENCODED_CAPACITY: usize = 1024 * 20;

type Token = [u8; 32];

/// The client sessions that were encoded.
///
/// What rustls needs to resume them cannot be serialised, so the encoding only names a copy that
/// is kept here. It can be decoded in this process, until the session expires or `ENCODED_CAPACITY`
/// sessions were encoded after it.
#[derive(Default)]
struct Encoded {
    sessions: HashMap<Token, (u64, SslSession)>,
    order: BTreeMap<u64, Token>,
    sequence: u64,
}

// SAFETY: the pointers in a session are to certificates, which OpenSSL counts references to
// atomically, and to static ciphers. These sessions have no application data.
unsafe impl Send for Encoded {}

impl Encoded {
    fn lock() -> std::sync::MutexGuard<'static, Self> {
        static ENCODED: OnceLock<Mutex<Encoded>> = OnceLock::new();
        ENCODED
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    /// Keep `session`, and return what had to make room, to be dropped without the lock.
    fn insert(&mut self, token: Token, session: SslSession, capacity: usize) -> Vec<SslSession> {
        let mut dropped = Vec::new();
        dropped.extend(self.remove(&token));
        self.sequence += 1;
        self.order.insert(self.sequence, token);
        self.sessions.insert(token, (self.sequence, session));

        let now = TimeBase::now();
        while let Some((_, oldest)) = self.order.first_key_value() {
            let expired = self
                .sessions
                .get(oldest)
                .is_some_and(|(_, session)| session.expired(now));
            if self.sessions.len() <= capacity && !expired {
                break;
            }
            let oldest = *oldest;
            dropped.extend(self.remove(&oldest));
        }
        dropped
    }

    fn remove(&mut self, token: &Token) -> Option<SslSession> {
        let (sequence, session) = self.sessions.remove(token)?;
        self.order.remove(&sequence);
        Some(session)
    }
}

/// `i2d_SSL_SESSION` of a client's session.
pub(crate) fn encode_client(session: &Shared<SslSession>) -> Option<Vec<u8>> {
    let (token, copy) = {
        let mut inner = session.get_mut();
        let token = match inner.extra.token {
            Some(token) => token,
            None => {
                let mut token = Token::default();
                if !libcrypto::random(&mut token) {
                    return None;
                }
                inner.extra.token = Some(token);
                token
            }
        };
        let mut copy = inner.duplicate();
        copy.extra.token = Some(token);
        (token, copy)
    };
    let dropped = Encoded::lock().insert(token, copy, ENCODED_CAPACITY);
    drop(dropped);
    Some([CLIENT_MAGIC, &token].concat())
}

/// `d2i_SSL_SESSION` of what `encode_client` made: `None` if this is not such an encoding, and
/// `Some(None)` if this process has no session for it.
pub(crate) fn decode_client(encoded: &[u8]) -> Option<(Option<SslSession>, usize)> {
    let rest = encoded.strip_prefix(CLIENT_MAGIC)?;
    let token: Token = rest.get(..32)?.try_into().ok()?;
    let session = Encoded::lock().sessions.get(&token).map(|(_, session)| {
        let mut copy = session.duplicate();
        copy.extra.token = Some(token);
        // The bytes do not say that a session may not be resumed, in OpenSSL too.
        copy.extra.not_resumable = false;
        copy
    });
    let session = session.filter(|session| !session.expired(TimeBase::now()));
    Some((session, CLIENT_MAGIC.len() + 32))
}

/// Text up to the server's certificates, which come after what we need, and take long to format.
struct UntilCertificates(String);

impl Write for UntilCertificates {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if text == "server_cert_chain" {
            return Err(fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

/// The session id and ticket in the `Debug` output of a rustls session value.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ValueFields {
    pub session_id: Vec<u8>,
    pub ticket: Vec<u8>,
    pub lifetime_secs: u32,
    pub extended_ms: bool,
}

impl ValueFields {
    pub fn read(value: &impl fmt::Debug) -> Self {
        let mut out = UntilCertificates(String::new());
        // An error only means that it stopped there.
        let _ = write!(out, "{value:?}");
        Self::parse(&out.0)
    }

    fn parse(debug: &str) -> Self {
        // Certificates and secrets are printed as hex or not at all, so these names are unique.
        let field = |name: &str| {
            let start = debug.find(name)? + name.len();
            let rest = &debug[start..];
            let end = rest.find([',', ' ', '}']).unwrap_or(rest.len());
            Some(&rest[..end])
        };
        Self {
            session_id: field("session_id: ").map(unhex).unwrap_or_default(),
            ticket: field("ClientSessionCommon { ticket: ")
                .map(unhex)
                .unwrap_or_default(),
            lifetime_secs: field("lifetime_secs: ")
                .and_then(|text| text.parse().ok())
                .unwrap_or_default(),
            extended_ms: field("extended_ms: ") == Some("true"),
        }
    }
}

fn unhex(text: &str) -> Vec<u8> {
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// As OpenSSL names a session that has a ticket.
pub(crate) fn sha256(data: &[u8]) -> Vec<u8> {
    libcrypto::sha256(data).to_vec()
}

impl SessionExtra {
    /// Gives the session the peer's raw key, once. A key that is set is never replaced, because the
    /// application may hold the pointer that `SSL_SESSION_get0_peer_rpk` gave it.
    pub(crate) fn set_peer_rpk_once(&mut self, key: Option<EvpPkey>) {
        if self.peer_rpk.is_none() {
            self.peer_rpk = key;
        }
    }

    /// The raw public key of the peer, or null. Borrowed from the session.
    pub(crate) fn peer_rpk_pointer(&self) -> *mut types::EVP_PKEY {
        self.peer_rpk
            .as_ref()
            .map_or(ptr::null_mut(), |key| key.borrow_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_tls13_value() {
        let debug = "Tls13ClientSessionValue { suite: Tls13CipherSuite { suite: \
                     TLS13_AES_256_GCM_SHA384 }, age_add: 7, max_early_data_size: 0, common: \
                     ClientSessionCommon { ticket: 0102ff, epoch: 17, lifetime_secs: 7200, .. }, \
                     quic_params:  }";
        assert_eq!(
            ValueFields::parse(debug),
            ValueFields {
                session_id: vec![],
                ticket: vec![1, 2, 255],
                lifetime_secs: 7200,
                extended_ms: false,
            }
        );
    }

    #[test]
    fn stops_before_the_certificates() {
        struct Value;
        impl fmt::Debug for Value {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("ClientSessionCommon")
                    .field("ticket", &format_args!("0a0b"))
                    .field("lifetime_secs", &60)
                    .field("server_cert_chain", &Never)
                    .finish()
            }
        }
        struct Never;
        impl fmt::Debug for Never {
            fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
                panic!("formatted the certificates")
            }
        }
        let fields = ValueFields::read(&Value);
        assert_eq!(fields.ticket, [10, 11]);
        assert_eq!(fields.lifetime_secs, 60);
    }

    #[test]
    fn reads_a_tls12_value_without_a_ticket() {
        let debug = "Tls12ClientSessionValue { session_id: aabbcc, extended_ms: true, common: \
                     ClientSessionCommon { ticket: , epoch: 1, lifetime_secs: 0, .. } }";
        assert_eq!(
            ValueFields::parse(debug),
            ValueFields {
                session_id: vec![0xaa, 0xbb, 0xcc],
                ticket: vec![],
                lifetime_secs: 0,
                extended_ms: true,
            }
        );
    }

    #[test]
    fn reads_a_server_value() {
        let value = [
            &[1, 1, b'a'][..],
            &[3, 3],
            &[0xc0, 0x2f],
            &[2, 9, 9],
            &[1],
            &[1, 0, 0, 5, 0, 0, 2, 7, 8],
            &[1, 2, b'h', b'2'],
            &[0, 0],
        ]
        .concat();
        assert_eq!(
            ServerValue::parse(&value),
            ServerValue {
                sni: Some(b"a"),
                version: 0x0303,
                cipher: 0xc02f,
                master_secret: &[9, 9],
                extended_ms: true,
                client_certificates: vec![&[7, 8]],
                alpn: b"h2",
                max_fragment: 0,
            }
        );
        for len in 0..value.len() {
            ServerValue::parse(&value[..len]);
        }
    }

    #[test]
    fn keeps_a_bounded_number_of_encoded_sessions() {
        let mut encoded = Encoded::default();
        let session = |created| SslSession::new(vec![], vec![], vec![], TimeBase(created), 100);
        let now = TimeBase::now().0;
        assert!(encoded.insert([1; 32], session(now), 2).is_empty());
        assert!(encoded.insert([2; 32], session(now), 2).is_empty());
        // encoding one again makes it the newest
        assert_eq!(encoded.insert([1; 32], session(now), 2).len(), 1);
        assert_eq!(encoded.insert([3; 32], session(now), 2).len(), 1);
        assert!(!encoded.sessions.contains_key(&[2; 32]));
        assert_eq!(encoded.order.len(), 2);

        // an expired one does not stay
        let mut encoded = Encoded::default();
        assert_eq!(encoded.insert([1; 32], session(now - 200), 2).len(), 1);
        assert!(encoded.sessions.is_empty());
    }

    #[test]
    fn other_encodings_are_not_client_sessions() {
        assert!(decode_client(b"rustlsv2....").is_none());
        assert!(decode_client(&[CLIENT_MAGIC, &[0; 31]].concat()).is_none());
        let unknown = [CLIENT_MAGIC, &[0; 32]].concat();
        assert!(matches!(decode_client(&unknown), Some((None, 40))));
    }

    #[test]
    fn wipes() {
        let mut secret = vec![1, 2, 3];
        wipe(&mut secret);
        assert_eq!(secret, [0, 0, 0]);
    }

    #[test]
    fn junk_reads_as_nothing() {
        assert_eq!(
            ValueFields::parse("session_id: xyz"),
            ValueFields::default()
        );
        assert_eq!(unhex("abc"), Vec::<u8>::new());
    }
}
