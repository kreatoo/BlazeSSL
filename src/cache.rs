//! The session cache of a server, and the view of it for one connection.
//!
//! Each `SSL_CTX` holds a [`SessionCaches`]. It keeps the sessions that the server stores in its
//! [`ServerSessionStorage`]. Each server connection gets a [`SingleServerCache`], which applies the
//! resumption settings of that connection. When the storage is full, it removes the oldest sessions.

use core::ffi::c_int;
use core::{mem, ptr};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use rustls::server::StoresServerSessions;

use crate::entry::{SSL_CTX_new_session_cb, SSL_CTX_sess_get_cb, SSL_CTX_sess_remove_cb, SSL_CTX};
use crate::not_thread_safe::Shared;
use crate::verifier::VerifyState;
use crate::{callbacks, session, SslSession};

/// A container for the session cache that can live inside
/// an `SSL_CTX` but outlive a rustls `ServerConfig`
pub struct SessionCaches {
    max_size: usize,

    /// the underlying server store. This outlives any given connection.
    server: Arc<ServerSessionStorage>,
}

impl SessionCaches {
    pub fn with_size(max_size: usize) -> Self {
        Self {
            max_size,
            server: Arc::new(ServerSessionStorage::new(max_size)),
        }
    }

    pub fn set_pointer_to_owning_ssl_ctx(&mut self, ptr: *mut SSL_CTX) {
        self.server.set_ssl_ctx(ptr);
    }

    /// Get a cache that can be used for a single `ServerConnection`
    pub fn get_server(&self, resume: ResumeSettings) -> Arc<SingleServerCache> {
        Arc::new(SingleServerCache::new(self.server.clone(), resume))
    }

    pub fn mode(&self) -> u32 {
        self.server.mode()
    }

    pub fn context(&self) -> Vec<u8> {
        self.server.get_context()
    }

    pub fn new_callback(&self) -> SSL_CTX_new_session_cb {
        self.server.callbacks().new_callback
    }

    pub fn get_callback(&self) -> SSL_CTX_sess_get_cb {
        self.server.callbacks().get_callback
    }

    pub fn remove_callback(&self) -> SSL_CTX_sess_remove_cb {
        self.server.callbacks().remove_callback
    }

    /// The counters behind `SSL_CTX_sess_connect` and friends.
    pub fn stats(&self) -> Arc<SessionStats> {
        self.server.stats.clone()
    }

    pub fn set_mode(&mut self, mode: u32) -> u32 {
        self.server.set_mode(mode)
    }

    pub fn get_timeout(&self) -> u64 {
        self.server.get_timeout()
    }

    pub fn set_timeout(&mut self, timeout: u64) -> u64 {
        self.server.set_timeout(timeout)
    }

    pub fn size(&self) -> usize {
        self.max_size
    }

    pub fn get_mode(&self) -> u32 {
        self.server.mode()
    }

    pub fn number(&self) -> usize {
        self.server.number()
    }

    pub fn set_size(&mut self, size: usize) -> usize {
        let old_size = self.max_size;
        self.max_size = size;
        self.server
            .set_size(if size == 0 { usize::MAX } else { size });
        old_size
    }

    pub fn set_new_callback(&mut self, callback: SSL_CTX_new_session_cb) {
        self.server.set_new_callback(callback)
    }

    pub fn set_remove_callback(&mut self, callback: SSL_CTX_sess_remove_cb) {
        self.server.set_remove_callback(callback)
    }

    pub fn set_get_callback(&mut self, callback: SSL_CTX_sess_get_cb) {
        self.server.set_get_callback(callback);
    }

    pub fn set_context(&mut self, context: &[u8]) {
        self.server.set_context(context);
    }

    /// The store itself, to use without holding on to the `SSL_CTX`.
    pub fn server_storage(&self) -> Arc<ServerSessionStorage> {
        self.server.clone()
    }
}

impl Default for SessionCaches {
    fn default() -> Self {
        // this is SSL_SESSION_CACHE_MAX_SIZE_DEFAULT
        Self::with_size(1024 * 20)
    }
}

type Session = Arc<Shared<SslSession>>;

/// What OpenSSL keys a session by: its protocol version and its ID. `SSL_CTX_add_session` treats
/// two sessions with the same key as one.
type SessionKey = (c_int, Vec<u8>);

fn session_key(sess: &SslSession) -> SessionKey {
    (sess.extra.version, sess.get_id().to_vec())
}

/// The sessions of a cache, by the key they had when they were added, and in the order in which
/// they make room for others.
#[derive(Debug, Default)]
struct Sessions {
    map: BTreeMap<SessionKey, ((u64, u64), Session)>,
    /// (creation time, sequence number) to key.
    order: BTreeMap<(u64, u64), SessionKey>,
    sequence: u64,
}

impl Sessions {
    /// Put `session` in, and return the one that had its key.
    fn insert(&mut self, key: SessionKey, session: Session) -> Option<Session> {
        let old = self.remove(&key);
        self.sequence += 1;
        let order = (session.get().creation_time.0, self.sequence);
        self.order.insert(order, key.clone());
        self.map.insert(key, (order, session));
        old
    }

    fn get(&self, key: &SessionKey) -> Option<&Session> {
        self.map.get(key).map(|(_, session)| session)
    }

    fn remove(&mut self, key: &SessionKey) -> Option<Session> {
        let (order, session) = self.map.remove(key)?;
        self.order.remove(&order);
        Some(session)
    }

    fn remove_oldest(&mut self) -> Option<Session> {
        let (_, key) = self.order.pop_first()?;
        self.map.remove(&key).map(|(_, session)| session)
    }
}

#[derive(Debug)]
pub struct ServerSessionStorage {
    /// Sessions by the id they had when they were added.
    items: Mutex<Sessions>,
    parameters: Mutex<CacheParameters>,
    op_count: AtomicUsize,
    stats: Arc<SessionStats>,
}

/// Counts of what happened to the sessions of one `SSL_CTX`.
#[derive(Default, Debug)]
pub struct SessionStats {
    pub connect: AtomicU64,
    pub connect_good: AtomicU64,
    pub accept: AtomicU64,
    pub accept_good: AtomicU64,
    pub hits: AtomicU64,
    pub cb_hits: AtomicU64,
    pub misses: AtomicU64,
    pub timeouts: AtomicU64,
    pub cache_full: AtomicU64,
}

impl SessionStats {
    pub fn count(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

impl ServerSessionStorage {
    fn new(max_size: usize) -> Self {
        Self {
            items: Mutex::default(),
            parameters: Mutex::new(CacheParameters::new(max_size)),
            op_count: AtomicUsize::new(0),
            stats: Arc::default(),
        }
    }

    fn set_mode(&self, mode: u32) -> u32 {
        if let Ok(mut inner) = self.parameters.lock() {
            let old = inner.mode;
            inner.mode = mode;
            old
        } else {
            0
        }
    }

    fn get_timeout(&self) -> u64 {
        self.parameters
            .lock()
            .map(|inner| inner.time_out)
            .unwrap_or_default()
    }

    fn set_timeout(&self, time_out: u64) -> u64 {
        self.parameters
            .lock()
            .map(|mut inner| {
                let old = inner.time_out;
                inner.time_out = time_out;
                old
            })
            .unwrap_or_default()
    }

    fn set_size(&self, size: usize) {
        if let Ok(mut inner) = self.parameters.lock() {
            inner.max_size = size;
        }
    }

    fn set_new_callback(&self, callback: SSL_CTX_new_session_cb) {
        if let Ok(mut inner) = self.parameters.lock() {
            inner.callbacks.new_callback = callback;
        }
    }

    fn set_remove_callback(&self, callback: SSL_CTX_sess_remove_cb) {
        if let Ok(mut inner) = self.parameters.lock() {
            inner.callbacks.remove_callback = callback;
        }
    }

    fn set_get_callback(&self, callback: SSL_CTX_sess_get_cb) {
        if let Ok(mut inner) = self.parameters.lock() {
            inner.callbacks.get_callback = callback;
        }
    }

    fn set_ssl_ctx(&self, ssl_ctx: *mut SSL_CTX) {
        if let Ok(mut inner) = self.parameters.lock() {
            inner.callbacks.ssl_ctx = ssl_ctx;
        }
    }

    fn set_context(&self, context: &[u8]) {
        if let Ok(mut inner) = self.parameters.lock() {
            context.clone_into(&mut inner.context);
        }
    }

    fn get_context(&self) -> Vec<u8> {
        self.parameters
            .lock()
            .ok()
            .map(|inner| inner.context.clone())
            .unwrap_or_default()
    }

    fn mode(&self) -> u32 {
        self.parameters
            .lock()
            .map(|inner| inner.mode)
            .unwrap_or_default()
    }

    pub fn number(&self) -> usize {
        self.items.lock().map(|items| items.map.len()).unwrap_or(0)
    }

    fn callbacks(&self) -> CacheCallbacks {
        self.parameters
            .lock()
            .map(|inner| inner.callbacks)
            .unwrap_or_default()
    }

    fn invoke_new_callback(&self, sess: Arc<Shared<SslSession>>) -> bool {
        session::ensure_ex_data(&sess);
        callbacks::invoke_session_new_callback(self.callbacks().new_callback, sess)
    }

    fn invoke_get_callback(&self, id: &[u8]) -> Option<Arc<Shared<SslSession>>> {
        callbacks::invoke_session_get_callback(self.callbacks().get_callback, id)
    }

    fn build_new_session(
        &self,
        id: Vec<u8>,
        value: Vec<u8>,
        context: Vec<u8>,
    ) -> Arc<Shared<SslSession>> {
        session::shared(SslSession::new(
            id,
            value,
            context,
            TimeBase::now(),
            self.get_timeout(),
        ))
    }

    /// Return `None` if `sess` may not be resumed by a connection with `context`: it was made
    /// in another one, has expired, or has been removed.
    fn filter_session(
        &self,
        sess: Arc<Shared<SslSession>>,
        context: &[u8],
    ) -> Option<Arc<Shared<SslSession>>> {
        let (matches, expired, not_resumable) = {
            let inner = sess.get();
            (
                context == inner.context,
                inner.expired(TimeBase::now()),
                inner.extra.not_resumable,
            )
        };
        if matches && expired {
            SessionStats::count(&self.stats.timeouts);
        }
        (matches && !expired && !not_resumable).then_some(sess)
    }

    /// Store `new`, as `ssl_update_cache` does. A session with the same key is replaced, which
    /// `SSL_CTX_add_session` does too.
    fn insert(&self, new: Arc<Shared<SslSession>>) -> bool {
        self.tick();

        let max_size = self
            .parameters
            .lock()
            .map(|inner| inner.max_size)
            .unwrap_or_default();

        let key = session_key(&new.get());
        let (replaced, evicted) = match self.items.lock() {
            Ok(mut items) => {
                let replaced = items.insert(key, new);
                (replaced, self.evict(&mut items, max_size))
            }
            Err(_) => return false,
        };
        drop(replaced);
        self.removed(evicted);
        true
    }

    /// `SSL_CTX_add_session`. Returns false if this very session is in the cache already.
    pub fn add(&self, new: Arc<Shared<SslSession>>) -> bool {
        self.tick();

        let max_size = self
            .parameters
            .lock()
            .map(|inner| inner.max_size)
            .unwrap_or_default();

        let key = session_key(&new.get());

        let (replaced, evicted) = match self.items.lock() {
            Ok(mut items) => {
                if items.get(&key).is_some_and(|old| Arc::ptr_eq(old, &new)) {
                    return false;
                }
                // Make room first, so that the new session is not the one to go.
                let evicted = self.evict(&mut items, max_size.saturating_sub(1));
                let replaced = items.insert(key, new);
                (replaced, evicted)
            }
            Err(_) => return false,
        };
        drop(replaced);
        self.removed(evicted);
        true
    }

    /// `SSL_CTX_remove_session`: forget the session with the id of `sess`, and tell the
    /// application, whether or not we had it. Returns whether we had it.
    pub fn remove(&self, sess: &Arc<Shared<SslSession>>) -> bool {
        let key = session_key(&sess.get());
        self.remove_key(key, sess)
    }

    /// Forget the session under `key`, which is what a lookup by that id uses, as OpenSSL removes
    /// by id. `sess` is the session the application gave, and it is not resumable after this.
    fn remove_key(&self, key: SessionKey, sess: &Arc<Shared<SslSession>>) -> bool {
        if key.1.is_empty() {
            return false;
        }
        let found = self
            .items
            .lock()
            .ok()
            .and_then(|mut items| items.remove(&key));
        // As OpenSSL, the session given is not resumable after this, even if another one was removed.
        sess.get_mut().extra.not_resumable = true;
        self.removed(vec![sess.clone()]);
        found.is_some()
    }

    /// Take out the oldest sessions until no more than `max_size` are left.
    fn evict(&self, items: &mut Sessions, max_size: usize) -> Vec<Arc<Shared<SslSession>>> {
        let mut evicted = Vec::new();
        while items.map.len() > max_size {
            let Some(sess) = items.remove_oldest() else {
                break;
            };
            SessionStats::count(&self.stats.cache_full);
            evicted.push(sess);
        }
        evicted
    }

    /// The session with `id` and `version`, as `SSL_has_matching_session_id` looks for it.
    pub fn find_by_id(&self, id: &[u8], version: c_int) -> Option<Arc<Shared<SslSession>>> {
        self.tick();

        if let Ok(items) = self.items.lock() {
            items.get(&(version, id.to_vec())).cloned()
        } else {
            None
        }
    }

    pub fn flush_all(&self) {
        let removed = match self.items.lock() {
            Ok(mut items) => mem::take(&mut *items),
            Err(_) => return,
        };
        self.removed(removed.map.into_values().map(|(_, s)| s).collect());
    }

    pub fn flush_expired(&self, at_time: TimeBase) {
        let mut removed = Vec::new();
        if let Ok(mut items) = self.items.lock() {
            let expired: Vec<SessionKey> = items
                .map
                .iter()
                .filter(|(_, (_, session))| session.get().expired(at_time))
                .map(|(key, _)| key.clone())
                .collect();
            removed.extend(expired.iter().filter_map(|key| items.remove(key)));
        }
        self.removed(removed);
    }

    /// Forget about sessions we no longer have, and tell the application.
    ///
    /// It may use the cache from its callback, so nothing may be locked.
    fn removed(&self, mut sessions: Vec<Arc<Shared<SslSession>>>) {
        // Those that time out first go first, as in OpenSSL.
        sessions.sort_by_key(|session| {
            let inner = session.get();
            inner
                .get_creation_time()
                .saturating_add(inner.get_time_out())
        });
        let callbacks = self.callbacks();
        for session in sessions {
            session.get_mut().extra.not_resumable = true;
            if callbacks.remove_callback.is_some() {
                session::ensure_ex_data(&session);
                callbacks::invoke_session_remove_callback(
                    callbacks.remove_callback,
                    callbacks.ssl_ctx,
                    session,
                );
            }
        }
    }

    fn tick(&self) {
        // Called every cache operation.  Every 255 operations, expire
        // sessions (unless application opts out with CACHE_MODE_NO_AUTO_CLEAR).
        let op_count = self.op_count.fetch_add(1, Ordering::SeqCst);
        if self.mode() & CACHE_MODE_NO_AUTO_CLEAR == 0 && op_count & 0xff == 0xff {
            self.flush_expired(TimeBase::now());
        }
    }
}

#[derive(Debug)]
struct CacheParameters {
    callbacks: CacheCallbacks,
    mode: u32,
    context: Vec<u8>,
    max_size: usize,
    time_out: u64,
}

impl CacheParameters {
    fn new(max_size: usize) -> Self {
        Self {
            callbacks: CacheCallbacks::default(),
            mode: CACHE_MODE_SERVER,
            context: vec![],
            max_size,
            // What `tls1_default_timeout` returns. The manual says 300.
            time_out: DEFAULT_TIMEOUT,
        }
    }
}

/// Reason code of `sslerr.h`.
const SESSION_ID_CONTEXT_UNINITIALIZED: c_int = 277;

/// What a server connection was set up with, which decides what it may resume.
#[derive(Debug, Default)]
pub struct ResumeSettings {
    pub verify_state: Arc<VerifyState>,
    /// The session id context of the `SSL`, at most 32 bytes.
    pub context: Vec<u8>,
    /// Whether it asks the client for a certificate (`SSL_VERIFY_PEER`).
    pub verify_peer: bool,
    /// Whether the client has to send one (`SSL_VERIFY_FAIL_IF_NO_PEER_CERT` too).
    pub require_client_cert: bool,
    /// Whether the application looks at the server name.
    pub has_servername_callback: bool,
    /// Whether a TLS 1.3 resumption is checked for replay: the server allows early data and
    /// anti-replay is on. Then the session is taken out, and an external session that is not in
    /// the internal cache is refused, as OpenSSL refuses it (`SSL_CTX_remove_session` fails).
    pub replay_checked: bool,
}

/// What one server connection does about resumption: it is the `StoresServerSessions` of rustls,
/// and what the ticketer of the connection reports to.
#[derive(Debug)]
pub struct SingleServerCache {
    parent: Arc<ServerSessionStorage>,
    settings: ResumeSettings,
    state: Mutex<ResumeState>,
}

/// A TLS 1.3 ticket that a connection sent, for the application's new session callback.
#[derive(Debug)]
pub(crate) struct NewTicket {
    pub id: Vec<u8>,
    pub value: Vec<u8>,
    pub ticket: Vec<u8>,
    pub appdata: Vec<u8>,
}

impl Drop for NewTicket {
    fn drop(&mut self) {
        session::wipe(&mut self.value);
    }
}

#[derive(Debug, Default)]
struct ResumeState {
    /// What a lookup found. rustls may still refuse to resume it.
    looked_up: Option<Session>,
    /// What was made for this connection.
    stored: Option<Session>,
    /// A TLS 1.2 session that is only kept if no ticket is sent for it.
    pending: Option<Session>,
    ticket_issued: bool,
    /// Creation time and timeout of what is being resumed, which what replaces it keeps.
    renewal: Option<(TimeBase, u64)>,
    /// The ticket that is being resumed does not need to be replaced.
    decision: Option<bool>,
    /// The reason code of an error that must end the handshake.
    failure: Option<c_int>,
    /// The application refused to resume this connection's session, so none is stored or sent.
    refused: bool,
    /// The session of the ticket that this connection resumed, which `SSL_get_session` gives.
    resumed: Option<Session>,
    /// The session that the last ticket of this connection was made from, with its application
    /// data, as `SSL_get_session` gives it for a full handshake.
    issued: Option<Session>,
    /// The application ignored the ticket that the client offered. OpenSSL sends no new ticket then.
    ignored: bool,
    /// The session ID that the last ticket of this connection holds.
    ticket_id: Option<Vec<u8>>,
    /// The tickets that this connection sent, until the news of its handshake is delivered. Only those that
    /// [`SingleServerCache::ticket_sent`] keeps.
    new_tickets: Vec<NewTicket>,
}

impl SingleServerCache {
    fn new(parent: Arc<ServerSessionStorage>, settings: ResumeSettings) -> Self {
        Self {
            parent,
            settings,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, ResumeState> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn is_enabled(&self) -> bool {
        self.parent.mode() & CACHE_MODE_SERVER == CACHE_MODE_SERVER
    }

    pub(crate) fn context(&self) -> &[u8] {
        &self.settings.context
    }

    /// Whether a session of this connection may be resumed later, as far as it is verified.
    pub(crate) fn may_resume(&self) -> bool {
        self.settings.verify_state.may_resume()
    }

    /// Without a session id context, a server that verifies clients cannot tell whether a
    /// session is its own. OpenSSL does not cache such sessions.
    pub(crate) fn lacks_context(&self) -> bool {
        self.settings.verify_peer && self.settings.context.is_empty()
    }

    /// Whether `value`, a session that rustls serialised, has no client certificate although
    /// one is required now. rustls does not check that again when it resumes. Only connections
    /// whose certificate passed store sessions, so one that is there was verified.
    pub(crate) fn lacks_client_certificate(&self, value: &[u8]) -> bool {
        self.settings.require_client_cert && !session::has_client_certificate(value)
    }

    /// Call this when the client offers a session of this context. OpenSSL fails the handshake
    /// if the context is missing.
    pub(crate) fn refuses_offer(&self) -> bool {
        let refused = self.lacks_context();
        if refused {
            self.fail(SESSION_ID_CONTEXT_UNINITIALIZED);
        }
        refused
    }

    pub(crate) fn fail(&self, reason: c_int) {
        self.state().failure.get_or_insert(reason);
    }

    pub(crate) fn failure(&self) -> Option<c_int> {
        self.state().failure
    }

    /// A ticket or session from `created` is about to be resumed.
    pub(crate) fn renewing(&self, created: TimeBase, time_out: u64) {
        self.state().renewal = Some((created, time_out));
    }

    pub(crate) fn renewal(&self) -> Option<(TimeBase, u64)> {
        self.state().renewal
    }

    pub(crate) fn keeps_ticket(&self) -> bool {
        self.state().decision == Some(false)
    }

    /// The handshake is a full one, whatever was looked at before.
    pub(crate) fn not_resumed(&self) {
        let mut state = self.state();
        state.renewal = None;
        state.resumed = None;
    }

    /// The handshake that rustls runs for this connection is a full one, and nothing from the
    /// ticket that the ticketer accepted applies to it.
    pub(crate) fn full_handshake(&self) {
        let mut state = self.state();
        state.renewal = None;
        state.resumed = None;
    }

    /// The application said that the session may not be resumed: nothing is stored or sent for it.
    pub(crate) fn refuse_resumption(&self) {
        self.state().refused = true;
    }

    pub(crate) fn is_refused(&self) -> bool {
        self.state().refused
    }

    /// Whether no ticket is sent for this connection: the session is refused, or the application
    /// ignored the ticket that the client offered.
    pub(crate) fn declines_tickets(&self) -> bool {
        let state = self.state();
        state.refused || state.ignored
    }

    /// What the ticket that the client offered decides, as OpenSSL's `ticket_expected`.
    pub(crate) fn expect_ticket(&self, expected: bool) {
        self.state().decision = Some(expected);
    }

    pub(crate) fn ticket_expected(&self) -> bool {
        self.state().decision == Some(true)
    }

    /// The application ignored the ticket that the client offered. OpenSSL then expects none, and
    /// sends none.
    pub(crate) fn ignore_ticket(&self) {
        let mut state = self.state();
        state.ignored = true;
        state.decision = Some(false);
    }

    /// Whether the server's cache has a session with `id` and `version`, as
    /// `SSL_has_matching_session_id` says.
    pub(crate) fn matches_id(&self, id: &[u8], version: c_int) -> bool {
        self.parent.find_by_id(id, version).is_some()
    }

    /// The session that a ticket of this connection was made from.
    pub(crate) fn issued(&self, session: Session) {
        self.state().issued = Some(session);
    }

    /// The session of a ticket that this connection resumed.
    pub(crate) fn accept_resumed(&self, session: Session) {
        self.state().resumed = Some(session);
    }

    /// Whether the ticketer accepted a ticket for this connection.
    pub(crate) fn resumed_a_ticket(&self) -> bool {
        self.state().resumed.is_some()
    }

    /// The application data of the ticket that this connection resumed, which a new ticket keeps
    /// unless the callback changes it.
    pub(crate) fn resumed_appdata(&self) -> Option<Vec<u8>> {
        self.state()
            .resumed
            .as_ref()
            .and_then(|sess| sess.get().extra.ticket_appdata.clone())
    }

    pub(crate) fn ticket_issued(&self) {
        self.state().ticket_issued = true;
    }

    /// The session ID that the ticket just sent holds.
    pub(crate) fn ticket_sent(&self, id: Vec<u8>, value: &[u8], ticket: &[u8], appdata: &[u8]) {
        // The copy has a secret, so it is made only for the session of a TLS 1.2 connection, and for the
        // callback.
        let wanted = session::is_tls12_value(value)
            || (self.parent.mode() & CACHE_MODE_SERVER != 0
                && self.parent.callbacks().new_callback.is_some());
        let new = wanted.then(|| NewTicket {
            id: id.clone(),
            value: value.to_vec(),
            ticket: ticket.to_vec(),
            appdata: appdata.to_vec(),
        });
        let mut state = self.state();
        state.new_tickets.extend(new);
        state.ticket_id = Some(id);
    }

    /// The tickets sent since the last call, for the application's new session callback.
    pub(crate) fn take_new_tickets(&self) -> Vec<NewTicket> {
        mem::take(&mut self.state().new_tickets)
    }

    /// The session ID of the last ticket that this connection sent, if it sent one.
    pub(crate) fn sent_ticket_id(&self) -> Option<Vec<u8>> {
        self.state().ticket_id.clone()
    }

    pub(crate) fn count_timeout(&self) {
        SessionStats::count(&self.parent.stats.timeouts);
    }

    /// Keep the TLS 1.2 session that rustls stored, unless it sent a ticket instead. This calls
    /// the application.
    pub(crate) fn commit(&self) {
        let pending = {
            let mut state = self.state();
            let pending = state.pending.take();
            pending.filter(|_| !state.ticket_issued)
        };
        if let Some(sess) = pending {
            self.keep(sess);
        }
    }

    /// What `SSL_get_session` returns, if the cache has a part in it.
    pub(crate) fn session(&self, resumed: bool) -> Option<Session> {
        let state = self.state();
        state
            .stored
            .clone()
            .or_else(|| state.looked_up.clone().filter(|_| resumed))
            .or_else(|| state.resumed.clone().filter(|_| resumed))
            .or_else(|| state.issued.clone().filter(|_| !resumed))
    }

    fn keep(&self, sess: Session) -> bool {
        self.state().stored = Some(sess.clone());

        let possibly_stored_elsewhere = self.parent.invoke_new_callback(sess.clone());

        if self.parent.mode() & CACHE_MODE_NO_INTERNAL_STORE == 0 {
            self.parent.insert(sess) || possibly_stored_elsewhere
        } else {
            possibly_stored_elsewhere
        }
    }

    /// Ask the application for a session.
    fn external(&self, id: &[u8], add: bool) -> Option<Session> {
        let sess = self.parent.invoke_get_callback(id)?;
        if sess.get().extra.not_resumable {
            return None;
        }
        SessionStats::count(&self.parent.stats.cb_hits);
        if add && self.parent.mode() & CACHE_MODE_NO_INTERNAL_STORE == 0 {
            self.parent.add(sess.clone());
        }
        Some(sess)
    }

    /// The value of `sess` that this connection may resume, without recording it as the offer.
    fn checked_value(&self, sess: &Session) -> Option<Vec<u8>> {
        let same_context = sess.get().context == self.settings.context;
        if same_context
            && (self.refuses_offer() || self.lacks_client_certificate(&sess.get().value))
        {
            return None;
        }
        let kept = self
            .parent
            .filter_session(sess.clone(), &self.settings.context)?;
        let inner = kept.get();
        Some(inner.value.clone())
    }

    /// The value of `sess`, if this connection may resume it.
    fn offer(&self, sess: Session) -> Option<Vec<u8>> {
        let same_context = sess.get().context == self.settings.context;
        if same_context
            && (self.refuses_offer() || self.lacks_client_certificate(&sess.get().value))
        {
            return None;
        }
        let sess = self.parent.filter_session(sess, &self.settings.context)?;
        let (value, created, time_out) = {
            let inner = sess.get();
            (inner.value.clone(), inner.creation_time, inner.time_out)
        };
        self.renewing(created, time_out);
        self.state().looked_up = Some(sess);
        Some(value)
    }
}

impl SingleServerCache {
    /// The lookup of a session that is not checked for replay: nothing is removed.
    fn look_up(&self, id: &[u8]) -> Option<Vec<u8>> {
        if self.parent.mode() & CACHE_MODE_NO_INTERNAL_LOOKUP == 0 {
            if let Some(sess) = self.parent.find_by_id(id, session::TLS1_3) {
                if let Some(value) = self.offer(sess) {
                    return Some(value);
                }
            }
        }
        let sess = self.external(id, false)?;
        self.offer(sess)
    }
}

impl StoresServerSessions for SingleServerCache {
    fn put(&self, id: Vec<u8>, value: Vec<u8>) -> bool {
        if !self.is_enabled() || !self.may_resume() || self.lacks_context() || self.is_refused() {
            return false;
        }

        let sess = self
            .parent
            .build_new_session(id, value, self.settings.context.clone());
        let is_tls12 = {
            let mut inner = sess.get_mut();
            inner.extra.verify_result = self.settings.verify_state.result();
            inner.describe_server_value(self.settings.has_servername_callback);
            inner.extra.version == session::TLS1_2
        };

        if is_tls12 {
            // rustls stores this session even if it then sends a ticket, see `commit`.
            self.state().pending = Some(sess);
            return true;
        }
        self.keep(sess)
    }

    fn get(&self, id: &[u8]) -> Option<Vec<u8>> {
        if !self.is_enabled() {
            return None;
        }

        if self.parent.mode() & CACHE_MODE_NO_INTERNAL_LOOKUP == 0 {
            if let Some(value) = self
                .parent
                .find_by_id(id, session::TLS1_2)
                .and_then(|s| self.offer(s))
            {
                return Some(value);
            }
        }

        if let Some(value) = self.external(id, true).and_then(|s| self.offer(s)) {
            return Some(value);
        }

        SessionStats::count(&self.parent.stats.misses);
        None
    }

    fn take(&self, id: &[u8]) -> Option<Vec<u8>> {
        if !self.is_enabled() {
            return None;
        }
        if !self.settings.replay_checked {
            // Not checked for replay, so the session is only looked at, as OpenSSL does.
            return self.look_up(id);
        }

        // OpenSSL's replay check (`extensions_srvr.c`, `SSL_CTX_remove_session`). The session is
        // found internally, or else from the application's callback, and put in the internal cache
        // if the cache stores sessions. Then it is removed from there, and only the connection that
        // removes it may resume it. Without an internal store the removal fails, so the external
        // session is never resumed.
        let mut candidate = None;
        if self.parent.mode() & CACHE_MODE_NO_INTERNAL_LOOKUP == 0 {
            candidate = self.parent.find_by_id(id, session::TLS1_3);
        }
        if candidate.is_none() {
            if let Some(sess) = self.external(id, false) {
                if self.parent.mode() & CACHE_MODE_NO_INTERNAL_STORE == 0 {
                    self.parent.add(sess.clone());
                }
                candidate = Some(sess);
            }
        }
        let sess = candidate?;
        // The session must be offerable before it is claimed. Only then is it removed, which marks
        // it not resumable for any later lookup. The claimant keeps its own value, as OpenSSL's does.
        let value = self.checked_value(&sess)?;
        // The lookup's key, so that what was found is what is removed.
        if !self
            .parent
            .remove_key((session::TLS1_3, id.to_vec()), &sess)
        {
            return None;
        }
        // One borrow for both: two at once deadlock with a thread that waits to change the session.
        let (created, time_out) = {
            let inner = sess.get();
            (inner.creation_time, inner.time_out)
        };
        self.renewing(created, time_out);
        self.state().looked_up = Some(sess);
        Some(value)
    }

    fn can_cache(&self) -> bool {
        self.is_enabled()
    }
}

pub(crate) const CACHE_MODE_CLIENT: u32 = 0x01;
pub(crate) const CACHE_MODE_SERVER: u32 = 0x02;
pub(crate) const DEFAULT_TIMEOUT: u64 = 2 * 60 * 60;
const CACHE_MODE_NO_AUTO_CLEAR: u32 = 0x080;
const CACHE_MODE_NO_INTERNAL_LOOKUP: u32 = 0x100;
pub(crate) const CACHE_MODE_NO_INTERNAL_STORE: u32 = 0x200;

#[derive(Clone, Copy, Debug)]
struct CacheCallbacks {
    new_callback: SSL_CTX_new_session_cb,
    remove_callback: SSL_CTX_sess_remove_cb,
    get_callback: SSL_CTX_sess_get_cb,
    ssl_ctx: *mut SSL_CTX,
}

impl Default for CacheCallbacks {
    fn default() -> Self {
        Self {
            new_callback: None,
            remove_callback: None,
            get_callback: None,
            ssl_ctx: ptr::null_mut(),
        }
    }
}

// `ssl_ctx` is not Send, but we don't dereference it (could
// equally be an integer).
unsafe impl Send for CacheCallbacks {}

#[derive(Debug, Clone, Copy)]
pub struct ExpiryTime(pub u64);

impl ExpiryTime {
    pub fn calculate(now: TimeBase, life_time_secs: u64) -> Self {
        Self(now.0.saturating_add(life_time_secs))
    }

    pub fn in_past(&self, time: TimeBase) -> bool {
        self.0 < time.0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TimeBase(pub u64);

impl TimeBase {
    pub fn now() -> Self {
        Self(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|n| n.as_secs())
                .unwrap_or_default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flush_expired() {
        let cache = ServerSessionStorage::new(10);

        for i in 1..=5 {
            assert!(cache.insert(
                Shared::new(SslSession::new(
                    vec![i],
                    vec![],
                    vec![],
                    TimeBase(i as u64),
                    10
                ))
                .into()
            ));
        }

        // expires items 1, 2
        cache.flush_expired(TimeBase(10 + 3));

        assert!(cache.find_by_id(&[1], 0).is_none());
        assert!(cache.find_by_id(&[2], 0).is_none());
        assert!(cache.find_by_id(&[3], 0).is_some());
        assert!(cache.find_by_id(&[4], 0).is_some());
        assert!(cache.find_by_id(&[5], 0).is_some());
    }

    #[test]
    fn respects_max_size() {
        let cache = ServerSessionStorage::new(4);

        for i in 1..=5 {
            assert!(cache.insert(
                Shared::new(SslSession::new(
                    vec![i],
                    vec![],
                    vec![],
                    TimeBase(i as u64),
                    10
                ))
                .into()
            ));
        }

        assert!(cache.find_by_id(&[1], 0).is_none());
        assert!(cache.find_by_id(&[2], 0).is_some());
        assert!(cache.find_by_id(&[3], 0).is_some());
        assert!(cache.find_by_id(&[4], 0).is_some());
        assert!(cache.find_by_id(&[5], 0).is_some());
    }

    #[test]
    fn respects_change_in_max_size() {
        let cache = ServerSessionStorage::new(5);

        for i in 1..=5 {
            assert!(cache.insert(
                Shared::new(SslSession::new(
                    vec![i],
                    vec![],
                    vec![],
                    TimeBase(i as u64),
                    10
                ))
                .into()
            ));
        }

        assert!(cache.find_by_id(&[1], 0).is_some());
        assert!(cache.find_by_id(&[2], 0).is_some());
        assert!(cache.find_by_id(&[3], 0).is_some());
        assert!(cache.find_by_id(&[4], 0).is_some());
        assert!(cache.find_by_id(&[5], 0).is_some());

        cache.set_size(4);
        assert!(cache
            .insert(Shared::new(SslSession::new(vec![6], vec![], vec![], TimeBase(6), 10)).into()));

        assert!(cache.find_by_id(&[1], 0).is_none());
        assert!(cache.find_by_id(&[2], 0).is_none());
        assert!(cache.find_by_id(&[3], 0).is_some());
        assert!(cache.find_by_id(&[4], 0).is_some());
        assert!(cache.find_by_id(&[5], 0).is_some());
        assert!(cache.find_by_id(&[6], 0).is_some());
    }

    fn connection(caches: &SessionCaches) -> Arc<SingleServerCache> {
        caches.get_server(ResumeSettings::default())
    }

    #[test]
    #[cfg(not(miri))]
    fn a_session_that_was_only_looked_at_is_not_the_connections() {
        let caches = SessionCaches::with_size(5);
        // Lookups are for TLS 1.2 sessions, whose value starts with that version.
        let first = connection(&caches);
        assert!(first.put(vec![1], vec![0, 3, 3]));
        first.commit();

        // rustls looks a session up, and then makes a full handshake after all.
        let second = connection(&caches);
        assert!(second.get(&[1]).is_some());
        second.not_resumed();
        assert!(second.session(false).is_none());
        assert_eq!(second.session(true).unwrap().get().id, [1]);

        assert!(second.put(vec![2], vec![0, 3, 3]));
        second.commit();
        assert_eq!(second.session(false).unwrap().get().id, [2]);
    }

    #[test]
    fn respects_context() {
        let cache = ServerSessionStorage::new(5);
        cache.set_context(b"hello");

        assert!(cache.insert(
            Shared::new(SslSession::new(
                vec![1],
                vec![],
                b"hello".to_vec(),
                TimeBase::now(),
                5,
            ))
            .into()
        ));
        assert!(cache.insert(
            Shared::new(SslSession::new(
                vec![2],
                vec![],
                b"goodbye".to_vec(),
                TimeBase::now(),
                5
            ))
            .into()
        ));

        assert!(cache
            .find_by_id(&[1], 0)
            .and_then(|sess| cache.filter_session(sess, b"hello"))
            .is_some());
        assert!(cache
            .find_by_id(&[2], 0)
            .and_then(|sess| cache.filter_session(sess, b"hello"))
            .is_none());
    }
}
