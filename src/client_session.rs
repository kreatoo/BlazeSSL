//! Sessions of a connection: what a client offers and receives, and the `SSL_SESSION` each side
//! can ask for.
//!
//! # Resuming with rustls 0.23
//!
//! rustls hands the secrets for resumption to a `ClientSessionStore` as opaque values, and takes
//! them back from it when it starts a connection. Each connection has its own store, which holds
//! only the session the application gave to `SSL_set_session`, after `offerable` has checked that
//! OpenSSL would offer it, and for the same names.
//!
//! rustls also refuses to resume unless the certificate verifier and client certificate resolver
//! are the very objects that made the session. So all client connections share one of each, which
//! look up the current connection and use its settings. That is safe because the store, not this
//! check, decides what may be resumed.
//!
//! # Callbacks
//!
//! rustls calls the store from inside its processing, so the store only remembers what arrives.
//! `deliver` turns it into sessions, and calls the application, when the connection has been put
//! back and nothing is borrowed.
//!
//! # TLS 1.3 tickets
//!
//! rustls asks for each ticket once, and its store contract says to hand it out once. Here each
//! offer takes a copy, so a session is offered as often as the application sets it, as in OpenSSL.
//! After a resumption with the client cache on, the session is not resumable, as in OpenSSL.

use core::cell::RefCell;
use core::ffi::{c_int, c_long};
use core::ptr;
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientSessionStore, ResolvesClientCert, Resumption, Tls12ClientSessionValue, Tls12Resumption,
    Tls13ClientSessionValue,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::CertificateType;
use rustls::{
    ClientConfig, DigitallySignedStruct, HandshakeKind, NamedGroup, ProtocolVersion,
    SignatureScheme,
};

use crate::cache::{self, NewTicket, SessionStats, TimeBase};
use crate::callbacks::{self, SslCallbackContext};
use crate::entry::{_SSL_use_PrivateKey, _SSL_use_certificate, SSL, SSL_SESSION};
use crate::error::Error;
use crate::ffi::clone_arc;
use crate::libcrypto::{self, evp_pkey::EvpPkey, x509::OwnedX509};
use crate::not_thread_safe::{NotThreadSafe, Shared};
use crate::session::{self, ClientValue, Names, ValueFields, TLS1_2, TLS1_3};
use crate::sign::SigningPolicy;
use crate::verifier::Verifier;
use crate::{
    ctrl_support, ConnState, ContextRef, Ssl, SslCipher, SslSession,
    SSL_OP_CIPHER_SERVER_PREFERENCE, SSL_OP_NO_TICKET,
};

type Session = Arc<Shared<SslSession>>;

/// The session fields of an `SSL`.
#[derive(Default)]
pub struct SslSessionState {
    /// `SSL_set_session_id_context`.
    pub sid_ctx: Vec<u8>,
    /// What `SSL_get_session` returns.
    pub current: Option<Session>,
    /// Replaced sessions that are waiting to be dropped where that may call the application.
    retired: Vec<Session>,
    client: Option<ClientState>,
    /// Whether the completion of the handshake has been dealt with.
    completed: bool,
    /// A post-handshake authentication of the server has finished, so the sessions it sends carry the
    /// new certificate. Dealt with by `deliver`.
    pub authenticated: bool,
}

impl SslSessionState {
    pub fn new(sid_ctx: Vec<u8>) -> Self {
        Self {
            sid_ctx,
            ..Self::default()
        }
    }

    /// Forget the connection, but not the session, which the next one may offer.
    pub fn reset(&mut self, forget_session: bool) {
        self.completed = false;
        self.authenticated = false;
        if forget_session {
            self.set_current(None);
        }
        if let Some(client) = self.client.take() {
            // dropped later, as that may call the application
            self.retired
                .extend(client.offered.into_iter().chain(client.own));
        }
    }

    fn set_current(&mut self, session: Option<Session>) {
        if let Some(old) = std::mem::replace(&mut self.current, session) {
            self.retired.push(old);
        }
    }
}

struct ClientState {
    /// What the store received.
    received: Arc<Received>,
    /// The session that was offered.
    offered: Option<Session>,
    /// This connection's own session, once the handshake has finished. New tickets belong to it,
    /// whatever the application has given to `SSL_set_session` since.
    own: Option<Session>,
    /// The names at the time of the `ClientHello`.
    names: Names,
}

#[derive(Default)]
struct Received {
    tls12: Mutex<Option<Tls12ClientSessionValue>>,
    tls13: Mutex<Vec<Tls13ClientSessionValue>>,
    /// There is something in one of these. Looked at after every read, unlike the others.
    news: AtomicBool,
    /// The names the certificate was checked for, which may have changed since the `ClientHello`.
    verified: Mutex<Option<Names>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

/// The session store of one connection.
struct Store {
    offer: Mutex<Option<ClientValue>>,
    /// The time of the offered session, which the age of its ticket is measured from.
    epoch: Option<u64>,
    received: Arc<Received>,
}

impl core::fmt::Debug for Store {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Store")
    }
}

impl ClientSessionStore for Store {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}

    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _: ServerName<'static>, value: Tls12ClientSessionValue) {
        *lock(&self.received.tls12) = Some(value);
        self.received.news.store(true, Ordering::Release);
    }

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        match &*lock(&self.offer) {
            Some(ClientValue::Tls12(value)) => Some(value.clone()),
            _ => None,
        }
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {
        let mut offer = lock(&self.offer);
        if matches!(*offer, Some(ClientValue::Tls12(_))) {
            *offer = None;
        }
    }

    fn insert_tls13_ticket(&self, _: ServerName<'static>, value: Tls13ClientSessionValue) {
        lock(&self.received.tls13).push(value);
        self.received.news.store(true, Ordering::Release);
    }

    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        // A copy each time, as OpenSSL offers a ticket again. rustls's contract asks for a ticket
        // at most once; this gives it out again on purpose. See `docs/manual/compatibility.md`.
        let mut value = match &*lock(&self.offer) {
            Some(ClientValue::Tls13(slot)) => lock(slot).clone()?,
            _ => return None,
        };
        if let Some(epoch) = self.epoch {
            value.set_epoch(epoch);
        }
        Some(value)
    }
}

/// The text of the error that vendor/rustls gives for early data with another ALPN protocol. It is
/// `EARLY_DATA_ALPN` in `vendor/rustls/src/client/tls13.rs`, and must stay the same.
pub(crate) const EARLY_DATA_ALPN_TEXT: &str = "early data with another ALPN protocol";

/// The reason that the session of this connection cannot carry early data, as OpenSSL's
/// `tls_construct_ctos_early_data` checks it: the server name must be the session's, and the ALPN
/// protocol of the session must be one that the connection offers.
pub(crate) fn early_mismatch(ssl: &Ssl) -> Option<c_int> {
    let session = ssl.session_state.current.as_ref()?;
    let inner = session.get();
    if let Some(hostname) = &inner.extra.hostname {
        // The name the connection sends, which is `sni_server_name`: the session must have the same.
        let sent = ssl
            .sni_server_name
            .as_ref()
            .map(|name| name.to_str().to_string());
        if sent.as_deref().map(|name| name.as_bytes()) != Some(hostname.to_bytes()) {
            return Some(crate::error::INCONSISTENT_EARLY_DATA_SNI);
        }
    }
    // As OpenSSL's `tls_construct_ctos_early_data` (`extensions_clnt.c` 924-950): a session with an
    // ALPN protocol needs the connection to offer that protocol. A connection that offers none fails
    // at the first check; one that offers others fails at the second.
    let alpn = &inner.extra.alpn;
    if alpn.is_empty() {
        return None;
    }
    // The offered protocols, each with a length of one byte.
    let mut rest = ssl.alpn_wire.as_slice();
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len);
        if tail.len() < len {
            break;
        }
        if &tail[..len] == alpn.as_slice() {
            return None;
        }
        rest = &tail[len..];
    }
    Some(crate::error::INCONSISTENT_EARLY_DATA_ALPN)
}

/// The `SSL` whose connection rustls is working on.
fn working_ssl() -> Result<Arc<NotThreadSafe<Ssl>>, rustls::Error> {
    clone_arc::<SSL>(SslCallbackContext::ssl_ptr())
        .ok_or_else(|| rustls::Error::General("no SSL to verify for".to_string()))
}

thread_local! {
    static NEW_CONNECTION_SCHEMES: RefCell<Option<Vec<SignatureScheme>>> = const { RefCell::new(None) };
    static NEW_CONNECTION_CERT_TYPES: RefCell<Option<CertTypeLists>> = const { RefCell::new(None) };
}

/// The RFC 7250 type lists of a connection that is being made: the server's certificate types that
/// the client accepts, and the client's certificate types that it can send.
#[derive(Clone, Debug, Default)]
pub(crate) struct CertTypeLists {
    pub server: Option<Vec<CertificateType>>,
    pub client: Option<Vec<CertificateType>>,
}

/// Make a connection that offers these signature schemes and certificate types, see `CurrentVerifier`.
pub(crate) fn offering<T>(
    schemes: Vec<SignatureScheme>,
    types: CertTypeLists,
    make: impl FnOnce() -> T,
) -> T {
    let outer = NEW_CONNECTION_SCHEMES.with(|cell| cell.replace(Some(schemes)));
    let outer_types = NEW_CONNECTION_CERT_TYPES.with(|cell| cell.replace(Some(types)));
    let made = make();
    NEW_CONNECTION_SCHEMES.with(|cell| cell.replace(outer));
    NEW_CONNECTION_CERT_TYPES.with(|cell| cell.replace(outer_types));
    made
}

/// Checks a server certificate with the settings of the current connection.
#[derive(Debug)]
struct CurrentVerifier;

impl CurrentVerifier {
    fn get() -> Result<Arc<Verifier>, rustls::Error> {
        let ssl = working_ssl()?;
        let inner = ssl.get();
        Ok(inner.verifier(inner.client_crypto_provider(), false))
    }
}

impl ServerCertVerifier for CurrentVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        record_verified_names()?;
        Self::get()?.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn alert_after_verify(&self) -> Option<rustls::AlertDescription> {
        let verifier = Self::get().ok()?;
        ServerCertVerifier::alert_after_verify(&*verifier)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        ServerCertVerifier::verify_tls12_signature(&*Self::get()?, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        ServerCertVerifier::verify_tls13_signature(&*Self::get()?, message, cert, dss)
    }

    fn server_certificate_types(&self) -> Option<Vec<CertificateType>> {
        // The ClientHello is made while the `SSL` is borrowed, so its lists come from `offering`.
        if let Some(lists) = NEW_CONNECTION_CERT_TYPES.with(|cell| cell.borrow().clone()) {
            return lists.server;
        }
        let ssl = working_ssl().ok()?;
        let list = ssl.get().server_cert_types.clone()?;
        Some(crate::rpk::to_rustls(&list))
    }

    fn verify_server_raw_key(
        &self,
        spki: &CertificateDer<'_>,
        server_name: &ServerName<'_>,
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        record_verified_names()?;
        Self::get()?.verify_server_raw_key(spki, server_name, now)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // The first `ClientHello` is made while the `SSL` is borrowed.
        if let Some(schemes) = NEW_CONNECTION_SCHEMES.with(|cell| cell.borrow().clone()) {
            return schemes;
        }
        match Self::get() {
            Ok(verifier) => ServerCertVerifier::supported_verify_schemes(&*verifier),
            Err(_) => Vec::new(),
        }
    }
}

/// Remember what the certificate of the current connection is about to be checked for.
fn record_verified_names() -> Result<(), rustls::Error> {
    let ssl = working_ssl()?;
    let inner = ssl.get();
    if let Some(client) = &inner.session_state.client {
        let names = expected_names(&inner, client.names.sni.clone());
        *lock(&client.received.verified) = Some(names);
    }
    Ok(())
}

/// Picks the client certificate of the current connection.
#[derive(Debug)]
struct CurrentResolver;

impl ResolvesClientCert for CurrentResolver {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.resolve_for_type(root_hint_subjects, sigschemes, CertificateType::X509)
    }

    fn resolve_for_type(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
        cert_type: CertificateType,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let ssl = working_ssl().ok()?;
        // As OpenSSL, a client that answers after the handshake is in its handshake while the
        // callbacks run, so SSL_in_init is 1 and the state is TLS_ST_CW_CERT.
        ssl.get_mut().client_answering = true;
        let chosen = Self::answer(&ssl, root_hint_subjects, sigschemes, cert_type);
        ssl.get_mut().client_answering = false;
        chosen
    }

    fn has_failed(&self) -> bool {
        working_ssl().is_ok_and(|ssl| {
            ssl.get().status.client_cert_failed
                || ssl
                    .get()
                    .chain_failure
                    .lock()
                    .is_ok_and(|failure| failure.is_some())
        })
    }

    /// OpenSSL has the server's list once the CertificateRequest is read, before any callback.
    fn requested_schemes(&self, version: ProtocolVersion, sigschemes: &[SignatureScheme]) {
        if let Ok(ssl) = working_ssl() {
            let mut ssl = ssl.get_mut();
            ssl.certreq_sigalgs = sigschemes.iter().map(|scheme| u16::from(*scheme)).collect();
            ssl.certreq_is_tls13 = version == ProtocolVersion::TLSv1_3;
        }
    }

    /// Asked for while the `SSL` is borrowed. Saying yes only makes rustls keep the handshake
    /// messages in case it has to sign them.
    fn has_certs(&self) -> bool {
        true
    }

    fn client_certificate_types(&self) -> Option<Vec<CertificateType>> {
        // As for the server's list, the ClientHello is made while the `SSL` is borrowed.
        if let Some(lists) = NEW_CONNECTION_CERT_TYPES.with(|cell| cell.borrow().clone()) {
            return lists.client;
        }
        let ssl = working_ssl().ok()?;
        let list = ssl.get().client_cert_types.clone()?;
        Some(crate::rpk::to_rustls(&list))
    }
}

impl CurrentResolver {
    /// Answer a request: the callbacks, then the certificates that the connection has.
    fn answer(
        ssl: &Arc<NotThreadSafe<Ssl>>,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
        cert_type: CertificateType,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        crate::entry::ca_lists::remember_peer_ca_names(ssl.as_ref(), root_hint_subjects);

        // The application may set a certificate now, or only want to know that it was asked for.
        let callback = ssl.get().cert_callback.clone();
        if callback.invoke().is_err() {
            // rustls cannot ask again later, so that is a failure too. See `Io::receive`.
            ssl.get_mut().status.client_cert_failed = true;
            return None;
        }
        // The callbacks may have changed the certificates, the security callback or the level, so
        // everything is asked again, with nothing borrowed.
        ssl.plan_client_security();
        Self::choose(ssl, root_hint_subjects, sigschemes, cert_type).or_else(|| {
            match ask_for_certificate(ssl) {
                true => {
                    ssl.plan_client_security();
                    Self::choose(ssl, root_hint_subjects, sigschemes, cert_type)
                }
                false => None,
            }
        })
    }

    fn choose(
        ssl: &NotThreadSafe<Ssl>,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
        cert_type: CertificateType,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let resolver = {
            let inner = ssl.get();
            let extra_chain = inner
                .ctx
                .get()
                .extra_chain_certs
                .as_ref()
                .map(|certs| certs.to_rustls())
                .unwrap_or_default();
            let mut policy = SigningPolicy::new(
                inner
                    .client_sigalgs
                    .clone()
                    .or_else(|| inner.sigalgs.clone()),
                inner.raw_options & SSL_OP_CIPHER_SERVER_PREFERENCE != 0,
                inner.local_sig.clone(),
            );
            let method_versions = inner.method.client_versions;
            policy.version = inner
                .versions
                .reduce_versions(method_versions, inner.raw_options)
                .ok()
                .and_then(|versions| match versions[..] {
                    [only] => Some(only.version),
                    _ => None,
                });
            policy.send_types = inner.client_cert_types.clone();
            policy.chain_store = inner.auto_chain_store();
            policy.refused = inner.signing_refused_schemes();
            policy.failure = inner.chain_failure.clone();
            inner.auth_keys.client_resolver_with(&extra_chain, policy)?
        };
        resolver.resolve_for_type(root_hint_subjects, sigschemes, cert_type)
    }
}

/// Call `SSL_CTX_set_client_cert_cb`'s callback, and use the certificate that it returns.
fn ask_for_certificate(ssl: &NotThreadSafe<Ssl>) -> bool {
    let callback = ssl.get().ctx.get().client_cert_callback;
    let Some(callback) = callback else {
        return false;
    };
    let pointer = SslCallbackContext::ssl_ptr();
    let (mut cert, mut key) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: the callback gives us a reference to each object, which we free. Nothing is borrowed.
    unsafe {
        let ret = callback(pointer, &mut cert, &mut key);
        if ret < 0 {
            ssl.get_mut().status.client_cert_failed = true;
        }
        let used = ret == 1
            && !cert.is_null()
            && !key.is_null()
            && _SSL_use_certificate(pointer, cert) == 1
            && _SSL_use_PrivateKey(pointer, key) == 1;
        // SAFETY: the callback gave us `cert` and `key`, which are ours to free.
        drop(OwnedX509::new(cert));
        drop((!key.is_null()).then(|| EvpPkey::from_donated(key)));
        used
    }
}

fn identity() -> (Arc<dyn ServerCertVerifier>, Arc<dyn ResolvesClientCert>) {
    type Identity = (Arc<dyn ServerCertVerifier>, Arc<dyn ResolvesClientCert>);
    static IDENTITY: OnceLock<Identity> = OnceLock::new();
    IDENTITY
        .get_or_init(|| (Arc::new(CurrentVerifier), Arc::new(CurrentResolver)))
        .clone()
}

/// The names that `ssl` checks certificates for.
fn expected_names(ssl: &Ssl, sni: Option<String>) -> Names {
    let mut names = Names {
        sni,
        // libcrypto only shows the first address, see below
        expected: ssl.added_ips.clone(),
        dane: ssl.dane.fingerprint(),
        ..Names::default()
    };
    names.expected.extend(ssl.verify_param.hosts());
    names.expected.extend(ssl.verify_param.ip());
    names.email = ssl.verify_param.email();
    names.host_flags = ssl.verify_param.host_flags();
    names
}

/// What to offer of `session` on a connection, if anything.
///
/// This is what `tls_construct_client_hello` checks, and two things it leaves to later or to the
/// server: the session id context, and that the names are the ones the session was made for,
/// because a resumed connection does not check the certificate again.
fn offerable(
    session: &SslSession,
    context: &[u8],
    names: &Names,
    versions: &[c_int],
) -> Option<ClientValue> {
    let value = session.extra.client.as_ref()?;
    let ok = session.is_resumable()
        && session.extra.peer_rpk.is_none()
        && session.context == context
        && session.extra.names == *names
        && session.extra.version == value.version()
        && versions.contains(&value.version());
    ok.then(|| value.clone())
}

/// The rustls configuration of a new client connection, with its session store.
///
/// This runs while the `SSL` is borrowed, so it must not call the application.
pub(crate) fn client_config(
    ssl: &mut Ssl,
) -> Result<(Arc<ClientConfig>, ServerName<'static>, Vec<SignatureScheme>), Error> {
    // A client's ClientHello would carry a registration of extension 18 that BlazeSSL does not send.
    if ssl
        .ctx
        .get()
        .custom_exts
        .iter()
        .any(|reg| reg.both && reg.context & crate::custom_ext::SSL_EXT_CLIENT_HELLO != 0)
    {
        return Err(Error::not_supported("client side of extension 18"));
    }
    // A new handshake starts with no names from the peer.
    let old_peer_ca_names = ssl.peer_ca_names.take();
    drop(old_peer_ca_names);
    // if absent, use a dummy IP address which disables SNI.
    let server_name = match &ssl.sni_server_name {
        Some(name) => name.clone(),
        None => ServerName::try_from("0.0.0.0").unwrap(),
    };

    let (method_versions, timeout, stats) = {
        let ctx = ssl.session_ctx.get();
        (
            ssl.method.client_versions,
            ctx.caches.get_timeout(),
            ctx.caches.stats(),
        )
    };
    let mut versions = ssl
        .versions
        .reduce_versions(method_versions, ssl.raw_options)?;
    versions.retain(|v| !ssl.version_refused(u16::from(v.version)));
    if versions.is_empty() {
        // As in OpenSSL, when every version is refused, the client has no protocols.
        return Err(Error::ssl(crate::error::NO_PROTOCOLS_AVAILABLE));
    }
    // Encrypted Client Hello: a configuration needs TLS 1.3, and then the connection uses TLS 1.3 only,
    // because a TLS 1.2 handshake cannot check the offer. GREASE keeps the versions.
    #[cfg(ossl_abi = "4")]
    let (ech_mode, tls13_only) = {
        let has_tls13 = versions
            .iter()
            .any(|v| v.version == ProtocolVersion::TLSv1_3);
        crate::ech::client::connection_mode(ssl, has_tls13)?
    };
    #[cfg(not(ossl_abi = "4"))]
    let (ech_mode, tls13_only): (Option<rustls::client::EchMode>, bool) = (None, false);
    if tls13_only {
        versions.retain(|v| v.version == ProtocolVersion::TLSv1_3);
    }
    let provider = ssl.client_crypto_provider();
    // As in OpenSSL, a list with only PSK suites has no ciphers for a client without a callback.
    if provider.cipher_suites.is_empty() {
        return Err(Error::ssl(crate::error::NO_CIPHERS_AVAILABLE));
    }
    // A client that offers only TLS 1.2 fails here too, because rustls needs a group. OpenSSL
    // sends its ClientHello, which the server refuses.
    if provider.kx_groups.is_empty() {
        return Err(Error::ssl(crate::error::NO_SUITABLE_GROUPS));
    }
    let verifier = ssl.verifier(provider.clone(), false);
    let schemes = ServerCertVerifier::supported_verify_schemes(&*verifier);
    let (verifier, resolver) = identity();

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(Error::from_rustls)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(resolver);
    config.kx_selector = ctrl_support::key_share_selector(&ssl.group_shares);
    config.max_fragment_size = ssl.record_size_limit();
    config.max_fragment_length = ssl.max_fragment_length();
    // As in OpenSSL, the ClientHello asks for OCSP only when the application does.
    config.certificate_status_request = ssl.status_type == crate::TLSEXT_STATUSTYPE_OCSP;
    // A name that rustls cannot hold is sent as the application gave it.
    if ssl.sni_server_name.is_none() {
        config.raw_sni = ssl.sni_host.clone();
    }
    config.block_padding = ssl.block_padding;
    config.handshake_padding = ssl.handshake_padding;
    crate::cert_comp::configure_client(
        &mut config,
        &ssl.cert_comp_prefs,
        ssl.raw_options,
        ssl.max_cert_list,
    );
    config.alpn_protocols.clone_from(&ssl.alpn);
    config.ech_mode = ech_mode;
    // With a CT callback the ClientHello asks for the timestamps, and this connection receives them.
    if ssl.ct_cb.is_some() {
        config.sct_receiver = Some(ssl.ct.clone());
    }
    if let Some(log) = ssl.key_log() {
        config.key_log = log;
    }
    // Made before the connection, from the callbacks, see `Ssl::prepare_client_psk`.
    config.external_psk = ssl.psk_offer.take();

    // A name that rustls cannot hold is still the name of the session, as in OpenSSL.
    let sni = match &ssl.sni_server_name {
        Some(ServerName::DnsName(name)) => Some(name.as_ref().to_string()),
        Some(_) => None,
        None => ssl
            .sni_host
            .as_ref()
            .and_then(|host| String::from_utf8(host.clone()).ok()),
    };
    let names = expected_names(ssl, sni);
    let version_numbers: Vec<c_int> = versions
        .iter()
        .map(|v| u16::from(v.version).into())
        .collect();
    // With raw public keys, no session is offered: its key may not match the settings of this connection.
    let raw_keys = ssl.raw_keys_configured();
    let offer = ssl
        .session_state
        .current
        .as_ref()
        .filter(|_| !raw_keys)
        .and_then(|session| {
            offerable(
                &session.get(),
                &ssl.session_state.sid_ctx,
                &names,
                &version_numbers,
            )
        });

    let offered = match offer {
        Some(_) => ssl.session_state.current.clone(),
        None => {
            let fresh = fresh_session(ssl.session_state.sid_ctx.clone(), timeout, &names);
            ssl.session_state.set_current(Some(fresh));
            None
        }
    };

    let received = Arc::<Received>::default();
    let epoch = offered
        .as_ref()
        .map(|session| session.get().creation_time.0);
    let store = Store {
        offer: Mutex::new(offer),
        epoch,
        received: received.clone(),
    };
    config.resumption = Resumption::store(Arc::new(store));
    // A refused ticket leaves resumption by session id, as in OpenSSL.
    if ssl.raw_options & SSL_OP_NO_TICKET != 0 || ssl.ticket_refused() {
        config.resumption = config
            .resumption
            .tls12_resumption(Tls12Resumption::SessionIdOnly);
    }

    let previous = ssl.session_state.client.replace(ClientState {
        received,
        offered,
        own: None,
        names,
    });
    if let Some(previous) = previous {
        let sessions = previous.offered.into_iter().chain(previous.own);
        ssl.session_state.retired.extend(sessions);
    }
    ssl.session_state.completed = false;
    SessionStats::count(&stats.connect);

    Ok((Arc::new(config), server_name, schemes))
}

fn timeout_or_default(timeout: u64) -> u64 {
    match timeout {
        0 => cache::DEFAULT_TIMEOUT,
        timeout => timeout,
    }
}

/// The session of a handshake that is under way, which cannot be resumed yet.
fn fresh_session(context: Vec<u8>, timeout: u64, names: &Names) -> Session {
    let mut session = SslSession::empty(context, timeout_or_default(timeout));
    session.extra.is_client = true;
    session.extra.fresh = true;
    session.extra.names = names.clone();
    // The name the connection sends is the session's name, as OpenSSL's session has it from the
    // start (`extensions_clnt.c` 1419-1423, which stores the name of the connection).
    session.extra.hostname = names
        .sni
        .as_ref()
        .and_then(|name| CString::new(name.as_str()).ok());
    session::shared(session)
}

/// What is known about a connection whose handshake has finished.
struct Facts {
    version: c_int,
    cipher: *const SslCipher,
    alpn: Vec<u8>,
    certificates: Vec<Vec<u8>>,
    verify_result: c_long,
    /// The peer's raw public key, as its SubjectPublicKeyInfo, when it sent one.
    peer_rpk: Option<Vec<u8>>,
    /// The maximum fragment length code in force, or 0.
    max_fragment: u8,
}

impl Facts {
    fn describe(&self, session: &mut SslSession, peer_is_client: bool) {
        let extra = &mut session.extra;
        extra.version = self.version;
        extra.cipher = self.cipher;
        extra.alpn.clone_from(&self.alpn);
        extra.verify_result = self.verify_result;
        extra.max_fragment = self.max_fragment;
        extra.set_peer_rpk_once(
            self.peer_rpk
                .as_deref()
                .and_then(EvpPkey::from_public_key_info),
        );
        session.set_peer(&self.certificates, peer_is_client);
    }
}

/// Something the connection has for `deliver` to do.
struct News {
    ctx: ContextRef,
    /// Set the first time the handshake is seen to have finished.
    completed: bool,
    resumed: bool,
    facts: Facts,
    side: Side,
}

// It only lives until `deliver` has read it.
#[allow(clippy::large_enum_variant)]
enum Side {
    Client {
        tls12: Option<Tls12ClientSessionValue>,
        tickets: Vec<Tls13ClientSessionValue>,
        offered: Option<Session>,
        names: Names,
    },
    Server {
        cached: Option<Session>,
        /// Creation time and timeout of a TLS 1.2 session resumed from a ticket.
        renewal: Option<(TimeBase, u64)>,
        /// The application refused to resume the session.
        refused: bool,
        server_name: Option<CString>,
        /// The session ID of the last ticket that the connection sent.
        ticket_id: Option<Vec<u8>>,
        /// The tickets that the connection sent, for the application's new session callback.
        new_tickets: Vec<NewTicket>,
    },
}

impl Ssl {
    /// Whether [`deliver`] has nothing to do, which is so after nearly every read and write.
    pub(crate) fn has_no_session_news(&self) -> bool {
        let state = &self.session_state;
        state.completed
            && !state.authenticated
            && state.retired.is_empty()
            && state
                .client
                .as_ref()
                .is_none_or(|client| !client.received.news.load(Ordering::Acquire))
    }

    fn take_session_news(&mut self) -> Option<News> {
        let (conn, cache) = match &self.conn {
            ConnState::Client(conn) => (conn, None),
            ConnState::Server(conn, cache) => (conn, Some(cache)),
            _ => return None,
        };
        let handshaking = conn.is_handshaking();
        let completed = !handshaking && !self.session_state.completed;
        let authenticated = std::mem::take(&mut self.session_state.authenticated);
        if !completed && !authenticated {
            // This is so after nearly every read and write.
            let news = match &self.session_state.client {
                Some(client) if handshaking => client.received.news.load(Ordering::Acquire),
                Some(client) => client.received.news.swap(false, Ordering::AcqRel),
                None => false,
            };
            if !news {
                return None;
            }
        }
        let resumed = conn.handshake_kind() == Some(HandshakeKind::Resumed);

        let side = match (&self.session_state.client, self.is_server()) {
            (_, true) if completed || authenticated => Side::Server {
                cached: cache.and_then(|cache| cache.session(resumed)),
                renewal: cache.and_then(|cache| cache.renewal()),
                refused: cache.is_some_and(|cache| cache.is_refused()),
                server_name: self.server_name.clone(),
                ticket_id: cache.and_then(|cache| cache.sent_ticket_id()),
                new_tickets: cache
                    .map(|cache| cache.take_new_tickets())
                    .unwrap_or_default(),
            },
            (Some(client), false) => {
                // A TLS 1.2 value arrives just before the handshake finishes.
                let tls12 = match handshaking {
                    true => None,
                    false => lock(&client.received.tls12).take(),
                };
                let tickets = std::mem::take(&mut *lock(&client.received.tls13));
                // A resumed connection keeps the names of the session it resumed.
                let names = lock(&client.received.verified)
                    .clone()
                    .unwrap_or_else(|| client.names.clone());
                if !completed && tls12.is_none() && tickets.is_empty() {
                    return None;
                }
                Side::Client {
                    tls12,
                    tickets,
                    // A ticket that was offered with an external PSK was not used.
                    offered: match conn.external_psk_used() {
                        true => None,
                        false => client.offered.clone(),
                    },
                    names,
                }
            }
            _ => return None,
        };

        let facts = Facts {
            version: conn
                .protocol_version()
                .map(|v| u16::from(v).into())
                .unwrap_or_default(),
            cipher: conn
                .negotiated_cipher_suite()
                .and_then(|suite| SslCipher::find_by_id(suite.suite()))
                .map(|cipher| cipher as *const SslCipher)
                .unwrap_or_else(ptr::null),
            alpn: conn.alpn_protocol().map(<[u8]>::to_vec).unwrap_or_default(),
            certificates: conn
                .peer_certificates()
                .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
                .unwrap_or_default(),
            verify_result: self.verify_state.session_result(),
            peer_rpk: self.verify_state.peer_rpk_spki(),
            max_fragment: conn.max_fragment_length().unwrap_or(0),
        };
        self.session_state.completed |= completed;

        Some(News {
            ctx: self.session_ctx.clone(),
            completed,
            resumed,
            facts,
            side,
        })
    }
}

/// The raw public key that the connection has from its peer, as a key for a session.
fn peer_rpk_of(ssl: &NotThreadSafe<Ssl>) -> Option<EvpPkey> {
    let spki = ssl.get().verify_state.peer_rpk_spki()?;
    EvpPkey::from_public_key_info(&spki)
}

/// Make sessions of what the connection has received, and tell the application.
///
/// This is called after anything that may have run rustls, when nothing is borrowed.
pub(crate) fn deliver(ssl_ptr: *mut SSL) {
    let Some(ssl) = clone_arc::<SSL>(ssl_ptr) else {
        return;
    };
    let (retired, news) = {
        let mut inner = ssl.get_mut();
        let news = inner.take_session_news();
        (std::mem::take(&mut inner.session_state.retired), news)
    };
    drop(retired);

    match news {
        Some(
            news @ News {
                side: Side::Client { .. },
                ..
            },
        ) => client_news(&ssl, news),
        Some(news) => server_news(&ssl, news),
        None => {}
    }
}

fn set_current(ssl: &NotThreadSafe<Ssl>, session: Session) {
    let retired = {
        let mut inner = ssl.get_mut();
        inner.session_state.set_current(Some(session));
        std::mem::take(&mut inner.session_state.retired)
    };
    drop(retired);
}

fn client_news(ssl: &NotThreadSafe<Ssl>, news: News) {
    let Side::Client {
        tls12,
        tickets,
        offered,
        names,
    } = news.side
    else {
        return;
    };
    let (mode, storage, new_callback, stats, timeout) = {
        let ctx = news.ctx.get();
        (
            ctx.caches.mode(),
            ctx.caches.server_storage(),
            ctx.caches.new_callback(),
            ctx.caches.stats(),
            ctx.caches.get_timeout(),
        )
    };
    let client_cache = mode & cache::CACHE_MODE_CLIENT != 0;
    // `ssl_update_cache`
    let publish = |session: Session| {
        {
            let inner = session.get();
            if !client_cache || inner.id.is_empty() || inner.extra.not_resumable {
                return;
            }
        }
        if mode & cache::CACHE_MODE_NO_INTERNAL_STORE == 0 {
            storage.add(session.clone());
        }
        if new_callback.is_some() && session::ensure_ex_data(&session) {
            callbacks::invoke_session_new_callback(new_callback, session);
        }
    };
    let own = || {
        let inner = ssl.get();
        inner.session_state.client.as_ref()?.own.clone()
    };
    let set_own = |session: &Session| {
        let previous = {
            let mut inner = ssl.get_mut();
            let client = inner.session_state.client.as_mut();
            client.and_then(|client| client.own.replace(session.clone()))
        };
        drop(previous);
    };
    let current = || ssl.get().session_state.current.clone();

    if news.completed {
        SessionStats::count(&stats.connect_good);
        if news.resumed {
            SessionStats::count(&stats.hits);
        }
        // With an external PSK, there is no session that was offered.
        if news.resumed && offered.is_some() {
            if let Some(offered) = &offered {
                set_own(offered);
            }
            match offered {
                // OpenSSL encourages using a ticket once.
                Some(offered) if news.facts.version == TLS1_3 && client_cache => {
                    storage.remove(&offered);
                }
                // The server may have sent a new ticket.
                Some(offered) if news.facts.version == TLS1_2 => {
                    if let Some(value) = tls12 {
                        let fields = ValueFields::read(&value);
                        let renewed = fields.ticket != offered.get().extra.ticket;
                        if renewed && !fields.ticket.is_empty() {
                            if let Some(copy) = session::duplicate(&offered) {
                                {
                                    let mut inner = copy.get_mut();
                                    fill_tls12(&mut inner, value, fields);
                                }
                                set_own(&copy);
                                set_current(ssl, copy);
                            }
                        }
                    }
                }
                _ => {}
            }
        } else {
            if offered.is_some_and(|session| !session.get().id.is_empty()) {
                SessionStats::count(&stats.misses);
            }
            // Keep the object the application may have seen during the handshake, unless that
            // is the one we offered and the server declined.
            let session = match current().filter(|session| session.get().extra.fresh) {
                Some(session) => session,
                None => {
                    let context = ssl.get().session_state.sid_ctx.clone();
                    let session = fresh_session(context, timeout, &names);
                    set_current(ssl, session.clone());
                    session
                }
            };
            {
                let mut inner = session.get_mut();
                news.facts.describe(&mut inner, false);
                // The key of the connection as it is now, which is what OpenSSL's session keeps.
                inner.extra.set_peer_rpk_once(peer_rpk_of(ssl));
                inner.extra.fresh = false;
                inner.extra.names.clone_from(&names);
                inner.extra.hostname = names
                    .sni
                    .as_ref()
                    .and_then(|name| CString::new(name.as_str()).ok());
                if let Some(value) = tls12 {
                    let fields = ValueFields::read(&value);
                    fill_tls12(&mut inner, value, fields);
                }
            }
            set_own(&session);
            if news.facts.version == TLS1_2 {
                publish(session);
            }
        }
    }

    for value in tickets {
        let Some(session) = own().and_then(|session| session::duplicate(&session)) else {
            return;
        };
        let fields = ValueFields::read(&value);
        {
            let mut inner = session.get_mut();
            inner.id = session::sha256(&fields.ticket);
            inner.creation_time = TimeBase::now();
            let extra = &mut inner.extra;
            extra.not_resumable = false;
            extra.fresh = false;
            extra.ticket = fields.ticket;
            extra.ticket_lifetime_hint = fields.lifetime_secs.into();
            extra.max_early_data = value.max_early_data_size();
            extra.max_fragment = value.max_fragment_length().unwrap_or(0);
            extra.client = Some(ClientValue::Tls13(Arc::new(Mutex::new(Some(value)))));
        }
        set_own(&session);
        set_current(ssl, session.clone());
        publish(session);
    }
}

fn fill_tls12(session: &mut SslSession, value: Tls12ClientSessionValue, fields: ValueFields) {
    session.extra.extended_ms = fields.extended_ms;
    // OpenSSL names a session with a ticket after the ticket.
    session.id = match fields.ticket.is_empty() {
        true => fields.session_id,
        false => session::sha256(&fields.ticket),
    };
    session.extra.ticket_lifetime_hint = match fields.ticket.is_empty() {
        true => 0,
        false => fields.lifetime_secs.into(),
    };
    session.extra.ticket = fields.ticket;
    session.extra.max_fragment = value.max_fragment_length().unwrap_or(0);
    session.extra.client = Some(ClientValue::Tls12(value));
}

fn server_news(ssl: &NotThreadSafe<Ssl>, news: News) {
    let Side::Server {
        cached,
        renewal,
        refused,
        server_name,
        ticket_id,
        mut new_tickets,
    } = news.side
    else {
        return;
    };
    let (stats, timeout) = {
        let ctx = news.ctx.get();
        (ctx.caches.stats(), ctx.caches.get_timeout())
    };
    // A news that is only a post-handshake authentication is not another connection.
    if news.completed {
        SessionStats::count(&stats.accept_good);
        if news.resumed {
            SessionStats::count(&stats.hits);
        }
    }

    // After an authentication, the session has the ID of the last ticket, which rustls has not
    // changed in the copy it made. OpenSSL makes a copy for each ticket after the first.
    let renewed_id = match news.completed {
        true => None,
        false => ticket_id.clone().filter(|_| news.facts.version == TLS1_3),
    };
    let session = match (cached, renewed_id) {
        (Some(cached), Some(id)) => match session::duplicate(&cached) {
            Some(copy) => {
                copy.get_mut().id = id;
                copy
            }
            None => cached,
        },
        (cached, _) => cached.unwrap_or_else(|| {
            // A ticket, or a cache that is switched off: the session is only this connection's.
            let context = ssl.get().session_state.sid_ctx.clone();
            let mut session = SslSession::empty(context, timeout_or_default(timeout));
            // The name the connection sent is in the session from the start, so the copies that are
            // made of it, and that early data is checked against, have it too.
            session.extra.hostname = ssl
                .get()
                .sni_server_name
                .as_ref()
                .and_then(|name| CString::new(name.to_str().as_bytes()).ok());
            if let Some((created, time_out)) = renewal.filter(|_| news.facts.version == TLS1_2) {
                session.creation_time = created;
                session.time_out = time_out;
            }
            // A session that the application refused to resume is not resumable.
            session.extra.not_resumable = refused;
            // As OpenSSL, which gives TLS 1.3 sessions an id but not TLS 1.2 ones with a ticket. The id
            // is the one that the last ticket holds, so that a resumed session has the same one.
            if news.facts.version == TLS1_3 {
                let mut id = vec![0; 32];
                if let Some(sent) = ticket_id {
                    session.id = sent;
                } else if libcrypto::random(&mut id) {
                    session.id = id;
                }
            }
            session::shared(session)
        }),
    };
    {
        let mut inner = session.get_mut();
        // With a ticket, the server stores nothing. The session still has the master key, as in OpenSSL.
        if let Some(sent) = new_tickets
            .last_mut()
            .filter(|_| news.facts.version == TLS1_2 && inner.value.is_empty())
        {
            std::mem::swap(&mut inner.value, &mut sent.value);
        }
        // A resumed session keeps what it was made with.
        if inner.extra.version == 0 {
            news.facts.describe(&mut inner, true);
        } else if !news.completed {
            // After a post-handshake authentication, the tickets hold the client's new certificate.
            inner.set_peer(&news.facts.certificates, true);
        }
        // OpenSSL's client keeps the name it sent on a full handshake (`extensions_clnt.c`
        // 1419-1423). rustls does not say whether the server acknowledged it, so the name sent is
        // kept whenever there is one, for a new session or one that was already described.
        if !news.resumed {
            inner.extra.hostname = server_name;
        }
    }
    let template = session.clone();
    set_current(ssl, session);
    new_ticket_sessions(&news.ctx, &template, new_tickets, news.facts.version);
}

/// As `ssl_update_cache` for each TLS 1.3 ticket that the connection sent: the application's new
/// session callback gets a copy of the connection's session, with the ticket's ID and data. This
/// calls the application, so nothing may be borrowed.
fn new_ticket_sessions(
    ctx: &ContextRef,
    template: &Session,
    tickets: Vec<NewTicket>,
    version: c_int,
) {
    if version != TLS1_3 || tickets.is_empty() {
        return;
    }
    let (mode, new_callback) = {
        let ctx = ctx.get();
        (ctx.caches.mode(), ctx.caches.new_callback())
    };
    if mode & cache::CACHE_MODE_SERVER == 0 || new_callback.is_none() {
        return;
    }
    for mut ticket in tickets {
        let Some(copy) = session::duplicate(template) else {
            continue;
        };
        {
            let mut inner = copy.get_mut();
            inner.id = std::mem::take(&mut ticket.id);
            // The old value is a secret too, and is wiped with `ticket`.
            std::mem::swap(&mut inner.value, &mut ticket.value);
            inner.extra.ticket = std::mem::take(&mut ticket.ticket);
            inner.extra.ticket_appdata = Some(std::mem::take(&mut ticket.appdata));
        }
        let resumable = !copy.get().extra.not_resumable;
        if resumable && session::ensure_ex_data(&copy) {
            callbacks::invoke_session_new_callback(new_callback, copy);
        }
    }
}

/// `SSL_get_session`.
pub(crate) fn current_session(ssl: &NotThreadSafe<Ssl>) -> Option<Session> {
    // While a ticket callback runs for this `SSL`, it sees the session of that ticket.
    if let Some(shown) =
        crate::resumption::ticket_session_for(ssl as *const NotThreadSafe<Ssl> as usize)
    {
        session::ensure_ex_data(&shown);
        return Some(shown);
    }
    let session = ssl.get().session_state.current.clone()?;
    // The session of a handshake that has not been delivered keeps the connection's key as it is now,
    // as OpenSSL's `s->session` does, so a handshake that failed still shows its key.
    if session.get().extra.fresh {
        let key = peer_rpk_of(ssl);
        session.get_mut().extra.set_peer_rpk_once(key);
    }
    session::ensure_ex_data(&session);
    Some(session)
}

/// `ssl_clear_bad_session`: OpenSSL gives up a session whose connection was dropped without
/// being shut down.
pub(crate) fn clear_bad_session(ssl: &NotThreadSafe<Ssl>) {
    let (session, storage) = {
        let inner = ssl.get();
        let finished = inner.conn().is_some_and(|conn| !conn.is_handshaking());
        if !finished || inner.shutdown_flags.is_sent() {
            return;
        }
        let Some(session) = inner.session_state.current.clone() else {
            return;
        };
        let storage = inner.ctx.get().caches.server_storage();
        (session, storage)
    };
    storage.remove(&session);
}

/// `SSL_set_session`.
pub(crate) fn set_session(ssl: &NotThreadSafe<Ssl>, session: Option<Session>) {
    clear_bad_session(ssl);
    let retired = {
        let mut inner = ssl.get_mut();
        if let Some(session) = &session {
            let result = session.get().extra.verify_result;
            inner.verify_state.set_result(result);
        }
        inner.session_state.set_current(session);
        std::mem::take(&mut inner.session_state.retired)
    };
    drop(retired);
}

/// Returns the pointer of `session` without giving up a reference.
pub(crate) fn borrow(session: &Option<Session>) -> *mut SSL_SESSION {
    session
        .as_ref()
        .map(|session| Arc::as_ptr(session) as *mut SSL_SESSION)
        .unwrap_or_else(ptr::null_mut)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(sni: &str) -> Names {
        Names {
            sni: Some(sni.to_string()),
            ..Names::default()
        }
    }

    #[test]
    fn a_session_without_a_value_is_not_offered() {
        let mut session = SslSession::empty(vec![], 300);
        session.id = vec![1; 32];
        assert!(session.is_resumable());
        assert!(offerable(&session, &[], &names("a"), &[TLS1_2, TLS1_3]).is_none());
    }

    #[test]
    fn identity_is_shared() {
        let (first, second) = (identity(), identity());
        assert!(Arc::ptr_eq(&first.0, &second.0));
        assert!(Arc::ptr_eq(&first.1, &second.1));
    }
}
