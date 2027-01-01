//! Checking the peer's certificate, the way OpenSSL's libssl does it.
//!
//! rustls runs the protocol and tells us when the peer has sent its certificates. libcrypto decides
//! whether they are acceptable, using the application's trust store, parameters and callbacks. This
//! follows `ssl_verify_internal` in OpenSSL's `ssl/ssl_cert.c`.

use core::ffi::{c_int, c_void};
use core::fmt;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::ffi::CString;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use openssl_sys::{
    ERR_clear_error, X509_STORE_CTX_free, X509_STORE_CTX_get_error, X509_STORE_CTX_new,
    X509_verify_cert, X509_STORE, X509_STORE_CTX, X509_VERIFY_PARAM, X509_V_OK,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{
        verify_tls12_signature_with_raw_key, verify_tls13_signature_with_raw_key, CryptoProvider,
    },
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    server::CertificateType,
    AlertDescription, CertificateError, DigitallySignedStruct, DistinguishedName, Error,
    PeerMisbehaved, SignatureScheme,
};

use crate::ct;
use crate::ctrl_support::{
    StatusCallback, RSA_PSS_PSS_SHA256, RSA_PSS_PSS_SHA384, RSA_PSS_PSS_SHA512,
};
use crate::entry::{SSL_CTX_cert_verify_cb_func, SSL_verify_cb, SSL};
use crate::evp_pkey::EvpPkey;
use crate::peer_sigalg;
use crate::sign::evp_scheme;
use crate::x509::{OwnedX509, OwnedX509Stack, OwnedX509Store};
use crate::VerifyMode;

/// What we learned from checking the peer's certificate.
///
/// This belongs to an `SSL` and is shared with the rustls configuration of its connection.
#[derive(Debug)]
pub struct VerifyState {
    /// An `X509_V_*` value. It starts as `X509_V_OK`, as in OpenSSL.
    result: AtomicI64,
    /// Set when CT failed without `SSL_VERIFY_PEER`: the alert goes out while the handshake goes on.
    ct_alert: AtomicBool,
    /// The result that a session records. CT changes `result` after the chain is checked, and the
    /// session keeps the result of the chain, as OpenSSL's `s->session->verify_result` does.
    recorded: AtomicI64,
    chain: Mutex<Option<OwnedX509Stack>>,
    sig_scheme: RwLock<Option<SignatureScheme>>,
    /// The key that was checked last, which has to sign the handshake.
    peer_key: Mutex<Option<Arc<CheckedKey>>>,
    /// The raw public key of the peer, when it sent one. `SSL_get0_peer_rpk` gives it, and it lives as
    /// long as the connection's verify state, which is not replaced until the next check.
    peer_rpk: Mutex<Option<EvpPkey>>,
}

/// The key of the peer's certificate, or its raw public key. libcrypto reads it, because webpki refuses
/// some certificates that OpenSSL accepts. It is kept parsed, as parsing takes long.
#[derive(Debug)]
struct CheckedKey {
    /// What the peer sent: its certificate, or the `SubjectPublicKeyInfo` of its raw key.
    sent: Vec<u8>,
    info: SubjectPublicKeyInfoDer<'static>,
    key: EvpPkey,
}

impl VerifyState {
    fn set_peer_key(&self, key: Option<CheckedKey>) {
        if let Ok(mut slot) = self.peer_key.lock() {
            *slot = key.map(Arc::new);
        }
    }

    fn peer_key(&self) -> Option<Arc<CheckedKey>> {
        self.peer_key.lock().ok()?.clone()
    }

    pub fn result(&self) -> i64 {
        self.result.load(Ordering::Acquire)
    }

    pub fn set_result(&self, result: i64) {
        self.result.store(result, Ordering::Release);
        self.recorded.store(result, Ordering::Release);
    }

    /// The result that a session records.
    pub fn session_result(&self) -> i64 {
        self.recorded.load(Ordering::Acquire)
    }

    /// Remembers that the alert of a failed CT check goes out while the handshake goes on.
    pub fn set_ct_alert(&self) {
        self.ct_alert.store(true, Ordering::Release);
    }

    /// Takes the alert that `set_ct_alert` remembered, if any.
    pub fn take_ct_alert(&self) -> bool {
        self.ct_alert.swap(false, Ordering::AcqRel)
    }

    /// Sets the result after a failed CT check, which a session does not record.
    pub fn set_ct_result(&self, result: i64) {
        self.result.store(result, Ordering::Release);
    }

    /// Whether this connection may be resumed.
    ///
    /// A resumed connection does not check the certificate again, and rustls has nowhere to keep
    /// the result. So if a callback let a bad certificate through, do not resume: the application
    /// would read `X509_V_OK` the next time.
    pub fn may_resume(&self) -> bool {
        self.result() == X509_V_OK as i64
    }

    /// Borrow the chain libcrypto built. It is valid until the next check, or `SSL_free`.
    pub fn chain(&self) -> *mut openssl_sys::stack_st_X509 {
        match self.chain.lock() {
            Ok(chain) => chain
                .as_ref()
                .map(|chain| chain.pointer())
                .unwrap_or_else(ptr::null_mut),
            Err(_) => ptr::null_mut(),
        }
    }

    pub fn sig_scheme(&self) -> Option<SignatureScheme> {
        self.sig_scheme.read().ok().and_then(|scheme| *scheme)
    }

    /// Keeps the raw public key that the peer sent, and forgets any certificate's key.
    pub fn set_peer_rpk(&self, key: EvpPkey) {
        if let Ok(mut slot) = self.peer_rpk.lock() {
            *slot = Some(key);
        }
    }

    /// Forgets the raw public key, which a certificate's check does.
    pub fn clear_peer_rpk(&self) {
        if let Ok(mut slot) = self.peer_rpk.lock() {
            *slot = None;
        }
    }

    /// Forgets what the previous handshake or check left: the raw key, the chain and the key that
    /// checks the peer's signatures. Called before a new handshake and before each check, so a
    /// peer that sends no certificate is not taken for the previous one.
    pub fn forget_peer(&self) {
        self.clear_peer_rpk();
        if let Ok(mut chain) = self.chain.lock() {
            *chain = None;
        }
        self.set_peer_key(None);
    }

    /// The SubjectPublicKeyInfo of the peer's raw public key, if it sent one.
    pub fn peer_rpk_spki(&self) -> Option<Vec<u8>> {
        let slot = self.peer_rpk.lock().ok()?;
        slot.as_ref().map(|key| key.subject_public_key_info())
    }

    /// The raw public key of the peer, or null. Borrowed from this state.
    pub fn peer_rpk_pointer(&self) -> *mut openssl_sys::EVP_PKEY {
        match self.peer_rpk.lock() {
            Ok(slot) => slot
                .as_ref()
                .map_or(ptr::null_mut(), |key| key.borrow_ref()),
            Err(_) => ptr::null_mut(),
        }
    }

    fn set_chain(&self, new: Option<OwnedX509Stack>) {
        if let Ok(mut chain) = self.chain.lock() {
            *chain = new;
        }
    }

    fn set_sig_scheme(&self, new: SignatureScheme) {
        if let Ok(mut scheme) = self.sig_scheme.write() {
            *scheme = Some(new);
        }
    }
}

impl Default for VerifyState {
    fn default() -> Self {
        Self {
            result: AtomicI64::new(X509_V_OK as i64),
            ct_alert: AtomicBool::new(false),
            recorded: AtomicI64::new(X509_V_OK as i64),
            chain: Mutex::new(None),
            sig_scheme: RwLock::new(None),
            peer_key: Mutex::new(None),
            peer_rpk: Mutex::new(None),
        }
    }
}

/// How the application wants the peer's certificate checked.
/// The error text for a failed certificate transparency check. The error queue already has its reasons.
pub const CT_FAILED: &str = "certificate transparency check failed";

/// The error text for a signature algorithm that the peer did not offer, or that is refused.
pub const UNOFFERED_SCHEME: &str = "peer used a signature algorithm we did not offer";

/// The error text for a signature checked against a certificate that is not the key the handshake checked.
pub const KEY_MISMATCH: &str = "the certificate of a signature is not the key that was checked";

/// Keeps the errors that the application had on the queue: the errors that a check adds are removed when
/// the guard is dropped. `ERR_clear_error` would remove the application's errors too.
struct ErrorMark;

extern "C" {
    fn ERR_set_mark() -> c_int;
    fn ERR_pop_to_mark() -> c_int;
}

impl ErrorMark {
    fn new() -> Self {
        // SAFETY: no pointers. The mark is popped when this guard is dropped.
        unsafe { ERR_set_mark() };
        Self
    }
}

impl Drop for ErrorMark {
    fn drop(&mut self) {
        // SAFETY: no pointers. This removes what the check added after the mark.
        unsafe { ERR_pop_to_mark() };
    }
}

pub struct VerifyPolicy {
    /// The connection, to give to callbacks.
    pub ssl: *mut SSL,

    /// Whether the peer is a client, that is, whether we are the server.
    pub peer_is_client: bool,

    pub mode: VerifyMode,
    pub store: OwnedX509Store,

    /// Borrowed from `ssl`, which owns the connection and therefore outlives this.
    pub param: *mut X509_VERIFY_PARAM,

    pub security_level: c_int,

    /// Called for each certificate, and may overrule the result.
    pub callback: SSL_verify_cb,

    /// The DANE state of `ssl`, which libcrypto uses when it has TLSA records. It outlives this.
    pub dane: *mut crate::dane::SslDaneSt,

    /// Replaces the whole check.
    pub chain_callback: ChainCallback,

    /// Signature algorithms in preference order, for our own signatures and
    /// for what we accept from the peer. None means OpenSSL's defaults.
    pub sigalgs: Option<Vec<SignatureScheme>>,

    /// Client authentication signature algorithms, sent in a CertificateRequest.
    pub client_sigalgs: Option<Vec<SignatureScheme>>,

    /// Signature schemes that the security callback refused, which we neither use nor accept.
    pub refused_schemes: Vec<SignatureScheme>,

    /// Signature schemes that the security callback refused to offer or to use. A scheme that is
    /// only refused for checking the peer's signature is still offered, as in OpenSSL.
    pub refused_offers: Vec<SignatureScheme>,

    /// Maximum size of the peer's certificate chain in bytes.
    pub max_cert_list: core::ffi::c_long,

    /// For a client which asked for a stapled OCSP response, what to do with it.
    pub status: Option<StatusCallback>,

    /// Names to send in a CertificateRequest, from the CA lists of the
    /// connection and its context.
    pub root_hint_subjects: Vec<DistinguishedName>,

    /// The RFC 7250 certificate types that this side accepts from the peer, in order: for a server,
    /// the client's certificate types, and for a client, the server's. None leaves X.509 alone.
    pub accepted_cert_types: Option<Vec<u8>>,

    /// The name that the certificate must have instead of the names in `param`, after a server rejected
    /// Encrypted Client Hello.
    pub only_name: Option<CString>,

    /// `SSL_CERT_FLAG_TLS_STRICT`: a SHA-1 signature is refused unless the list names it.
    pub strict: bool,
}

impl fmt::Debug for VerifyPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyPolicy")
            .field("peer_is_client", &self.peer_is_client)
            .field("mode", &self.mode)
            .field("security_level", &self.security_level)
            .finish_non_exhaustive()
    }
}

/// Set by `SSL_CTX_set_cert_verify_callback`.
#[derive(Clone, Copy)]
pub struct ChainCallback {
    pub cb: SSL_CTX_cert_verify_cb_func,
    pub context: *mut c_void,
}

impl Default for ChainCallback {
    fn default() -> Self {
        Self {
            cb: None,
            context: ptr::null_mut(),
        }
    }
}

#[derive(Debug)]
pub struct Verifier {
    policy: VerifyPolicy,
    state: Arc<VerifyState>,
    provider: Arc<CryptoProvider>,
}

// SAFETY: OpenSSL does not allow an `SSL` to be used by two threads at once. The raw pointers here
// belong to the `SSL` that owns this object, so they are only used by the thread using that `SSL`.
unsafe impl Send for Verifier {}
unsafe impl Sync for Verifier {}

impl Verifier {
    pub fn new(
        policy: VerifyPolicy,
        state: Arc<VerifyState>,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        Self {
            policy,
            state,
            provider,
        }
    }

    /// Check the peer's certificates, and record the result.
    ///
    /// Returns whether libcrypto and the callbacks accepted them. An error means the certificates
    /// could not be checked at all, which is fatal whatever the verify mode.
    fn check(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<bool, Error> {
        // Before anything is parsed: a peer that fails the parse must not leave the previous one's key.
        self.state.forget_peer();
        let total: usize = end_entity.as_ref().len()
            + intermediates
                .iter()
                .map(|cert| cert.as_ref().len())
                .sum::<usize>();
        if self.policy.max_cert_list >= 0 && total > self.policy.max_cert_list as usize {
            return Err(Error::General(
                "peer certificate chain exceeds max_cert_list".to_string(),
            ));
        }

        let parse = |der: &CertificateDer<'_>| {
            OwnedX509::parse_der(der.as_ref())
                .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))
        };

        let leaf = parse(end_entity)?;
        // Without a key that libcrypto knows, no signature by this peer is accepted.
        self.state
            .set_peer_key(leaf.public_key().map(|key| CheckedKey {
                sent: end_entity.as_ref().to_vec(),
                info: leaf.public_key_info().into(),
                key,
            }));
        let mut untrusted = OwnedX509Stack::empty();
        untrusted.push(&leaf);
        for der in intermediates {
            untrusted.push(&parse(der)?);
        }

        // A client's callbacks may ask for the server's chain, which rustls only reports later.
        // OpenSSL shows the leaf alone only once verification is done, and a server's
        // callbacks see neither.
        if !self.policy.peer_is_client {
            self.report_peer(end_entity, intermediates, false);
        }

        let internal = || Error::General("cannot set up certificate verification".to_string());
        let ctx = StoreCtx::new().ok_or_else(internal)?;
        let policy = &self.policy;

        // SAFETY: `ctx`, `leaf` and `untrusted` live until the end of this function, and
        // `policy.store` as long as `self`. `ctx` keeps borrowed pointers to the others.
        unsafe {
            if X509_STORE_CTX_init(
                ctx.0,
                policy.store.pointer(),
                leaf.borrow_ref(),
                untrusted.pointer(),
            ) != 1
            {
                return Err(internal());
            }
        }
        self.run_checks(&ctx)
    }

    /// Check a raw public key that the server or the client sent, as `ssl_verify_rpk` does. libcrypto
    /// decides, with the DANE records and the callbacks. Without a match, it reports
    /// `X509_V_ERR_RPK_UNTRUSTED`. The key is kept for `SSL_get0_peer_rpk`, as OpenSSL keeps it.
    fn check_raw(&self, spki: &CertificateDer<'_>) -> Result<bool, Error> {
        let _mark = ErrorMark::new();
        self.state.forget_peer();
        let internal = || Error::General("cannot set up raw public key verification".to_string());
        if !crate::rpk::supported() {
            return Err(internal());
        }
        let key = EvpPkey::from_public_key_info(spki.as_ref())
            .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
        self.state.set_peer_key(Some(CheckedKey {
            sent: spki.as_ref().to_vec(),
            info: spki.as_ref().to_vec().into(),
            key: key.clone(),
        }));
        let raw = key.borrow_ref();
        let ctx = StoreCtx::new().ok_or_else(internal)?;
        // SAFETY: `raw` is the key that `key` owns, and `key` moves into the verify state below
        // without changing the pointer. `ctx` is freed before this function returns, and
        // `policy.store` lives as long as `self`.
        let initialised =
            unsafe { crate::rpk::init_store_ctx(ctx.0, self.policy.store.pointer(), raw) };
        if !initialised {
            return Err(internal());
        }
        // As OpenSSL does: a client keeps the key whatever the check says, and a server keeps it
        // only when the check accepts it (`tls_process_client_rpk`).
        let mut key = Some(key);
        if !self.policy.peer_is_client {
            if let Some(key) = key.take() {
                self.state.set_peer_rpk(key);
            }
        }
        let accepted = self.run_checks(&ctx)?;
        if accepted {
            if let Some(key) = key.take() {
                self.state.set_peer_rpk(key);
            }
        }
        Ok(accepted)
    }

    /// The checks that `ssl_verify_internal` makes once `ctx` is set up: the DANE state, the purpose,
    /// the parameters, the callbacks and the verification. It records the result and the chain.
    fn run_checks(&self, ctx: &StoreCtx) -> Result<bool, Error> {
        let internal = || Error::General("cannot set up certificate verification".to_string());
        let policy = &self.policy;

        // SAFETY: `ctx` is set up by the caller, and the pointers it gets live as long as `self`,
        // which owns the connection's parameters and DANE state.
        let accepted = unsafe {
            let param = X509_STORE_CTX_get0_param(ctx.0);
            X509_VERIFY_PARAM_set_auth_level(param, policy.security_level);

            if X509_STORE_CTX_set_ex_data(ctx.0, ssl_ex_data_index(), policy.ssl.cast()) != 1 {
                return Err(internal());
            }

            // As `ssl_verify_internal` does: with TLSA records, libcrypto matches the chain against
            // them, before the application's callbacks see the result.
            if crate::dane::enabled(policy.dane) {
                crate::dane::reset_for_verify(policy.dane);
                crate::dane::attach(ctx.0, policy.dane);
            }

            let purpose = match policy.peer_is_client {
                true => c"ssl_client",
                false => c"ssl_server",
            };
            X509_STORE_CTX_set_default(ctx.0, purpose.as_ptr());

            // Anything the application set on the connection wins over those defaults.
            if X509_VERIFY_PARAM_set1(param, policy.param) != 1 {
                return Err(internal());
            }
            if let Some(name) = &policy.only_name {
                if openssl_sys::X509_VERIFY_PARAM_set1_host(param, name.as_ptr(), 0) != 1 {
                    return Err(internal());
                }
            }

            if policy.callback.is_some() {
                X509_STORE_CTX_set_verify_cb(ctx.0, policy.callback);
            }

            let accepted = match policy.chain_callback.cb {
                Some(callback) => callback(ctx.0, policy.chain_callback.context),
                None => X509_verify_cert(ctx.0),
            } > 0;

            self.state
                .set_result(X509_STORE_CTX_get_error(ctx.0) as i64);
            let chain = X509_STORE_CTX_get1_chain(ctx.0);
            self.state
                .set_chain((!chain.is_null()).then(|| OwnedX509Stack::new(chain)));

            // So that `SSL_get0_peername` can say which name matched.
            X509_VERIFY_PARAM_move_peername(policy.param, param);
            accepted
        };

        Ok(accepted)
    }

    /// Set what `SSL_get_peer_cert_chain` and, with `leaf`, `SSL_get0_peer_certificate`
    /// return while the handshake is running, if there are callbacks to ask.
    fn report_peer(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        leaf: bool,
    ) {
        let has_callbacks = self.policy.callback.is_some()
            || self.policy.chain_callback.cb.is_some()
            || self.policy.status.is_some();
        if !has_callbacks {
            return;
        }
        if let Some(ssl) = crate::ffi::clone_arc(self.policy.ssl) {
            let certs: Vec<CertificateDer<'_>> = core::iter::once(end_entity)
                .chain(intermediates)
                .cloned()
                .collect();
            ssl.get_mut().set_peer_certs(&certs, leaf);
        }
    }

    /// `ssl_validate_ct`: the SCTs of a verified chain go to the application's callback. A failure
    /// sets `X509_V_ERR_NO_VALID_SCTS` and fails the handshake, whatever the verify mode.
    fn check_ct(&self, end_entity: &CertificateDer<'_>) -> Result<(), Error> {
        // The callback and the logs are read now, as OpenSSL reads them in `ssl_validate_ct`. Without a
        // callback there is nothing to check.
        let Some(ssl) = crate::ffi::clone_arc(self.policy.ssl) else {
            return Ok(());
        };
        let Some(policy) = ssl.get().ct_policy() else {
            return Ok(());
        };
        // Only a chain that verified, of more than one certificate, and not one that DANE authenticated.
        let chain = self.state.chain();
        if self.state.result() != X509_V_OK as i64 {
            return Ok(());
        }
        // SAFETY: the chain belongs to the verify state, and `issuer_in` only reads it.
        let Some(issuer) = (unsafe { ct::issuer_in(chain.cast()) }) else {
            return Ok(());
        };
        // SAFETY: `policy.dane` is the connection's DANE state, which outlives this check.
        if unsafe { ct::dane_authenticates(self.policy.dane) } {
            return Ok(());
        }
        let Some(leaf) = OwnedX509::parse_der(end_entity.as_ref()) else {
            return Err(Error::General(
                "peer certificate cannot be read for CT".to_string(),
            ));
        };
        let ocsp = ssl.get().ocsp_resp.to_vec();
        // SAFETY: `leaf` lives for the call, and `issuer` is an element of the chain that is still here.
        match unsafe { ct::validate(&policy, &ocsp, leaf.borrow_ref(), issuer) } {
            Ok(()) => Ok(()),
            Err(()) => {
                self.state.set_ct_result(ct::X509_V_ERR_NO_VALID_SCTS);
                Err(Error::General(CT_FAILED.to_string()))
            }
        }
    }

    fn rejection(&self) -> Error {
        Error::InvalidCertificate(certificate_error(self.state.result() as c_int))
    }

    /// The rejection of a raw public key. The alert is OpenSSL's `ssl_x509err2alert`: a failed match
    /// of a name, of DANE or of a key size is `bad_certificate`, and every other result is
    /// `certificate_unknown`, the table's last entry.
    fn raw_rejection(&self) -> Error {
        use openssl_sys::*;
        let error = match self.state.result() as c_int {
            X509_V_ERR_DANE_NO_MATCH
            | X509_V_ERR_EE_KEY_TOO_SMALL
            | X509_V_ERR_HOSTNAME_MISMATCH
            | X509_V_ERR_IP_ADDRESS_MISMATCH
            | X509_V_ERR_EMAIL_MISMATCH => CertificateError::NotValidForName,
            // An internal failure of the check, which the table sends as `internal_error`.
            X509_V_ERR_UNSPECIFIED
            | X509_V_ERR_OUT_OF_MEM
            | X509_V_ERR_INVALID_CALL
            | X509_V_ERR_STORE_LOOKUP => {
                return Error::Other(rustls::OtherError(Arc::new(std::io::Error::other(
                    "raw public key check failed internally",
                ))));
            }
            _ => CertificateError::Other(rustls::OtherError(Arc::new(std::io::Error::other(
                "raw public key was not accepted",
            )))),
        };
        Error::InvalidCertificate(error)
    }

    /// Checks a signature that the peer made, in the order of OpenSSL's `tls12_check_peer_sigalg`: the
    /// key and the scheme first, then the list that we sent, then the security callback. Each
    /// failure has OpenSSL's alert and reason: a key that does not fit the scheme is `illegal_parameter`,
    /// and a scheme that we did not send is `handshake_failure`. Both give `WRONG_SIGNATURE_TYPE`.
    fn check_signature(
        &self,
        tls13: bool,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let _mark = ErrorMark::new();
        // The signature has to be by the key that was checked, and by no other.
        let Some(checked) = self
            .state
            .peer_key()
            .filter(|checked| checked.sent == cert.as_ref())
        else {
            return Err(Error::General(KEY_MISMATCH.to_string()));
        };
        let key = &checked.key;
        let kind = peer_sigalg::kind_of(key);
        if !peer_sigalg::scheme_fits_key(tls13, u16::from(dss.scheme), kind) {
            return Err(Error::PeerMisbehaved(
                PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ));
        }
        if !self.scheme_allowed(dss.scheme) {
            return Err(Error::General(UNOFFERED_SCHEME.to_string()));
        }
        self.state.set_sig_scheme(dss.scheme);
        match kind {
            // libcrypto checks RSA keys of any size, as OpenSSL does. webpki refuses those under 2048 bits.
            peer_sigalg::KeyKind::Rsa | peer_sigalg::KeyKind::RsaPss => {
                let valid = evp_scheme(dss.scheme)
                    .is_some_and(|scheme| key.verify(scheme.as_ref(), message, dss.signature()));
                match valid {
                    true => Ok(HandshakeSignatureValid::assertion()),
                    false => Err(Error::InvalidCertificate(CertificateError::BadSignature)),
                }
            }
            _ if tls13 => verify_tls13_signature_with_raw_key(
                message,
                &checked.info,
                dss,
                &self.provider.signature_verification_algorithms,
            ),
            _ => verify_tls12_signature_with_raw_key(
                message,
                &checked.info,
                dss,
                &self.provider.signature_verification_algorithms,
            ),
        }
    }

    fn check_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(false, message, cert, dss)
    }

    fn check_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(true, message, cert, dss)
    }

    /// Whether the scheme may be used at all: the security callback's refusal, and the list we sent.
    /// As OpenSSL's `tls12_check_peer_sigalg` does, the list is the server's list of client signature
    /// schemes when we are the server, and our own list when we are the client. A SHA-1 scheme that
    /// the list does not name is allowed, unless the connection is strict.
    fn scheme_allowed(&self, scheme: SignatureScheme) -> bool {
        // The security callback's refusals count in both cases, including the check of the peer's
        // signature, which is why this list is the full one.
        if self.policy.refused_schemes.contains(&scheme) {
            return false;
        }
        if self.sent_schemes().contains(&scheme) {
            return true;
        }
        peer_sigalg::is_sha1(u16::from(scheme)) && !self.policy.strict
    }

    /// The schemes that this verifier can check, whatever the callbacks refused for offers.
    fn verifiable_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self
            .provider
            .signature_verification_algorithms
            .supported_schemes();
        schemes.extend([RSA_PSS_PSS_SHA256, RSA_PSS_PSS_SHA384, RSA_PSS_PSS_SHA512]);
        schemes
    }

    fn supported_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self.verifiable_schemes();
        schemes.retain(|s| !self.policy.refused_offers.contains(s));
        schemes
    }

    /// The schemes that we sent: the configured list for the side that verifies, or the default
    /// list, restricted to what we can check.
    fn sent_schemes(&self) -> Vec<SignatureScheme> {
        let checkable = self.verifiable_schemes();
        let configured = if self.policy.peer_is_client {
            self.policy
                .client_sigalgs
                .as_ref()
                .or(self.policy.sigalgs.as_ref())
        } else {
            self.policy.sigalgs.as_ref()
        };
        match configured {
            Some(list) => list
                .iter()
                .copied()
                .filter(|s| checkable.contains(s))
                .collect(),
            None => crate::ctrl_support::default_sigalgs()
                .into_iter()
                .filter(|s| checkable.contains(s))
                .collect(),
        }
    }

    fn verify_schemes(&self) -> Vec<SignatureScheme> {
        let supported = self.supported_schemes();
        let configured = if self.policy.peer_is_client {
            self.policy
                .client_sigalgs
                .as_ref()
                .or(self.policy.sigalgs.as_ref())
        } else {
            self.policy.sigalgs.as_ref()
        };
        match configured {
            Some(list) => list
                .iter()
                .copied()
                .filter(|s| supported.contains(s))
                .collect(),
            None => crate::ctrl_support::default_sigalgs()
                .into_iter()
                .filter(|s| supported.contains(s))
                .collect(),
        }
    }
}

impl ServerCertVerifier for Verifier {
    fn alert_after_verify(&self) -> Option<AlertDescription> {
        self.state
            .take_ct_alert()
            .then_some(AlertDescription::HandshakeFailure)
    }

    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        // OpenSSL does not connect the SNI name with the name to verify.
        _sni_server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        // libcrypto uses the current time, or the one set in the parameters.
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // A alert left by an earlier handshake is not for this one.
        self.state.take_ct_alert();
        let accepted = self.check(end_entity, intermediates)?;

        if accepted || !self.policy.mode.client_must_verify_server() {
            if let Some(status) = self.policy.status {
                self.report_peer(end_entity, intermediates, true);
                match status.check(ocsp_response) {
                    0 => {
                        return Err(Error::InvalidCertificate(
                            CertificateError::InvalidOcspResponse,
                        ))
                    }
                    ret if ret < 0 => {
                        return Err(Error::General("OCSP status callback failed".to_string()))
                    }
                    _ => {}
                }
            }
            // As OpenSSL does. The result stays available from `SSL_get_verify_result`.
            unsafe { ERR_clear_error() };
            // Certificate transparency, after the stapled response, as OpenSSL checks it at the end of the
            // server's first flight. Its errors stay on the queue, as OpenSSL's do.
            if !self.policy.peer_is_client {
                if let Err(err) = self.check_ct(end_entity) {
                    // With the peer required, the handshake fails. Otherwise OpenSSL sends the alert and
                    // goes on, and `alert_after_verify` asks for the alert.
                    if self.policy.mode.client_must_verify_server() {
                        return Err(err);
                    }
                    self.state.set_ct_alert();
                }
            }
            Ok(ServerCertVerified::assertion())
        } else {
            Err(self.rejection())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verify_schemes()
    }

    fn server_certificate_types(&self) -> Option<Vec<CertificateType>> {
        self.accepted_types()
    }

    fn verify_server_raw_key(
        &self,
        spki: &CertificateDer<'_>,
        _sni_server_name: &ServerName<'_>,
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // A alert left by an earlier handshake is not for this one.
        self.state.take_ct_alert();
        let _mark = ErrorMark::new();
        // There is no OCSP response, and no certificate transparency, for a raw key.
        let accepted = self.check_raw(spki)?;
        if accepted || !self.policy.mode.client_must_verify_server() {
            // As for a certificate: the result stays available from `SSL_get_verify_result`.
            Ok(ServerCertVerified::assertion())
        } else {
            Err(self.raw_rejection())
        }
    }
}

impl ClientCertVerifier for Verifier {
    fn offer_client_auth(&self) -> bool {
        self.policy.mode.server_must_attempt_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.policy.mode.server_must_verify_client()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        // A client may send no certificate if the mode allows it, but one it does send has to be
        // acceptable.
        match self.check(end_entity, intermediates)? {
            true => Ok(ClientCertVerified::assertion()),
            false => Err(self.rejection()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verify_schemes()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // The names from the configured CA lists, as OpenSSL's `get_ca_names`
        // chooses them.  They are never taken from the trust store.
        &self.policy.root_hint_subjects
    }

    fn client_certificate_types(&self) -> Option<Vec<CertificateType>> {
        self.accepted_types()
    }

    fn verify_client_raw_key(
        &self,
        spki: &CertificateDer<'_>,
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let _mark = ErrorMark::new();
        match self.check_raw(spki)? {
            true => Ok(ClientCertVerified::assertion()),
            false => Err(self.raw_rejection()),
        }
    }
}

impl Verifier {
    /// The certificate types that this side accepts, as rustls lists them.
    fn accepted_types(&self) -> Option<Vec<CertificateType>> {
        self.policy
            .accepted_cert_types
            .as_deref()
            .map(crate::rpk::to_rustls)
    }
}

struct StoreCtx(*mut X509_STORE_CTX);

impl StoreCtx {
    fn new() -> Option<Self> {
        let raw = unsafe { X509_STORE_CTX_new() };
        (!raw.is_null()).then_some(Self(raw))
    }
}

impl Drop for StoreCtx {
    fn drop(&mut self) {
        unsafe { X509_STORE_CTX_free(self.0) };
    }
}

/// The chain OpenSSL sends for a certificate configured without one: as much of it as
/// `store` can complete. Nothing is verified, so the root comes with it if it is there.
pub fn build_chain(
    store: &OwnedX509Store,
    end_entity: &CertificateDer<'_>,
) -> Option<Vec<CertificateDer<'static>>> {
    let leaf = OwnedX509::parse_der(end_entity.as_ref())?;
    let ctx = StoreCtx::new()?;
    // SAFETY: `ctx` borrows `store` and `leaf`, which outlive it.
    let chain = unsafe {
        if X509_STORE_CTX_init(ctx.0, store.pointer(), leaf.borrow_ref(), ptr::null_mut()) != 1 {
            return None;
        }
        // It is expected to fail, for example for want of the root.
        X509_verify_cert(ctx.0);
        ERR_clear_error();
        X509_STORE_CTX_get1_chain(ctx.0)
    };
    let chain = (!chain.is_null()).then(|| OwnedX509Stack::new(chain))?;
    Some(chain.to_rustls()).filter(|chain| !chain.is_empty())
}

/// Where callbacks find the `SSL` in an `X509_STORE_CTX`, or -1 if there is no room for it.
pub fn ssl_ex_data_index() -> c_int {
    const CRYPTO_EX_INDEX_X509_STORE_CTX: c_int = 5;
    static INDEX: OnceLock<c_int> = OnceLock::new();

    *INDEX.get_or_init(|| unsafe {
        CRYPTO_get_ex_new_index(
            CRYPTO_EX_INDEX_X509_STORE_CTX,
            0,
            c"SSL for verify callback".as_ptr() as *mut c_void,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    })
}

/// Choose the rustls error that sends the alert OpenSSL would send for `result`.
///
/// See `ssl_x509err2alert` in OpenSSL's `ssl/statem/statem_lib.c`.
fn certificate_error(result: c_int) -> CertificateError {
    use openssl_sys::*;

    match result {
        X509_V_ERR_CERT_HAS_EXPIRED | X509_V_ERR_CRL_HAS_EXPIRED => CertificateError::Expired,
        X509_V_ERR_CERT_REVOKED => CertificateError::Revoked,
        X509_V_ERR_CERT_SIGNATURE_FAILURE | X509_V_ERR_CRL_SIGNATURE_FAILURE => {
            CertificateError::BadSignature
        }
        X509_V_ERR_INVALID_PURPOSE => CertificateError::InvalidPurpose,
        X509_V_ERR_CERT_CHAIN_TOO_LONG
        | X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
        | X509_V_ERR_INVALID_CA
        | X509_V_ERR_PATH_LENGTH_EXCEEDED
        | X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN
        | X509_V_ERR_UNABLE_TO_GET_CRL
        | X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER
        | X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
        | X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE => CertificateError::UnknownIssuer,
        // The rest are `bad_certificate`, which this one sends.
        _ => CertificateError::NotValidForName,
    }
}

extern "C" {
    fn CRYPTO_get_ex_new_index(
        class_index: c_int,
        argl: core::ffi::c_long,
        argp: *mut c_void,
        new_func: *mut c_void,
        dup_func: *mut c_void,
        free_func: *mut c_void,
    ) -> c_int;
    fn X509_STORE_CTX_init(
        ctx: *mut X509_STORE_CTX,
        store: *mut X509_STORE,
        leaf: *mut openssl_sys::X509,
        chain: *mut openssl_sys::stack_st_X509,
    ) -> c_int;
    fn X509_STORE_CTX_get0_param(ctx: *mut X509_STORE_CTX) -> *mut X509_VERIFY_PARAM;
    fn X509_STORE_CTX_get1_chain(ctx: *mut X509_STORE_CTX) -> *mut openssl_sys::stack_st_X509;
    fn X509_STORE_CTX_set_default(
        ctx: *mut X509_STORE_CTX,
        name: *const core::ffi::c_char,
    ) -> c_int;
    fn X509_STORE_CTX_set_ex_data(
        ctx: *mut X509_STORE_CTX,
        index: c_int,
        data: *mut c_void,
    ) -> c_int;
    fn X509_STORE_CTX_set_verify_cb(ctx: *mut X509_STORE_CTX, callback: SSL_verify_cb);
    fn X509_VERIFY_PARAM_set1(to: *mut X509_VERIFY_PARAM, from: *const X509_VERIFY_PARAM) -> c_int;
    fn X509_VERIFY_PARAM_set_auth_level(param: *mut X509_VERIFY_PARAM, level: c_int);
    fn X509_VERIFY_PARAM_move_peername(to: *mut X509_VERIFY_PARAM, from: *mut X509_VERIFY_PARAM);
}
