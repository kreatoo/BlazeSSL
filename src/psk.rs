//! External pre-shared keys: what rustls asks for, answered by the application's OpenSSL callbacks.
//!
//! rustls asks `OffersExternalPsk` for each ClientHello, and `FindsExternalPsk` for each identity
//! that a client offers. For TLS 1.2, the client's callback is asked in the key exchange, with the
//! server's hint, and the server's callback with the client's identity. The answers come from the
//! callbacks that the application set. Those may use the connection, so nothing of the `SSL` is
//! borrowed while they run. A key is copied out of the callbacks' buffers, and the buffers are wiped.
//!
//! The rules are OpenSSL's, from `tls_construct_ctos_early_data`, `tls_parse_ctos_psk`,
//! `ssl3_choose_cipher`, `tls_construct_cke_psk_preamble` and `tls_process_cke_psk_preamble`.

use core::ffi::{c_char, c_uchar, c_uint};
use core::{fmt, ptr, slice};
use std::ffi::CString;
use std::sync::{Arc, Mutex, MutexGuard};

use rustls::crypto::hash::HashAlgorithm;
use rustls::psk::{ExternalPsk, FindsExternalPsk, OffersExternalPsk, PskAborted, Tls12Psk};
use rustls::ProtocolVersion;

use crate::callbacks::SslCallbackContext;
use crate::entry::{
    _SSL_SESSION_free, SSL_psk_client_cb_func, SSL_psk_find_session_cb_func,
    SSL_psk_server_cb_func, SSL_psk_use_session_cb_func, SSL, SSL_SESSION,
};
use crate::error::{self, Error};
use crate::ffi::clone_arc;
use crate::libcrypto::evp_pkey;
use crate::libcrypto::types::EVP_MD;
use crate::session::{self, TLS1_3};
use crate::{Ssl, SslCipher};

/// `PSK_MAX_IDENTITY_LEN` and `PSK_MAX_PSK_LEN` in OpenSSL's `ssl.h`.
pub(crate) const PSK_MAX_IDENTITY_LEN: usize = 256;
pub(crate) const PSK_MAX_PSK_LEN: usize = 512;

/// The error texts that rustls gives when one of these answers refuses. `Error::from_rustls` leaves
/// the error that was put on the queue there, so that it is reported once.
pub(crate) const REFUSED: &str = "external PSK callback failed";
/// A TLS 1.2 client whose callback gave no key. The reason is already on the queue.
pub(crate) const NO_PSK: &str = "no PSK for this server";
/// A TLS 1.2 server that does not know the identity. The reason is already on the queue.
pub(crate) const UNKNOWN_IDENTITY: &str = "unknown PSK identity";

/// The client's callbacks. As in OpenSSL, the use-session callback is asked first.
#[derive(Clone, Copy, Default)]
pub struct ClientCallbacks {
    pub client: SSL_psk_client_cb_func,
    pub use_session: SSL_psk_use_session_cb_func,
}

impl ClientCallbacks {
    pub fn is_set(&self) -> bool {
        self.client.is_some() || self.use_session.is_some()
    }
}

/// The server's callbacks.
#[derive(Clone, Copy, Default)]
pub struct ServerCallbacks {
    pub server: SSL_psk_server_cb_func,
    pub find_session: SSL_psk_find_session_cb_func,
}

impl ServerCallbacks {
    pub fn is_set(&self) -> bool {
        self.server.is_some() || self.find_session.is_some()
    }

    /// The finder that rustls uses, or nothing if no callback is set. `hint` is the identity hint
    /// that a TLS 1.2 server sends, if it has one.
    ///
    /// As in OpenSSL, an old-style callback makes SHA-256 suites preferred when there is no
    /// certificate at all.
    pub fn finder(
        self,
        no_certificate: bool,
        hint: Option<Vec<u8>>,
    ) -> Option<Arc<dyn FindsExternalPsk>> {
        if !self.is_set() {
            return None;
        }
        let prefer_sha256 = self.server.is_some() && no_certificate;
        Some(Arc::new(ServerFinder {
            callbacks: self,
            prefer_sha256,
            hint,
        }))
    }
}

/// Whether the client's versions include TLS 1.3, the only version that uses a PSK here. OpenSSL
/// calls the client's callbacks only for a ClientHello that offers TLS 1.3.
pub(crate) fn offers_tls13(ssl: &Ssl) -> bool {
    ssl.versions
        .reduce_versions(ssl.method.client_versions, ssl.raw_options)
        .is_ok_and(|versions| {
            versions
                .iter()
                .any(|v| v.version == ProtocolVersion::TLSv1_3)
        })
}

/// The hash that OpenSSL uses with `cipher`, for the suites that rustls has.
pub(crate) fn hash_of(cipher: &SslCipher) -> Option<HashAlgorithm> {
    match cipher.protocol_id() {
        0x1301 | 0x1303 | 0xc02b | 0xc02f | 0xcca8 | 0xcca9 => Some(HashAlgorithm::SHA256),
        0xc009 | 0xc00a | 0xc013 | 0xc014 | 0xc023 | 0xc027 => Some(HashAlgorithm::SHA256),
        0x1302 | 0xc02c | 0xc030 | 0xc024 | 0xc028 => Some(HashAlgorithm::SHA384),
        _ => None,
    }
}

/// The digest that OpenSSL passes to the use-session callback: NULL for the first ClientHello.
fn digest(hash: HashAlgorithm) -> *const EVP_MD {
    match hash {
        HashAlgorithm::SHA384 => evp_pkey::sha384(),
        HashAlgorithm::SHA256 => evp_pkey::sha256(),
        _ => ptr::null(),
    }
}

/// The identity that a callback gave, copied. NULL is an empty identity.
fn identity_from(id: *const c_uchar, len: usize) -> Vec<u8> {
    if id.is_null() {
        return Vec::new();
    }
    // SAFETY: the callback gave `len` readable bytes at `id`.
    unsafe { slice::from_raw_parts(id, len) }.to_vec()
}

/// The first byte that is NUL, or the length of the buffer, as C's `strlen` finds the end.
fn c_string_len(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len())
}

type IdentityAndKey = (Vec<u8>, Vec<u8>);

/// The old-style client callback, which gives an identity and a key. `hint` is NULL for none.
///
/// `Ok(None)` is a callback that gives no key. A key that is too long is an error, as in OpenSSL.
fn old_client_key(
    ssl: *mut SSL,
    client: SSL_psk_client_cb_func,
    hint: *const c_char,
) -> Result<Option<IdentityAndKey>, Error> {
    let Some(client) = client else {
        return Ok(None);
    };
    let mut identity = [0u8; PSK_MAX_IDENTITY_LEN + 1];
    let mut key = [0u8; PSK_MAX_PSK_LEN];
    // SAFETY: each buffer is as long as the length that is given with it.
    let len = unsafe {
        client(
            ssl,
            hint,
            identity.as_mut_ptr().cast(),
            PSK_MAX_IDENTITY_LEN as c_uint,
            key.as_mut_ptr(),
            PSK_MAX_PSK_LEN as c_uint,
        )
    } as usize;
    let answer = match len {
        0 => Ok(None),
        len if len > PSK_MAX_PSK_LEN => Err(Error::ssl(error::INTERNAL_ERROR)),
        len => {
            let name = c_string_len(&identity);
            Ok(Some((identity[..name].to_vec(), key[..len].to_vec())))
        }
    };
    session::wipe(&mut key);
    answer
}

/// What the client's callbacks give for one ClientHello. `hash` is None for the first one, and the
/// hash of the chosen suite after a HelloRetryRequest. A failure is returned, not yet on the queue.
pub(crate) fn client_answer(
    ssl: *mut SSL,
    callbacks: ClientCallbacks,
    hash: Option<HashAlgorithm>,
) -> Result<Option<ExternalPsk>, Error> {
    if let Some(use_session) = callbacks.use_session {
        let md = hash.map_or(ptr::null(), digest);
        let mut id: *const c_uchar = ptr::null();
        let mut idlen: usize = 0;
        let mut sess: *mut SSL_SESSION = ptr::null_mut();
        // SAFETY: the callback writes only to the locations it is given.
        let ok = unsafe { use_session(ssl, md, &mut id, &mut idlen, &mut sess) };
        // The callback gave us a reference to the session, which we drop once it is read.
        let session = clone_arc::<SSL_SESSION>(sess);
        _SSL_SESSION_free(sess);
        if ok == 0 {
            return Err(Error::ssl(error::BAD_PSK));
        }
        if let Some(session) = session {
            let identity = identity_from(id, idlen);
            let (version, parts) = {
                let inner = session.get();
                (inner.extra.version, inner.psk_parts())
            };
            let Some((secret, psk_hash)) = parts.filter(|_| version == TLS1_3) else {
                return Err(Error::ssl(error::BAD_PSK));
            };
            // After a HelloRetryRequest, the suite is known, and the PSK must fit it.
            if hash.is_some_and(|hash| hash != psk_hash) {
                return Err(Error::ssl(error::BAD_PSK));
            }
            return Ok(Some(ExternalPsk::new(identity, secret, psk_hash)));
        }
    }

    let Some((identity, key)) = old_client_key(ssl, callbacks.client, ptr::null())? else {
        return Ok(None);
    };
    if hash.is_some_and(|hash| hash != HashAlgorithm::SHA256) {
        return Err(Error::ssl(error::BAD_PSK));
    }
    // The old style of callback names no hash, so it is SHA-256, the spec's default.
    Ok(Some(ExternalPsk::new(identity, key, HashAlgorithm::SHA256)))
}

/// What the client's callback gives for the key exchange of TLS 1.2, given the server's `hint`.
///
/// A hint that is too long is an error, and so is a key that is too long. `Ok(None)` is a callback
/// that gives no key.
pub(crate) fn tls12_client_answer(
    ssl: *mut SSL,
    client: SSL_psk_client_cb_func,
    hint: Option<&[u8]>,
) -> Result<Option<Tls12Psk>, Error> {
    let hint_text = match hint {
        Some(hint) if hint.len() > PSK_MAX_IDENTITY_LEN => {
            return Err(Error::ssl(error::DATA_LENGTH_TOO_LONG));
        }
        // OpenSSL keeps no hint that is empty, so the callback gets NULL for it.
        Some(hint) => CString::new(&hint[..c_string_len(hint)])
            .ok()
            .filter(|text| !text.as_bytes().is_empty()),
        None => None,
    };
    if let (Some(ssl), Some(hint)) = (clone_arc(ssl), hint) {
        ssl.get_mut().keep_psk_text(true, hint);
    }
    let hint_ptr = hint_text.as_ref().map_or(ptr::null(), |text| text.as_ptr());
    Ok(old_client_key(ssl, client, hint_ptr)?.map(|(identity, key)| Tls12Psk::new(identity, key)))
}

/// The old-style server callback, for an identity of at most `PSK_MAX_IDENTITY_LEN` bytes.
///
/// OpenSSL passes the identity as a C string, which ends at its first NUL. `Ok(None)` is an
/// identity that the callback does not know.
fn old_server_key(
    ssl: *mut SSL,
    server: SSL_psk_server_cb_func,
    identity: &[u8],
) -> Result<Option<Vec<u8>>, Error> {
    let Some(server) = server else {
        return Ok(None);
    };
    let name_len = c_string_len(identity);
    let Ok(name) = CString::new(&identity[..name_len]) else {
        return Ok(None);
    };
    let mut key = [0u8; PSK_MAX_PSK_LEN];
    // SAFETY: the callback writes at most `PSK_MAX_PSK_LEN` bytes, and `name` ends in a NUL.
    let len = unsafe {
        server(
            ssl,
            name.as_ptr(),
            key.as_mut_ptr(),
            PSK_MAX_PSK_LEN as c_uint,
        )
    } as usize;
    let answer = match len {
        0 => Ok(None),
        len if len > PSK_MAX_PSK_LEN => Err(Error::ssl(error::INTERNAL_ERROR)),
        len => Ok(Some(key[..len].to_vec())),
    };
    session::wipe(&mut key);
    answer
}

/// What the server's callbacks give for one identity that a client offers. A session without a
/// known cipher or without a key refuses the handshake.
pub(crate) fn server_answer(
    ssl: *mut SSL,
    callbacks: ServerCallbacks,
    identity: &[u8],
) -> Result<Option<ExternalPsk>, Error> {
    if let Some(find_session) = callbacks.find_session {
        let mut sess: *mut SSL_SESSION = ptr::null_mut();
        // SAFETY: the callback writes only to `sess`, and reads `identity.len()` bytes.
        let ok = unsafe { find_session(ssl, identity.as_ptr(), identity.len(), &mut sess) };
        // The callback gave us a reference to the session, which we drop once it is read.
        let session = clone_arc::<SSL_SESSION>(sess);
        _SSL_SESSION_free(sess);
        if ok == 0 {
            return Err(Error::ssl(error::BAD_EXTENSION));
        }
        if let Some(session) = session {
            let parts = session.get().psk_parts();
            let Some((secret, hash)) = parts else {
                return Err(Error::ssl(error::INTERNAL_ERROR));
            };
            return Ok(Some(ExternalPsk::new(identity.to_vec(), secret, hash)));
        }
    }

    if identity.len() > PSK_MAX_IDENTITY_LEN {
        return Ok(None);
    }
    Ok(old_server_key(ssl, callbacks.server, identity)?
        .map(|key| ExternalPsk::new(identity.to_vec(), key, HashAlgorithm::SHA256)))
}

/// Ask the client's callbacks for the first ClientHello, before its connection is made. `tls13` is
/// whether that hello offers TLS 1.3; a TLS 1.2 key is asked for later, in the key exchange.
///
/// `ssl` is the connection's `SSL`, which nothing here borrows. The result is the offer that the
/// connection will give rustls.
pub(crate) fn first_offer(
    ssl: *mut SSL,
    callbacks: ClientCallbacks,
    tls13: bool,
) -> Result<Arc<dyn OffersExternalPsk>, Error> {
    let _callbacks = SslCallbackContext::new(ssl);
    let first = match tls13 {
        true => client_answer(ssl, callbacks, None)?,
        false => None,
    };
    Ok(Arc::new(ClientOffer {
        callbacks,
        first: Mutex::new(first),
    }))
}

/// The client's offer for one connection.
struct ClientOffer {
    callbacks: ClientCallbacks,
    /// The answer for the first ClientHello, which was asked for before the connection was made.
    first: Mutex<Option<ExternalPsk>>,
}

impl fmt::Debug for ClientOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientOffer")
    }
}

impl OffersExternalPsk for ClientOffer {
    fn offer(&self, hash: Option<HashAlgorithm>) -> Result<Option<ExternalPsk>, PskAborted> {
        match hash {
            None => Ok(lock(&self.first).take()),
            Some(hash) => client_answer(SslCallbackContext::ssl_ptr(), self.callbacks, Some(hash))
                .map_err(refuse),
        }
    }

    fn offers_tls12(&self) -> bool {
        self.callbacks.client.is_some()
    }

    fn tls12_psk(&self, hint: Option<&[u8]>) -> Result<Option<Tls12Psk>, PskAborted> {
        if self.callbacks.client.is_none() {
            return Ok(None);
        }
        match tls12_client_answer(SslCallbackContext::ssl_ptr(), self.callbacks.client, hint) {
            Ok(psk) => {
                // As in OpenSSL, a callback that gives no key queues this reason, and the handshake
                // fails with handshake_failure, which rustls sends for `NO_PSK`.
                if psk.is_none() {
                    Error::ssl(error::PSK_IDENTITY_NOT_FOUND).raise();
                }
                Ok(psk)
            }
            Err(err) => {
                // A hint or a key that is too long fails the handshake the same way.
                err.raise();
                Ok(None)
            }
        }
    }
}

/// The server's finder for one connection.
struct ServerFinder {
    callbacks: ServerCallbacks,
    prefer_sha256: bool,
    /// The identity hint that a TLS 1.2 key exchange sends, if the server has one.
    hint: Option<Vec<u8>>,
}

impl fmt::Debug for ServerFinder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerFinder")
    }
}

impl FindsExternalPsk for ServerFinder {
    fn find(&self, identity: &[u8]) -> Result<Option<ExternalPsk>, PskAborted> {
        server_answer(SslCallbackContext::ssl_ptr(), self.callbacks, identity).map_err(refuse)
    }

    fn prefers_sha256(&self) -> bool {
        self.prefer_sha256
    }

    fn accepts_tls12(&self) -> bool {
        self.callbacks.server.is_some()
    }

    fn tls12_hint(&self) -> Option<Vec<u8>> {
        self.hint.clone()
    }

    fn find_tls12(&self, identity: &[u8]) -> Result<Option<Vec<u8>>, PskAborted> {
        if identity.len() > PSK_MAX_IDENTITY_LEN {
            return Err(refuse(Error::ssl(error::DATA_LENGTH_TOO_LONG)));
        }
        if let Some(ssl) = clone_arc(SslCallbackContext::ssl_ptr()) {
            ssl.get_mut().keep_psk_text(false, identity);
        }
        match old_server_key(
            SslCallbackContext::ssl_ptr(),
            self.callbacks.server,
            identity,
        ) {
            Ok(key) => {
                // As in OpenSSL, an identity that is not known queues this reason, and the
                // handshake fails with unknown_psk_identity, which rustls sends for `None`.
                if key.is_none() && self.callbacks.server.is_some() {
                    Error::ssl(error::PSK_IDENTITY_NOT_FOUND).raise();
                }
                Ok(key)
            }
            Err(err) => Err(refuse(err)),
        }
    }
}

/// Put the callback's error on the queue, and refuse the handshake.
fn refuse(error: Error) -> PskAborted {
    error.raise();
    PskAborted
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}
