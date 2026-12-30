//! External pre-shared keys: what rustls asks for, answered by the application's OpenSSL callbacks.
//!
//! rustls asks `OffersExternalPsk` for each ClientHello, and `FindsExternalPsk` for each identity
//! that a client offers. The answers come from the callbacks that the application set. Those may
//! use the connection, so nothing of the `SSL` is borrowed while they run. A key is copied out of
//! the callbacks' buffers, and the buffers are wiped.
//!
//! The rules are OpenSSL's, from `tls_construct_ctos_early_data`, `tls_parse_ctos_psk` and
//! `ssl3_choose_cipher`. Only TLS 1.3 uses these keys.

use core::ffi::{c_uchar, c_uint};
use core::{fmt, ptr, slice};
use std::ffi::CString;
use std::sync::{Arc, Mutex, MutexGuard};

use openssl_sys::{EVP_sha256, EVP_sha384, EVP_MD};
use rustls::crypto::hash::HashAlgorithm;
use rustls::psk::{ExternalPsk, FindsExternalPsk, OffersExternalPsk, PskAborted};
use rustls::ProtocolVersion;

use crate::callbacks::SslCallbackContext;
use crate::entry::{
    _SSL_SESSION_free, SSL_psk_client_cb_func, SSL_psk_find_session_cb_func,
    SSL_psk_server_cb_func, SSL_psk_use_session_cb_func, SSL, SSL_SESSION,
};
use crate::error::{self, Error};
use crate::ffi::clone_arc;
use crate::session::{self, TLS1_3};
use crate::{Ssl, SslCipher};

/// `PSK_MAX_IDENTITY_LEN` and `PSK_MAX_PSK_LEN` in OpenSSL's `ssl.h`.
pub(crate) const PSK_MAX_IDENTITY_LEN: usize = 256;
pub(crate) const PSK_MAX_PSK_LEN: usize = 512;

/// The error text that rustls gives when one of these answers refuses. `Error::from_rustls` leaves
/// the error that was put on the queue there, so that it is reported once.
pub(crate) const REFUSED: &str = "external PSK callback failed";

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

    /// The finder that rustls uses, or nothing if no callback is set.
    ///
    /// As in OpenSSL, an old-style callback makes SHA-256 suites preferred when there is no
    /// certificate at all.
    pub fn finder(self, no_certificate: bool) -> Option<Arc<dyn FindsExternalPsk>> {
        if !self.is_set() {
            return None;
        }
        let prefer_sha256 = self.server.is_some() && no_certificate;
        Some(Arc::new(ServerFinder {
            callbacks: self,
            prefer_sha256,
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
        0x1302 | 0xc02c | 0xc030 => Some(HashAlgorithm::SHA384),
        _ => None,
    }
}

/// The digest that OpenSSL passes to the use-session callback: NULL for the first ClientHello.
fn digest(hash: HashAlgorithm) -> *const EVP_MD {
    // SAFETY: these return static digests.
    unsafe {
        if hash == HashAlgorithm::SHA384 {
            EVP_sha384()
        } else if hash == HashAlgorithm::SHA256 {
            EVP_sha256()
        } else {
            ptr::null()
        }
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

    let Some(client) = callbacks.client else {
        return Ok(None);
    };
    let mut identity = [0u8; PSK_MAX_IDENTITY_LEN + 1];
    let mut key = [0u8; PSK_MAX_PSK_LEN];
    // SAFETY: each buffer is as long as the length that is given with it.
    let len = unsafe {
        client(
            ssl,
            ptr::null(),
            identity.as_mut_ptr().cast(),
            PSK_MAX_IDENTITY_LEN as c_uint,
            key.as_mut_ptr(),
            PSK_MAX_PSK_LEN as c_uint,
        )
    } as usize;
    let answer = if len > PSK_MAX_PSK_LEN {
        Err(Error::ssl(error::INTERNAL_ERROR))
    } else if len == 0 {
        Ok(None)
    } else if hash.is_some_and(|hash| hash != HashAlgorithm::SHA256) {
        Err(Error::ssl(error::BAD_PSK))
    } else {
        let name = c_string_len(&identity);
        if name > PSK_MAX_IDENTITY_LEN {
            Err(Error::ssl(error::INTERNAL_ERROR))
        } else {
            // The old style of callback names no hash, so it is SHA-256, the spec's default.
            Ok(Some(ExternalPsk::new(
                identity[..name].to_vec(),
                key[..len].to_vec(),
                HashAlgorithm::SHA256,
            )))
        }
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

    let Some(server) = callbacks.server else {
        return Ok(None);
    };
    if identity.len() > PSK_MAX_IDENTITY_LEN {
        return Ok(None);
    }
    // OpenSSL passes the identity as a C string, which ends at its first NUL.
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
        len => Ok(Some(ExternalPsk::new(
            identity.to_vec(),
            key[..len].to_vec(),
            HashAlgorithm::SHA256,
        ))),
    };
    session::wipe(&mut key);
    answer
}

/// Ask the client's callbacks for the first ClientHello, before its connection is made.
///
/// `ssl` is the connection's `SSL`, which nothing here borrows. The result is the offer that the
/// connection will give rustls.
pub(crate) fn first_offer(
    ssl: *mut SSL,
    callbacks: ClientCallbacks,
) -> Result<Arc<dyn OffersExternalPsk>, Error> {
    let _callbacks = SslCallbackContext::new(ssl);
    let first = client_answer(ssl, callbacks, None)?;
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
}

/// The server's finder for one connection.
struct ServerFinder {
    callbacks: ServerCallbacks,
    prefer_sha256: bool,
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
}

/// Put the callback's error on the queue, and refuse the handshake.
fn refuse(error: Error) -> PskAborted {
    error.raise();
    PskAborted
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}
