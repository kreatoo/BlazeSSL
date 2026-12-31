//! The answers that an application gives a server about resumption, as OpenSSL asks through callbacks.
//!
//! A server asks three things: whether a new full handshake may be resumed
//! (`SSL_CTX_set_not_resumable_session_callback`), which session ID a TLS 1.2 session gets
//! (`SSL_CTX_set_generate_session_id`), and, for each ticket, the application's data and what to do
//! with a ticket (`ticket.rs`).
//!
//! rustls asks [`ServerHooks`] while it handles a ClientHello. The connection is taken out of the
//! `SSL` at that time, so the callbacks may call the library on the same `SSL`.

use core::cell::{Cell, RefCell};
use core::ffi::{c_int, c_uchar, c_uint, c_void};
use std::sync::Arc;

use openssl_sys::RAND_bytes;
use rustls::server::ServerResumption;

use crate::cache::SingleServerCache;
use crate::callbacks::SslCallbackContext;
use crate::early_data;
use crate::entry::SSL;
use crate::not_thread_safe::Shared;
use crate::session::TLS1_2;
use crate::SslSession;

/// The callback of `SSL_CTX_set_not_resumable_session_callback`.
pub type NotResumableCb = Option<unsafe extern "C" fn(*mut SSL, c_int) -> c_int>;

/// The function of `SSL_CTX_set_generate_session_id`.
pub type GenerateFn = unsafe extern "C" fn(*mut SSL, *mut c_uchar, *mut c_uint) -> c_int;

/// The callback of `SSL_CTX_set_generate_session_id`.
pub type GenerateSessionIdCb = Option<GenerateFn>;

type Session = Arc<Shared<SslSession>>;

/// `SSL_MAX_SSL_SESSION_ID_LENGTH`.
const MAX_ID_LEN: usize = 32;
/// The number of random IDs that OpenSSL tries before it gives up, in `def_generate_session_id`.
const ID_ATTEMPTS: u32 = 10;
// The reason codes of `sslerr.h`.
const ID_CALLBACK_FAILED: c_int = 301;
const ID_CONFLICT: c_int = 302;
const ID_BAD_LENGTH: c_int = 303;

thread_local! {
    /// The session that `SSL_get_session` gives for an `SSL` while its ticket callback runs.
    static TICKET_SESSION: RefCell<Option<(usize, Session)>> = const { RefCell::new(None) };
    /// The `SSL` whose session ID is being chosen, and the version of its handshake. OpenSSL
    /// answers `SSL_has_matching_session_id` with the version, which the `SSL` has by then.
    static CHOOSING_ID: Cell<Option<(usize, c_int)>> = const { Cell::new(None) };
}

/// Makes `session` what `SSL_get_session` gives for `ssl` until this is dropped.
pub(crate) struct ShownSession {
    previous: Option<(usize, Session)>,
}

/// Shows `session` for `ssl` while the ticket callback runs. Nothing else is shown then.
pub(crate) fn show_ticket_session(ssl: usize, session: Session) -> ShownSession {
    let previous = TICKET_SESSION.with_borrow_mut(|shown| shown.replace((ssl, session)));
    ShownSession { previous }
}

impl Drop for ShownSession {
    fn drop(&mut self) {
        let previous = self.previous.take();
        // Dropped after the borrow ends, because freeing a session may call the application.
        let shown = TICKET_SESSION.with_borrow_mut(|shown| std::mem::replace(shown, previous));
        drop(shown);
    }
}

/// The session shown for `ssl`, if a ticket callback is running for it.
pub(crate) fn ticket_session_for(ssl: usize) -> Option<Session> {
    TICKET_SESSION.with_borrow(|shown| {
        shown
            .as_ref()
            .filter(|(shown_for, _)| *shown_for == ssl)
            .map(|(_, session)| session.clone())
    })
}

/// Records that `ssl` chooses a session ID for a handshake of `version` until this is dropped.
struct ChoosingId {
    previous: Option<(usize, c_int)>,
}

fn choosing_id(ssl: usize, version: c_int) -> ChoosingId {
    let previous = CHOOSING_ID.replace(Some((ssl, version)));
    ChoosingId { previous }
}

impl Drop for ChoosingId {
    fn drop(&mut self) {
        CHOOSING_ID.set(self.previous.take());
    }
}

/// The handshake version of `ssl` while it chooses its session ID, if that is the case.
pub(crate) fn choosing_version(ssl: usize) -> Option<c_int> {
    CHOOSING_ID
        .get()
        .filter(|(choosing, _)| *choosing == ssl)
        .map(|(_, version)| version)
}

/// What one server connection answers for rustls. It is made for each connection, with the
/// callbacks that the `SSL` has at that time.
#[derive(Debug)]
pub struct ServerHooks {
    cache: Arc<SingleServerCache>,
    not_resumable: NotResumableCb,
    /// The callback of the `SSL`, or else of its `SSL_CTX` as it is when the handshake starts.
    generate: GenerateSessionIdCb,
    /// The `allow_early_data` callback and its argument. The argument is kept as a number, so
    /// that the hooks can be shared between threads.
    allow_cb: early_data::AllowFn,
    allow_arg: usize,
}

impl ServerHooks {
    pub fn new(
        cache: Arc<SingleServerCache>,
        not_resumable: NotResumableCb,
        generate: GenerateSessionIdCb,
        allow: early_data::Allow,
    ) -> Self {
        Self {
            cache,
            not_resumable,
            generate,
            allow_cb: allow.cb,
            allow_arg: allow.arg as usize,
        }
    }

    /// Records the reason, which ends the handshake, and makes the error that rustls returns.
    fn fail(&self, reason: c_int, text: &str) -> rustls::Error {
        self.cache.fail(reason);
        rustls::Error::General(text.to_owned())
    }

    /// A random ID that no session has, as `def_generate_session_id` makes it.
    fn random_id(&self) -> Result<Vec<u8>, rustls::Error> {
        let mut conflicts = 0;
        loop {
            let mut id = [0u8; MAX_ID_LEN];
            if unsafe { RAND_bytes(id.as_mut_ptr(), MAX_ID_LEN as c_int) } != 1 {
                return Err(self.fail(ID_CALLBACK_FAILED, "no random session ID"));
            }
            if !self.cache.matches_id(&id, TLS1_2) {
                return Ok(id.to_vec());
            }
            conflicts += 1;
            if conflicts == ID_ATTEMPTS {
                return Err(self.fail(ID_CALLBACK_FAILED, "no free session ID"));
            }
        }
    }

    /// The ID that the application's callback chooses, checked as `ssl_generate_session_id` checks it.
    fn chosen_id(&self, ssl: *mut SSL, generate: GenerateFn) -> Result<Vec<u8>, rustls::Error> {
        let mut id = [0u8; MAX_ID_LEN];
        let mut len = MAX_ID_LEN as c_uint;
        if unsafe { generate(ssl, id.as_mut_ptr(), &mut len) } == 0 {
            return Err(self.fail(ID_CALLBACK_FAILED, "the session ID callback failed"));
        }
        let len = len as usize;
        if len == 0 || len > MAX_ID_LEN {
            return Err(self.fail(ID_BAD_LENGTH, "the session ID has a bad length"));
        }
        if self.cache.matches_id(&id[..len], TLS1_2) {
            return Err(self.fail(ID_CONFLICT, "the session ID is in use"));
        }
        Ok(id[..len].to_vec())
    }
}

impl ServerResumption for ServerHooks {
    fn not_resumable(&self, forward_secure: bool) -> bool {
        // This is asked for each full handshake before any ticket. A session that the ticketer
        // accepted, and rustls then refused, must not leak into this one.
        self.cache.full_handshake();
        let Some(callback) = self.not_resumable else {
            return false;
        };
        // As OpenSSL, any value other than 0 refuses the session.
        let ssl = SslCallbackContext::ssl_ptr();
        let refused = unsafe { callback(ssl, c_int::from(forward_secure)) } != 0;
        if refused {
            self.cache.refuse_resumption();
        }
        refused
    }

    fn allow_early_data(&self) -> bool {
        // Asked while the hello is answered, with the `SSL` busy, as the other callbacks are.
        let allow = early_data::Allow {
            cb: self.allow_cb,
            arg: self.allow_arg as *mut c_void,
        };
        early_data::allowed(allow, SslCallbackContext::ssl_ptr())
    }

    fn session_id(&self) -> Result<Option<Vec<u8>>, rustls::Error> {
        // As OpenSSL, no ID is made when the ticket that the client offered is expected to be
        // replaced. Then the session is not stored.
        if self.cache.ticket_expected() {
            return Ok(None);
        }
        let ssl = SslCallbackContext::ssl_ptr();
        let _choosing = choosing_id(ssl as usize, TLS1_2);
        let id = match self.generate {
            Some(generate) => self.chosen_id(ssl, generate)?,
            None => self.random_id()?,
        };
        Ok(Some(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_is_only_for_the_ssl_that_chooses_an_id() {
        assert_eq!(choosing_version(1), None);
        let choosing = choosing_id(1, TLS1_2);
        assert_eq!(choosing_version(1), Some(TLS1_2));
        assert_eq!(choosing_version(2), None);
        drop(choosing);
        assert_eq!(choosing_version(1), None);
    }

    #[test]
    fn a_shown_session_is_only_for_its_ssl_and_goes_back_after() {
        let session = |time_out| crate::session::shared(SslSession::empty(Vec::new(), time_out));
        let outer = session(1);
        let inner = session(2);
        let shown = show_ticket_session(1, outer.clone());
        assert!(Arc::ptr_eq(&ticket_session_for(1).unwrap(), &outer));
        assert!(ticket_session_for(2).is_none());
        {
            let _inner = show_ticket_session(2, inner.clone());
            assert!(ticket_session_for(1).is_none());
            assert!(Arc::ptr_eq(&ticket_session_for(2).unwrap(), &inner));
        }
        assert!(Arc::ptr_eq(&ticket_session_for(1).unwrap(), &outer));
        drop(shown);
        assert!(ticket_session_for(1).is_none());
    }
}
