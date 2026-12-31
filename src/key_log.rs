//! What becomes of the secrets that rustls logs for a connection.

use core::cell::RefCell;
use std::ffi::CString;
use std::fmt::{self, Write};
use std::sync::Arc;

use rustls::KeyLog;

use crate::callbacks::SslCallbackContext;
use crate::entry::{SSL_CTX_keylog_cb_func, SSL};
use crate::quic::SecretLog;
use crate::session::wipe;

pub struct Log {
    /// `SSL_CTX_set_keylog_callback`
    pub callback: SSL_CTX_keylog_cb_func,
    pub quic: Option<Arc<SecretLog>>,
    /// Whether the connection has early data, which `CLIENT_EARLY_TRAFFIC_SECRET` belongs to.
    pub early: bool,
}

impl Log {
    /// Returns nothing if nobody wants the secrets. `early` is whether the connection has early
    /// data: rustls makes the early traffic secret when it resumes, so it is logged only then.
    pub fn for_connection(
        callback: SSL_CTX_keylog_cb_func,
        quic: Option<Arc<SecretLog>>,
        early: bool,
    ) -> Option<Arc<dyn KeyLog>> {
        if callback.is_none() && quic.is_none() {
            return None;
        }
        Some(Arc::new(Self {
            callback,
            quic,
            early,
        }))
    }
}

/// A line in the format of `SSLKEYLOGFILE`.
fn line(label: &str, client_random: &[u8], secret: &[u8]) -> String {
    let len = label.len() + 2 * (client_random.len() + secret.len()) + 2;
    // never reallocated, so that there is only one copy to overwrite
    let mut out = String::with_capacity(len + 1);
    out.push_str(label);
    for part in [client_random, secret] {
        out.push(' ');
        for byte in part {
            let _ = write!(out, "{byte:02x}");
        }
    }
    out
}

impl KeyLog for Log {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        if let Some(quic) = &self.quic {
            quic.log(label, client_random, secret);
        }
        // rustls logs these when it resumes a session. They are logged only when early data is used.
        if matches!(
            label,
            "CLIENT_EARLY_TRAFFIC_SECRET" | "EARLY_EXPORTER_SECRET"
        ) && !self.early
        {
            return;
        }
        if let Some(callback) = self.callback {
            let Some(text) = defer(Some(callback), line(label, client_random, secret)) else {
                return;
            };
            let Ok(line) = CString::new(text) else {
                return;
            };
            unsafe { callback(SslCallbackContext::ssl_ptr(), line.as_ptr()) };
            wipe(&mut line.into_bytes());
        }
    }

    fn will_log(&self, label: &str) -> bool {
        let early_only = matches!(
            label,
            "CLIENT_EARLY_TRAFFIC_SECRET" | "EARLY_EXPORTER_SECRET"
        );
        let wanted = self.callback.is_some() && (self.early || !early_only);
        wanted || self.quic.as_ref().is_some_and(|quic| quic.will_log(label))
    }
}

/// A line for the application's callback, and the `SSL` that it is about.
type DeferredLine = (SSL_CTX_keylog_cb_func, *mut SSL, String);

thread_local! {
    /// The lines that rustls logs while a connection is being made, with the callback they go to.
    /// They are given to the callback when the connection is free. See `Deferral`.
    static DEFERRED: RefCell<Option<Vec<DeferredLine>>> = const { RefCell::new(None) };
}

/// Keeps the lines that rustls logs while it lives, and gives them to the callback when it is dropped.
/// Rustls makes the client's ClientHello while the `SSL` is borrowed, and the callback may use the `SSL`.
/// Only the outermost one keeps the lines.
pub(crate) struct Deferral {
    pointer: *mut SSL,
    owner: bool,
}

impl Deferral {
    pub(crate) fn new(pointer: *mut SSL) -> Self {
        let owner = DEFERRED.with_borrow_mut(|lines| match lines {
            Some(_) => false,
            None => {
                *lines = Some(Vec::new());
                true
            }
        });
        Self { pointer, owner }
    }
}

impl Drop for Deferral {
    fn drop(&mut self) {
        if !self.owner {
            return;
        }
        let lines = DEFERRED.with_borrow_mut(Option::take).unwrap_or_default();
        for (callback, pointer, text) in lines {
            let Some(callback) = callback else {
                continue;
            };
            // A ClientHello is made outside of the callback context.
            let pointer = match pointer.is_null() {
                true => self.pointer,
                false => pointer,
            };
            if let Ok(line) = CString::new(text) {
                unsafe { callback(pointer, line.as_ptr()) };
                wipe(&mut line.into_bytes());
            }
        }
    }
}

/// Keeps the line if a `Deferral` is alive, and returns it otherwise.
fn defer(callback: SSL_CTX_keylog_cb_func, text: String) -> Option<String> {
    DEFERRED.with_borrow_mut(|lines| match lines {
        Some(lines) => {
            lines.push((callback, SslCallbackContext::ssl_ptr(), text));
            None
        }
        None => Some(text),
    })
}

impl fmt::Debug for Log {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Log").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let text = line("CLIENT_RANDOM", &[0, 0xab], &[1, 0xff]);
        assert_eq!(text, "CLIENT_RANDOM 00ab 01ff");
        assert!(text.capacity() > text.len());
    }

    #[test]
    fn nobody_listens() {
        assert!(Log::for_connection(None, None, false).is_none());
        let log = Log::for_connection(None, Some(Arc::default()), false).unwrap();
        assert!(log.will_log("SERVER_TRAFFIC_SECRET_0"));
        assert!(!log.will_log("EXPORTER_SECRET"));
    }
}
