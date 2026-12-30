//! What becomes of the secrets that rustls logs for a connection.

use std::ffi::CString;
use std::fmt::{self, Write};
use std::sync::Arc;

use rustls::KeyLog;

use crate::callbacks::SslCallbackContext;
use crate::entry::SSL_CTX_keylog_cb_func;
use crate::quic::SecretLog;
use crate::session::wipe;

pub struct Log {
    /// `SSL_CTX_set_keylog_callback`
    pub callback: SSL_CTX_keylog_cb_func,
    pub quic: Option<Arc<SecretLog>>,
}

impl Log {
    /// Returns nothing if nobody wants the secrets.
    pub fn for_connection(
        callback: SSL_CTX_keylog_cb_func,
        quic: Option<Arc<SecretLog>>,
    ) -> Option<Arc<dyn KeyLog>> {
        if callback.is_none() && quic.is_none() {
            return None;
        }
        Some(Arc::new(Self { callback, quic }))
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
        // rustls logs this when it resumes a session, although there is no early data
        if label == "CLIENT_EARLY_TRAFFIC_SECRET" {
            return;
        }
        if let Some(callback) = self.callback {
            let Ok(line) = CString::new(line(label, client_random, secret)) else {
                return;
            };
            unsafe { callback(SslCallbackContext::ssl_ptr(), line.as_ptr()) };
            wipe(&mut line.into_bytes());
        }
    }

    fn will_log(&self, label: &str) -> bool {
        self.callback.is_some() || self.quic.as_ref().is_some_and(|quic| quic.will_log(label))
    }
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
        assert!(Log::for_connection(None, None).is_none());
        let log = Log::for_connection(None, Some(Arc::default())).unwrap();
        assert!(log.will_log("SERVER_TRAFFIC_SECRET_0"));
        assert!(!log.will_log("EXPORTER_SECRET"));
    }
}
