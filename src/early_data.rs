//! Early data (0-RTT), as OpenSSL's `SSL_read_early_data`, `SSL_write_early_data` and their settings
//! define it.
//!
//! The protocol is in rustls. The steps that run the handshake, and read or write, are in
//! `connection.rs`. This module keeps what the application can see, and the settings that the
//! server gives rustls. Its rules are described in `docs/manual/compatibility.md`.
//!
//! Replay protection, as OpenSSL does it:
//!
//! - Early data is accepted only when the application calls `SSL_read_early_data`, which sets
//!   [`ReadState`] before the ClientHello is answered. See [`ServerSettings::read`].
//! - Only a resumed session accepts it, and only the first PSK identity. rustls checks that in
//!   `decide_if_early_data_allowed`, with the ticket age, the cipher suite and the ALPN.
//! - A ticket is single-use when the server allows early data and anti-replay is on. Such
//!   tickets are stateful: they are kept in the session cache, and a resumption takes the session
//!   out of it. See [`ServerSettings::stateful`].
//! - `SSL_OP_NO_ANTI_REPLAY` turns this off. Then the tickets are stateless, and early data may be
//!   replayed. See [`ServerSettings::replayable`].
//! - The application's `allow_early_data` callback has the last word. See [`allowed`].

use core::ffi::{c_int, c_void};

use crate::entry::SSL;

/// `SSL3_RT_MAX_PLAIN_LENGTH`, the default of `SSL_CTX_set_recv_max_early_data`.
pub const DEFAULT_RECV_MAX: u32 = 16384;

/// `SSL_READ_EARLY_DATA_ERROR`
pub const READ_ERROR: c_int = 0;
/// `SSL_READ_EARLY_DATA_SUCCESS`
pub const READ_SUCCESS: c_int = 1;
/// `SSL_READ_EARLY_DATA_FINISH`
pub const READ_FINISH: c_int = 2;

/// The callback of `SSL_CTX_set_allow_early_data_cb`. Any value other than 0 allows the data.
pub type AllowFn = Option<unsafe extern "C" fn(*mut SSL, *mut c_void) -> c_int>;

/// The callback and its argument. An `SSL` gets its context's when it is made.
#[derive(Clone, Copy, Debug)]
pub struct Allow {
    pub cb: AllowFn,
    pub arg: *mut c_void,
}

impl Default for Allow {
    fn default() -> Self {
        Self {
            cb: None,
            arg: core::ptr::null_mut(),
        }
    }
}

/// Where `SSL_read_early_data` is, as OpenSSL's `early_data_state` says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReadState {
    /// Not called yet. The server then refuses early data.
    #[default]
    Idle,
    /// It is running, and the handshake has not got past the early data.
    Accepting,
    /// It failed before the ClientHello was answered, for example because more bytes are needed. It
    /// may be called again. A plain `SSL_accept` that comes instead refuses early data.
    AcceptRetry,
    /// Gave some early data, and may give more.
    Retry,
    /// Said that there is no more early data. It is not called again.
    Finished,
}

/// Where `SSL_write_early_data` is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WriteState {
    /// Not called yet.
    #[default]
    Idle,
    /// The first `done` bytes of the data are in the connection, and maybe not flushed. The address
    /// and the length of the data are kept: a retry must give the same buffer, as OpenSSL requires.
    Flushing {
        addr: usize,
        len: usize,
        done: usize,
    },
    /// Data was flushed, and more may be written.
    Retry,
}

/// The early data state of an `SSL`.
#[derive(Clone, Copy, Debug, Default)]
pub struct State {
    pub read: ReadState,
    pub write: WriteState,
    /// Whether `SSL_write_early_data` was called on this `SSL`. Then the ClientHello offers early
    /// data, if the session allows it.
    pub attempted: bool,
}

impl State {
    /// Whether the application reads early data. Only then may the server accept it.
    pub fn reads(&self) -> bool {
        !matches!(self.read, ReadState::Idle | ReadState::AcceptRetry)
    }
}

/// The settings that the server gives rustls for early data.
#[derive(Debug, PartialEq, Eq)]
pub struct ServerSettings {
    /// `ServerConfig::max_early_data_size`: the advertised size, in tickets.
    pub max: u32,
    /// `ServerConfig::early_data_read`.
    pub read: bool,
    /// `ServerConfig::recv_max_early_data`.
    pub recv_max: usize,
    /// `ServerConfig::early_data_replayable`.
    pub replayable: bool,
    /// `ServerConfig::stateful_tls13_tickets`. OpenSSL uses a stateful ticket when early data is
    /// allowed and anti-replay is on, as `tls_construct_new_session_ticket` does.
    pub stateful: bool,
}

/// The settings of a server connection, from the `SSL` settings and the state of early data.
pub fn server_settings(
    max: u32,
    recv_max: u32,
    reads: bool,
    no_anti_replay: bool,
) -> ServerSettings {
    ServerSettings {
        max,
        read: reads,
        recv_max: recv_max as usize,
        replayable: no_anti_replay,
        stateful: max > 0 && !no_anti_replay,
    }
}

/// Asks the application's callback, as OpenSSL does when it has accepted early data so far.
pub fn allowed(allow: Allow, ssl: *mut SSL) -> bool {
    match allow.cb {
        Some(cb) => unsafe { cb(ssl, allow.arg) != 0 },
        None => true,
    }
}

/// What one `SSL_read_early_data` call gives: some early data, or the end of it.
#[derive(Debug, PartialEq, Eq)]
pub enum EarlyStep {
    Data(usize),
    Finish,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_read_until_the_application_asks() {
        let state = State::default();
        assert!(!state.reads());
        let asked = State {
            read: ReadState::Accepting,
            ..State::default()
        };
        assert!(asked.reads());
        let failed = State {
            read: ReadState::AcceptRetry,
            ..State::default()
        };
        assert!(!failed.reads());
    }

    #[test]
    fn a_zero_limit_means_no_early_data_and_no_stateful_tickets() {
        let settings = server_settings(0, DEFAULT_RECV_MAX, true, false);
        assert!(!settings.stateful);
        assert_eq!(settings.max, 0);
    }

    #[test]
    fn anti_replay_makes_the_tickets_stateful() {
        let settings = server_settings(16384, DEFAULT_RECV_MAX, true, false);
        assert!(settings.stateful);
        assert!(!settings.replayable);
        assert_eq!(settings.recv_max, 16384);
    }

    #[test]
    fn without_anti_replay_the_tickets_are_stateless_and_replayable() {
        let settings = server_settings(16384, DEFAULT_RECV_MAX, true, true);
        assert!(!settings.stateful);
        assert!(settings.replayable);
    }

    #[test]
    fn a_callback_that_says_zero_refuses() {
        unsafe extern "C" fn no(_: *mut SSL, _: *mut c_void) -> c_int {
            0
        }
        unsafe extern "C" fn yes(_: *mut SSL, _: *mut c_void) -> c_int {
            2
        }
        let ssl: *mut SSL = core::ptr::null_mut();
        let arg: *mut c_void = core::ptr::null_mut();
        assert!(!allowed(Allow { cb: Some(no), arg }, ssl));
        assert!(allowed(Allow { cb: Some(yes), arg }, ssl));
        assert!(allowed(Allow::default(), ssl));
    }
}
