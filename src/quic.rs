//! The TLS handshake for a QUIC implementation in the application: `SSL_set_quic_tls_cbs`.
//!
//! Handshake messages come from and go to the application's callbacks, without TLS records, and it
//! gets the traffic secrets to protect its packets with. `rustls::quic` does the handshake. It only
//! gives out keys, not secrets, so those come from its key log.
//!
//! The callbacks use the `SSL`, for example to find the cipher. So what rustls produces is first
//! kept as `Event`s, and the callbacks run when the connection is back in its place.

use core::ffi::{c_int, c_uchar, c_void};
use core::ops::{Deref, DerefMut};
use core::{ptr, slice};
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use rustls::quic::{self, KeyChange, Space};
use rustls::{AlertDescription, CommonState, Connection, KeyLog};

use crate::cache::SingleServerCache;
use crate::entry::SSL;
use crate::error::{self, Error};
use crate::session::wipe;

/// A rustls connection, over TLS records or for QUIC.
///
/// It is taken out of the `SSL` and put back by every call, so it must be small.
pub enum Transport {
    Tls(Box<Connection>),
    Quic(Box<quic::Connection>),
}

impl From<Connection> for Transport {
    fn from(conn: Connection) -> Self {
        Self::Tls(Box::new(conn))
    }
}

impl From<quic::Connection> for Transport {
    fn from(conn: quic::Connection) -> Self {
        Self::Quic(Box::new(conn))
    }
}

impl Deref for Transport {
    type Target = CommonState;

    fn deref(&self) -> &CommonState {
        match self {
            Self::Tls(conn) => conn,
            Self::Quic(conn) => conn,
        }
    }
}

impl DerefMut for Transport {
    fn deref_mut(&mut self) -> &mut CommonState {
        match self {
            Self::Tls(conn) => conn,
            Self::Quic(conn) => conn,
        }
    }
}

type SendFn =
    unsafe extern "C" fn(*mut SSL, *const c_uchar, usize, *mut usize, *mut c_void) -> c_int;
type ReceiveFn =
    unsafe extern "C" fn(*mut SSL, *mut *const c_uchar, *mut usize, *mut c_void) -> c_int;
type ReleaseFn = unsafe extern "C" fn(*mut SSL, usize, *mut c_void) -> c_int;
type SecretFn =
    unsafe extern "C" fn(*mut SSL, u32, c_int, *const c_uchar, usize, *mut c_void) -> c_int;
type ParamsFn = unsafe extern "C" fn(*mut SSL, *const c_uchar, usize, *mut c_void) -> c_int;
type AlertFn = unsafe extern "C" fn(*mut SSL, c_uchar, *mut c_void) -> c_int;

/// `OSSL_DISPATCH`
#[repr(C)]
pub struct Dispatch {
    function_id: c_int,
    function: Option<unsafe extern "C" fn()>,
}

/// The application's callbacks.
#[derive(Clone, Copy)]
pub struct Callbacks {
    send: SendFn,
    receive: ReceiveFn,
    release: ReleaseFn,
    secret: SecretFn,
    params: ParamsFn,
    alert: AlertFn,
    arg: *mut c_void,
}

impl Callbacks {
    /// Read a table of callbacks. All of them are needed, and the first of each kind counts.
    ///
    /// # Safety
    /// `table` must point to an array that ends with a zero `function_id`, with functions of the
    /// types that OpenSSL documents.
    pub unsafe fn from_dispatch(mut table: *const Dispatch, arg: *mut c_void) -> Option<Self> {
        const FIRST: c_int = 2001;
        let mut found: [Option<unsafe extern "C" fn()>; 6] = [None; 6];
        while (*table).function_id != 0 {
            let slot = (*table)
                .function_id
                .checked_sub(FIRST)
                .and_then(|index| usize::try_from(index).ok())
                .and_then(|index| found.get_mut(index));
            if let Some(slot) = slot {
                *slot = slot.or((*table).function);
            }
            table = table.add(1);
        }

        let [send, receive, release, secret, params, alert] = found;
        type Any = unsafe extern "C" fn();
        Some(Self {
            send: core::mem::transmute::<Any, SendFn>(send?),
            receive: core::mem::transmute::<Any, ReceiveFn>(receive?),
            release: core::mem::transmute::<Any, ReleaseFn>(release?),
            secret: core::mem::transmute::<Any, SecretFn>(secret?),
            params: core::mem::transmute::<Any, ParamsFn>(params?),
            alert: core::mem::transmute::<Any, AlertFn>(alert?),
            arg,
        })
    }

    /// Give an event to the application. Returns what it did not take of a message.
    pub fn deliver(&self, ssl: *mut SSL, event: Event) -> Result<Option<Event>, Error> {
        let result = match &event {
            Event::Send { data, sent } => {
                let rest = &data[*sent..];
                let mut consumed = 0;
                let result =
                    unsafe { (self.send)(ssl, rest.as_ptr(), rest.len(), &mut consumed, self.arg) };
                if result != 0 && consumed != rest.len() {
                    if consumed > rest.len() {
                        return Err(Error::ssl(error::INTERNAL_ERROR));
                    }
                    let sent = sent + consumed;
                    let Event::Send { data, .. } = event else {
                        unreachable!()
                    };
                    return Ok(Some(Event::Send { data, sent }));
                }
                result
            }
            Event::Secret {
                level,
                direction,
                secret,
            } => unsafe {
                (self.secret)(
                    ssl,
                    *level as u32,
                    *direction as c_int,
                    secret.0.as_ptr(),
                    secret.0.len(),
                    self.arg,
                )
            },
            Event::PeerParams(params) => unsafe {
                (self.params)(ssl, params.as_ptr(), params.len(), self.arg)
            },
            Event::Alert(alert) => unsafe { (self.alert)(ssl, u8::from(*alert), self.arg) },
        };
        match result {
            0 => Err(Error::ssl(error::INTERNAL_ERROR)),
            _ => Ok(None),
        }
    }

    /// Take handshake data that the application has received. It is empty if there is none.
    pub fn receive(&self, ssl: *mut SSL) -> Result<Vec<u8>, Error> {
        let mut data = ptr::null();
        let mut len = 0;
        if unsafe { (self.receive)(ssl, &mut data, &mut len, self.arg) } == 0 {
            return Err(Error::ssl(error::INTERNAL_ERROR));
        }
        if len == 0 || data.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: the application keeps this valid until we release it.
        let copy = unsafe { slice::from_raw_parts(data, len) }.to_vec();
        match unsafe { (self.release)(ssl, len, self.arg) } {
            0 => Err(Error::ssl(error::INTERNAL_ERROR)),
            _ => Ok(copy),
        }
    }
}

/// `OSSL_RECORD_PROTECTION_LEVEL_*`, without those that we do not use.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Level {
    Handshake = 2,
    Application = 3,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Direction {
    Read = 0,
    Write = 1,
}

/// A traffic secret, which is overwritten when it is dropped.
pub struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Something to tell the application.
pub enum Event {
    /// Handshake data for the peer, of which `sent` bytes are taken already.
    Send {
        data: Vec<u8>,
        sent: usize,
    },
    Secret {
        level: Level,
        direction: Direction,
        secret: Secret,
    },
    PeerParams(Vec<u8>),
    Alert(AlertDescription),
}

impl Event {
    /// What OpenSSL sends when the callback for this fails.
    pub fn alert_on_failure(&self) -> Option<AlertDescription> {
        match self {
            Self::Send { .. } | Self::Alert(_) => None,
            Self::Secret { .. } => Some(AlertDescription::InternalError),
            // an odd choice, but QUIC implementations close the connection for any alert
            Self::PeerParams(_) => Some(AlertDescription::CloseNotify),
        }
    }
}

const LABELS: [&str; 4] = [
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
];

/// The secrets of one connection, in the order of `LABELS`.
#[derive(Default)]
pub struct SecretLog(Mutex<[Option<Secret>; 4]>);

impl SecretLog {
    fn take(&self, level: Level, from_server: bool) -> Option<Secret> {
        let index = usize::from(level == Level::Application) * 2 + usize::from(from_server);
        self.0.lock().unwrap_or_else(|err| err.into_inner())[index].take()
    }
}

impl KeyLog for SecretLog {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if let Some(index) = LABELS.iter().position(|known| *known == label) {
            let mut secrets = self.0.lock().unwrap_or_else(|err| err.into_inner());
            secrets[index] = Some(Secret(secret.to_vec()));
        }
    }

    fn will_log(&self, label: &str) -> bool {
        LABELS.contains(&label)
    }
}

impl fmt::Debug for SecretLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretLog").finish_non_exhaustive()
    }
}

/// What an `SSL` has when it is used for QUIC.
pub struct Quic {
    pub callbacks: Callbacks,
    pub events: VecDeque<Event>,
    pub secrets: Arc<SecretLog>,
    /// Our own transport parameters.
    params: Vec<u8>,
    params_sent: bool,
    peer_params_told: bool,
    /// What protects the data that the application gives us, as far as it knows.
    read_space: Space,
    /// The application gets this secret when the handshake is finished.
    owes_read_secret: bool,
    /// A callback is running, so the connection cannot be used.
    pub in_callback: bool,
    /// Set when a callback of the ServerHello's hook fails. See `connection::ServerHelloHook`.
    pub hook_failed: Arc<AtomicBool>,
    /// The session cache of the handshake. The hook sends nothing when a session was refused.
    pub resumption: Option<Arc<SingleServerCache>>,
    /// The client hello, without records.
    pub hello: Vec<u8>,
    /// A client's first message with handshake protection, until it is complete.
    encrypted_extensions: Vec<u8>,
    encrypted_extensions_read: bool,
}

impl Quic {
    pub fn new(callbacks: Callbacks) -> Self {
        Self {
            callbacks,
            events: VecDeque::new(),
            secrets: Arc::default(),
            params: Vec::new(),
            params_sent: false,
            peer_params_told: false,
            read_space: Space::Initial,
            owes_read_secret: false,
            in_callback: false,
            hook_failed: Arc::default(),
            resumption: None,
            hello: Vec::new(),
            encrypted_extensions: Vec::new(),
            encrypted_extensions_read: false,
        }
    }

    /// Start again, with the same callbacks and parameters.
    pub fn reset(&mut self) {
        let params = core::mem::take(&mut self.params);
        *self = Self {
            params,
            ..Self::new(self.callbacks)
        };
    }

    /// Set the transport parameters. It is too late for that when they were sent.
    pub fn set_params(&mut self, params: &[u8]) -> bool {
        if !self.params_sent {
            self.params = params.to_vec();
        }
        !self.params_sent
    }

    pub fn send_params(&mut self) -> Vec<u8> {
        self.params_sent = true;
        self.params.clone()
    }

    pub fn read_space(&self) -> Space {
        self.read_space
    }

    pub fn tell_peer_params(&mut self, params: &[u8]) {
        if !self.peer_params_told {
            self.peer_params_told = true;
            self.events.push_back(Event::PeerParams(params.to_vec()));
        }
    }

    /// Watch for the end of the `EncryptedExtensions` in the data that a client gets.
    pub fn received(&mut self, data: &[u8]) {
        if self.read_space != Space::Handshake || self.encrypted_extensions_read {
            return;
        }
        let message = &mut self.encrypted_extensions;
        message.extend_from_slice(data);
        if let [_type, a, b, c, body @ ..] = &message[..] {
            let len = usize::from(*a) << 16 | usize::from(*b) << 8 | usize::from(*c);
            if body.len() >= len {
                self.encrypted_extensions_read = true;
                self.encrypted_extensions = Vec::new();
            }
        }
    }

    /// The application was told of this secret.
    pub fn secret_told(&mut self, level: Level, direction: Direction) {
        if direction == Direction::Read {
            self.read_space = match level {
                Level::Handshake => Space::Handshake,
                Level::Application => Space::ApplicationData,
            };
        }
    }

    /// Queue the handshake secrets of a server, for the hook of its ServerHello. Each is given out
    /// once, as in `collect`, so that `collect` does not give them again.
    pub fn push_handshake_secrets(&mut self) {
        self.push_secret(Level::Handshake, Direction::Write, true);
        self.push_secret(Level::Handshake, Direction::Read, true);
    }

    fn push_secret(&mut self, level: Level, direction: Direction, is_server: bool) {
        let from_server = is_server == (direction == Direction::Write);
        if let Some(secret) = self.secrets.take(level, from_server) {
            self.events.push_back(Event::Secret {
                level,
                direction,
                secret,
            });
        }
    }

    fn push_owed_secret(&mut self, conn: &quic::Connection, is_server: bool) {
        if self.owes_read_secret && !conn.is_handshaking() {
            self.owes_read_secret = false;
            self.push_secret(Level::Application, Direction::Read, is_server);
        }
    }

    /// Turn what rustls has produced into events, in the order in which OpenSSL tells them. The
    /// secret for writing always comes before the one for reading, so that the application can
    /// acknowledge what it reads.
    pub fn collect(&mut self, conn: &mut quic::Connection) {
        let is_server = matches!(conn, quic::Connection::Server(_));

        // Until then, a client that resumes a session has the parameters from back then.
        if !is_server && self.encrypted_extensions_read {
            if let Some(params) = conn.quic_transport_parameters() {
                self.tell_peer_params(params);
            }
        }

        self.push_owed_secret(conn, is_server);
        loop {
            let mut data = Vec::new();
            let change = conn.write_hs(&mut data);
            let nothing = data.is_empty() && change.is_none();
            if !data.is_empty() {
                self.events.push_back(Event::Send { data, sent: 0 });
            }
            match change {
                Some(KeyChange::Handshake { .. }) => {
                    self.push_secret(Level::Handshake, Direction::Write, is_server);
                    self.push_secret(Level::Handshake, Direction::Read, is_server);
                }
                Some(KeyChange::OneRtt { .. }) => {
                    self.push_secret(Level::Application, Direction::Write, is_server);
                    self.owes_read_secret = true;
                }
                None if nothing => break,
                None => {}
            }
        }
        self.push_owed_secret(conn, is_server);
    }
}

/// Put handshake data into plaintext TLS records.
pub fn into_records(mut data: &[u8], records: &mut Vec<u8>) {
    const MAX_RECORD: usize = 16384;
    while !data.is_empty() {
        let (now, later) = data.split_at(data.len().min(MAX_RECORD));
        records.extend_from_slice(&[22, 3, 3]);
        records.extend_from_slice(&(now.len() as u16).to_be_bytes());
        records.extend_from_slice(now);
        data = later;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records() {
        let mut out = Vec::new();
        into_records(&[7; 16385], &mut out);
        assert_eq!(out.len(), 16385 + 2 * 5);
        assert_eq!(out[..6], [22, 3, 3, 0x40, 0, 7]);
        assert_eq!(out[16389..], [22, 3, 3, 0, 1, 7]);

        let mut out = Vec::new();
        into_records(&[], &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn finds_the_end_of_the_encrypted_extensions() {
        let table: Vec<Dispatch> = [2001, 2002, 2003, 2004, 2005, 2006, 0]
            .map(|function_id| Dispatch {
                function_id,
                function: (function_id != 0).then_some(unused as unsafe extern "C" fn()),
            })
            .into();
        let callbacks = unsafe { Callbacks::from_dispatch(table.as_ptr(), ptr::null_mut()) };
        let mut quic = Quic::new(callbacks.unwrap());

        quic.received(&[2, 0, 0, 0]);
        assert!(!quic.encrypted_extensions_read, "that was a server hello");

        quic.secret_told(Level::Handshake, Direction::Read);
        for byte in [8, 0, 0, 2, 0] {
            quic.received(&[byte]);
            assert!(!quic.encrypted_extensions_read);
        }
        quic.received(&[0, 11]);
        assert!(quic.encrypted_extensions_read);
    }

    #[test]
    fn secrets_are_given_out_once() {
        let log = SecretLog::default();
        for (i, label) in LABELS.iter().enumerate() {
            assert!(log.will_log(label));
            log.log(label, &[], &[i as u8]);
        }
        assert!(!log.will_log("EXPORTER_SECRET"));
        log.log("EXPORTER_SECRET", &[], &[9]);

        for (level, from_server, expected) in [
            (Level::Handshake, false, 0),
            (Level::Handshake, true, 1),
            (Level::Application, false, 2),
            (Level::Application, true, 3),
        ] {
            assert_eq!(log.take(level, from_server).unwrap().0, [expected]);
            assert!(log.take(level, from_server).is_none());
        }
    }

    unsafe extern "C" fn unused() {}

    #[test]
    fn every_callback_is_needed() {
        let table = |ids: &[c_int]| -> Vec<Dispatch> {
            ids.iter()
                .map(|&function_id| Dispatch {
                    function_id,
                    function: (function_id != 0).then_some(unused as unsafe extern "C" fn()),
                })
                .collect()
        };
        let read = |ids: &[c_int]| unsafe {
            Callbacks::from_dispatch(table(ids).as_ptr(), ptr::null_mut()).is_some()
        };
        assert!(read(&[2001, 2002, 2003, 2004, 2005, 2006, 0]));
        assert!(read(&[1, -5, 2006, 2001, 9999, 2002, 2003, 2004, 2005, 0]));
        assert!(!read(&[2001, 2002, 2003, 2004, 2005, 0]));
        assert!(!read(&[0]));
    }
}
