//! Running a connection: everything that reads, writes or runs the handshake.
//!
//! rustls, libcrypto and the `BIO` may all call the application while they work for us, and it may
//! use the same `SSL` from there. So the functions here take the connection out of the `SSL`, and
//! hold no borrow of the `SSL` while they use it.
//!
//! Functions that the application follows with `SSL_get_error` return `Err` with the value to
//! return to it. What `SSL_get_error` needs to know is in `Status`, and errors are already on the
//! error queue.

use core::ffi::c_int;
use core::{mem, ptr};
use std::ffi::CString;
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::constants::{
    SSL_ERROR_NONE, SSL_ERROR_SSL, SSL_ERROR_SYSCALL, SSL_ERROR_WANT_ACCEPT,
    SSL_ERROR_WANT_CLIENT_HELLO_CB, SSL_ERROR_WANT_CONNECT, SSL_ERROR_WANT_READ,
    SSL_ERROR_WANT_WRITE, SSL_ERROR_WANT_X509_LOOKUP, SSL_ERROR_ZERO_RETURN,
    SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER, SSL_MODE_AUTO_RETRY, SSL_MODE_ENABLE_PARTIAL_WRITE,
};
use crate::libcrypto::bio;
use crate::libcrypto::types::BIO;
use crate::libcrypto::{err, x509::OwnedX509, x509::OwnedX509Stack};
use rustls::quic::{Space, TransportParamsHook};
use rustls::server::{AcceptedAlert, ClientAuthRequest};
use rustls::{
    AlertDescription, CertificateError, Connection, HandshakeKind, MessageEvent, ProtocolVersion,
    ServerConfig,
};

use crate::cache::SingleServerCache;
use crate::callbacks::{Info, Refusal, SslCallbackContext};
use crate::client_session;
use crate::ctrl_support;
use crate::early_data::{self, EarlyStep, ReadState, WriteState};
use crate::error::{self, Error};
use crate::ffi::clone_arc;
use crate::key_log;
use crate::libcrypto::bio::{Bio, Phase, Retry};
use crate::msg_callback::{PaddingHook, OPENSSL_BEFORE_3_5};
use crate::not_thread_safe::{this_thread, Hold, NotThreadSafe};
use crate::quic::{self, Event, Quic, Transport};
use crate::{
    encode_alpn, ConnMode, ConnState, HandshakeState, PostAuth, ShutdownFlags, Ssl, SSL_IN_USE,
    SSL_OP_ENABLE_MIDDLEBOX_COMPAT,
};

const SSL_OP_IGNORE_UNEXPECTED_EOF: u64 = 1 << 7;

/// The values of `SSL_get_key_update_type`, from `ssl.h`.
pub const SSL_KEY_UPDATE_NONE: c_int = -1;
pub const SSL_KEY_UPDATE_NOT_REQUESTED: c_int = 0;
pub const SSL_KEY_UPDATE_REQUESTED: c_int = 1;

/// The randoms of a connection, as `SSL_get_client_random` and `SSL_get_server_random` give them.
///
/// These are a copy of what rustls has, taken whenever the connection is put back into the `SSL`
/// and before the application's callbacks, because rustls does not let us read them during one.
#[derive(Clone, Copy, Debug, Default)]
pub struct Randoms {
    pub client: [u8; 32],
    pub server: [u8; 32],
    /// The `verify_data` of our last `Finished`, and of the peer's. They are kept with the randoms
    /// for the same reason.
    pub sent_finished: FinishedData,
    pub received_finished: FinishedData,
}

/// The longest `verify_data`, which is `EVP_MAX_MD_SIZE`. A `Finished` message has 12 bytes in
/// TLS 1.2, and the hash length in TLS 1.3.
const MAX_FINISHED: usize = 64;

/// The `verify_data` of a `Finished` message, as `SSL_get_finished` gives it. It is empty until
/// the message is made or checked.
#[derive(Clone, Copy, Debug)]
pub struct FinishedData {
    len: usize,
    bytes: [u8; MAX_FINISHED],
}

impl Default for FinishedData {
    fn default() -> Self {
        Self {
            len: 0,
            bytes: [0; MAX_FINISHED],
        }
    }
}

impl FinishedData {
    /// A copy of `data`. Nothing longer than `MAX_FINISHED` comes from rustls, so such data is
    /// left out.
    pub fn from_slice(data: &[u8]) -> Self {
        let mut out = Self::default();
        if data.len() <= MAX_FINISHED {
            out.len = data.len();
            out.bytes[..data.len()].copy_from_slice(data);
        }
        out
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// What rustls has for a connection, if it has one: its randoms, and whether it has a `KeyUpdate`
/// that answers the peer and is not written yet.
fn snapshot_of(conn: &ConnState) -> Option<(Randoms, bool, Option<rustls::CipherSuite>)> {
    let (ConnState::Client(Transport::Tls(tls)) | ConnState::Server(Transport::Tls(tls), _)) = conn
    else {
        return None;
    };
    let randoms = Randoms {
        client: tls.client_random(),
        server: tls.server_random(),
        sent_finished: FinishedData::from_slice(tls.sent_finished()),
        received_finished: FinishedData::from_slice(tls.received_finished()),
    };
    let suite = tls.negotiated_cipher_suite().map(|suite| suite.suite());
    Some((randoms, tls.key_update_answer_pending(), suite))
}

/// The most application data that fits in a record.
const MAX_FRAGMENT: usize = 16384;

/// What a connection is waiting for. The values are those that `SSL_want` returns.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[repr(i32)]
pub enum Want {
    #[default]
    Nothing = 1,
    Writing = 2,
    Reading = 3,
    X509Lookup = 4,
    ClientHelloCallback = 7,
}

/// Why the last operation failed, which OpenSSL 4 remembers. OpenSSL 3 looks at the error queue.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Failure {
    #[default]
    None,
    Ssl,
    Syscall,
}

/// What `SSL_get_error` and later operations need to know about the ones before.
#[derive(Debug, Default)]
pub struct Status {
    pub want: Want,
    failure: Failure,
    /// The connection is broken. This is `MSG_FLOW_ERROR` in OpenSSL.
    pub failed: bool,
    /// How much of the data of an unfinished `SSL_write` was sent.
    written: usize,
    /// How much more of it is encrypted, but not completely sent.
    unsent: usize,
    /// The peer closed the connection, and OpenSSL would still have the record that said so.
    close_record_kept: bool,
    /// Another thread waits until the socket takes the next bytes. Until then, nothing else may be sent.
    sending: bool,
    /// We could not send all of our `close_notify`.
    close_unsent: bool,
    /// We did not send it at all, because a write was not finished.
    close_abandoned: bool,
    /// The application chose to be a client or a server, other than by its `SSL_METHOD`.
    pub role_chosen: bool,
    /// The handshake is finished, and all of our last message was sent.
    pub handshake_done: bool,
    /// A callback for the client's certificate failed, or wants to be called again.
    pub client_cert_failed: bool,
    /// The callbacks for the client hello are running.
    in_hello_callbacks: bool,
    /// Where a failed answer to a request after the handshake stopped, for `SSL_get_state`.
    failed_in: Option<HandshakeState>,
    /// The client offered post-handshake authentication. Set when the handshake ends.
    pha_offered: bool,
    /// The info callback was told that the handshake started.
    start_told: bool,
    /// How many of the callbacks for the client hello are done.
    pub callbacks_done: u8,
}

/// Why an operation did not finish.
enum Stop {
    /// Try again later.
    Wait(Want),
    /// The `BIO` failed. The cause is in `errno`, or on the error queue.
    Transport(Want),
    /// The same, for a `BIO` that gave no bytes without saying that this is the end.
    NothingRead,
    /// There is no more to read, although the peer did not say that it would close.
    Eof,
    /// The peer sent this fatal alert.
    Alert(AlertDescription),
    /// The connection cannot go on. `reading` tells an unusable record from an unusable message.
    Broken { error: Error, reading: bool },
    /// The application may not do this now, but the connection is fine.
    Refused(Error),
    /// Not an error: return this.
    Return(c_int),
    /// The reason is recorded already, but return this.
    Reported(c_int),
}

impl Stop {
    fn broken(error: Error) -> Self {
        Self::Broken {
            error,
            reading: false,
        }
    }

    fn from_rustls(error: rustls::Error) -> Self {
        match error {
            rustls::Error::AlertReceived(alert) => Self::Alert(alert),
            error => Self::Broken {
                reading: matches!(
                    error,
                    rustls::Error::InvalidMessage(_)
                        | rustls::Error::DecryptError
                        | rustls::Error::PeerSentOversizedRecord
                ),
                error: Error::from_rustls(error),
            },
        }
    }

    fn from_read(error: io::Error) -> Self {
        match error.kind() {
            ErrorKind::WouldBlock => Self::Wait(Want::Reading),
            // this is from rustls, which has a limit of its own
            ErrorKind::InvalidData => Self::Broken {
                error: Error::ssl(error::EXCESSIVE_MESSAGE_SIZE),
                reading: true,
            },
            ErrorKind::UnexpectedEof => Self::NothingRead,
            _ => Self::Transport(Want::Reading),
        }
    }

    fn from_write(error: io::Error) -> Self {
        match error.kind() {
            ErrorKind::WouldBlock => Self::Wait(Want::Writing),
            _ => Self::Transport(Want::Writing),
        }
    }
}

/// A writer that keeps a copy of the first bytes that wait to be sent, and takes none.
struct FirstPart(Vec<u8>);

impl Write for FirstPart {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(data);
        Ok(0)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer that takes this many bytes, which were sent already.
struct Skip(usize);

impl Write for Skip {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        Ok(data.len().min(self.0))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `SSL3_RT_HEADER`, the content type that the message callback uses for a record header.
const SSL3_RT_HEADER: u16 = 256;

/// What a caller takes the connection for, see [`Io::begin_held`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// Anything that may read. Only one thread can do this.
    Read,
    /// To send. This goes on while another thread reads from its `BIO`.
    Send,
    /// To send data. This also waits for the data of another thread.
    Write,
    /// The thread that reads from its `BIO` comes back with the bytes.
    Return,
}

impl Purpose {
    /// Whether this goes on while a thread, which is `mine` or another one, reads from its `BIO`.
    fn goes_with_reader(self, mine: bool) -> bool {
        match self {
            Self::Read => false,
            Self::Send | Self::Write => !mine,
            Self::Return => mine,
        }
    }
}

/// This thread reads from its `BIO` without the connection, see [`Io::fetch`]. Dropping this ends that.
struct ReaderMark<'a>(&'a NotThreadSafe<Ssl>);

impl Drop for ReaderMark<'_> {
    fn drop(&mut self) {
        self.0.get_mut().reader = 0;
    }
}

/// Keeps other threads out of an `SSL`.
type Held<'a> = Hold<'a, Ssl>;

/// The connection and `BIO` of an `SSL`, taken out to be used.
///
/// Dropping this puts them back.
struct Io<'a> {
    ssl: &'a NotThreadSafe<Ssl>,
    conn: ConnState,
    bio: Option<Bio>,
    callbacks: SslCallbackContext,
    /// The message callback's events for alerts that were sent without a rustls connection.
    early_events: Vec<MessageEvent>,
    /// The connection keeps no events for the message callback, so there are none to take.
    quiet: bool,
    /// Another thread waits in [`Self::wait_to_write`], and sends what there is to send.
    other_sends: bool,
    /// Set to forget what the connection waited for, when it is put back.
    wants_nothing: bool,
    /// A write or `close_notify` waits. Only `SSL_write` or `SSL_shutdown` continues it, as in OpenSSL.
    write_waits: bool,
    /// The `KeyUpdate` that the application asked for. It cannot ask while the connection is taken out.
    key_update: c_int,
    /// The `written` and `unsent` of [`Status`], if they change. They are stored when the connection is put
    /// back.
    progress: Option<(usize, usize)>,
    /// More than one thread has used this connection.
    shared: bool,
    /// The `SSL` has an error for after the data.
    deferred: bool,
    /// A request for the client's certificate waits to be queued.
    request_prepared: bool,
    /// Set by [`Self::fetch`], so that the connection is given back as the reader of the `BIO`.
    reader_out: bool,
}

impl<'a> Io<'a> {
    /// This fails if they are already taken out, which means that the application is calling from
    /// one of its callbacks.
    fn begin(ssl: &'a NotThreadSafe<Ssl>) -> Result<Self, Stop> {
        Self::begin_held(ssl, &mut None, Purpose::Read)
    }

    /// The same, for a caller that holds the `SSL`. If this must wait, it ends the hold. This runs for each read
    /// and write, so what is rare is in [`Self::wait_for_turn`].
    #[inline(always)]
    fn begin_held(
        ssl: &'a NotThreadSafe<Ssl>,
        hold: &mut Option<Held<'_>>,
        purpose: Purpose,
    ) -> Result<Self, Stop> {
        let me = this_thread();
        let mut inner = ssl.get_mut();
        let mut waits = 0u32;
        while matches!(inner.conn, ConnState::Busy)
            || (inner.reader != 0 && !purpose.goes_with_reader(inner.reader == me))
            || (inner.status.sending && purpose == Purpose::Write)
        {
            drop(inner);
            Self::wait_for_turn(ssl, hold, purpose, &mut waits)?;
            inner = ssl.get_mut();
        }

        if inner.busy_thread != me {
            // Once set, it stays set.
            inner.shared |= inner.busy_thread != 0;
            inner.busy_thread = me;
        }
        inner.busy_bio = (inner.get_rbio(), inner.get_wbio());
        let tracing = inner.msg_callback.is_some();
        let padding = inner
            .record_padding_cb
            .map(|callback| PaddingHook::new(inner.pointer, callback, inner.record_padding_arg));
        // After the handshake nothing changes while neither callback is set, or was set before. This
        // runs for each read and write.
        let hooked = tracing || padding.is_some();
        let settled = inner.snapshot_is_final && !hooked && !inner.hooks_installed;
        inner.hooks_installed = hooked;
        let mut io = Self {
            ssl,
            conn: mem::replace(&mut inner.conn, ConnState::Busy),
            bio: inner.bio.take(),
            callbacks: SslCallbackContext::new(inner.pointer),
            early_events: Vec::new(),
            quiet: settled,
            other_sends: inner.status.sending,
            wants_nothing: false,
            write_waits: inner.status.unsent > 0 || inner.status.close_unsent,
            key_update: inner.key_update,
            progress: None,
            shared: inner.shared,
            deferred: inner.deferred_error.is_some(),
            request_prepared: inner.post_auth == PostAuth::Prepared,
            reader_out: false,
        };
        if !settled {
            io.install_callbacks(tracing, padding);
        }
        Ok(io)
    }

    /// Queue the request that `SSL_verify_client_post_handshake` prepared, if there is one. Then the operation
    /// sends it, as in OpenSSL.
    #[inline]
    fn queue_prepared_request(&mut self, hold: &mut Option<Held<'_>>) -> Result<(), Stop> {
        if !self.request_prepared {
            return Ok(());
        }
        self.request_prepared = false;
        *hold = None;
        self.queue_client_auth()
    }

    /// Queue the request that `SSL_verify_client_post_handshake` prepared. This encrypts it, so the padding
    /// callback may run, and nothing may be borrowed.
    #[cold]
    fn queue_client_auth(&mut self) -> Result<(), Stop> {
        let ssl = self.ssl;
        let (conn, _) = self.both()?;
        let resumed = conn.handshake_kind() == Some(HandshakeKind::Resumed);
        let request = ssl.get_mut().client_auth_request(resumed);
        let queued = match conn {
            Connection::Server(server) => server.request_client_auth(request).is_ok(),
            Connection::Client(_) => false,
        };
        let mut inner = ssl.get_mut();
        if !queued {
            inner.post_auth = PostAuth::Idle;
            return Err(Stop::Refused(Error::ssl(error::INVALID_CONFIG)));
        }
        inner.post_auth = PostAuth::Sent;
        inner.certreqs_sent = inner.certreqs_sent.saturating_add(1);
        Ok(())
    }

    /// Lets another thread finish what it does with the connection. Or refuses, if this thread itself has the
    /// connection: then the application calls from one of its callbacks.
    #[cold]
    fn wait_for_turn(
        ssl: &NotThreadSafe<Ssl>,
        hold: &mut Option<Held<'_>>,
        purpose: Purpose,
        waits: &mut u32,
    ) -> Result<(), Stop> {
        let me = this_thread();
        {
            let mut inner = ssl.get_mut();
            let busy = matches!(inner.conn, ConnState::Busy) && inner.busy_thread == me;
            if busy || (inner.reader == me && purpose != Purpose::Return) {
                return Err(Stop::Refused(Error::bad_data(SSL_IN_USE)));
            }
            // The next read of the other thread knows that this one waits.
            inner.shared = true;
        }
        // Another thread uses the connection, and gives it back soon. Or it reads from its `BIO`, and that can
        // take as long as the peer takes to answer.
        *hold = None;
        *waits = waits.saturating_add(1);
        match *waits {
            0..=100 => std::thread::yield_now(),
            _ => std::thread::sleep(Duration::from_micros(50)),
        }
        Ok(())
    }

    /// Like `begin`, for a call that only sends. Unlike `begin`, it goes on while another thread reads from its
    /// `BIO`, see `fetch`. A call that reads must use `begin`.
    fn begin_send(ssl: &'a NotThreadSafe<Ssl>) -> Result<Self, Stop> {
        Self::begin_held(ssl, &mut None, Purpose::Send)
    }

    /// Like `begin`, to send data. It also waits for the end of a write in another thread.
    #[inline]
    fn begin_to_send(
        ssl: &'a NotThreadSafe<Ssl>,
        hold: &mut Option<Held<'_>>,
    ) -> Result<Self, Stop> {
        Self::begin_held(ssl, hold, Purpose::Write)
    }

    /// Set what rustls calls while it runs: the message callback, which keeps its events, and the
    /// record padding callback.
    fn install_callbacks(&mut self, tracing: bool, padding: Option<PaddingHook>) {
        match &mut self.conn {
            ConnState::Client(Transport::Tls(conn))
            | ConnState::Server(Transport::Tls(conn), _) => {
                conn.set_message_trace(tracing);
                conn.set_openssl_before_3_5(OPENSSL_BEFORE_3_5);
                conn.set_record_padding_callback(padding.map(PaddingHook::into_callback));
            }
            ConnState::Accepting(acceptor) => acceptor.set_message_trace(tracing),
            _ => {}
        }
    }

    /// Take the events of the message callback: those of the connection, then those of the alerts
    /// that were sent without one.
    fn take_message_events(&mut self) -> Vec<MessageEvent> {
        if self.quiet {
            return mem::take(&mut self.early_events);
        }
        let mut events = match &mut self.conn {
            ConnState::Client(Transport::Tls(conn))
            | ConnState::Server(Transport::Tls(conn), _) => conn.take_message_events(),
            ConnState::Accepting(acceptor) => acceptor.take_message_events(),
            ConnState::Accepted(accepted) => accepted.take_message_events(),
            _ => Vec::new(),
        };
        // Record header events come only from a record layer that takes the callback. Without one, they
        // are not given, as OpenSSL 3.2 and later do not give them. Nothing is checked if there are none.
        if !events.is_empty()
            && !self.ssl.get().header_traced
            && crate::libcrypto::version() >= 0x3020_0000
        {
            events.retain(|event| !matches!(event.content_type, 256 | 257));
        }
        events.append(&mut self.early_events);
        events
    }

    /// Queue the `KeyUpdate` that `SSL_key_update` asked for, and return whether there was one.
    ///
    /// rustls keeps the message until `send` takes it, so a `BIO` that blocks neither loses it nor
    /// sends it twice.
    #[inline]
    fn queue_key_update(&mut self) -> Result<bool, Stop> {
        let update_type = self.key_update;
        if update_type == SSL_KEY_UPDATE_NONE {
            return Ok(false);
        }
        let (conn, _) = self.both()?;
        let queued = match update_type {
            SSL_KEY_UPDATE_REQUESTED => conn.refresh_traffic_keys(),
            _ => conn.refresh_traffic_keys_not_requested(),
        };
        queued.map_err(Stop::from_rustls)?;
        // A new key: the record layer is made again, with the callback that is set now.
        {
            let mut ssl = self.ssl.get_mut();
            ssl.header_traced = ssl.msg_callback.is_some();
        }
        self.ssl.get_mut().key_update = SSL_KEY_UPDATE_NONE;
        self.key_update = SSL_KEY_UPDATE_NONE;
        Ok(true)
    }

    fn established(&mut self) -> Option<&mut Connection> {
        match &mut self.conn {
            ConnState::Client(Transport::Tls(conn))
            | ConnState::Server(Transport::Tls(conn), _) => Some(conn),
            _ => None,
        }
    }

    fn both(&mut self) -> Result<(&mut Connection, &mut Bio), Stop> {
        match (&mut self.conn, &mut self.bio) {
            (
                ConnState::Client(Transport::Tls(conn))
                | ConnState::Server(Transport::Tls(conn), _),
                Some(bio),
            ) => Ok((conn, bio)),
            // OpenSSL has nothing to say about this
            (ConnState::Client(_), None) => Err(Stop::Transport(Want::Nothing)),
            (_, None) => Err(no_bio()),
            _ => Err(Stop::Refused(Error::ssl(error::UNINITIALIZED))),
        }
    }

    fn tell_application(&self, info: Info) {
        // The application may ask for these in its callback.
        if let Some((randoms, answer, suite)) = snapshot_of(&self.conn) {
            let mut ssl = self.ssl.get_mut();
            ssl.randoms = randoms;
            ssl.peer_key_update = answer;
            ssl.suite_snapshot = suite;
        }
        let callback = self.ssl.get().info_callback();
        callback.invoke(info);
    }

    /// Give everything that rustls wants to send to the `BIO`.
    ///
    /// While another thread waits in [`Self::wait_to_write`], this does nothing: that thread is sending the first
    /// bytes of the queue, and then sends the rest.
    fn send(&mut self) -> Result<(), Stop> {
        if self.other_sends {
            return Ok(());
        }
        let (conn, bio) = self.both()?;
        while conn.wants_write() {
            match conn.write_tls(bio) {
                Ok(0) => return Err(Stop::Wait(Want::Writing)),
                Ok(_) => {}
                Err(err) => return Err(Stop::from_write(err)),
            }
        }
        Ok(())
    }

    /// Send what rustls answers to a message that came after the handshake. OpenSSL flushes the `BIO` after
    /// such a message.
    #[inline]
    fn send_answer(&mut self) -> Result<(), Stop> {
        if self.other_sends || !self.both()?.0.wants_write() {
            return Ok(());
        }
        self.send_and_flush()
    }

    /// Waits for what stopped an operation, if that is a blocking socket.
    fn wait_for(self, stop: Stop) -> Result<Self, Stop> {
        let Some((read, write)) = self.bio.as_ref().and_then(Bio::socket_to_wait_for) else {
            return Err(stop);
        };
        match stop {
            Stop::Wait(Want::Writing) => self.wait_to_write(write),
            Stop::Wait(_) => self.wait_to_read(read),
            stop => Err(stop),
        }
    }

    /// Like `send`, for application data. When a blocking socket takes no more, this gives the socket, for
    /// [`Self::wait_to_write`]. Then send again.
    #[inline]
    fn send_data(&mut self) -> Result<Option<c_int>, Stop> {
        let Err(stop) = self.send() else {
            return Ok(None);
        };
        match self.bio.as_ref().and_then(Bio::socket_to_wait_for) {
            Some((_, fd)) if matches!(stop, Stop::Wait(_)) => Ok(Some(fd)),
            _ => Err(stop),
        }
    }

    /// Waits until a blocking socket takes the next bytes, without holding the connection, so that another
    /// thread can read.
    fn wait_to_write(mut self, fd: c_int) -> Result<Self, Stop> {
        let mut next = FirstPart(Vec::new());
        let (conn, _) = self.both()?;
        let _ = conn.write_tls(&mut next);

        let ssl = self.ssl;
        ssl.get_mut().status.sending = true;
        let mut sent = Ok(0);
        let begun = self.begin_again(Purpose::Send, || sent = bio::wait_to_write(fd, &next.0));
        ssl.get_mut().status.sending = false;
        let mut io = begun?;
        io.other_sends = false;

        let (conn, bio) = io.both()?;
        match sent {
            Ok(len) => {
                // These bytes are sent, so they leave the queue.
                let _ = conn.write_tls(&mut Skip(len));
                bio.wrote_directly(len);
                Ok(io)
            }
            Err(errno) => Err(Stop::from_write(bio.write_wait_failed(errno))),
        }
    }

    /// Waits for the peer without holding the connection, so that another thread can write. `fd` is a
    /// blocking socket.
    fn wait_to_read(self, fd: c_int) -> Result<Self, Stop> {
        let mut waited = Ok(());
        let mut io = self.begin_again(Purpose::Read, || waited = bio::wait_to_read(fd))?;
        let (_, bio) = io.both()?;
        match waited {
            Ok(()) => Ok(io),
            Err(errno) => Err(Stop::from_read(bio.read_wait_failed(errno))),
        }
    }

    /// The same, and flush the `BIO`, which OpenSSL does after a handshake message or an alert.
    fn send_and_flush(&mut self) -> Result<(), Stop> {
        self.send()?;
        let (_, bio) = self.both()?;
        bio.flush_written().map_err(Stop::from_write)
    }

    /// Reads from the application's `BIO` while the connection is given back, when the read may wait for the
    /// peer. So another thread can write meanwhile. The bytes wait in the `BIO`, and `receive` takes them as
    /// if the `BIO` had returned them. Only an established connection takes this path.
    #[inline(never)]
    fn fetch(self) -> Result<Self, Stop> {
        // The events of what was sent go before the callback, as in OpenSSL.
        let mut io = self.restart()?;
        if io.established().is_none() {
            return Ok(io);
        }
        let Some(reader) = io.bio.as_ref().map(Bio::detach_read) else {
            return Ok(io);
        };
        let ssl = io.ssl;
        // Dropping `io` gives the connection back, and marks this thread as the reader.
        io.reader_out = true;
        // The mark ends with this function, in a panic too. Otherwise every other reader would wait forever.
        let _mark = ReaderMark(ssl);
        drop(io);

        // No borrow and no hold while the callback runs. Other threads may use the connection now.
        let (fetched, errno) = reader.read();

        // The mark stays until the bytes are stored. Another reader waits meanwhile, so the bytes keep their
        // order.
        Self::begin_held(ssl, &mut None, Purpose::Return).and_then(|mut io| {
            let bio = io.bio.as_mut().ok_or_else(no_bio)?;
            bio.set_read_errno(errno);
            let fetched = fetched.map_err(|err| {
                bio.saw_failure(&err);
                Stop::from_read(err)
            })?;
            let ended = fetched.is_empty();
            bio.keep_fetched(fetched);
            match ended {
                true => Err(Stop::Eof),
                false => Ok(io),
            }
        })
    }

    /// Read a part of a record, and process it if that completes the record.
    #[inline]
    fn receive(&mut self) -> Result<(), Stop> {
        let (conn, bio) = self.both()?;
        match conn.read_tls(bio) {
            Ok(0) => return Err(Stop::Eof),
            Ok(_) => {}
            Err(err) => return Err(Stop::from_read(err)),
        }

        let phase = || match (conn.is_handshaking(), conn.protocol_version()) {
            (true, None) => Phase::Hello,
            (true, Some(_)) => Phase::Handshake,
            (false, Some(ProtocolVersion::TLSv1_3)) => Phase::Tls13,
            (false, _) => Phase::Tls12,
        };
        if let Some(refusal) = bio.refused_header(phase) {
            // OpenSSL sends the alert, encrypted once the keys are in place, and then fails.
            if let Some(alert) = refusal.alert.map(AlertDescription::from) {
                conn.queue_fatal_alert(alert);
                // The refusal is the error to report, not a failure to send the alert.
                if self.send_and_flush().is_ok() {
                    self.tell_application(Info::AlertSent(alert));
                }
            }
            return Err(Stop::Broken {
                error: Error::ssl(refusal.reason),
                reading: true,
            });
        }

        // rustls cannot do anything with a part of a record, except to refuse a bad header.
        if bio.inside_good_record() {
            return Ok(());
        }

        let handshaking = conn.is_handshaking();
        let processed = conn.process_new_packets();
        if handshaking {
            self.check_handshake()?;
        }
        let Some(conn) = self.established() else {
            return Ok(());
        };
        match processed {
            Ok(state) => {
                if state.peer_has_closed() {
                    let is_tls13 = conn.protocol_version() == Some(ProtocolVersion::TLSv1_3);
                    let mut ssl = self.ssl.get_mut();
                    ssl.shutdown_flags.set_received();
                    ssl.status.close_record_kept = is_tls13;
                }
                Ok(())
            }
            Err(rustls::Error::AlertReceived(alert)) => {
                self.tell_application(Info::AlertReceived(alert));
                Err(Stop::Alert(alert))
            }
            Err(err) => {
                // Data that came before the bad record is read first, as OpenSSL does.
                let buffered = self.has_plaintext();
                // A failed answer to a request after the handshake stops in its certificate, or in
                // the certificate verify message, if its signature is bad.
                if self.ssl.get().post_auth == PostAuth::Sent {
                    let compressed = self
                        .established()
                        .is_some_and(|conn| conn.client_auth_compressed());
                    let failed = match err {
                        rustls::Error::InvalidCertificate(CertificateError::BadSignature) => {
                            HandshakeState::FailedCertVerify
                        }
                        _ if compressed => HandshakeState::FailedCompressedCert,
                        _ => HandshakeState::FailedCert,
                    };
                    self.ssl.get_mut().status.failed_in = Some(failed);
                }
                // rustls has an alert for the peer. The first error is the one to report. It is
                // reported to the application once it is written, as OpenSSL does.
                let flushed = self.send_and_flush();
                let alert = self.established().and_then(|conn| conn.take_fatal_alert());
                if let (Ok(()), Some(alert)) = (flushed, alert) {
                    self.tell_application(Info::AlertSent(alert));
                }
                if buffered {
                    self.deferred = true;
                    // The first error is the one to report, so a stored one is kept.
                    let mut ssl = self.ssl.get_mut();
                    if ssl.deferred_error.is_none() {
                        ssl.deferred_error = Some(err);
                    }
                    return Ok(());
                }
                Err(Stop::from_rustls(err))
            }
        }
    }

    /// What the handshake decided while rustls processed messages, and rustls cannot be told.
    fn check_handshake(&mut self) -> Result<(), Stop> {
        #[cfg(ossl_abi = "4")]
        if self.ssl.get().ech.attempt.is_some() {
            let ssl = self.ssl;
            if let Some(conn) = self.established() {
                crate::ech::client::observe(&mut ssl.get_mut(), conn);
            }
            if !crate::ech::client::tell_application(ssl) {
                return Err(self.abort(error::ERR_R_INTERNAL_ERROR));
            }
        }
        let (conn, _) = self.both()?;
        let kind = conn.handshake_kind();
        // The client's check of the suite that the server chose, as OpenSSL does it.
        let chosen = conn
            .negotiated_cipher_suite()
            .map(|suite| u16::from(suite.suite()));
        if !self.ssl.get().is_server()
            && chosen.is_some_and(|id| self.ssl.get().cipher_check_refused(id))
        {
            // OpenSSL's client sends an illegal parameter alert, and sends nothing else.
            self.send_early_alert(&plain_alert(AlertDescription::IllegalParameter));
            return Err(Stop::broken(Error::ssl(error::WRONG_CIPHER_RETURNED)));
        }
        if let ConnState::Server(_, cache) = &self.conn {
            let cache = cache.clone();
            if let Some(reason) = settle_resumption(&cache, kind) {
                return Err(self.abort_resumption(reason));
            }
        }
        // A chosen chain that the callback refused fails with OpenSSL's reason.
        let chain = self
            .ssl
            .get()
            .chain_failure
            .lock()
            .ok()
            .and_then(|mut f| f.take());
        if let Some(reason) = chain {
            return Err(self.abort(reason));
        }
        if mem::take(&mut self.ssl.get_mut().status.client_cert_failed) {
            return Err(self.abort(error::CALLBACK_FAILED));
        }
        Ok(())
    }

    /// End a handshake because of what resumption found. rustls has no way to be told.
    fn abort_resumption(&mut self, reason: c_int) -> Stop {
        let has_encryption = self.established().is_some_and(|conn| {
            // The server makes its tickets for TLS 1.3 after the handshake.
            !conn.is_handshaking() && conn.protocol_version() == Some(ProtocolVersion::TLSv1_3)
        });
        if has_encryption {
            return self.abort(reason);
        }
        self.refuse_client(AlertDescription::InternalError);
        Stop::broken(Error::ssl(reason))
    }

    /// End the connection with an error that rustls does not know of.
    fn abort(&mut self, reason: c_int) -> Stop {
        const ALERT: AlertDescription = AlertDescription::InternalError;
        if self.ssl.get().quic.is_some() {
            self.refuse_client(ALERT);
        } else if let Some(conn) = self.established() {
            conn.send_application_alert(ALERT);
            // reported below, so it must not be reported again by the next error
            conn.take_fatal_alert();
            self.tell_application(Info::AlertSent(ALERT));
            // the peer may be gone, and we have an error to report already
            let _ = self.send_and_flush();
        }
        Stop::broken(Error::ssl(reason))
    }

    /// Read a part of a record, when the application did not ask for the handshake.
    ///
    /// Without `SSL_MODE_AUTO_RETRY`, this returns to the application after each record that has
    /// no data for it, such as a session ticket. It may not want to block for the next one.
    fn receive_data(&mut self) -> Result<(), Stop> {
        self.receive()?;
        // Inside a record, nothing new was processed.
        if self.inside_record() || self.has_plaintext() {
            return Ok(());
        }

        let (auto_retry, closed) = {
            let ssl = self.ssl.get();
            (
                ssl.modes & SSL_MODE_AUTO_RETRY != 0,
                ssl.shutdown_flags.is_received(),
            )
        };
        if auto_retry || closed {
            return Ok(());
        }
        // OpenSSL answers a request, or reads the whole answer, in one step. So this comes before the
        // application is told to read again.
        if self
            .established()
            .is_some_and(|conn| conn.client_auth_answering())
        {
            return Ok(());
        }
        if !self.write_waits {
            if let Err(Stop::Wait(want)) = self.send_answer() {
                return Err(Stop::Wait(want));
            }
        }
        match &mut self.bio {
            Some(bio) if bio.between_records() && !bio.has_pending() => {
                bio.pretend_read_blocked();
                Err(Stop::Wait(Want::Reading))
            }
            _ => Ok(()),
        }
    }

    /// Whether a part of a record was read, and the rest was not.
    #[inline]
    fn inside_record(&self) -> bool {
        self.bio.as_ref().is_some_and(|bio| !bio.between_records())
    }

    /// Whether there is application data that was received but not read.
    fn has_plaintext(&mut self) -> bool {
        self.established().is_some_and(|conn| {
            let mut reader = conn.reader();
            matches!(reader.fill_buf(), Ok([_, ..]))
        })
    }

    /// Send the alert for a handshake that failed before there was a rustls connection.
    ///
    /// The peer may be gone, and we have an error to report already, so failure is ignored.
    fn send_early_alert(&mut self, record: &[u8]) {
        // this only works for unencrypted alerts (header plus `Alert` structure)
        if record.len() == 5 + 2 {
            self.tell_application(Info::AlertSent(AlertDescription::from(record[6])));
        }

        if let Some(quic) = &mut self.ssl.get_mut().quic {
            if let [21, _, _, _, _, _, alert] = record {
                let alert = AlertDescription::from(*alert);
                quic.events.push_back(Event::Alert(alert));
            }
            return;
        }

        // As OpenSSL does, the header of the record comes first, then the alert.
        if record.len() >= 5 && self.ssl.get().msg_callback.is_some() {
            let version = u16::from_be_bytes([record[1], record[2]]);
            self.early_events.push(MessageEvent {
                write: true,
                version,
                content_type: SSL3_RT_HEADER,
                bytes: record[..5].to_vec(),
            });
            self.early_events.push(MessageEvent {
                write: true,
                version,
                content_type: u16::from(record[0]),
                bytes: record[5..].to_vec(),
            });
        }

        if let Some(bio) = &mut self.bio {
            let _ = bio.write_all(record).and_then(|()| bio.flush_written());
        }
    }

    fn refuse_client(&mut self, alert: AlertDescription) {
        self.send_early_alert(&plain_alert(alert));
    }
}

impl Drop for Io<'_> {
    fn drop(&mut self) {
        let events = self.take_message_events();
        self.put_back();
        // The application's message callback runs once nothing is borrowed. Its events go behind
        // any still waiting, so a call from the callback cannot pass them.
        if !events.is_empty() && !std::thread::panicking() {
            self.ssl.get_mut().msg_events.extend(events);
            crate::msg_callback::drain(self.ssl);
        }
    }
}

impl<'a> Io<'a> {
    /// Hand over the events so far, and begin again. The loops that run for a long time do this
    /// after each round, so the callback sees the events during the call, and the queue stays short.
    /// Without events, which is always so without a callback, this does nothing.
    fn restart(mut self) -> Result<Self, Stop> {
        if self.quiet && self.early_events.is_empty() {
            return Ok(self);
        }
        let events = self.take_message_events();
        if events.is_empty() {
            return Ok(self);
        }
        let ssl = self.ssl;
        ssl.get_mut().msg_events.extend(events);
        self.begin_again(Purpose::Read, || crate::msg_callback::drain(ssl))
    }
}

impl<'a> Io<'a> {
    /// Gives the connection back while `run` runs, and takes it again.
    fn begin_again(self, purpose: Purpose, run: impl FnOnce()) -> Result<Self, Stop> {
        let ssl = self.ssl;
        let shared = self.bio.as_ref().is_some_and(Bio::has_sockets);
        drop(self);
        run();
        let mut io = Self::begin_held(ssl, &mut None, purpose)?;
        if let (true, Some(bio)) = (shared, &mut io.bio) {
            bio.find_sockets();
        }
        Ok(io)
    }
}

impl Io<'_> {
    /// Put the connection and the `BIO` back into the `SSL`.
    fn put_back(&mut self) {
        if let Some(bio) = &mut self.bio {
            bio.forget_sockets();
        }
        let ssl = self.ssl;
        let mut inner = ssl.get_mut();
        if self.reader_out {
            inner.reader = this_thread();
        }
        #[cfg(ossl_abi = "4")]
        if inner.ech.attempt.is_some() {
            if let Some(conn) = self.established() {
                crate::ech::client::observe(&mut inner, conn);
            }
        }
        inner.conn = mem::replace(&mut self.conn, ConnState::Nothing);
        // Only a `KeyUpdate` can change after the handshake. This runs for each read and write.
        if inner.snapshot_is_final {
            let (answer, count) = match &inner.conn {
                ConnState::Client(Transport::Tls(tls))
                | ConnState::Server(Transport::Tls(tls), _) => {
                    (tls.key_update_answer_pending(), tls.post_handshake_auths())
                }
                _ => (inner.peer_key_update, inner.post_auth_count),
            };
            inner.peer_key_update = answer;
            // A post-handshake authentication has finished. Its randoms and Finished messages are new.
            if count != inner.post_auth_count {
                let empty = match &inner.conn {
                    ConnState::Client(Transport::Tls(tls))
                    | ConnState::Server(Transport::Tls(tls), _) => {
                        tls.peer_certificates().is_none()
                    }
                    _ => false,
                };
                inner.post_auth_done(count, empty);
                if let Some((randoms, _, suite)) = snapshot_of(&inner.conn) {
                    inner.randoms = randoms;
                    inner.suite_snapshot = suite;
                }
            }
        } else if let Some((randoms, answer, suite)) = snapshot_of(&inner.conn) {
            inner.randoms = randoms;
            inner.peer_key_update = answer;
            inner.suite_snapshot = suite;
            inner.snapshot_is_final = match &inner.conn {
                ConnState::Client(Transport::Tls(tls))
                | ConnState::Server(Transport::Tls(tls), _) => !tls.is_handshaking(),
                _ => false,
            };
        }
        // keep a `BIO` that a callback has set in the meantime
        match (&mut inner.bio, &mut self.bio) {
            (Some(new), Some(old)) => new.continue_from(old),
            (bio, _) => *bio = self.bio.take(),
        }
        if self.wants_nothing {
            inner.status.want = Want::Nothing;
        }
        if let Some((written, unsent)) = self.progress {
            inner.status.written = written;
            inner.status.unsent = unsent;
        }
        if inner.has_no_session_news() {
            self.callbacks.skip_sessions();
        }
        // `self.bio` may be freed after this, and `inner` is not borrowed then
    }
}

/// Whether a client that answers a request after the handshake without a certificate keeps the certificate of
/// its earlier answer. That is so from OpenSSL 4.1.
fn keeps_peer_certificates() -> bool {
    crate::libcrypto::version() >= crate::conf::OPENSSL_4_1
}

impl Ssl {
    /// What the request of `SSL_verify_client_post_handshake` is made of.
    fn client_auth_request(&mut self, resumed: bool) -> ClientAuthRequest {
        // Making a provider also reads the client's hello, which is gone by now.
        let groups = mem::take(&mut self.peer_groups);
        let group_ids = mem::take(&mut self.peer_group_ids);
        let ciphers = mem::take(&mut self.raw_client_ciphers);
        let provider = self.server_crypto_provider();
        self.peer_groups = groups;
        self.peer_group_ids = group_ids;
        self.raw_client_ciphers = ciphers;
        ClientAuthRequest {
            verifier: self.verifier(provider, true),
            // OpenSSL sends tickets again after an authentication. A resumed connection sends one.
            tickets: match resumed {
                true => self.num_tickets.min(1),
                false => self.num_tickets,
            },
            keep_peer_certificates: keeps_peer_certificates(),
        }
    }

    /// A post-handshake authentication has finished, and rustls has `count` of them. The peer's
    /// certificates are read again, and a server's sessions are made again.
    fn post_auth_done(&mut self, count: u32, empty: bool) {
        self.post_auth_count = count;
        if self.post_auth == PostAuth::Sent {
            self.post_auth = PostAuth::Idle;
        }
        self.peer_cert = None;
        // A client that sent no certificate leaves an empty chain, not none, as OpenSSL does before 4.1.
        self.peer_cert_chain =
            (empty && self.is_server() && !keeps_peer_certificates()).then(OwnedX509Stack::empty);
        if self.is_server() {
            self.session_state.authenticated = true;
        }
    }

    fn handshake_state(&self) -> HandshakeState {
        if self.status.failed {
            return self.status.failed_in.unwrap_or(HandshakeState::Error);
        }

        let awaiting = match self.mode {
            ConnMode::Server => HandshakeState::ServerAwaitingClientHello,
            ConnMode::Client => HandshakeState::ClientAwaitingServerHello,
            ConnMode::Unknown => HandshakeState::Before,
        };
        match &self.conn {
            _ if self.status.handshake_done && self.client_answering => {
                HandshakeState::ClientReadingCertRequest
            }
            // A request that is prepared or sent is still a finished state, as OpenSSL reports it.
            _ if self.status.handshake_done => HandshakeState::Finished,
            ConnState::Busy | ConnState::Client(_) | ConnState::Server(..) => awaiting,
            _ => HandshakeState::Before,
        }
    }

    /// Whether a read or write can start at once: nothing is left to do, or to report, before it.
    fn is_ready(&self) -> bool {
        self.status.role_chosen
            && self.quic.is_none()
            && self.handshake_state() == HandshakeState::Finished
    }
}

impl NotThreadSafe<Ssl> {
    pub fn set_bio(&self, mut bio: Bio) {
        // Freeing a `BIO` can call the application, so the borrow must be over by then. The new `BIO`
        // goes on in the record where the old one stopped.
        let mut ssl = self.get_mut();
        if let Some(earlier) = ssl.bio.as_mut() {
            bio.take_stream_from(earlier);
        }
        let old = ssl.bio.replace(bio);
        drop(ssl);
        drop(old);
    }

    /// Set one or both of the `BIO`s, with the ownership rules of `SSL_set_bio`.
    ///
    /// # Safety
    /// Each `Some` pointer is null, or a valid `BIO` that the caller gives to this SSL.
    pub unsafe fn set_bio_pair(&self, rbio: Option<*mut BIO>, wbio: Option<*mut BIO>) {
        let (current, busy) = {
            let mut ssl = self.get_mut();
            let busy = match ssl.conn {
                ConnState::Busy => ssl.busy_bio,
                _ => (ptr::null_mut(), ptr::null_mut()),
            };
            (ssl.bio.take(), busy)
        };

        let bio = match current {
            Some(mut bio) => {
                // SAFETY: `rbio` and `wbio` are as the caller of `set_bio_pair` gives them.
                unsafe { bio.update(rbio, wbio) };
                bio
            }
            // This is a callback, and `Io` has the `Bio`.
            None if !busy.0.is_null() && !busy.1.is_null() => {
                // SAFETY: `busy` holds this SSL's BIOs from the callback, which are not null
                // and stay valid while it is busy.
                let mut bio = unsafe { Bio::share(busy.0, busy.1) };
                // SAFETY: as for the arm above.
                unsafe { bio.update(rbio, wbio) };
                bio
            }
            // SAFETY: as for the first arm.
            None => unsafe { Bio::new_pair(rbio, wbio) },
        };
        self.get_mut().bio = Some(bio);
    }

    pub fn handshake(&self) -> Result<(), c_int> {
        self.operation(|| {
            if !self.get().status.role_chosen {
                return Err(Stop::Refused(Error::ssl(error::CONNECTION_TYPE_NOT_SET)));
            }
            if self.get().method_lacks_role() {
                Error::ssl(error::SHOULD_NOT_HAVE_BEEN_CALLED).raise();
                self.get_mut().status.failure = Failure::Ssl;
                return Err(Stop::Reported(0));
            }
            self.finish_handshake()?;
            self.send_post_auth()?;
            self.send_key_update()
        })
    }

    /// `SSL_in_init`. OpenSSL is in its handshake from `SSL_key_update` until the update is sent.
    pub fn in_init(&self) -> bool {
        // A prepared request is in init until it is written, as in OpenSSL.
        let ssl = self.get();
        ssl.handshake_state().in_init()
            || ssl.key_update != SSL_KEY_UPDATE_NONE
            || ssl.post_auth == PostAuth::Prepared
    }

    /// `SSL_get_key_update_type`. A `KeyUpdate` that the application asked for is reported until it
    /// is sent. One that answers the peer is reported as `SSL_KEY_UPDATE_NOT_REQUESTED`, as in
    /// OpenSSL, until the next write sends it.
    pub fn key_update_type(&self) -> c_int {
        let ssl = self.get();
        if ssl.key_update != SSL_KEY_UPDATE_NONE {
            ssl.key_update
        } else if ssl.peer_key_update {
            SSL_KEY_UPDATE_NOT_REQUESTED
        } else {
            SSL_KEY_UPDATE_NONE
        }
    }

    /// `SSL_key_update`. The message is sent by the next `SSL_do_handshake`, `SSL_read` or
    /// `SSL_write`, as in OpenSSL.
    pub fn request_key_update(&self, update_type: c_int) -> c_int {
        if self.get().quic.is_some() {
            Error::not_supported("SSL_key_update").raise();
            return 0;
        }
        match self.check_key_update(update_type) {
            Ok(()) => {
                self.get_mut().key_update = update_type;
                1
            }
            Err(err) => {
                err.raise();
                0
            }
        }
    }

    /// The checks of `SSL_key_update`, in the order that OpenSSL makes them.
    fn check_key_update(&self, update_type: c_int) -> Result<(), Error> {
        let version = self.get().conn().and_then(|conn| conn.protocol_version());
        if version != Some(ProtocolVersion::TLSv1_3) {
            return Err(Error::ssl(error::WRONG_SSL_VERSION));
        }
        if update_type != SSL_KEY_UPDATE_NOT_REQUESTED && update_type != SSL_KEY_UPDATE_REQUESTED {
            return Err(Error::ssl(error::INVALID_KEY_UPDATE_TYPE));
        }
        if self.in_init() {
            return Err(Error::ssl(error::STILL_IN_INIT));
        }
        if self.get().conn().is_some_and(|conn| conn.wants_write()) {
            return Err(Error::ssl(error::BAD_WRITE_RETRY));
        }
        Ok(())
    }

    /// What `SSL_do_handshake` does with a `KeyUpdate` that `SSL_key_update` asked for.
    fn send_key_update(&self) -> Result<(), Stop> {
        if self.get().key_update == SSL_KEY_UPDATE_NONE {
            return Ok(());
        }
        let mut io = Io::begin_send(self)?;
        if io.queue_key_update()? {
            io.send_and_flush()?;
        }
        Ok(())
    }

    /// `SSL_verify_client_post_handshake`. It only prepares the request: `SSL_do_handshake`, `SSL_read`
    /// or `SSL_write` sends it, and `SSL_read` reads the answer.
    pub fn verify_client_post_handshake(&self) -> c_int {
        match self.check_post_auth() {
            Ok(()) => {
                self.get_mut().post_auth = PostAuth::Prepared;
                1
            }
            Err(reason) => {
                Error::ssl(reason).raise();
                0
            }
        }
    }

    /// The checks of `SSL_verify_client_post_handshake`, in the order of OpenSSL's `ssl_lib.c`.
    fn check_post_auth(&self) -> Result<(), c_int> {
        let ssl = self.get();
        if ssl.quic.is_some() {
            return Err(error::WRONG_SSL_VERSION);
        }
        let tls13 = match ssl.conn().and_then(|conn| conn.protocol_version()) {
            Some(version) => version == ProtocolVersion::TLSv1_3,
            // A server that is in its handshake has a version, which OpenSSL already has.
            // So has one that is busy, because a callback asks.
            None => {
                matches!(
                    ssl.conn,
                    ConnState::Accepting(_) | ConnState::Accepted(_) | ConnState::Busy
                ) && ssl.current_version() == 0x0304
            }
        };
        if !tls13 {
            return Err(error::WRONG_SSL_VERSION);
        }
        if !ssl.is_server() {
            return Err(error::NOT_SERVER);
        }
        if ssl.handshake_state().in_init() || ssl.post_auth == PostAuth::Prepared {
            return Err(error::STILL_IN_INIT);
        }
        let offered = match &ssl.conn {
            ConnState::Server(Transport::Tls(conn), _) => match &**conn {
                Connection::Server(server) => server.offers_post_handshake_auth(),
                Connection::Client(_) => false,
            },
            _ => ssl.status.pha_offered,
        };
        if !offered {
            return Err(error::EXTENSION_NOT_RECEIVED);
        }
        match ssl.post_auth {
            PostAuth::Idle => {}
            PostAuth::Prepared => return Err(error::REQUEST_PENDING),
            PostAuth::Sent => return Err(error::REQUEST_SENT),
        }
        // As `send_certificate_request`: the verify mode must ask for a certificate.
        if !ssl.verify_mode.server_must_attempt_client_auth() {
            return Err(error::INVALID_CONFIG);
        }
        // SSL_VERIFY_CLIENT_ONCE: a request was sent already, in the handshake or after it.
        if ssl.verify_mode.client_once() && ssl.certreqs_sent > 0 {
            return Err(error::INVALID_CONFIG);
        }
        Ok(())
    }

    /// Send the request that `SSL_verify_client_post_handshake` prepared, as `SSL_do_handshake` does.
    fn send_post_auth(&self) -> Result<(), Stop> {
        if self.get().post_auth != PostAuth::Prepared {
            return Ok(());
        }
        let mut io = Io::begin_send(self)?;
        io.queue_prepared_request(&mut None)?;
        io.send_and_flush()
    }

    pub fn connect(&self) -> Result<(), c_int> {
        {
            let mut ssl = self.get_mut();
            if !ssl.status.role_chosen {
                ssl.set_client_mode();
            }
        }
        self.handshake()
    }

    pub fn accept(&self) -> Result<(), c_int> {
        {
            let mut ssl = self.get_mut();
            if !ssl.status.role_chosen {
                ssl.set_server_mode();
            }
        }
        self.handshake()
    }

    pub fn read(&self, buffer: &mut [u8]) -> Result<usize, c_int> {
        self.operation_held(|hold| {
            self.read_or_peek(hold, buffer.is_empty(), |conn| conn.reader().read(buffer))
        })
    }

    /// Like `read`, but the data stays there to be read again.
    pub fn peek(&self, buffer: &mut [u8]) -> Result<usize, c_int> {
        self.operation_held(|hold| {
            if self.get().shutdown_flags.is_received() && !self.get().status.failed {
                // unlike `SSL_read`, this does not change what `SSL_want` returns
                self.check_role()?;
                return Err(Stop::Reported(0));
            }
            self.read_or_peek(hold, buffer.is_empty(), |conn| {
                let mut reader = conn.reader();
                let available = reader.fill_buf()?;
                let len = available.len().min(buffer.len());
                buffer[..len].copy_from_slice(&available[..len]);
                Ok(len)
            })
        })
    }

    fn read_or_peek(
        &self,
        hold: Held<'_>,
        nothing_asked: bool,
        mut take: impl FnMut(&mut Connection) -> io::Result<usize>,
    ) -> Result<usize, Stop> {
        // No application code runs while this is there, and nothing waits.
        let mut hold = Some(hold);
        let ready = {
            let ssl = self.get();
            ssl.is_ready() && !ssl.shutdown_flags.is_received()
        };
        if !ready {
            hold = None;
            self.check_role()?;
            if self.get().shutdown_flags.is_received() && !(self.get().status.failed && ABI_4) {
                return Err(Stop::Return(0));
            }
            self.finish_handshake()?;
            if self.get().quic.is_some() {
                return Err(self.read_quic());
            }
        }

        let mut io = Io::begin_held(self, &mut hold, Purpose::Read)?;
        io.queue_prepared_request(&mut hold)?;
        // Dropped before `io`, which may call the application.
        let mut hold = hold;
        if let Some(bio) = &mut io.bio {
            bio.find_sockets();
        }
        if !io.quiet {
            // A key update is encrypted here, and the padding callback runs for it.
            drop(hold.take());
        }
        if io.queue_key_update()? {
            drop(hold.take());
            while let Some(fd) = io.send_data()? {
                io = io.wait_to_write(fd)?;
            }
        }
        loop {
            if io.has_plaintext() {
                if nothing_asked {
                    return Err(Stop::Return(0));
                }
                if let Some(Ok(len @ 1..)) = io.established().map(&mut take) {
                    io.wants_nothing = true;
                    return Ok(len);
                }
            }

            // There may be an answer to a key update or to a request for a certificate. As in OpenSSL, it is sent
            // before anything more is read. If that fails, reading gives the reason.
            // A write or `close_notify` that waits is only continued by `SSL_write` or
            // `SSL_shutdown`, as in OpenSSL.
            // None of this changes inside a record, and each look at the `SSL` takes a lock.
            if !io.inside_record() && self.get().shutdown_flags.is_received() {
                return Err(Stop::Return(0));
            }
            drop(hold.take());
            if !io.write_waits {
                if let Err(stop @ Stop::Wait(_)) = io.send_answer() {
                    io = io.wait_for(stop)?;
                    continue;
                }
            }
            // A read from the application's `BIO` may wait for the peer, so the connection is given back for it.
            // Only plain sockets wait in `wait_to_read`, and they never reach `fetch`.
            if io.deferred {
                // A bad record is reported once the data before it is read, and before more is read.
                io.deferred = false;
                let deferred = self.get_mut().deferred_error.take();
                if let Some(err) = deferred {
                    return Err(Stop::from_rustls(err));
                }
            }
            if io
                .bio
                .as_ref()
                .is_some_and(|bio| bio.should_detach(io.shared))
            {
                io = io.fetch()?;
            }
            if let Err(stop) = io.receive_data() {
                io = io.wait_for(stop)?;
            }
            if !io.quiet {
                io = io.restart()?;
            }
        }
    }

    /// `SSL_read_early_data`. Early data is read here, and not by `read`, so it never comes out as
    /// normal data. See `early_data.rs` for the rules.
    pub fn read_early(&self, buffer: &mut [u8]) -> Result<EarlyStep, c_int> {
        self.operation(|| self.read_early_step(buffer))
    }

    fn read_early_step(&self, buffer: &mut [u8]) -> Result<EarlyStep, Stop> {
        if self.get().status.failed {
            return Err(Stop::Return(-1));
        }
        self.check_read_early()?;
        if let Err(stop) = self.prepare_handshake().and_then(|()| self.answer_hello()) {
            let mut ssl = self.get_mut();
            if matches!(
                ssl.conn,
                ConnState::Nothing | ConnState::Accepting(_) | ConnState::Accepted(_)
            ) {
                ssl.early.read = ReadState::AcceptRetry;
            }
            return Err(stop);
        }
        loop {
            let mut io = Io::begin(self)?;
            io.send_and_flush()?;
            let (accepted, read, pending) = {
                let (conn, _) = io.both()?;
                let Connection::Server(server) = conn else {
                    return Err(Stop::Refused(Error::ssl(
                        error::SHOULD_NOT_HAVE_BEEN_CALLED,
                    )));
                };
                if !server.is_early_data_accepted() {
                    (false, 0, false)
                } else if buffer.is_empty() {
                    (true, 0, true)
                } else {
                    let read = match server.early_data() {
                        Some(mut early) => early.read(buffer).map_err(Stop::from_read)?,
                        None => 0,
                    };
                    (true, read, server.is_early_data_pending())
                }
            };
            if !accepted {
                // As OpenSSL does, the answer comes once the server's flight is written. The rest of
                // the handshake is left to the next call, which reads what the client sends next.
                drop(io);
                self.set_read(ReadState::Finished);
                return Ok(EarlyStep::Finish);
            }
            if buffer.is_empty() {
                return Ok(EarlyStep::Data(0));
            }
            if read > 0 {
                self.set_read(ReadState::Retry);
                return Ok(EarlyStep::Data(read));
            }
            if !pending {
                self.set_read(ReadState::Finished);
                return Ok(EarlyStep::Finish);
            }
            io.receive()?;
        }
    }

    fn set_read(&self, state: ReadState) {
        self.get_mut().early.read = state;
    }

    fn set_write(&self, state: WriteState) {
        self.get_mut().early.write = state;
    }

    /// The checks of `SSL_read_early_data` that need no data from the connection.
    fn check_read_early(&self) -> Result<(), Stop> {
        let (state, before) = {
            let mut ssl = self.get_mut();
            if !ssl.is_server_like() {
                return Err(Stop::Refused(Error::ssl(
                    error::SHOULD_NOT_HAVE_BEEN_CALLED,
                )));
            }
            // OpenSSL calls `SSL_accept`, which makes this a server.
            if !ssl.status.role_chosen {
                ssl.set_server_mode();
            }
            if ssl.quic.is_some() {
                return Err(Stop::Refused(Error::not_supported(
                    "early data with QUIC: BlazeSSL refuses it",
                )));
            }
            let before = !ssl.status.handshake_done
                && matches!(
                    ssl.conn,
                    ConnState::Nothing | ConnState::Accepting(_) | ConnState::Accepted(_)
                );
            (ssl.early.read, before)
        };
        match (state, before) {
            (ReadState::Idle, true) | (ReadState::AcceptRetry, _) => {
                self.set_read(ReadState::Accepting);
                Ok(())
            }
            (ReadState::Idle, false) | (ReadState::Finished, _) => Err(Stop::Refused(Error::ssl(
                error::SHOULD_NOT_HAVE_BEEN_CALLED,
            ))),
            (ReadState::Accepting | ReadState::Retry, _) => Ok(()),
        }
    }

    /// `SSL_write_early_data`. Each call writes all of `data`, or fails. The first call makes the
    /// ClientHello with early data, if the session allows it.
    pub fn write_early(&self, data: &[u8]) -> Result<(), c_int> {
        self.operation(|| self.write_early_step(data))
    }

    fn write_early_step(&self, data: &[u8]) -> Result<(), Stop> {
        // Nothing more is sent on a connection that failed.
        if self.get().status.failed {
            return Err(Stop::Return(-1));
        }
        {
            let mut ssl = self.get_mut();
            if !ssl.status.role_chosen {
                if ssl.is_server_like() {
                    return Err(Stop::Refused(Error::ssl(
                        error::SHOULD_NOT_HAVE_BEEN_CALLED,
                    )));
                }
                // OpenSSL calls `SSL_connect`, which makes this a client.
                ssl.set_client_mode();
            }
        }
        let (state, moving) = {
            let ssl = self.get();
            if ssl.quic.is_some() {
                return Err(Stop::Refused(Error::not_supported(
                    "early data with QUIC: BlazeSSL refuses it",
                )));
            }
            (
                ssl.early.write,
                ssl.modes & SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER != 0,
            )
        };
        let mut done = 0;
        if let WriteState::Flushing {
            addr,
            len,
            done: before,
        } = state
        {
            if before == len {
                // Only the flush is left, and OpenSSL does not look at the buffer then.
                Io::begin_send(self)?.send_and_flush()?;
                self.set_write(WriteState::Retry);
                return Ok(());
            }
            // OpenSSL's `tls_write_check_pending`: a retry is the same write, which is fatal otherwise.
            if data.len() < len {
                return Err(Stop::broken(Error::ssl(error::BAD_LENGTH)));
            }
            if !moving && data.as_ptr() as usize != addr {
                return Err(Stop::broken(Error::ssl(error::BAD_WRITE_RETRY)));
            }
            done = before;
        } else if self.get().is_server() {
            // This is data to a client that is not authenticated yet (0.5-RTT), as OpenSSL sends it in
            // `SSL_EARLY_DATA_UNAUTH_WRITING`.
            let read = self.get().early.read;
            if !matches!(read, ReadState::Retry | ReadState::Finished) {
                return Err(Stop::Refused(Error::ssl(
                    error::SHOULD_NOT_HAVE_BEEN_CALLED,
                )));
            }
        } else if state == WriteState::Idle {
            self.start_early()?;
        }
        self.write_early_pieces(data, done)
    }

    /// Write `data` from `done` on, and flush it. Each piece is flushed before the next one, because
    /// rustls takes only a limited amount. What it took is remembered for a retry, so that nothing is
    /// sent twice.
    fn write_early_pieces(&self, data: &[u8], mut done: usize) -> Result<(), Stop> {
        let mut io = Io::begin(self)?;
        loop {
            self.set_write(WriteState::Flushing {
                addr: data.as_ptr() as usize,
                len: data.len(),
                done,
            });
            io.send_and_flush()?;
            if done == data.len() {
                break;
            }
            let piece = &data[done..data.len().min(done + MAX_FRAGMENT)];
            let (conn, _) = io.both()?;
            let taken = match conn {
                Connection::Client(client) => {
                    let Some(mut early) = client.early_data() else {
                        self.set_write(WriteState::Retry);
                        return Err(Stop::Refused(Error::ssl(
                            error::SHOULD_NOT_HAVE_BEEN_CALLED,
                        )));
                    };
                    if data.len() - done > early.bytes_left() {
                        self.set_write(WriteState::Retry);
                        return Err(Stop::Refused(Error::ssl(error::TOO_MUCH_EARLY_DATA)));
                    }
                    early.write(piece)
                }
                Connection::Server(server) => server.writer().write(piece),
            };
            match taken {
                Ok(taken @ 1..) => done += taken,
                // A server that asks for a certificate holds the data back until it has checked it,
                // and rustls holds only a limited amount.
                Ok(0) => {
                    return Err(Stop::broken(Error::not_supported(
                        "more early data to a client whose certificate is not checked yet",
                    )))
                }
                Err(_) => return Err(Stop::broken(Error::ssl(error::INTERNAL_ERROR))),
            }
        }
        self.set_write(WriteState::Retry);
        Ok(())
    }

    /// The first call of `SSL_write_early_data`. The ClientHello is made with early data, which
    /// needs a session that allows it. If it does not, nothing is sent, as OpenSSL does.
    fn start_early(&self) -> Result<(), Stop> {
        let not_now = || Stop::Refused(Error::ssl(error::SHOULD_NOT_HAVE_BEEN_CALLED));
        // A call that failed while it flushed the ClientHello comes here again, with the hello made.
        let made = {
            let ssl = self.get();
            if ssl.status.handshake_done {
                return Err(not_now());
            }
            match ssl.conn {
                ConnState::Nothing => false,
                ConnState::Client(_) if ssl.early.attempted => true,
                _ => return Err(not_now()),
            }
        };
        if !made {
            // As OpenSSL, look at the session before the ClientHello is made: that uses the ticket up.
            let (allowed, mismatch) = {
                let ssl = self.get();
                let allowed = ssl
                    .session_state
                    .current
                    .as_ref()
                    .is_some_and(|session| session.get().extra.max_early_data > 0);
                (allowed, client_session::early_mismatch(&ssl))
            };
            if !allowed {
                return Err(not_now());
            }
            // OpenSSL's `tls_construct_ctos_early_data` fails the connection for these.
            if let Some(reason) = mismatch {
                return Err(Stop::broken(Error::ssl(reason)));
            }
            self.get_mut().early.attempted = true;
            self.prepare_handshake()?;
            let offered = match Io::begin(self)?.established() {
                Some(Connection::Client(client)) => client.early_data().is_some(),
                _ => false,
            };
            if !offered {
                // The handshake goes on without early data, when the application asks for it.
                self.get_mut().early.attempted = false;
                return Err(not_now());
            }
        }

        // OpenSSL sends the ClientHello before the early data, so it goes first here too.
        let mut io = Io::begin(self)?;
        io.send_and_flush()
    }

    pub fn write(&self, data: &[u8]) -> Result<usize, c_int> {
        self.operation_held(|hold| {
            // No application code runs while this is there, and nothing waits.
            let mut hold = Some(hold);
            let (ready, partial, mut written, unsent) = {
                let ssl = self.get();
                let status = &ssl.status;
                (
                    ssl.is_ready() && !ssl.shutdown_flags.is_sent(),
                    ssl.modes & SSL_MODE_ENABLE_PARTIAL_WRITE != 0,
                    status.written,
                    status.unsent,
                )
            };
            // The application must repeat a write that was not finished. We have already encrypted
            // some of the data, so it cannot take that back.
            let too_short = data.len() < written + unsent;
            if !ready || too_short {
                hold = None;
                self.check_role()?;
                if self.get().shutdown_flags.is_sent() && !(self.get().status.failed && ABI_4) {
                    self.get_mut().status.want = Want::Nothing;
                    return Err(Stop::Refused(Error::ssl(error::PROTOCOL_IS_SHUTDOWN)));
                }
                if too_short && !(self.get().status.failed && ABI_4) {
                    return Err(Stop::broken(Error::ssl(error::BAD_LENGTH)));
                }
                if self.get().status.failed {
                    // nothing comes of this, but OpenSSL counts from here again
                    self.get_mut().status.written = 0;
                }
                self.finish_handshake()?;
            }

            let mut io = Io::begin_to_send(self, &mut hold)?;
            io.queue_prepared_request(&mut hold)?;
            // Dropped before `io`, which may call the application.
            let mut hold = hold;
            if let Some(bio) = &mut io.bio {
                bio.find_sockets();
            }
            if !io.quiet {
                // A key update is encrypted here, and the padding callback runs for it.
                drop(hold.take());
            }
            io.queue_key_update()?;
            if io.both()?.0.wants_write() || !io.quiet {
                drop(hold.take());
                while let Some(fd) = io.send_data()? {
                    io = io.wait_to_write(fd)?;
                }
            }
            written += unsent;

            while written < data.len() {
                io.progress = Some((written, 0));
                let end = data.len().min(written + MAX_FRAGMENT);
                let (conn, _) = io.both()?;
                let accepted = conn
                    .writer()
                    .write(&data[written..end])
                    .map_err(|_| Stop::broken(Error::ssl(error::INTERNAL_ERROR)))?;
                io.progress = Some((written, accepted));
                drop(hold.take());
                while let Some(fd) = io.send_data()? {
                    io = io.wait_to_write(fd)?;
                }
                written += accepted;

                if partial {
                    break;
                }
            }

            io.progress = Some((0, 0));
            io.wants_nothing = true;
            Ok(written)
        })
    }

    /// Returns whether both sides have closed the connection.
    /// `SSL_sendfile`. Without kernel TLS on the `BIO`, OpenSSL refuses, and so do we. The result
    /// is -1 in every case.
    pub fn sendfile(&self) -> isize {
        // OpenSSL 4 reports nothing new for a connection that already failed.
        if self.get().status.failed && ABI_4 {
            return -1;
        }
        let _ = self.operation::<()>(|| {
            self.check_role()?;
            if self.get().shutdown_flags.is_sent() {
                self.get_mut().status.want = Want::Nothing;
                return Err(Stop::Refused(Error::ssl(error::PROTOCOL_IS_SHUTDOWN)));
            }
            Err(Stop::Refused(Error::ssl(error::UNINITIALIZED)))
        });
        -1
    }

    pub fn try_shutdown(&self) -> Result<bool, c_int> {
        let result = self.operation(|| {
            self.check_role()?;
            if self.in_init() {
                if ABI_4 && self.get().status.failed {
                    return Err(Stop::Return(-1));
                }
                return Err(Stop::Refused(Error::ssl(error::SHUTDOWN_WHILE_IN_INIT)));
            }

            {
                let mut ssl = self.get_mut();
                if ssl.shutdown_flags.quiet() {
                    ssl.shutdown_flags.set_sent();
                    ssl.shutdown_flags.set_received();
                    return Ok(true);
                }
            }

            if self.get().quic.is_some() {
                return self.shutdown_quic();
            }

            let mut io = Io::begin_to_send(self, &mut None)?;
            let (sent, received) = {
                let ssl = self.get();
                (
                    ssl.shutdown_flags.is_sent(),
                    ssl.shutdown_flags.is_received(),
                )
            };

            if !sent && self.get().status.unsent > 0 {
                // OpenSSL gives up here too. A `close_notify` would tell the peer that it has
                // everything, although the application did not finish its write.
                let mut ssl = self.get_mut();
                ssl.shutdown_flags.set_sent();
                ssl.status.close_abandoned = true;
                return Err(Stop::Return(-1));
            } else if self.get().status.close_abandoned {
                // it reports this twice
                self.get_mut().status.close_abandoned = false;
                return Err(Stop::Return(-1));
            } else if !sent || self.get().status.close_unsent {
                if !sent {
                    if let Some(conn) = io.established() {
                        conn.send_close_notify();
                    }
                    let mut ssl = self.get_mut();
                    ssl.shutdown_flags.set_sent();
                    ssl.status.close_unsent = true;
                }
                io.send_and_flush()?;
                self.get_mut().status.close_unsent = false;
                io.tell_application(Info::AlertSent(AlertDescription::CloseNotify));
            } else if !received {
                while !self.get().shutdown_flags.is_received() {
                    io = io.restart()?;
                    if io.has_plaintext() {
                        // it is lost, so nothing may be left that looks readable
                        if let Some(conn) = io.established() {
                            let _ = io::copy(&mut conn.reader(), &mut io::sink());
                        }
                        return Err(Stop::broken(Error::ssl(
                            error::APPLICATION_DATA_AFTER_CLOSE_NOTIFY,
                        )));
                    }
                    if let Err(stop) = io.receive_data() {
                        // OpenSSL returns this for the end of file too, unless it is ignored
                        let ignored = matches!(stop, Stop::Eof) && self.ignores_eof();
                        let alert = matches!(stop, Stop::Alert(_));
                        drop(io);
                        let result = self.stopped(stop);
                        return Err(Stop::Reported(match (ignored, alert) {
                            (true, _) => 0,
                            // A fatal alert closes the connection as well, and is on the queue.
                            (_, true) => 1,
                            _ => result.min(-1),
                        }));
                    }
                }
            }

            drop(io);
            Ok(self.get().shutdown_flags.is_received())
        });

        if result.is_ok() && !self.get().shutdown_flags.quiet() {
            self.get_mut().status.want = Want::Nothing;
        }
        result
    }

    pub fn pending_plaintext(&self) -> usize {
        // Another thread reads from its `BIO` now. Waiting for it could be long, so this answers 0.
        if self.get().reader != 0 {
            return 0;
        }
        let Ok(mut io) = Io::begin(self) else {
            return 0;
        };
        io.established()
            .and_then(|conn| {
                let io_state = conn.process_new_packets().ok()?;
                Some(io_state.plaintext_bytes_to_read())
            })
            .unwrap_or_default()
    }

    /// Whether anything was taken from the `BIO` that the application has not read.
    pub fn has_pending(&self) -> bool {
        self.pending_plaintext() > 0
            || self.get().status.close_record_kept
            || self.get().bio.as_ref().is_some_and(Bio::inside_record)
    }

    /// `SSL_get_error`, for an operation that returned `ret`.
    pub fn last_error(&self, ret: c_int) -> c_int {
        if ret > 0 {
            return SSL_ERROR_NONE;
        }

        let ssl = self.get();
        let failure = if ABI_4 {
            ssl.status.failure
        } else {
            queued_failure()
        };
        match failure {
            Failure::None => {}
            Failure::Ssl => return SSL_ERROR_SSL,
            Failure::Syscall => return SSL_ERROR_SYSCALL,
        }

        if ssl.quic.is_some() {
            match ssl.status.want {
                Want::Reading => return SSL_ERROR_WANT_READ,
                Want::Writing => return SSL_ERROR_WANT_WRITE,
                _ => {}
            }
        }

        let retry = match (&ssl.bio, ssl.status.want) {
            (Some(bio), Want::Reading) => bio.read_retry(),
            (Some(bio), Want::Writing) => bio.write_retry(),
            (_, Want::X509Lookup) => return SSL_ERROR_WANT_X509_LOOKUP,
            (_, Want::ClientHelloCallback) => return SSL_ERROR_WANT_CLIENT_HELLO_CB,
            _ => None,
        };
        match retry {
            Some(Retry::Read) => SSL_ERROR_WANT_READ,
            Some(Retry::Write) => SSL_ERROR_WANT_WRITE,
            Some(Retry::Connect) => SSL_ERROR_WANT_CONNECT,
            Some(Retry::Accept) => SSL_ERROR_WANT_ACCEPT,
            Some(Retry::Other) => SSL_ERROR_SYSCALL,
            None if ssl.shutdown_flags.is_received() => SSL_ERROR_ZERO_RETURN,
            None => SSL_ERROR_SYSCALL,
        }
    }

    pub fn handshake_state(&self) -> HandshakeState {
        self.get().handshake_state()
    }

    /// `SSL_clear`: get ready for another connection with the same settings.
    pub fn clear(&self) -> Result<(), Error> {
        let reading = self.get().reader != 0;
        if matches!(self.get().conn, ConnState::Busy) || reading || self.in_quic_callback() {
            return Err(Error::bad_data(SSL_IN_USE));
        }

        // `ssl_clear_bad_session`: a session is not resumed if its connection was not closed.
        let unclosed = {
            let ssl = self.get();
            let established = ssl.status.handshake_done && !ssl.status.failed;
            let sent = ssl.shutdown_flags.is_sent();
            let session = ssl.session_state.current.clone();
            session
                .filter(|_| established && !sent)
                .map(|session| (session, ssl.session_ctx.get().caches.server_storage()))
        };
        if let Some((session, storage)) = &unclosed {
            storage.remove(session);
        }

        let (old, old_mcert) = {
            let mut ssl = self.get_mut();
            // `SSL_clear` forgets the DANE result. The matched certificate is freed after the borrow.
            let old_mcert = ssl.dane.clear_result();
            ssl.status = Status {
                role_chosen: ssl.status.role_chosen,
                ..Status::default()
            };
            ssl.shutdown_flags.set(0);
            ssl.post_auth = PostAuth::Idle;
            ssl.post_auth_count = 0;
            ssl.client_answering = false;
            ssl.key_update = SSL_KEY_UPDATE_NONE;
            ssl.early = early_data::State::default();
            ssl.randoms = Randoms::default();
            ssl.snapshot_is_final = false;
            ssl.peer_key_update = false;
            ssl.forget_peer();
            // As `ossl_ssl_connection_reset` does: a session that `ssl_clear_bad_session` frees takes its
            // peer's raw key with it. Any other session stays, and with it the key.
            if unclosed.is_some() {
                ssl.verify_state.forget_key();
            }
            ssl.session_state.reset(unclosed.is_some());
            #[cfg(ossl_abi = "4")]
            ssl.ech.clear_connection();
            // Bytes that were read for the old connection are not for the new one.
            if let Some(bio) = ssl.bio.as_mut() {
                bio.restart_stream();
            }
            (mem::replace(&mut ssl.conn, ConnState::Nothing), old_mcert)
        };
        drop(old);
        // The matched certificate was up-referenced by libcrypto for this SSL, and is ours.
        // SAFETY: that reference is ours, and `X509_free` accepts null.
        drop(unsafe { OwnedX509::new(old_mcert) });
        // this may call the application
        let pointer = self.get().pointer;
        client_session::deliver(pointer);
        Ok(())
    }

    /// Run something that the application follows with `SSL_get_error`.
    fn operation<T>(&self, run: impl FnOnce() -> Result<T, Stop>) -> Result<T, c_int> {
        self.operation_held(|hold| {
            drop(hold);
            run()
        })
    }

    /// The same. `run` starts while the `SSL` is held, which makes its first borrows cheap.
    fn operation_held<'a, T>(
        &'a self,
        run: impl FnOnce(Held<'a>) -> Result<T, Stop>,
    ) -> Result<T, c_int> {
        let hold = self.hold();
        {
            let mut ssl = self.get_mut();
            ssl.status.failure = match ssl.status.failed && ABI_4 {
                true => Failure::Ssl,
                false => Failure::None,
            };
            if let Some(bio) = &mut ssl.bio {
                bio.forget_errno();
            }
        }

        bio::clear_errno();
        let mark = err::Mark::new();
        let result = run(hold);

        // Callbacks may have called functions that we do not support, and gone on without them.
        // That must not look like a failure of this operation.
        match &result {
            Ok(_) | Err(Stop::Wait(_) | Stop::Return(_)) => drop(mark),
            Err(_) => mark.keep(),
        };

        let result = result.map_err(|stop| self.stopped(stop));
        if result.is_err() {
            if let Some(bio) = &self.get().bio {
                bio.restore_errno();
            }
        }
        result
    }

    /// Refuse a buffer with a negative length.
    pub fn bad_length(&self) -> c_int {
        self.stopped(Stop::Refused(Error::ssl(error::BAD_LENGTH)))
    }

    /// Record why an operation stopped, and find what to return to the application.
    ///
    /// The `SSL` must not be in use.
    fn stopped(&self, stop: Stop) -> c_int {
        let handshaking = self.handshake_state().in_init();
        // OpenSSL forgets what it waited for when the transport fails, but not in the handshake
        let during = |want| if handshaking { want } else { Want::Nothing };
        let (closed, failure) = if handshaking { (-1, -1) } else { (0, -1) };

        // OpenSSL returned what the `BIO` did until 3.2.
        let (stop, failure) = match stop {
            Stop::NothingRead if crate::libcrypto::version() < 0x3020_0000 => {
                (Stop::Transport(Want::Reading), closed)
            }
            Stop::NothingRead => (Stop::Transport(Want::Reading), failure),
            stop => (stop, failure),
        };

        match stop {
            Stop::NothingRead => failure,
            Stop::Reported(ret) => ret,
            Stop::Return(ret) => {
                if ret == 0 {
                    self.get_mut().status.want = Want::Nothing;
                }
                ret
            }
            Stop::Wait(want) => {
                self.get_mut().status.want = want;
                failure
            }
            Stop::Refused(error) => {
                error.raise();
                self.get_mut().status.failure = Failure::Ssl;
                failure
            }
            Stop::Transport(want) => {
                let mut ssl = self.get_mut();
                ssl.status.want = during(want);
                // In the handshake, OpenSSL writes through a buffer, which does not do this.
                if ABI_4 && (want == Want::Reading || (want == Want::Writing && !handshaking)) {
                    ssl.status.failed = true;
                    ssl.status.failure = match queued_failure() {
                        Failure::None => Failure::Syscall,
                        other => other,
                    };
                }
                failure
            }
            Stop::Eof if self.ignores_eof() => {
                let mut ssl = self.get_mut();
                ssl.shutdown_flags.set(ShutdownFlags::RECEIVED);
                ssl.status.want = during(Want::Reading);
                closed
            }
            Stop::Eof => {
                self.fail(
                    Error::ssl(error::UNEXPECTED_EOF_WHILE_READING),
                    during(Want::Reading),
                );
                closed
            }
            Stop::Alert(alert) => {
                self.fail(Error::from_alert(alert), during(Want::Reading));
                self.get_mut().shutdown_flags.set_received();
                closed
            }
            Stop::Broken { error, reading } => {
                let want = match reading {
                    true => during(Want::Reading),
                    false => Want::Nothing,
                };
                self.fail(error, want);
                failure
            }
        }
    }

    fn fail(&self, error: Error, want: Want) {
        error.raise();
        let mut ssl = self.get_mut();
        ssl.status.want = want;
        ssl.status.failed = true;
        ssl.status.failure = Failure::Ssl;
    }

    fn ignores_eof(&self) -> bool {
        self.get().raw_options & SSL_OP_IGNORE_UNEXPECTED_EOF != 0
    }

    fn check_role(&self) -> Result<(), Stop> {
        match self.get().status.role_chosen {
            true => Ok(()),
            false => Err(Stop::Refused(Error::ssl(error::UNINITIALIZED))),
        }
    }

    /// Make the client's PSK offer, before the connection is made. Only a client that offers TLS 1.3
    /// asks its callbacks for the first ClientHello, as in OpenSSL. A TLS 1.2 key is asked for later.
    fn prepare_client_psk(&self) -> Result<(), Stop> {
        let (callbacks, pointer, offers_tls13) = {
            let ssl = self.get();
            (ssl.psk_client, ssl.pointer, crate::psk::offers_tls13(&ssl))
        };
        // One from a handshake that did not start is out of date.
        self.get_mut().psk_offer = None;
        if !callbacks.is_set() {
            return Ok(());
        }
        let offer =
            crate::psk::first_offer(pointer, callbacks, offers_tls13).map_err(Stop::broken)?;
        self.get_mut().psk_offer = Some(offer);
        Ok(())
    }

    /// Run the handshake to its end, if it is not there yet.
    fn finish_handshake(&self) -> Result<(), Stop> {
        if self.get().status.failed {
            return Err(Stop::Return(-1));
        }
        if self.get().status.handshake_done {
            return Ok(());
        }
        self.prepare_handshake()?;

        let result = self.run_handshake();
        if matches!(result, Err(Stop::Broken { .. })) {
            self.report_quic_failure();
        }
        if result.is_ok() {
            self.tell_handshake(Info::HandshakeDone);
        }
        result
    }

    /// Tell the info callback that the handshake starts or ends.
    fn tell_handshake(&self, info: Info) {
        let (callback, pointer) = {
            let ssl = self.get();
            (ssl.info_callback(), ssl.pointer)
        };
        if callback.cb.is_some() {
            let _callbacks = SslCallbackContext::new(pointer);
            callback.invoke(info);
        }
    }

    /// Everything before the handshake runs: the start of a connection, its settings, and the first
    /// message of a client. Early data calls run it too, and it does nothing once the connection is
    /// made.
    fn prepare_handshake(&self) -> Result<(), Stop> {
        if self.get().status.in_hello_callbacks || self.in_quic_callback() {
            return Err(Stop::Refused(Error::bad_data(SSL_IN_USE)));
        }
        // The client's ClientHello is made below, while the `SSL` is borrowed. The secrets that it
        // logs are given to the callback once it is not.
        let pointer = self.get().pointer;
        let _deferral = key_log::Deferral::new(pointer);

        // OpenSSL does this too, so that `SSL_get_error` finds only new errors.
        err::clear();

        let starts = {
            let ssl = self.get();
            matches!(ssl.conn, ConnState::Nothing) && !ssl.status.start_told
        };
        if starts {
            self.get_mut().status.start_told = true;
            self.tell_handshake(Info::HandshakeStart);
        }

        // The client's callbacks may use the connection, so they run before it is borrowed.
        let client_start = {
            let ssl = self.get();
            matches!(ssl.conn, ConnState::Nothing) && !ssl.is_server()
        };
        // A server checks the version of its first message too, which is the highest of the method.
        let server_start = {
            let ssl = self.get();
            matches!(ssl.conn, ConnState::Nothing) && ssl.is_server()
        };
        if server_start {
            self.plan_server_start();
            if self.get().start_version_refused() {
                return Err(Stop::broken(crate::entry::security::start_refusal()));
            }
        }
        if client_start {
            self.prepare_client_psk()?;
            // Before the connection is borrowed, so that the callback may use it.
            self.plan_client_security();
            // OpenSSL checks the version of the first message before it writes anything.
            if self.get().start_version_refused() {
                return Err(Stop::broken(crate::entry::security::start_refusal()));
            }
        }

        {
            let mut ssl = self.get_mut();
            if matches!(ssl.conn, ConnState::Nothing) {
                // The record layer of the handshake takes the message callback now.
                ssl.header_traced = ssl.msg_callback.is_some();
                // A new handshake starts with no raw key. The verified chain stays until the next check, as in
                // OpenSSL.
                ssl.verify_state.forget_key();
                match ssl.mode {
                    #[cfg(ossl_abi = "4")]
                    ConnMode::Server if ssl.ech.store.is_some() => {
                        return Err(Stop::broken(Error::not_supported(
                            "ECH on a server: this library has only the client side",
                        )));
                    }
                    ConnMode::Server => ssl.conn = ConnState::Accepting(Box::default()),
                    _ => {
                        if let Err(error) = ssl.init_client_conn() {
                            if let Some(quic) = &mut ssl.quic {
                                quic.events.push_back(Event::Alert(error.alert()));
                            }
                            let alert = error.alert();
                            let quic = ssl.quic.is_some();
                            drop(ssl);
                            // OpenSSL's client sends a fatal alert when it cannot make its ClientHello.
                            // QUIC carries the alert as an event instead.
                            if !quic {
                                self.send_client_failure_alert(alert);
                            }
                            self.report_quic_failure();
                            return Err(Stop::broken(error));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn run_handshake(&self) -> Result<(), Stop> {
        self.answer_hello()?;
        if self.get().quic.is_some() {
            return self.exchange_quic_handshake();
        }
        self.exchange_handshake()
    }

    /// Reads the client hello and answers it, so that the connection is made. Early data is decided
    /// by the answer.
    fn answer_hello(&self) -> Result<(), Stop> {
        self.read_client_hello()?;
        let unanswered = matches!(self.get().conn, ConnState::Accepted(_));
        if unanswered {
            self.get_mut().status.in_hello_callbacks = true;
            let answer = self.invoke_accepted_callbacks();
            self.get_mut().status.in_hello_callbacks = false;
            answer?;
            self.answer_client_hello()?;
        }
        Ok(())
    }

    fn exchange_handshake(&self) -> Result<(), Stop> {
        let mut io = Io::begin(self)?;
        loop {
            let sent = io.send_and_flush();
            let (conn, bio) = io.both()?;
            if !conn.is_handshaking() {
                let resumed = conn.handshake_kind() == Some(HandshakeKind::Resumed);
                let tls13 = conn.protocol_version() == Some(ProtocolVersion::TLSv1_3);
                let pha_offered = matches!(&*conn, Connection::Server(server) if server.offers_post_handshake_auth());
                return match sent {
                    // A client may close right after its last message, without waiting for the
                    // session tickets. It may have sent data before that.
                    Err(Stop::Transport(_))
                        if matches!(*conn, Connection::Server(_)) && bio.peer_is_gone() =>
                    {
                        self.finished(resumed, tls13, pha_offered)
                    }
                    Err(stop) => Err(stop),
                    Ok(()) => self.finished(resumed, tls13, pha_offered),
                };
            }
            sent?;
            io.receive()?;
            if self.get().shutdown_flags.is_received() {
                self.get_mut().status.want = Want::Reading;
                return Err(Stop::Return(-1));
            }
            io = io.restart()?;
        }
    }

    /// The handshake is over. `resumed` tells whether a CertificateRequest was left out of it, and `tls13`
    /// the version.
    fn finished(&self, resumed: bool, tls13: bool, pha_offered: bool) -> Result<(), Stop> {
        let mut ssl = self.get_mut();
        ssl.status.want = Want::Nothing;
        ssl.status.handshake_done = true;
        ssl.status.pha_offered = pha_offered;
        // As `send_certificate_request` in the handshake: it counts for SSL_VERIFY_CLIENT_ONCE.
        if ssl.is_server() && ssl.verify_mode.asks_in_handshake(tls13) && !resumed {
            ssl.certreqs_sent = ssl.certreqs_sent.saturating_add(1);
        }
        // The application record layer takes the message callback now.
        ssl.header_traced = ssl.msg_callback.is_some();
        Ok(())
    }

    /// Send the alert for the reason that the client failed before its first message, as OpenSSL
    /// does with SSLfatal.
    fn send_client_failure_alert(&self, alert: AlertDescription) {
        if let Ok(mut io) = Io::begin(self) {
            io.send_early_alert(&plain_alert(alert));
        }
    }

    /// Read until we have the whole client hello, if this is a server that waits for one.
    fn read_client_hello(&self) -> Result<(), Stop> {
        // Kept across calls, as the hello may arrive in pieces.
        let mut seen = mem::take(&mut self.get_mut().hello_bytes);
        let for_quic = self.get().quic.is_some();
        let result = match for_quic {
            true => self.read_quic_client_hello(&mut seen),
            false => self.read_until_client_hello(&mut seen),
        };
        let mut ssl = self.get_mut();
        ssl.hello_bytes = seen;
        if result.is_ok()
            && matches!(ssl.conn, ConnState::Accepted(_))
            && !ssl.hello_bytes.is_empty()
        {
            ssl.read_hello();
            let ssl = &mut *ssl;
            if let (Some(quic), Some(params)) = (&mut ssl.quic, &ssl.hello.quic_params) {
                quic.tell_peer_params(params);
            }
        }
        result
    }

    fn read_until_client_hello(&self, seen: &mut Vec<u8>) -> Result<(), Stop> {
        let mut io = Io::begin(self)?;
        let ConnState::Accepting(acceptor) = &mut io.conn else {
            return Ok(());
        };
        let Some(bio) = &mut io.bio else {
            return Err(no_bio());
        };

        let accepted = loop {
            match acceptor.accept() {
                Ok(Some(accepted)) => break accepted,
                Ok(None) => {}
                Err((error, alert)) => {
                    io.send_early_alert(&alert_record(alert));
                    // An alert where the ClientHello should be is an unexpected message, as in OpenSSL.
                    return Err(match error {
                        rustls::Error::AlertReceived(_) => {
                            Stop::broken(Error::ssl(error::UNEXPECTED_MESSAGE))
                        }
                        error => Stop::from_rustls(error),
                    });
                }
            }

            match acceptor.read_tls(&mut Tee { from: bio, seen }) {
                Ok(0) => return Err(Stop::Eof),
                Ok(_) => {}
                Err(err) => return Err(Stop::from_read(err)),
            }

            if let Some(refusal) = bio.refused_header(|| Phase::Hello) {
                if let Some(alert) = refusal.alert {
                    io.send_early_alert(&plain_alert(AlertDescription::from(alert)));
                }
                return Err(Stop::Broken {
                    error: Error::ssl(refusal.reason),
                    reading: true,
                });
            }
        };

        // The callbacks may look at the client hello, so put it back first.
        io.conn = ConnState::Accepted(Box::new(accepted));
        Ok(())
    }

    /// Let the application choose how to answer a client hello.
    ///
    /// It can ask to be called again later. Then the callbacks before that one are not repeated.
    fn invoke_accepted_callbacks(&self) -> Result<(), Stop> {
        let _callbacks = SslCallbackContext::new(self.get().pointer);

        if self.get().status.callbacks_done < 1 {
            let client_hello = self.get().ctx.get().client_hello_callback.clone();
            self.check_answer(client_hello.invoke())?;
            let (registrations, tls13, sct) = {
                let mut ssl = self.get_mut();
                ssl.status.callbacks_done = 1;
                let sct = ssl.raw_hello.take().and_then(|hello| {
                    let sct = hello
                        .extensions()
                        .find(|(typ, _)| u32::from(*typ) == crate::custom_ext::SCT_EXTENSION);
                    sct.map(|(_, data)| data.to_vec())
                });
                let registrations = ssl.ctx.get().custom_exts.clone();
                let tls13 = ssl.server_version() == ProtocolVersion::TLSv1_3;
                (registrations, tls13, sct)
            };
            if let Some(sct) = sct {
                self.check_answer(crate::custom_ext::parse(&registrations, tls13, &sct))?;
            }
        }
        // the peer's transport parameters, which come before the server name in OpenSSL
        self.tell_quic()?;

        if self.get().status.callbacks_done < 2 {
            {
                let mut ssl = self.get_mut();
                // rustls refuses some names, such as one whose last label is all digits. The name
                // from our own parser is used then, as OpenSSL keeps it.
                let raw = ssl.hello.server_name.clone();
                ssl.server_name = match &ssl.conn {
                    ConnState::Accepted(accepted) => accepted
                        .client_hello()
                        .server_name()
                        .map(|sni| sni.as_bytes().to_vec())
                        .or(raw)
                        .and_then(|sni| CString::new(sni).ok()),
                    _ => None,
                };
            }

            let servername = self.get().servername_callback();
            self.check_answer(servername.invoke())?;

            let offer = match &self.get().conn {
                ConnState::Accepted(accepted) => accepted.client_hello().alpn().map(encode_alpn),
                _ => None,
            };
            // Only the callback selects a protocol. The list of `SSL_CTX_set_alpn_protos` is for clients,
            // although an application may set it for a server too.
            let mut choice = None;
            if let Some(offer) = offer {
                let alpn = self.get().ctx.get().alpn_callback.clone();
                choice = self.check_answer(alpn.invoke(&offer))?;
            }
            self.get_mut().alpn = choice.into_iter().collect();
            self.plan_server_security();
            self.get_mut().status.callbacks_done = 2;
        }

        // A failure of an earlier handshake on this `SSL` is out of date.
        if let Ok(mut failure) = self.get().chain_failure.lock() {
            *failure = None;
        }
        let cert = self.get().cert_callback.clone();
        if cert.cb.is_some() {
            self.check_answer(cert.invoke())?;
            // The callback may have set the security callback, the level or the lists, so everything is
            // asked again, now that nothing is borrowed.
            self.plan_server_security();
        }
        Ok(())
    }

    fn check_answer<T>(&self, answer: Result<T, Refusal>) -> Result<T, Stop> {
        match answer {
            Ok(value) => Ok(value),
            Err(Refusal::AskAgain(want)) => Err(Stop::Wait(want)),
            Err(Refusal::Fatal(error, alert)) => {
                Io::begin_send(self)?.refuse_client(alert);
                Err(Stop::broken(error))
            }
        }
    }

    fn answer_client_hello(&self) -> Result<(), Stop> {
        let prepared = self.get_mut().prepare_server_conn();
        let (accepted, config, cache) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                Io::begin_send(self)?.refuse_client(error.alert());
                return Err(Stop::broken(error));
            }
        };

        // The hook of the handshake calls the application, while the connection is busy. See
        // `ServerHelloHook`.
        let hello = self.get_mut().quic.as_mut().map(|quic| {
            quic.resumption = Some(cache.clone());
            (mem::take(&mut quic.hello), quic.hook_failed.clone())
        });
        let config = Arc::new(config);
        let result = {
            let _callbacks = SslCallbackContext::new(self.get().pointer);
            match hello {
                None => accepted
                    .into_connection(config.clone())
                    .map(|conn| Connection::from(conn).into())
                    .map_err(|(error, alert)| (error, alert_record(alert))),
                Some((hello, failed)) => accept_quic(config.clone(), &hello, failed),
            }
        };

        match result {
            Ok(conn) => {
                let kind = conn.handshake_kind();
                self.get_mut().conn = ConnState::Server(conn, cache.clone());
                let failed = {
                    let _callbacks = SslCallbackContext::new(self.get().pointer);
                    settle_resumption(&cache, kind)
                };
                match failed {
                    Some(reason) => Err(Io::begin_send(self)?.abort_resumption(reason)),
                    None if self.hook_failed() => {
                        Err(Stop::broken(Error::ssl(error::INTERNAL_ERROR)))
                    }
                    None => {
                        self.collect_quic();
                        Ok(())
                    }
                }
            }
            // This is what rustls says when it asked us for a certificate, and we had none to offer.
            Err((rustls::Error::General(text), _)) if text.contains("no server certificate") => {
                self.get_mut().conn = ConnState::Nothing;
                // The server's OCSP callback fails the handshake by leaving us without one.
                let chain = self
                    .get()
                    .chain_failure
                    .lock()
                    .ok()
                    .and_then(|mut f| f.take());
                let error = Error::ssl(chain.unwrap_or_else(|| match self.get().status_failed {
                    true => ctrl_support::CLIENTHELLO_TLSEXT,
                    false => self.get().why_no_certificate_fits(&config),
                }));
                Io::begin_send(self)?.refuse_client(error.alert());
                Err(Stop::broken(error))
            }
            // The cache recorded why the handshake fails, such as a session ID that the application
            // refused. That is the reason OpenSSL gives, not the one that rustls has.
            Err((_, record)) if cache.failure().is_some() => {
                self.get_mut().conn = ConnState::Nothing;
                Io::begin_send(self)?.send_early_alert(&record);
                let reason = cache.failure().unwrap_or(error::INTERNAL_ERROR);
                Err(Stop::broken(Error::ssl(reason)))
            }
            Err((error, record)) => {
                self.get_mut().conn = ConnState::Nothing;
                Io::begin_send(self)?.send_early_alert(&record);
                Err(Stop::from_rustls(error))
            }
        }
    }
}

/// For an `SSL` whose application does QUIC. See `quic`.
impl NotThreadSafe<Ssl> {
    /// `SSL_set_quic_tls_cbs`
    pub fn use_for_quic(&self, callbacks: quic::Callbacks) -> Result<(), Error> {
        {
            let mut ssl = self.get_mut();
            // OpenSSL cannot do this twice either
            if !matches!(ssl.conn, ConnState::Nothing) || ssl.quic.is_some() {
                return Err(Error::ssl(error::SHOULD_NOT_HAVE_BEEN_CALLED));
            }
            ssl.quic = Some(Quic::new(callbacks));
            ssl.set_min_protocol_version(u16::from(ProtocolVersion::TLSv1_3));
            ssl.clear_options(SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
        }
        // nothing uses these, but applications look for them
        // SAFETY: both are None, so no pointer comes from the caller.
        self.set_bio(unsafe { Bio::new_pair(None, None) });
        Ok(())
    }

    /// Whether a callback of the ServerHello's hook failed.
    fn hook_failed(&self) -> bool {
        self.get()
            .quic
            .as_ref()
            .is_some_and(|quic| quic.hook_failed.load(Ordering::Acquire))
    }

    /// Tell the application about the ServerHello, the handshake secrets, and what was queued
    /// before them. Returns the transport parameters to send.
    ///
    /// None means that nothing is sent: a callback failed, or the application refused the session.
    /// See `ServerHelloHook`.
    fn server_hello_made(
        &self,
        initial: Vec<u8>,
        common: &rustls::CommonState,
    ) -> Option<Vec<u8>> {
        {
            let mut ssl = self.get_mut();
            ssl.suite_snapshot = common.negotiated_cipher_suite().map(|suite| suite.suite());
            let quic = ssl.quic.as_mut()?;
            // As in `settle_resumption`, a refused session ends the handshake before anything is sent.
            if quic
                .resumption
                .as_ref()
                .is_some_and(|cache| cache.failure().is_some())
            {
                return None;
            }
            quic.events.push_back(Event::Send {
                data: initial,
                sent: 0,
            });
            quic.push_handshake_secrets();
            // The callbacks can ask about the connection, although it is busy.
            ssl.busy_view = Some(common);
        }
        // The view ends before this function does, in a panic too.
        let _view = BusyView(self);

        let mut given = 0;
        loop {
            match self.tell_quic() {
                // While the application takes the data in parts, it is offered the rest at once, because
                // rustls cannot wait here. So the secrets still come before the parameters are taken.
                Err(Stop::Wait(_)) => match self.get().quic.as_ref()?.events.front() {
                    Some(Event::Send { sent, .. }) if *sent > given => given = *sent,
                    // It takes nothing now. The rest comes later, with the secrets after it.
                    _ => break,
                },
                Ok(()) => break,
                Err(_) => return None,
            }
        }
        // The borrow ends here, before the view does.
        let params = self.get_mut().quic.as_mut().map(Quic::send_params);
        params
    }

    /// Run a callback of the application's QUIC implementation, while nothing is borrowed.
    fn call_quic<T>(
        &self,
        run: impl FnOnce(quic::Callbacks, *mut Ssl) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (callbacks, pointer) = {
            let mut ssl = self.get_mut();
            let pointer = ssl.pointer;
            let quic = ssl
                .quic
                .as_mut()
                .ok_or_else(|| Error::ssl(error::INTERNAL_ERROR))?;
            quic.in_callback = true;
            (quic.callbacks, pointer)
        };
        let result = run(callbacks, pointer);
        if let Some(quic) = &mut self.get_mut().quic {
            quic.in_callback = false;
        }
        result
    }

    fn in_quic_callback(&self) -> bool {
        self.get()
            .quic
            .as_ref()
            .is_some_and(|quic| quic.in_callback)
    }

    fn next_quic_event(&self) -> Option<Event> {
        self.get_mut().quic.as_mut()?.events.pop_front()
    }

    /// Tell the application everything that has happened.
    fn tell_quic(&self) -> Result<(), Stop> {
        while let Some(event) = self.next_quic_event() {
            let secret = match &event {
                Event::Secret {
                    level, direction, ..
                } => Some((*level, *direction)),
                _ => None,
            };
            let alert = event.alert_on_failure();
            let rest = self
                .call_quic(|callbacks, ssl| callbacks.deliver(ssl, event))
                .map_err(|error| self.quic_callback_failed(error, alert))?;

            if let Some(quic) = &mut self.get_mut().quic {
                if let Some((level, direction)) = secret {
                    quic.secret_told(level, direction);
                }
                if let Some(rest) = rest {
                    quic.events.push_front(rest);
                    return Err(Stop::Wait(Want::Writing));
                }
            }
        }
        Ok(())
    }

    /// Nothing more can be said after this, except for the alert.
    fn quic_callback_failed(&self, error: Error, alert: Option<AlertDescription>) -> Stop {
        if let Some(quic) = &mut self.get_mut().quic {
            quic.events.clear();
            quic.events.extend(alert.map(Event::Alert));
        }
        Stop::broken(error)
    }

    /// Tell the application of the alert that it should send, and what came before it.
    ///
    /// There is an error to report already, so another one is ignored.
    fn report_quic_failure(&self) {
        while let Some(event) = self.next_quic_event() {
            let _ = self.call_quic(|callbacks, ssl| callbacks.deliver(ssl, event));
        }
    }

    fn receive_quic(&self) -> Result<Vec<u8>, Stop> {
        let data = self
            .call_quic(|callbacks, ssl| callbacks.receive(ssl))
            .map_err(|error| {
                self.quic_callback_failed(error, Some(AlertDescription::InternalError))
            })?;
        match data.is_empty() {
            true => Err(Stop::Wait(Want::Reading)),
            false => Ok(data),
        }
    }

    /// Keep what rustls has produced, to tell the application.
    fn collect_quic(&self) {
        let mut ssl = self.get_mut();
        let ssl = &mut *ssl;
        if let (
            Some(quic),
            ConnState::Client(Transport::Quic(conn)) | ConnState::Server(Transport::Quic(conn), _),
        ) = (&mut ssl.quic, &mut ssl.conn)
        {
            quic.collect(conn);
        }
    }

    fn read_quic_client_hello(&self, seen: &mut Vec<u8>) -> Result<(), Stop> {
        while matches!(self.get().conn, ConnState::Accepting(_)) {
            let data = self.receive_quic()?;
            let mut records = Vec::new();
            quic::into_records(&data, &mut records);
            seen.extend_from_slice(&records);
            if let Some(quic) = &mut self.get_mut().quic {
                quic.hello.extend_from_slice(&data);
            }

            let mut io = Io::begin(self)?;
            let ConnState::Accepting(acceptor) = &mut io.conn else {
                break;
            };
            let mut rest = &records[..];
            let mut accepted = Ok(None);
            while !rest.is_empty() && matches!(accepted, Ok(None)) {
                acceptor.read_tls(&mut rest).map_err(Stop::from_read)?;
                accepted = acceptor.accept();
            }
            match accepted {
                Ok(Some(accepted)) => io.conn = ConnState::Accepted(Box::new(accepted)),
                Ok(None) => {}
                Err((error, alert)) => {
                    io.send_early_alert(&alert_record(alert));
                    return Err(Stop::from_rustls(error));
                }
            }
        }
        Ok(())
    }

    fn exchange_quic_handshake(&self) -> Result<(), Stop> {
        // the client hello of a new client
        self.collect_quic();
        loop {
            self.tell_quic()?;
            let done = self.get().conn().is_some_and(|conn| !conn.is_handshaking());
            if done {
                let resumed = self.get().was_session_reused();
                return self.finished(resumed, true, false);
            }
            let data = self.receive_quic()?;
            self.process_quic(&data)?;
        }
    }

    fn process_quic(&self, data: &[u8]) -> Result<(), Stop> {
        let Some(space) = self.get().quic.as_ref().map(Quic::read_space) else {
            return Err(Stop::broken(Error::ssl(error::INTERNAL_ERROR)));
        };

        let mut io = Io::begin(self)?;
        let (processed, alert, kind) = match &mut io.conn {
            ConnState::Client(Transport::Quic(conn))
            | ConnState::Server(Transport::Quic(conn), _) => (
                conn.read_hs_in_space(data, space),
                conn.alert(),
                conn.handshake_kind(),
            ),
            _ => return Err(Stop::Refused(Error::ssl(error::UNINITIALIZED))),
        };
        if let ConnState::Server(_, cache) = &io.conn {
            let cache = cache.clone();
            if let Some(reason) = settle_resumption(&cache, kind) {
                return Err(io.abort_resumption(reason));
            }
        }
        drop(io);

        // A callback of the hook failed. For a secret, the alert is queued already.
        if self.hook_failed() {
            return Err(Stop::broken(Error::ssl(error::INTERNAL_ERROR)));
        }

        if let Some(quic) = &mut self.get_mut().quic {
            quic.received(data);
        }
        self.collect_quic();
        processed.map_err(|error| {
            if let (Some(alert), Some(quic)) = (alert, &mut self.get_mut().quic) {
                quic.events.push_back(Event::Alert(alert));
            }
            Stop::from_rustls(error)
        })
    }

    /// Process messages after the handshake, such as session tickets. There is never application
    /// data, so this always has a reason to stop.
    fn read_quic(&self) -> Stop {
        if self.in_quic_callback() {
            return Stop::Refused(Error::bad_data(SSL_IN_USE));
        }
        let read = || -> Result<(), Stop> {
            loop {
                self.tell_quic()?;
                let data = self.receive_quic()?;
                self.process_quic(&data)?;
            }
        };
        match read() {
            Err(stop @ Stop::Broken { .. }) => {
                self.report_quic_failure();
                stop
            }
            Err(stop) => stop,
            Ok(()) => Stop::Wait(Want::Reading),
        }
    }

    fn shutdown_quic(&self) -> Result<bool, Stop> {
        if self.in_quic_callback() {
            return Err(Stop::Refused(Error::bad_data(SSL_IN_USE)));
        }
        if self.get().shutdown_flags.is_sent() {
            return Err(self.read_quic());
        }
        {
            let mut ssl = self.get_mut();
            ssl.shutdown_flags.set_sent();
            if let Some(quic) = &mut ssl.quic {
                quic.events
                    .push_back(Event::Alert(AlertDescription::CloseNotify));
            }
        }
        self.tell_quic()?;
        Ok(self.get().shutdown_flags.is_received())
    }
}

/// Make a server's QUIC connection from a client hello that was looked at already. On failure,
/// this also returns a record with the alert.
///
/// If the hook failed, the connection is returned anyway, as `process_quic` keeps it. The caller
/// then sees `hook_failed`.
fn accept_quic(
    config: Arc<ServerConfig>,
    hello: &[u8],
    hook_failed: Arc<AtomicBool>,
) -> Result<Transport, (rustls::Error, Vec<u8>)> {
    let version = rustls::quic::Version::V1;
    let internal = AlertDescription::InternalError;
    // The parameters come from the hook, when the ServerHello is made.
    let mut conn = rustls::quic::ServerConnection::new(config, version, Vec::new())
        .map_err(|error| (error, plain_alert(internal).to_vec()))?;
    conn.set_transport_params_hook(Arc::new(ServerHelloHook {
        failed: hook_failed.clone(),
    }));
    match conn.read_hs_in_space(hello, Space::Initial) {
        Ok(()) => Ok(rustls::quic::Connection::from(conn).into()),
        Err(_) if hook_failed.load(Ordering::Acquire) => {
            Ok(rustls::quic::Connection::from(conn).into())
        }
        Err(error) => {
            let alert = conn.alert().unwrap_or(internal);
            Err((error, plain_alert(alert).to_vec()))
        }
    }
}

/// Ends the view of the connection that `server_hello_made` gives to the callbacks.
struct BusyView<'a>(&'a NotThreadSafe<Ssl>);

impl Drop for BusyView<'_> {
    fn drop(&mut self) {
        self.0.get_mut().busy_view = None;
    }
}

/// The hook of a server's QUIC connection. rustls calls it when it has made the ServerHello, with
/// the connection busy. It tells the application of the ServerHello and of the handshake secrets,
/// as `tell_quic` does, and then takes the transport parameters.
struct ServerHelloHook {
    /// Set when a callback fails. The handshake then ends with the alert that is queued.
    failed: Arc<AtomicBool>,
}

impl TransportParamsHook for ServerHelloHook {
    fn server_hello(
        &self,
        initial: Vec<u8>,
        common: &rustls::CommonState,
    ) -> Result<Vec<u8>, AlertDescription> {
        // The `SSL` is the one whose connection rustls is using, as for the verifier.
        let params = clone_arc(SslCallbackContext::ssl_ptr().cast_const())
            .and_then(|ssl| ssl.server_hello_made(initial, common));
        match params {
            Some(params) => Ok(params),
            None => {
                self.failed.store(true, Ordering::Release);
                // The events carry the alert for the application. rustls needs one too.
                Err(AlertDescription::InternalError)
            }
        }
    }
}

/// A record with a fatal alert, as it is before there are keys.
fn plain_alert(alert: AlertDescription) -> [u8; 7] {
    const FATAL: u8 = 2;
    [21, 3, 3, 0, 2, FATAL, u8::from(alert)]
}

fn alert_record(mut alert: AcceptedAlert) -> Vec<u8> {
    let mut record = Vec::new();
    match alert.write_all(&mut record) {
        Ok(()) => record,
        Err(_) => Vec::new(),
    }
}

/// Keeps a copy of what is read.
struct Tee<'a, R> {
    from: &'a mut R,
    seen: &'a mut Vec<u8>,
}

impl<R: Read> Read for Tee<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let len = self.from.read(buffer)?;
        self.seen.extend_from_slice(&buffer[..len]);
        Ok(len)
    }
}

/// What a server's session cache and ticketer left to do after rustls ran. This calls the
/// application. Returns the reason code of an error that must end the handshake.
fn settle_resumption(cache: &SingleServerCache, kind: Option<HandshakeKind>) -> Option<c_int> {
    if kind != Some(HandshakeKind::Resumed) {
        cache.not_resumed();
    }
    if let Some(reason) = cache.failure() {
        return Some(reason);
    }
    cache.commit();
    None
}

fn no_bio() -> Stop {
    Stop::Broken {
        error: Error::ssl(error::READ_BIO_NOT_SET),
        reading: true,
    }
}

/// OpenSSL 4 changed how `SSL_get_error` finds errors, and what a broken connection returns.
const ABI_4: bool = cfg!(ossl_abi = "4");

/// Look for an error on the queue.
fn queued_failure() -> Failure {
    match err::oldest() {
        0 => Failure::None,
        code if error::is_system_error(code) => Failure::Syscall,
        _ => Failure::Ssl,
    }
}
