//! Running a connection: everything that reads, writes or runs the handshake.
//!
//! rustls, libcrypto and the `BIO` may all call the application while they work for us, and it may
//! use the same `SSL` from there. So the functions here take the connection out of the `SSL`, and
//! hold no borrow of the `SSL` while they use it.

use core::ffi::c_int;
use core::mem;
use std::ffi::CString;
use std::io::{self, ErrorKind, Read, Write};
use std::sync::Arc;

use openssl_sys::{SSL_ERROR_NONE, SSL_ERROR_SSL, SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE};
use rustls::server::{AcceptedAlert, Acceptor};
use rustls::{AlertDescription, Connection};

use crate::bio::Bio;
use crate::callbacks::{Info, SslCallbackContext};
use crate::error::Error;
use crate::not_thread_safe::NotThreadSafe;
use crate::{encode_alpn, ConnMode, ConnState, HandshakeState, ShutdownResult, Ssl, SSL_IN_USE};

/// The connection and `BIO` of an `SSL`, taken out to be used.
///
/// Dropping this puts them back.
struct Io<'a> {
    ssl: &'a NotThreadSafe<Ssl>,
    conn: ConnState,
    bio: Option<Bio>,
    _callbacks: SslCallbackContext,
}

impl<'a> Io<'a> {
    /// This fails if they are already taken out, which means that the application is calling from
    /// one of its callbacks.
    fn begin(ssl: &'a NotThreadSafe<Ssl>) -> Result<Self, Error> {
        let mut inner = ssl.get_mut();
        if let ConnState::Busy = inner.conn {
            return Err(Error::bad_data(SSL_IN_USE));
        }

        inner.busy_bio = (inner.get_rbio(), inner.get_wbio());
        Ok(Self {
            ssl,
            conn: mem::replace(&mut inner.conn, ConnState::Busy),
            bio: inner.bio.take(),
            _callbacks: SslCallbackContext::new(inner.pointer),
        })
    }

    fn established(&mut self) -> Option<&mut Connection> {
        match &mut self.conn {
            ConnState::Client(conn) | ConnState::Server(conn, _) => Some(conn),
            _ => None,
        }
    }

    fn tell_application(&self, info: Info) {
        let callback = self.ssl.get().info_callback.clone();
        callback.invoke(info);
    }

    /// Send the alert for a handshake that failed before there was a rustls connection.
    fn send_alert(&mut self, mut alert: AcceptedAlert) -> io::Result<()> {
        let mut buffer = Vec::new();
        alert.write_all(&mut buffer)?;

        // this only works for unencrypted alerts (header plus `Alert` structure)
        if buffer.len() == 5 + 2 {
            self.tell_application(Info::AlertSent(AlertDescription::from(buffer[6])));
        }

        match &mut self.bio {
            Some(bio) => bio.write_all(&buffer),
            None => Ok(()),
        }
    }
}

impl Drop for Io<'_> {
    fn drop(&mut self) {
        let mut inner = self.ssl.get_mut();
        inner.conn = mem::replace(&mut self.conn, ConnState::Nothing);
        // keep a `BIO` that a callback has set in the meantime
        if inner.bio.is_none() {
            inner.bio = self.bio.take();
        }
    }
}

impl NotThreadSafe<Ssl> {
    pub fn handshake(&self) -> Result<(), Error> {
        let mode = self.get().mode;
        match mode {
            ConnMode::Client => self.connect(),
            ConnMode::Server => self.accept(),
            ConnMode::Unknown => Err(Error::bad_data("connection mode required")),
        }
    }

    pub fn connect(&self) -> Result<(), Error> {
        {
            let mut ssl = self.get_mut();
            if let ConnMode::Unknown = ssl.mode {
                ssl.set_client_mode();
            }
            if let ConnState::Nothing = ssl.conn {
                ssl.init_client_conn()?;
            }
        }

        self.try_io()?;
        self.get().check_handshake_complete()
    }

    pub fn accept(&self) -> Result<(), Error> {
        {
            let mut ssl = self.get_mut();
            if let ConnMode::Unknown = ssl.mode {
                ssl.set_server_mode();
            }
            if let ConnState::Nothing = ssl.conn {
                ssl.conn = ConnState::Accepting(Acceptor::default());
            }
        }

        self.try_io()?;
        self.get().check_handshake_complete()
    }

    pub fn write(&self, slice: &[u8]) -> Result<usize, Error> {
        let written = match Io::begin(self)?.established() {
            Some(conn) => conn.writer().write(slice).map_err(Error::from_io)?,
            None => 0,
        };
        self.try_io()?;
        Ok(written)
    }

    pub fn read(&self, slice: &mut [u8]) -> Result<usize, Error> {
        let (late_err, read_count) = loop {
            let late_err = self.try_io();

            match Io::begin(self)?.established() {
                Some(conn) => match conn.reader().read(slice) {
                    Ok(read) => break (late_err, read),
                    Err(err) if err.kind() == ErrorKind::WouldBlock && late_err.is_ok() => {
                        // no data available, go around again.
                        continue;
                    }
                    Err(err) if late_err.is_ok() => {
                        return Err(Error::from_io(err));
                    }
                    Err(_) => break (late_err, 0),
                },
                None => break (late_err, 0),
            };
        };

        if read_count > 0 {
            Ok(read_count)
        } else {
            // Only raise IO errors after all data has been read.
            late_err?;
            Ok(0)
        }
    }

    pub fn try_shutdown(&self) -> Result<ShutdownResult, Error> {
        {
            let mut ssl = self.get_mut();
            if ssl.shutdown_flags.quiet() {
                ssl.shutdown_flags.set_sent();
                ssl.shutdown_flags.set_received();
                return Ok(ShutdownResult::Received);
            }
        }

        if !self.get().shutdown_flags.is_sent() {
            if let Some(conn) = Io::begin(self)?.established() {
                conn.send_close_notify();
            }
            self.get_mut().shutdown_flags.set_sent();
        }

        self.try_io()?;
        Ok(if self.get().shutdown_flags.is_received() {
            ShutdownResult::Received
        } else {
            ShutdownResult::Sent
        })
    }

    pub fn pending_plaintext(&self) -> usize {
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

    pub fn last_error(&self) -> c_int {
        let Ok(mut io) = Io::begin(self) else {
            return SSL_ERROR_NONE;
        };

        // protocol errors take precedence
        if let Some(conn) = io.established() {
            if let Err(e) = conn.process_new_packets() {
                Error::from_rustls(e).raise();
                return SSL_ERROR_SSL;
            }
        }

        // io errors remain
        let want = io.conn.want();

        if let Some(bio) = &io.bio {
            if want.write && bio.write_would_block() {
                return SSL_ERROR_WANT_WRITE;
            } else if want.read && bio.read_would_block() {
                return SSL_ERROR_WANT_READ;
            }
        }

        SSL_ERROR_NONE
    }

    pub fn handshake_state(&self) -> HandshakeState {
        let mode = self.get().mode;
        let awaiting = match mode {
            ConnMode::Server => HandshakeState::ServerAwaitingClientHello,
            ConnMode::Client => HandshakeState::ClientAwaitingServerHello,
            ConnMode::Unknown => HandshakeState::Before,
        };

        // Most callbacks happen during the handshake.
        let Ok(mut io) = Io::begin(self) else {
            return awaiting;
        };

        match io.established() {
            Some(conn) => {
                if conn.process_new_packets().is_err() {
                    HandshakeState::Error
                } else if conn.is_handshaking() {
                    awaiting
                } else {
                    HandshakeState::Finished
                }
            }
            None => HandshakeState::Before,
        }
    }

    fn try_io(&self) -> Result<(), Error> {
        let mut io = Io::begin(self)?;
        let Some(bio) = io.bio.as_mut() else {
            return Ok(()); // investigate OpenSSL behaviour without a BIO
        };

        match &mut io.conn {
            ConnState::Client(conn) | ConnState::Server(conn, _) => {
                match conn.complete_io(bio) {
                    Ok(_) => {}
                    Err(e) => {
                        // obtain underlying TLS protocol error (if any), and let it stamp
                        // out the one wrapped in io::Error.
                        if let Some(tls_err) = conn.process_new_packets().err() {
                            if let rustls::Error::AlertReceived(alert) = &tls_err {
                                io.tell_application(Info::AlertReceived(*alert));
                            }
                            return Err(Error::from_rustls(tls_err));
                        }
                        return Err(Error::from_io(e));
                    }
                };
                let io_state = conn.process_new_packets().map_err(Error::from_rustls)?;
                if io_state.peer_has_closed() {
                    self.get_mut().shutdown_flags.set_received();
                }
                Ok(())
            }
            ConnState::Accepting(acceptor) => {
                // Keep reading until we have the whole `ClientHello`.  Stopping
                // early and returning `Ok(())` would tell `SSL_accept` the
                // handshake had succeeded, which callers take to mean the
                // connection is fully established.
                let accepted = loop {
                    match acceptor.accept() {
                        Ok(Some(accepted)) => break accepted,
                        Ok(None) => {}
                        Err((error, alert)) => {
                            io.send_alert(alert).map_err(Error::from_io)?;
                            return Err(Error::from_rustls(error));
                        }
                    }

                    match acceptor.read_tls(bio) {
                        // `WouldBlock` here leaves `SSL_get_error` to report
                        // `SSL_ERROR_WANT_READ`, as OpenSSL would.
                        Err(e) => return Err(Error::from_io(e)),
                        Ok(0) => {
                            return Err(Error::from_io(io::Error::from(ErrorKind::UnexpectedEof)))
                        }
                        Ok(_) => {}
                    }
                };

                // The callbacks may look at the client hello, so put it back first.
                io.conn = ConnState::Accepted(accepted);
                drop(io);
                self.invoke_accepted_callbacks()?;
                self.answer_client_hello()?;
                self.try_io()
            }
            _ => Ok(()),
        }
    }

    /// Let the application choose how to answer a client hello.
    fn invoke_accepted_callbacks(&self) -> Result<(), Error> {
        let _callbacks = SslCallbackContext::new(self.get().pointer);

        let client_hello = self.get().client_hello_callback.clone();
        client_hello.invoke()?;

        {
            let mut ssl = self.get_mut();
            ssl.server_name = match &ssl.conn {
                ConnState::Accepted(accepted) => accepted
                    .client_hello()
                    .server_name()
                    .and_then(|sni| CString::new(sni.as_bytes()).ok()),
                _ => None,
            };
        }

        let servername = self.get().servername_callback.clone();
        servername.invoke()?;

        let offer = match &self.get().conn {
            ConnState::Accepted(accepted) => accepted.client_hello().alpn().map(encode_alpn),
            _ => None,
        };
        if let Some(offer) = offer {
            let alpn = self.get().alpn_callback.clone();
            if let Some(choice) = alpn.invoke(&offer)? {
                self.get_mut().alpn = vec![choice];
            }
        }

        let cert = self.get().cert_callback.clone();
        cert.invoke()
    }

    fn answer_client_hello(&self) -> Result<(), Error> {
        let (accepted, config, cache) = self.get_mut().prepare_server_conn()?;

        // This looks up sessions, which can call the application. The connection is marked busy.
        let result = {
            let _callbacks = SslCallbackContext::new(self.get().pointer);
            accepted.into_connection(Arc::new(config))
        };

        match result {
            Ok(conn) => {
                self.get_mut().conn = ConnState::Server(conn.into(), cache);
                Ok(())
            }
            Err((error, alert)) => {
                self.get_mut().conn = ConnState::Nothing;
                Io::begin(self)?.send_alert(alert).map_err(Error::from_io)?;
                Err(Error::from_rustls(error))
            }
        }
    }
}
