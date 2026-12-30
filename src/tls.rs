//! The rustls connections, with the buffers that they work in.
//!
//! rustls decrypts a record where it lies. We leave the data there until the application reads it,
//! so it is copied once: from the record to the application.

use std::io::{self, ErrorKind, Read, Write};
use std::ops::Range;
use std::sync::Arc;

use rustls::client::ClientSide;
use rustls::crypto::cipher::OutboundPlain;
use rustls::crypto::Identity;
use rustls::error::AlertDescription;
use rustls::pki_types::CertificateDer;
use rustls::quic::{Quic, QuicEvent, Space};
use rustls::server::{self, ServerHandshake, ServerSide};
use rustls::{
    CommonState, Error, KeyingMaterialExporter, MessageHandler, NeedsInput, ServerConfig, SideData,
    Tcp, TlsInputBuffer, Transport,
};

use crate::bio::Bio;

/// Bytes from the peer.
///
/// `buf[start..end]` is what rustls has not finished with: a part of a record, or of a handshake
/// message that takes several records. `unread` is data for the application. It lies before
/// `start`, in the record that rustls finished last, so nothing may be read before it is gone.
#[derive(Default)]
struct Input {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    unread: Range<usize>,
}

impl Input {
    /// The usual size of the buffer. It is only kept larger while the peer sends a lot.
    const SMALL: usize = 4096;
    /// A record with a full fragment in TLS 1.3.
    const LARGE: usize = 5 + 16384 + 256;
    /// rustls has the same limit in its own buffers. Only handshake messages come near it.
    const MAX: usize = 0xffff;

    /// Read up to `len` bytes.
    fn fill(&mut self, from: &mut dyn Read, len: usize) -> io::Result<usize> {
        if !self.unread.is_empty() || self.end - self.start >= Self::MAX {
            return Err(ErrorKind::InvalidData.into());
        }
        // `buf` may become shorter than where this was
        self.unread = 0..0;
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }

        let needed = self.end + len;
        if needed > self.buf.len() {
            let size = match needed {
                0..=Self::SMALL => Self::SMALL,
                _ => needed.max(Self::LARGE),
            };
            self.buf.resize(size, 0);
        }

        let result = from.read(&mut self.buf[self.end..needed]);
        match &result {
            Ok(len) => self.end += len,
            // Do not hold on to the memory while waiting for the peer.
            Err(_) if self.end == 0 && self.buf.len() > Self::SMALL => self.buf = Vec::new(),
            Err(_) => {}
        }
        result
    }

    /// Set `unread` to a payload that rustls gave out, which starts at the address `payload`.
    /// Returns whether it is in this buffer.
    fn set_unread(&mut self, payload: usize, len: usize) -> bool {
        let Some(from) = payload.checked_sub(self.buf.as_ptr() as usize) else {
            return false;
        };
        match from.checked_add(len) {
            Some(to) if to <= self.start => {
                self.unread = from..to;
                true
            }
            _ => false,
        }
    }

    fn unread(&self) -> &[u8] {
        &self.buf[self.unread.clone()]
    }

    fn consume(&mut self, len: usize) {
        self.unread.start += len.min(self.unread.len());
    }
}

impl TlsInputBuffer for Input {
    fn slice_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..self.end]
    }

    fn discard(&mut self, len: usize) {
        self.start += len.min(self.end - self.start);
    }

    // `Connection::process` returns this
    fn received_close_notify(&mut self) {}

    // `Bio` knows
    fn has_seen_eof(&self) -> bool {
        false
    }
}

/// Bytes for the peer. `data[sent..]` is not sent yet.
#[derive(Default)]
struct Output {
    data: Vec<u8>,
    sent: usize,
}

impl Output {
    fn is_empty(&self) -> bool {
        self.sent == self.data.len()
    }

    fn write_to(&mut self, to: &mut dyn Write) -> io::Result<usize> {
        let len = to.write(&self.data[self.sent..])?;
        self.sent += len.min(self.data.len() - self.sent);
        if self.is_empty() {
            self.sent = 0;
            // Do not hold on to much memory until the next time.
            match self.data.capacity() > Input::SMALL {
                true => self.data = Vec::new(),
                false => self.data.clear(),
            }
        }
        Ok(len)
    }
}

enum Side<T: Transport> {
    Client(rustls::Connection<ClientSide, T>),
    Server(rustls::Connection<ServerSide, T>),
}

/// A connection over TLS records, or for QUIC.
pub struct Connection<T: Transport> {
    side: Side<T>,
    input: Input,
    output: Output,
    /// rustls gives this out once, but the application may ask for it many times.
    exporter: Option<KeyingMaterialExporter>,
}

impl<T: Transport> Connection<T> {
    fn new(side: Side<T>, input: Input, output: Output) -> Self {
        Self {
            side,
            input,
            output,
            exporter: None,
        }
    }

    pub fn state(&self) -> &CommonState {
        match &self.side {
            Side::Client(conn) => conn,
            Side::Server(conn) => conn,
        }
    }

    pub fn is_server(&self) -> bool {
        matches!(self.side, Side::Server(_))
    }

    /// Fails until the handshake is complete.
    pub fn exporter(&mut self) -> Result<&KeyingMaterialExporter, Error> {
        let exporter = match self.exporter.take() {
            Some(exporter) => exporter,
            None => match &mut self.side {
                Side::Client(conn) => conn.exporter()?,
                Side::Server(conn) => conn.exporter()?,
            },
        };
        Ok(self.exporter.insert(exporter))
    }
}

impl Connection<Tcp> {
    /// Start a handshake as a client. The client hello is ready to be sent after this.
    pub fn client(
        start: impl FnOnce(&mut Vec<u8>) -> Result<rustls::Connection<ClientSide, Tcp>, Error>,
    ) -> Result<Self, Error> {
        let mut output = Output::default();
        let conn = start(&mut output.data)?;
        Ok(Self::new(Side::Client(conn), Input::default(), output))
    }

    /// Read a part of a record.
    pub fn read_tls(&mut self, bio: &mut Bio) -> io::Result<usize> {
        let len = bio.allowance();
        self.input.fill(bio, len)
    }

    pub fn wants_write(&self) -> bool {
        !self.output.is_empty()
    }

    pub fn write_tls(&mut self, to: &mut dyn Write) -> io::Result<usize> {
        self.output.write_to(to)
    }

    /// Process what was read, up to the next data for the application. Returns whether the peer
    /// has closed the connection. After a failure too, there may be something to send.
    pub fn process(&mut self) -> Result<bool, Error> {
        if !self.input.unread.is_empty() {
            return Ok(false);
        }
        let output = &mut self.output.data;
        let (payload, closed) = match &mut self.side {
            Side::Client(conn) => next_payload(conn.read_tls(&mut self.input, output))?,
            Side::Server(conn) => next_payload(conn.read_tls(&mut self.input, output))?,
        };
        match payload {
            Some((payload, len)) if !self.input.set_unread(payload, len) => {
                // It always is, as rustls decrypts in place.
                Err(Error::Unreachable("the payload is not in our buffer"))
            }
            _ => Ok(closed),
        }
    }

    /// Data that the application has not read.
    pub fn unread(&self) -> &[u8] {
        self.input.unread()
    }

    /// Say that the application has read this much of it.
    pub fn consume(&mut self, len: usize) {
        self.input.consume(len);
    }

    /// Encrypt all of `data`.
    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let data = OutboundPlain::from(data);
        match &mut self.side {
            Side::Client(conn) => conn.write(data, &mut self.output.data),
            Side::Server(conn) => conn.write(data, &mut self.output.data),
        }
    }

    pub fn send_close_notify(&mut self) -> Result<(), Error> {
        match &mut self.side {
            Side::Client(conn) => conn.send_close_notify(&mut self.output.data),
            Side::Server(conn) => conn.send_close_notify(&mut self.output.data),
        }
    }

    /// Send a fatal alert, for an error that rustls does not know of.
    pub fn send_alert(&mut self, alert: AlertDescription) -> Result<(), Error> {
        match &mut self.side {
            Side::Client(conn) => conn.send_application_alert(alert, &mut self.output.data),
            Side::Server(conn) => conn.send_application_alert(alert, &mut self.output.data),
        }
    }

    /// Whether a client could still send early data, and whether the server took it.
    pub fn early_data(&mut self) -> (bool, bool) {
        match &mut self.side {
            Side::Client(conn) => {
                let accepted = conn.side().is_early_data_accepted();
                (conn.early_data().is_some(), accepted)
            }
            Side::Server(_) => (true, false),
        }
    }
}

/// The peer's certificate, and those that it sent with it.
pub fn peer_certificates(state: &CommonState) -> Option<Vec<CertificateDer<'static>>> {
    let Identity::X509(peer) = &state.peer_identity()?.identity else {
        return None;
    };
    let mut certificates = vec![peer.end_entity.clone()];
    certificates.extend_from_slice(&peer.intermediates);
    Some(certificates)
}

/// Process records until there is data for the application. Returns where it is, and whether the
/// peer has closed the connection.
fn next_payload<S: SideData>(
    mut handler: MessageHandler<'_, '_, S>,
) -> Result<(Option<(usize, usize)>, bool), Error> {
    while let Some(payload) = handler.next_payload() {
        let payload = payload?;
        let bytes = payload.bytes();
        if !bytes.is_empty() {
            return Ok((Some((bytes.as_ptr() as usize, bytes.len())), false));
        }
    }
    Ok((None, handler.state().peer_has_closed()))
}

impl Connection<Quic> {
    pub fn quic_client(conn: rustls::Connection<ClientSide, Quic>) -> Self {
        Self::new(Side::Client(conn), Input::default(), Output::default())
    }

    pub fn quic_server(conn: rustls::Connection<ServerSide, Quic>) -> Self {
        Self::new(Side::Server(conn), Input::default(), Output::default())
    }

    /// Process handshake data, which may end within a message.
    pub fn read_hs(&mut self, mut data: &[u8], space: Space) -> Result<(), Error> {
        while !data.is_empty() {
            let len = data.len().min(Input::SMALL);
            self.input.fill(&mut data, len).map_err(|_| {
                Error::from(rustls::error::InvalidMessage::HandshakePayloadTooLarge)
            })?;
            match &mut self.side {
                Side::Client(conn) => conn.read_hs(&mut self.input, space)?,
                Side::Server(conn) => conn.read_hs(&mut self.input, space)?,
            }
        }
        Ok(())
    }

    pub fn events(&mut self) -> Vec<QuicEvent> {
        match &mut self.side {
            Side::Client(conn) => conn.events().collect(),
            Side::Server(conn) => conn.events().collect(),
        }
    }

    pub fn transport_parameters(&self) -> Option<&[u8]> {
        match &self.side {
            Side::Client(conn) => conn.quic_transport_parameters(),
            Side::Server(conn) => conn.quic_transport_parameters(),
        }
    }
}

/// A failure, and the record with the alert for the peer.
pub type Refused = (Error, Vec<u8>);

/// Waits for a client hello, before there is a configuration.
pub struct Acceptor {
    /// Nothing after a failure.
    hello: Option<NeedsInput<ServerSide>>,
    input: Input,
}

impl Default for Acceptor {
    fn default() -> Self {
        Self {
            hello: Some(ServerHandshake::start()),
            input: Input::default(),
        }
    }
}

impl Acceptor {
    /// Read up to `len` bytes of a record.
    pub fn read_tls(&mut self, from: &mut dyn Read, len: usize) -> io::Result<usize> {
        self.input.fill(from, len)
    }

    /// Returns the client hello when all of it was read.
    pub fn accept(&mut self) -> Result<Option<Accepted>, Refused> {
        let Some(hello) = self.hello.take() else {
            return Err((Error::HandshakeNotComplete, Vec::new()));
        };
        let mut alert = Vec::new();
        match hello.process(&mut self.input, &mut alert) {
            Ok(ServerHandshake::NeedsInput(hello)) => {
                self.hello = Some(hello);
                Ok(None)
            }
            Ok(ServerHandshake::Accepted(hello)) => Ok(Some(Accepted {
                hello,
                input: std::mem::take(&mut self.input),
            })),
            Ok(_) => Err((Error::Unreachable("a handshake without a hello"), alert)),
            Err(error) => Err((error, alert)),
        }
    }
}

/// A client hello that is not answered yet.
pub struct Accepted {
    hello: server::Accepted<Tcp>,
    input: Input,
}

impl Accepted {
    pub fn client_hello(&self) -> server::ClientHello<'_> {
        self.hello.client_hello()
    }

    pub fn into_connection(self, config: Arc<ServerConfig>) -> Result<Connection<Tcp>, Refused> {
        let mut output = Output::default();
        match self.hello.choose_config(config, &mut output.data) {
            Ok(ServerHandshake::NeedsInput(conn)) => Ok(Connection::new(
                Side::Server(conn.into_connection()),
                self.input,
                output,
            )),
            Ok(_) => Err((Error::Unreachable("an answer without a wait"), output.data)),
            Err(error) => Err((error, output.data)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives out what it has, then blocks.
    struct Peer<'a>(&'a [u8]);

    impl Read for Peer<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0.is_empty() {
                true => Err(ErrorKind::WouldBlock.into()),
                false => self.0.read(buf),
            }
        }
    }

    fn payload_at(input: &Input, range: Range<usize>) -> (usize, usize) {
        (input.buf[range.clone()].as_ptr() as usize, range.len())
    }

    #[test]
    fn a_record_in_pieces() {
        let mut input = Input::default();
        let mut peer = Peer(b"headrbody");
        assert_eq!(input.fill(&mut peer, 5).unwrap(), 5);
        assert_eq!(input.slice_mut(), b"headr");
        assert_eq!(input.fill(&mut peer, 100).unwrap(), 4);
        assert_eq!(input.slice_mut(), b"headrbody");
        assert!(input.unread().is_empty());
    }

    #[test]
    fn data_stays_until_it_is_read() {
        let mut input = Input::default();
        input.fill(&mut Peer(b"headrbody!"), 10).unwrap();
        let (payload, len) = payload_at(&input, 5..9);
        assert!(
            !input.set_unread(payload, len),
            "rustls is not done with it"
        );
        input.discard(10);
        assert!(input.set_unread(payload, len));
        assert!(input.slice_mut().is_empty());

        assert_eq!(input.unread(), b"body");
        input.consume(1);
        assert_eq!(input.unread(), b"ody");
        // the next record must not overwrite it
        assert!(input.fill(&mut Peer(b"other"), 5).is_err());
        assert_eq!(input.unread(), b"ody");
        input.consume(100);
        assert!(input.unread().is_empty());

        input.fill(&mut Peer(b"other"), 5).unwrap();
        assert_eq!(input.slice_mut(), b"other");
    }

    #[test]
    fn payloads_from_elsewhere_are_refused() {
        let mut input = Input::default();
        input.fill(&mut Peer(b"record"), 6).unwrap();
        input.discard(6);
        let (start, _) = payload_at(&input, 0..6);
        assert!(!input.set_unread(start - 1, 1));
        assert!(!input.set_unread(start + 6, 1));
        assert!(!input.set_unread(start, 7));
        assert!(!input.set_unread(start, usize::MAX));
        assert!(input.set_unread(start, 6));
    }

    #[test]
    fn a_message_in_several_records_stays_in_order() {
        let mut input = Input::default();
        input.fill(&mut Peer(b"done"), 4).unwrap();
        input.discard(4);
        input.fill(&mut Peer(b"one"), 3).unwrap();
        input.discard(1);
        input.fill(&mut Peer(b"two"), 3).unwrap();
        assert_eq!(input.slice_mut(), b"netwo");
    }

    #[test]
    fn memory_is_given_back_while_waiting() {
        let mut input = Input::default();
        let record = [7; Input::LARGE + 1792];
        let mut peer = Peer(&record);
        assert_eq!(input.fill(&mut peer, record.len()).unwrap(), record.len());
        input.discard(record.len() - 1);
        let (payload, len) = payload_at(&input, 16000..16001);
        assert!(input.set_unread(payload, len));
        input.consume(1);
        assert!(input.fill(&mut peer, 5).is_err());
        assert!(input.buf.len() > Input::SMALL, "something is in it");
        input.discard(1);
        assert!(input.fill(&mut peer, 5).is_err());
        assert!(input.buf.is_empty());
        assert!(input.unread().is_empty());

        input.fill(&mut Peer(b"small"), 5).unwrap();
        input.discard(5);
        assert!(input.fill(&mut peer, 5).is_err());
        assert_eq!(input.buf.len(), Input::SMALL);
    }

    #[test]
    fn endless_messages_are_refused() {
        let mut input = Input::default();
        let mut total = 0;
        while let Ok(len) = input.fill(&mut io::repeat(1), 16384) {
            total += len;
        }
        assert!((Input::MAX..Input::MAX + 16384).contains(&total));
    }

    #[test]
    fn output_continues_after_a_short_write() {
        struct Slow(Vec<u8>);
        impl Write for Slow {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let len = buf.len().min(3);
                self.0.extend_from_slice(&buf[..len]);
                Ok(len)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut output = Output::default();
        let mut peer = Slow(Vec::new());
        output.data.extend_from_slice(b"abcde");
        output.write_to(&mut peer).unwrap();
        output.data.extend_from_slice(b"fg");
        while !output.is_empty() {
            output.write_to(&mut peer).unwrap();
        }
        assert_eq!(peer.0, b"abcdefg");
        assert_eq!((output.sent, output.data.len()), (0, 0));
    }
}
