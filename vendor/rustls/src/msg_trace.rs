//! The events of OpenSSL's message callback, for the application.
//!
//! OpenSSL calls its message callback for each record header, for the content type that a TLS 1.3
//! record hides, for each handshake message, change_cipher_spec and alert. This module keeps these
//! events while tracing is on, and hands them over with [`CommonState::take_message_events`]. The
//! caller then calls the application when the connection is not in use. Nothing is kept, and
//! nothing is copied, unless tracing is on. Application data is never kept, as OpenSSL does not
//! pass it.

use alloc::vec;
use alloc::vec::Vec;
use core::mem;

use crate::common_state::{CommonState, Side};
use crate::enums::{ContentType, ProtocolVersion};
use crate::msgs::message::{
    InboundOpaqueMessage, Message, MessagePayload, OutboundOpaqueMessage, OutboundPlainMessage,
};

/// `SSL3_RT_HEADER`: the event carries the five bytes of a record header.
pub(crate) const RECORD_HEADER: u16 = 256;

/// `SSL3_RT_INNER_CONTENT_TYPE`: the event carries the content type that a TLS 1.3 record hides.
pub(crate) const INNER_CONTENT_TYPE: u16 = 257;

/// One call of the message callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageEvent {
    /// Whether the message was written, which is `write_p` in OpenSSL.
    pub write: bool,
    /// The protocol version, as OpenSSL reports it.
    pub version: u16,
    /// [`RECORD_HEADER`], [`INNER_CONTENT_TYPE`], or the content type of the message.
    pub content_type: u16,
    /// The header or the whole message. For a change_cipher_spec or an alert, these are its bytes.
    pub bytes: Vec<u8>,
}

/// The version that events carry before one is negotiated. OpenSSL reports the highest version
/// that the client offers, and the server's own version of 0x0304 until it has read a ClientHello.
pub(crate) fn default_version(side: Side) -> u16 {
    match side {
        Side::Client => u16::from(ProtocolVersion::TLSv1_2),
        Side::Server => u16::from(ProtocolVersion::TLSv1_3),
    }
}

impl CommonState {
    /// Keep the events of the message callback, or stop keeping them.
    pub fn set_message_trace(&mut self, on: bool) {
        match (on, self.message_trace.is_some()) {
            (true, false) => {
                self.message_trace = Some(Vec::new());
                self.trace_queued_records();
            }
            (false, true) => self.message_trace = None,
            _ => {}
        }
    }

    /// Set the version that events carry before one is negotiated. A client gives its highest
    /// version here.
    pub fn set_message_trace_version(&mut self, version: u16) {
        self.message_trace_version = version;
    }

    /// Return the events that were kept since the last call. Returns nothing unless tracing is on.
    pub fn take_message_events(&mut self) -> Vec<MessageEvent> {
        match &mut self.message_trace {
            Some(events) => mem::take(events),
            None => Vec::new(),
        }
    }

    pub(crate) fn is_message_tracing(&self) -> bool {
        self.message_trace.is_some()
    }

    /// The version that events carry for the handshake and the alerts: the negotiated one, or
    /// the default before that.
    pub(crate) fn trace_version(&self) -> u16 {
        match self.negotiated_version {
            Some(version) => u16::from(version),
            None => self.message_trace_version,
        }
    }

    /// A server has read a ClientHello. OpenSSL reports 0x0303 from now on, until it negotiates.
    pub(crate) fn trace_client_hello_read(&mut self) {
        if self.side == Side::Server {
            self.message_trace_version = u16::from(ProtocolVersion::TLSv1_2);
        }
    }

    /// Note the records that were queued before tracing started. A client makes its ClientHello
    /// when it is created, which is before the application can ask for tracing.
    fn trace_queued_records(&mut self) {
        // Once the records are encrypted, a queued one is not a plaintext message. OpenSSL reports
        // them as they were written, which this cannot tell, so none are reported then.
        // A client that sends early data encrypts from the start. Its ClientHello is queued still, and
        // in plaintext.
        if self.record_layer.is_encrypting() && !self.early_traffic {
            return;
        }
        let mut queued = Vec::new();
        while let Some(record) = self.sendable_tls.pop() {
            queued.push(record);
        }
        for record in &queued {
            if record.first() == Some(&23) {
                continue;
            }
            self.trace_queued_record(record);
        }
        for record in queued {
            self.sendable_tls.append(record);
        }
    }

    /// Note a record that was written before tracing started: its header, and the message in it
    /// for a change_cipher_spec, an alert or a handshake message.
    fn trace_queued_record(&mut self, record: &[u8]) {
        if record.len() < 5 {
            return;
        }
        let version = u16::from_be_bytes([record[1], record[2]]);
        self.push_trace(MessageEvent {
            write: true,
            version,
            content_type: RECORD_HEADER,
            bytes: record[..5].to_vec(),
        });
        let content_type = record[0];
        if matches!(content_type, 20..=22) {
            let version = self.trace_version();
            self.push_trace(MessageEvent {
                write: true,
                version,
                content_type: u16::from(content_type),
                bytes: record[5..].to_vec(),
            });
        }
    }

    fn push_trace(&mut self, event: MessageEvent) {
        if let Some(events) = &mut self.message_trace {
            events.push(event);
        }
    }

    /// Note a record that was made to be written: its header, then for TLS 1.3 the content type
    /// that it hides.
    pub(crate) fn trace_record_out(
        &mut self,
        record: &OutboundOpaqueMessage,
        inner: Option<ContentType>,
    ) {
        if !self.is_message_tracing() {
            return;
        }
        let version = u16::from(record.version);
        let [major, minor] = record.version.to_array();
        let len = (record.payload.as_ref().len() as u16).to_be_bytes();
        let header = vec![u8::from(record.typ), major, minor, len[0], len[1]];
        self.push_trace(MessageEvent {
            write: true,
            version,
            content_type: RECORD_HEADER,
            bytes: header,
        });
        if let Some(inner) = inner {
            self.push_trace(MessageEvent {
                write: true,
                version,
                content_type: INNER_CONTENT_TYPE,
                bytes: vec![u8::from(inner)],
            });
        }
    }

    /// Encrypt a record for writing, and note it. Only a TLS 1.3 record hides a content type.
    pub(crate) fn encrypt_traced(
        &mut self,
        message: OutboundPlainMessage<'_>,
    ) -> OutboundOpaqueMessage {
        if !self.is_message_tracing() {
            let suite = self.suite.map(|suite| suite.suite());
            return self.record_layer.encrypt_outgoing(message, suite);
        }
        let inner = match self.negotiated_version {
            Some(ProtocolVersion::TLSv1_3) => Some(message.typ),
            // Early data is TLS 1.3, and comes before the version is negotiated.
            None if self.early_traffic => Some(message.typ),
            _ => None,
        };
        let suite = self.suite.map(|suite| suite.suite());
        let record = self.record_layer.encrypt_outgoing(message, suite);
        self.trace_record_out(&record, inner);
        record
    }

    /// Note a message that was written. It comes after the records that carry it.
    pub(crate) fn trace_message_out(&mut self, content_type: ContentType, bytes: Vec<u8>) {
        if !self.is_message_tracing() {
            return;
        }
        let version = self.trace_version();
        self.push_trace(MessageEvent {
            write: true,
            version,
            content_type: u16::from(u8::from(content_type)),
            bytes,
        });
    }

    /// Note a record that was read, from its header, before it is decrypted.
    pub(crate) fn trace_read_record(&mut self, record: &InboundOpaqueMessage<'_>) {
        if !self.is_message_tracing() {
            return;
        }
        let version = u16::from(record.version);
        let [major, minor] = record.version.to_array();
        let len = (record.payload.len() as u16).to_be_bytes();
        let header = vec![u8::from(record.typ), major, minor, len[0], len[1]];
        self.push_trace(MessageEvent {
            write: false,
            version,
            content_type: RECORD_HEADER,
            bytes: header,
        });
    }

    /// Note the content type of a TLS 1.3 record, after it is decrypted.
    pub(crate) fn trace_read_inner(&mut self, typ: ContentType) {
        if !self.is_message_tracing() || self.negotiated_version != Some(ProtocolVersion::TLSv1_3)
        {
            return;
        }
        let version = self.trace_version();
        self.push_trace(MessageEvent {
            write: false,
            version,
            content_type: INNER_CONTENT_TYPE,
            bytes: vec![u8::from(typ)],
        });
    }

    /// Note a TLS 1.3 middlebox change_cipher_spec that was read. OpenSSL before 3.5 does not
    /// report it.
    pub(crate) fn trace_read_middlebox_ccs(&mut self, bytes: &[u8]) {
        if self.openssl_before_3_5 {
            return;
        }
        self.trace_read_message(
            ContentType::ChangeCipherSpec,
            u16::from(ProtocolVersion::TLSv1_3),
            bytes,
        );
    }

    /// Note a message that was read, whole, before it is handled.
    pub(crate) fn trace_read_message(&mut self, content_type: ContentType, version: u16, bytes: &[u8]) {
        if !self.is_message_tracing() {
            return;
        }
        self.push_trace(MessageEvent {
            write: false,
            version,
            content_type: u16::from(u8::from(content_type)),
            bytes: bytes.to_vec(),
        });
    }
}

/// The content type and bytes of a message, as OpenSSL passes them to the callback. Application
/// data is not passed.
pub(crate) fn outbound_event(message: &Message<'_>) -> Option<(ContentType, Vec<u8>)> {
    if let MessagePayload::ApplicationData(_) = message.payload {
        return None;
    }
    let mut bytes = Vec::new();
    message.payload.encode(&mut bytes);
    // An empty flight, such as the tickets of a server that sends none, puts no record on the wire.
    if bytes.is_empty() {
        return None;
    }
    Some((message.payload.content_type(), bytes))
}

/// Split the body of a flight into its handshake messages, each with its four byte header. Any
/// bytes that do not form a whole message are returned last, so that nothing is lost.
pub(crate) fn split_handshake_messages(body: &[u8]) -> Vec<&[u8]> {
    let mut messages = Vec::new();
    let mut rest = body;
    while rest.len() >= 4 {
        let len = 4 + (usize::from(rest[1]) << 16 | usize::from(rest[2]) << 8 | usize::from(rest[3]));
        if len > rest.len() {
            break;
        }
        let (message, after) = rest.split_at(len);
        messages.push(message);
        rest = after;
    }
    if !rest.is_empty() {
        messages.push(rest);
    }
    messages
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_keeps_each_message() {
        // a ServerHelloDone, and a Finished with a 12 byte body
        let mut body = vec![14, 0, 0, 0];
        body.extend([20, 0, 0, 12]);
        body.extend([7; 12]);
        let parts = split_handshake_messages(&body);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], &[14u8, 0, 0, 0]);
        assert_eq!(parts[1].len(), 16);
    }

    #[test]
    fn split_keeps_the_rest() {
        let parts = split_handshake_messages(&[1, 0, 0, 9, 5]);
        assert_eq!(parts, vec![&[1u8, 0, 0, 9, 5][..]]);
    }

    #[test]
    fn default_versions() {
        assert_eq!(default_version(Side::Client), 0x0303);
        assert_eq!(default_version(Side::Server), 0x0304);
    }
}
