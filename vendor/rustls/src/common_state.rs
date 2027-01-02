use alloc::boxed::Box;
use alloc::vec::Vec;

use pki_types::CertificateDer;

use crate::conn::kernel::KernelState;
use crate::crypto::SupportedKxGroup;
use crate::enums::{AlertDescription, ContentType, HandshakeType, ProtocolVersion};
use crate::error::{Error, InvalidMessage, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::log::{debug, error, warn};
use crate::msgs::alert::AlertMessagePayload;
use crate::msgs::base::Payload;
use crate::msgs::codec::Codec;
use crate::msgs::enums::{AlertLevel, KeyUpdateRequest, NamedGroup};
use crate::msgs::fragmenter::MessageFragmenter;
use crate::msgs::handshake::{CertificateChain, HandshakeMessagePayload, ProtocolName};
use crate::msgs::message::{
    Message, MessagePayload, OutboundChunks, OutboundOpaqueMessage, OutboundPlainMessage,
    PlainMessage,
};
use crate::msg_trace::outbound_event;
use crate::msgs::ccs::ChangeCipherSpecPayload;
use crate::record_layer::PreEncryptAction;
use crate::suites::{PartiallyExtractedSecrets, SupportedCipherSuite};
#[cfg(feature = "tls12")]
use crate::tls12::ConnectionSecrets;
use crate::unbuffered::{EncryptError, InsufficientSizeError};
use crate::vecbuf::ChunkVecBuffer;
use crate::{quic, record_layer};

/// The group and the public key shares of a key exchange. See `CommonState::own_key_share`.
#[derive(Debug)]
pub(crate) struct KeyShares {
    group: NamedGroup,
    own: Vec<u8>,
    peer: Vec<u8>,
}

/// Connection state common to both client and server connections.
pub struct CommonState {
    pub(crate) negotiated_version: Option<ProtocolVersion>,
    /// The RFC 7250 type of the server's certificate, `X509` unless raw public keys were negotiated.
    pub(crate) negotiated_server_cert_type: crate::enums::CertificateType,
    /// The RFC 7250 type of the client's certificate, `X509` unless raw public keys were negotiated.
    pub(crate) negotiated_client_cert_type: crate::enums::CertificateType,
    /// The events of the message callback, while tracing is on. See `msg_trace`.
    pub(crate) message_trace: Option<Vec<crate::msg_trace::MessageEvent>>,
    pub(crate) message_trace_version: u16,
    /// A TLS 1.3 middlebox compatibility change_cipher_spec that goes out before the client's next
    /// message. OpenSSL sends it there, after the server's flight.
    pub(crate) pending_middlebox_ccs: bool,
    /// Whether the message callback and the padding callback behave as OpenSSL before 3.5 does. See
    /// `set_openssl_before_3_5`.
    pub(crate) openssl_before_3_5: bool,
    pub(crate) handshake_kind: Option<HandshakeKind>,
    pub(crate) external_psk_used: bool,
    /// The identity of the TLS1.2 PSK that authenticated the handshake.
    pub(crate) psk_identity: Option<Vec<u8>>,
    /// The hint of the TLS1.2 PSK, as the server sent it. An empty hint is no hint.
    pub(crate) psk_hint: Option<Vec<u8>>,
    /// The group and the key shares of the key exchange, once it is made. See `own_key_share`.
    pub(crate) key_shares: Option<KeyShares>,
    pub(crate) side: Side,
    pub(crate) record_layer: record_layer::RecordLayer,
    pub(crate) suite: Option<SupportedCipherSuite>,
    pub(crate) kx_state: KxState,
    pub(crate) alpn_protocol: Option<ProtocolName>,
    pub(crate) aligned_handshake: bool,
    pub(crate) may_send_application_data: bool,
    pub(crate) may_receive_application_data: bool,
    pub(crate) early_traffic: bool,
    sent_fatal_alert: bool,
    /// Set when a write cannot be encrypted because the traffic keys are
    /// exhausted, so subsequent writes fail too.
    write_failed: bool,
    /// If we signaled end of stream.
    pub(crate) has_sent_close_notify: bool,
    /// If the peer has signaled end of stream.
    pub(crate) has_received_close_notify: bool,
    #[cfg(feature = "std")]
    pub(crate) has_seen_eof: bool,
    pub(crate) peer_certificates: Option<CertificateChain<'static>>,
    message_fragmenter: MessageFragmenter,
    pub(crate) received_plaintext: ChunkVecBuffer,
    pub(crate) sendable_tls: ChunkVecBuffer,
    queued_key_update_message: Option<Vec<u8>>,
    /// The message callback's events of the queued answer, which are reported when it is written.
    queued_key_update_events: Vec<crate::msg_trace::MessageEvent>,
    /// The randoms of the handshake. They are zero until they are made or received, as in OpenSSL,
    /// and they stay after rustls drops its own copies at the end of the handshake.
    pub(crate) client_random: [u8; 32],
    pub(crate) server_random: [u8; 32],
    /// The `verify_data` of our last `Finished`, and of the peer's, as `SSL_get_finished` and
    /// `SSL_get_peer_finished` give them. Each is empty until its message is made or checked.
    sent_finished: Vec<u8>,
    received_finished: Vec<u8>,
    /// The maximum fragment length code in force, from RFC 6066. `None` means no limit.
    max_fragment_length: Option<u8>,
    /// The last fatal alert that we queued, until `take_fatal_alert` takes it.
    fatal_alert: Option<AlertDescription>,

    /// Protocol whose key schedule should be used. Unused for TLS < 1.3.
    pub(crate) protocol: Protocol,
    pub(crate) quic: quic::Quic,
    pub(crate) enable_secret_extraction: bool,
    temper_counters: TemperCounters,
    pub(crate) refresh_traffic_keys_pending: bool,
    pub(crate) fips: bool,
    pub(crate) tls13_tickets_received: u32,
    /// Whether post-handshake authentication was offered: the client sent the extension, or the
    /// server received it. See `ClientConfig::post_handshake_auth`.
    pub(crate) post_handshake_auth_offered: bool,
    /// Server: a post-handshake authentication is requested, and its Finished is not processed yet.
    pub(crate) client_auth_requested: bool,
    /// Server: the Certificate of the answer was processed, and its Finished was not.
    pub(crate) client_auth_answering: bool,
    /// Server: the client's last certificate message after the handshake was a compressed one.
    pub(crate) client_auth_compressed: bool,
    /// How many post-handshake authentications are complete: answered (client) or verified (server).
    pub(crate) post_handshake_auths: u32,
}

impl CommonState {
    pub(crate) fn new(side: Side) -> Self {
        Self {
            negotiated_version: None,
            negotiated_server_cert_type: Default::default(),
            negotiated_client_cert_type: Default::default(),
            message_trace: None,
            message_trace_version: crate::msg_trace::default_version(side),
            pending_middlebox_ccs: false,
            openssl_before_3_5: false,
            handshake_kind: None,
            external_psk_used: false,
            psk_identity: None,
            psk_hint: None,
            key_shares: None,
            side,
            record_layer: record_layer::RecordLayer::new(),
            suite: None,
            kx_state: KxState::default(),
            alpn_protocol: None,
            aligned_handshake: true,
            may_send_application_data: false,
            may_receive_application_data: false,
            early_traffic: false,
            sent_fatal_alert: false,
            write_failed: false,
            has_sent_close_notify: false,
            has_received_close_notify: false,
            #[cfg(feature = "std")]
            has_seen_eof: false,
            peer_certificates: None,
            message_fragmenter: MessageFragmenter::default(),
            received_plaintext: ChunkVecBuffer::new(Some(DEFAULT_RECEIVED_PLAINTEXT_LIMIT)),
            sendable_tls: ChunkVecBuffer::new(Some(DEFAULT_BUFFER_LIMIT)),
            queued_key_update_message: None,
            queued_key_update_events: Vec::new(),
            client_random: [0; 32],
            server_random: [0; 32],
            sent_finished: Vec::new(),
            received_finished: Vec::new(),
            max_fragment_length: None,
            fatal_alert: None,
            protocol: Protocol::Tcp,
            quic: quic::Quic::default(),
            enable_secret_extraction: false,
            temper_counters: TemperCounters::default(),
            refresh_traffic_keys_pending: false,
            fips: false,
            tls13_tickets_received: 0,
            post_handshake_auth_offered: false,
            client_auth_requested: false,
            client_auth_answering: false,
            client_auth_compressed: false,
            post_handshake_auths: 0,
        }
    }

    /// The client's random in this connection, which is zero until the ClientHello is made.
    pub fn client_random(&self) -> [u8; 32] {
        self.client_random
    }

    /// The server's random in this connection, which is zero until its ServerHello is made.
    pub fn server_random(&self) -> [u8; 32] {
        self.server_random
    }

    /// The maximum fragment length code in force, or `None` for no limit.
    pub fn max_fragment_length(&self) -> Option<u8> {
        self.max_fragment_length
    }

    /// Make `code` the maximum fragment length, for what we send and what we accept. It replaces
    /// the size given by `set_max_fragment_size`, as OpenSSL does.
    pub(crate) fn set_max_fragment_length(&mut self, code: u8) -> Result<(), Error> {
        let Some(length) = crate::max_fragment::length_of(code) else {
            return Err(Error::BadMaxFragmentSize);
        };
        self.max_fragment_length = Some(code);
        // Records are as large as the smaller of this and the size that was set already, as in
        // OpenSSL, where `SSL_set_max_send_fragment` also limits the split size. The fragment size
        // includes the record header, as in `set_max_fragment_size`.
        let size = length.min(self.message_fragmenter.max_fragment_len());
        self.set_max_fragment_size(Some(size + crate::msgs::fragmenter::PACKET_OVERHEAD))?;
        self.record_layer.set_max_inbound(length);
        Ok(())
    }

    /// The `verify_data` of our last `Finished`, which is empty until it is made.
    pub fn sent_finished(&self) -> &[u8] {
        &self.sent_finished
    }

    /// The `verify_data` of the peer's last `Finished`, which is empty until it is checked.
    pub fn received_finished(&self) -> &[u8] {
        &self.received_finished
    }

    pub(crate) fn set_sent_finished(&mut self, verify_data: &[u8]) {
        self.sent_finished = verify_data.to_vec();
    }

    pub(crate) fn set_received_finished(&mut self, verify_data: &[u8]) {
        self.received_finished = verify_data.to_vec();
    }

    /// Whether a `KeyUpdate` that answers the peer's request is waiting to be written. The next
    /// application data or `KeyUpdate` that we send writes it.
    pub fn key_update_answer_pending(&self) -> bool {
        self.queued_key_update_message.is_some()
    }

    /// Returns true if the caller should call [`Connection::write_tls`] as soon as possible.
    ///
    /// [`Connection::write_tls`]: crate::Connection::write_tls
    pub fn wants_write(&self) -> bool {
        !self.sendable_tls.is_empty()
    }

    /// Returns true if the connection is currently performing the TLS handshake.
    ///
    /// During this time plaintext written to the connection is buffered in memory. After
    /// [`Connection::process_new_packets()`] has been called, this might start to return `false`
    /// while the final handshake packets still need to be extracted from the connection's buffers.
    ///
    /// [`Connection::process_new_packets()`]: crate::Connection::process_new_packets
    pub fn is_handshaking(&self) -> bool {
        !(self.may_send_application_data && self.may_receive_application_data)
    }

    /// Retrieves the certificate chain or the raw public key used by the peer to authenticate.
    ///
    /// The order of the certificate chain is as it appears in the TLS
    /// protocol: the first certificate relates to the peer, the
    /// second certifies the first, the third certifies the second, and
    /// so on.
    ///
    /// When using raw public keys, the first and only element is the raw public key.
    ///
    /// This is made available for both full and resumed handshakes.
    ///
    /// For clients, this is the certificate chain or the raw public key of the server.
    ///
    /// For servers, this is the certificate chain or the raw public key of the client,
    /// if client authentication was completed.
    ///
    /// The return value is None until this value is available.
    ///
    /// Note: the return type of the 'certificate', when using raw public keys is `CertificateDer<'static>`
    /// even though this should technically be a `SubjectPublicKeyInfoDer<'static>`.
    /// This choice simplifies the API and ensures backwards compatibility.
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.peer_certificates.as_deref()
    }

    /// Retrieves the protocol agreed with the peer via ALPN.
    ///
    /// A return value of `None` after handshake completion
    /// means no protocol was agreed (because no protocols
    /// were offered or accepted by the peer).
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.get_alpn_protocol()
    }

    /// Retrieves the ciphersuite agreed with the peer.
    ///
    /// This returns None until the ciphersuite is agreed.
    pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.suite
    }

    /// Retrieves the key exchange group agreed with the peer.
    ///
    /// This function may return `None` depending on the state of the connection,
    /// the type of handshake, and the protocol version.
    ///
    /// If [`CommonState::is_handshaking()`] is true this function will return `None`.
    /// Similarly, if the [`CommonState::handshake_kind()`] is [`HandshakeKind::Resumed`]
    /// and the [`CommonState::protocol_version()`] is TLS 1.2, then no key exchange will have
    /// occurred and this function will return `None`.
    pub fn negotiated_key_exchange_group(&self) -> Option<&'static dyn SupportedKxGroup> {
        match self.kx_state {
            KxState::Complete(group) => Some(group),
            _ => None,
        }
    }

    /// Retrieves the protocol version agreed with the peer.
    ///
    /// This returns `None` until the version is agreed.
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.negotiated_version
    }

    /// The RFC 7250 type of the server's certificate that was negotiated: `X509`, or `RawPublicKey`.
    pub fn negotiated_server_certificate_type(&self) -> crate::enums::CertificateType {
        self.negotiated_server_cert_type
    }

    /// The RFC 7250 type of the client's certificate that was negotiated.
    pub fn negotiated_client_certificate_type(&self) -> crate::enums::CertificateType {
        self.negotiated_client_cert_type
    }

    /// Which kind of handshake was performed.
    ///
    /// This tells you whether the handshake was a resumption or not.
    ///
    /// This will return `None` before it is known which sort of
    /// handshake occurred.
    pub fn handshake_kind(&self) -> Option<HandshakeKind> {
        self.handshake_kind
    }

    /// Whether an external PSK authenticated the handshake, instead of certificates.
    ///
    /// Such a handshake has no peer certificates.
    pub fn external_psk_used(&self) -> bool {
        self.external_psk_used
    }

    /// The identity of the TLS1.2 PSK that authenticated the handshake, if one did.
    pub fn tls12_psk_identity(&self) -> Option<&[u8]> {
        self.psk_identity.as_deref()
    }

    /// The hint that the server sent with the TLS1.2 PSK, if it sent a non-empty one.
    pub fn tls12_psk_hint(&self) -> Option<&[u8]> {
        self.psk_hint.as_deref()
    }

    /// The group of the key exchange, and our own public key share in it, as it is on the wire.
    /// For a hybrid group this is the whole share. None before a key exchange is made, and after a
    /// resumption that makes none. The private key is not kept.
    pub fn own_key_share(&self) -> Option<(NamedGroup, &[u8])> {
        self.key_shares
            .as_ref()
            .map(|shares| (shares.group, shares.own.as_slice()))
    }

    /// The group of the key exchange, and the peer's public key share in it, as it is on the wire.
    /// See `own_key_share`.
    pub fn peer_key_share(&self) -> Option<(NamedGroup, &[u8])> {
        self.key_shares
            .as_ref()
            .map(|shares| (shares.group, shares.peer.as_slice()))
    }

    /// Keeps the key shares of a key exchange: one copy of each share.
    pub(crate) fn record_key_exchange(&mut self, group: NamedGroup, own: &[u8], peer: &[u8]) {
        self.key_shares = Some(KeyShares {
            group,
            own: own.to_vec(),
            peer: peer.to_vec(),
        });
    }

    pub(crate) fn is_tls13(&self) -> bool {
        matches!(self.negotiated_version, Some(ProtocolVersion::TLSv1_3))
    }

    pub(crate) fn process_main_protocol<Data>(
        &mut self,
        msg: Message<'_>,
        mut state: Box<dyn State<Data>>,
        data: &mut Data,
        sendable_plaintext: Option<&mut ChunkVecBuffer>,
    ) -> Result<Box<dyn State<Data>>, Error> {
        // For TLS1.2, outside of the handshake, send rejection alerts for
        // renegotiation requests.  These can occur any time.
        if self.may_receive_application_data && !self.is_tls13() {
            let reject_ty = match self.side {
                Side::Client => HandshakeType::HelloRequest,
                Side::Server => HandshakeType::ClientHello,
            };
            if msg.is_handshake_type(reject_ty) {
                self.temper_counters
                    .received_renegotiation_request()?;
                self.send_warning_alert(AlertDescription::NoRenegotiation);
                return Ok(state);
            }
        }

        let mut cx = Context {
            common: self,
            data,
            sendable_plaintext,
        };
        match state.handle(&mut cx, msg) {
            Ok(next) => {
                state = next.into_owned();
                Ok(state)
            }
            Err(e @ Error::InappropriateMessage { .. })
            | Err(e @ Error::InappropriateHandshakeMessage { .. }) => {
                Err(self.send_fatal_alert(AlertDescription::UnexpectedMessage, e))
            }
            Err(e) => Err(e),
        }
    }

    /// Ask for a TLS 1.3 key update before encrypting `payload`, if one of its records would
    /// take the last sequence number allowed by the current keys.
    ///
    /// The key update then takes that sequence number instead.
    pub(crate) fn request_key_update_for(&mut self, payload: OutboundChunks<'_>) {
        let records = self
            .message_fragmenter
            .fragment_payload(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                payload,
            )
            .len();

        if records > 0
            && self.negotiated_version == Some(ProtocolVersion::TLSv1_3)
            && self.record_layer.write_seq() > 0
            && self
                .record_layer
                .pre_encrypt_action(records as u64)
                != PreEncryptAction::Nothing
        {
            // driven by caller, as we don't have the `State` here
            self.refresh_traffic_keys_pending = true;
        }
    }

    pub(crate) fn write_plaintext(
        &mut self,
        payload: OutboundChunks<'_>,
        outgoing_tls: &mut [u8],
    ) -> Result<usize, EncryptError> {
        if payload.is_empty() {
            return Ok(0);
        }

        let fragments = self
            .message_fragmenter
            .fragment_payload(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                payload.clone(),
            );

        for f in 0..fragments.len() {
            match self
                .record_layer
                .pre_encrypt_action(f as u64)
            {
                PreEncryptAction::Nothing => {}
                PreEncryptAction::RefreshOrClose => match self.negotiated_version {
                    Some(ProtocolVersion::TLSv1_3) => {
                        // driven by caller, as we don't have the `State` here
                        self.refresh_traffic_keys_pending = true;
                    }
                    _ => {
                        error!(
                            "traffic keys exhausted, closing connection to prevent security failure"
                        );
                        self.send_close_notify();
                        return Err(EncryptError::EncryptExhausted);
                    }
                },
                PreEncryptAction::Refuse => {
                    return Err(EncryptError::EncryptExhausted);
                }
            }
        }

        self.perhaps_write_key_update();

        self.check_required_size(outgoing_tls, fragments)?;

        let fragments = self
            .message_fragmenter
            .fragment_payload(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                payload,
            );

        Ok(self.write_fragments(outgoing_tls, fragments))
    }

    // Changing the keys must not span any fragmented handshake
    // messages.  Otherwise the defragmented messages will have
    // been protected with two different record layer protections,
    // which is illegal.  Not mentioned in RFC.
    pub(crate) fn check_aligned_handshake(&mut self) -> Result<(), Error> {
        if !self.aligned_handshake {
            Err(self.send_fatal_alert(
                AlertDescription::UnexpectedMessage,
                PeerMisbehaved::KeyEpochWithPendingFragment,
            ))
        } else {
            Ok(())
        }
    }

    /// Fragment `m`, encrypt the fragments, and then queue
    /// the encrypted fragments for sending.
    pub(crate) fn send_msg_encrypt(&mut self, m: PlainMessage) {
        let iter = self
            .message_fragmenter
            .fragment_message(&m);
        for m in iter {
            self.send_single_fragment(m);
        }
    }

    /// Like send_msg_encrypt, but operate on an appdata directly.
    ///
    /// If `stop_for_key_update` is true, this stops before a TLS 1.3 record that would take
    /// the last sequence number allowed by the current keys, so that the caller can first send
    /// a `key_update` request with that sequence number. In that case, the return value is the
    /// number of bytes sent so far.
    fn send_appdata_encrypt(
        &mut self,
        payload: OutboundChunks<'_>,
        limit: Limit,
        stop_for_key_update: bool,
    ) -> Result<usize, Error> {
        // Here, the limit on sendable_tls applies to encrypted data,
        // but we're respecting it for plaintext data -- so we'll
        // be out by whatever the cipher+record overhead is.  That's a
        // constant and predictable amount, so it's not a terrible issue.
        let len = match limit {
            #[cfg(feature = "std")]
            Limit::Yes => self
                .sendable_tls
                .apply_limit(payload.len()),
            Limit::No => payload.len(),
        };

        let iter = self
            .message_fragmenter
            .fragment_payload(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                payload.split_at(len).0,
            );

        // Check the record limit for the last fragment before encrypting any of them, so
        // that a write crossing the limit is not sent in part.
        if let Some(last) = (iter.len() as u64).checked_sub(1) {
            if !self.check_pre_encrypt_action(last) {
                // RefreshOrClose sets `write_failed`; the Refuse action does
                // not, and preserves the historical silent drop.
                return if self.write_failed {
                    Err(Error::EncryptError)
                } else {
                    Ok(len)
                };
            }
        }

        let mut sent = 0;
        for m in iter {
            // The key update takes the last sequence number allowed by the current keys,
            // unless they have not been used yet (as updating them would not help then).
            if stop_for_key_update
                && self.negotiated_version == Some(ProtocolVersion::TLSv1_3)
                && self.record_layer.write_seq() > 0
                && self.record_layer.pre_encrypt_action(1) != PreEncryptAction::Nothing
            {
                // driven by caller, as we don't have the `State` here
                self.refresh_traffic_keys_pending = true;
                return Ok(sent);
            }

            sent += m.payload.len();
            self.send_single_fragment(m);
        }

        Ok(len)
    }

    fn send_single_fragment(&mut self, m: OutboundPlainMessage<'_>) {
        if m.typ == ContentType::Alert {
            // Alerts are always sendable -- never quashed by a PreEncryptAction.
            let em = self.encrypt_traced(m);
            self.queue_tls_message(em);
            return;
        }

        if !self.check_pre_encrypt_action(0) {
            return;
        }

        let em = self.encrypt_traced(m);
        self.queue_tls_message(em);
    }

    /// Take the remedial action needed before encrypting the record `add` records after the next.
    ///
    /// Returns `false` if that record must not be encrypted.
    fn check_pre_encrypt_action(&mut self, add: u64) -> bool {
        match self
            .record_layer
            .pre_encrypt_action(add)
        {
            PreEncryptAction::Nothing => true,

            // Close connection once we start to run out of
            // sequence space.
            PreEncryptAction::RefreshOrClose => match self.negotiated_version {
                Some(ProtocolVersion::TLSv1_3) => {
                    // driven by caller, as we don't have the `State` here
                    self.refresh_traffic_keys_pending = true;
                    true
                }
                _ => {
                    error!(
                        "traffic keys exhausted, closing connection to prevent security failure"
                    );
                    self.send_close_notify();
                    self.write_failed = true;
                    false
                }
            },

            // Refuse to wrap counter at all costs.  This
            // is basically untestable unfortunately.
            PreEncryptAction::Refuse => false,
        }
    }

    fn send_plain_non_buffering(
        &mut self,
        payload: OutboundChunks<'_>,
        limit: Limit,
        stop_for_key_update: bool,
    ) -> Result<usize, Error> {
        debug_assert!(self.may_send_application_data);
        debug_assert!(self.record_layer.is_encrypting());

        if payload.is_empty() {
            // Don't send empty fragments.
            return Ok(0);
        }

        self.send_appdata_encrypt(payload, limit, stop_for_key_update)
    }

    /// Mark the connection as ready to send application data.
    ///
    /// Also flush `sendable_plaintext` if it is `Some`.
    pub(crate) fn start_outgoing_traffic(
        &mut self,
        sendable_plaintext: &mut Option<&mut ChunkVecBuffer>,
    ) {
        self.may_send_application_data = true;
        if let Some(sendable_plaintext) = sendable_plaintext {
            self.flush_plaintext(sendable_plaintext);
        }
    }

    /// Mark the connection as ready to send and receive application data.
    ///
    /// Also flush `sendable_plaintext` if it is `Some`.
    pub(crate) fn start_traffic(&mut self, sendable_plaintext: &mut Option<&mut ChunkVecBuffer>) {
        self.may_receive_application_data = true;
        self.start_outgoing_traffic(sendable_plaintext);
    }

    /// Send any buffered plaintext.  Plaintext is buffered if
    /// written during handshake.
    fn flush_plaintext(&mut self, sendable_plaintext: &mut ChunkVecBuffer) {
        if !self.may_send_application_data {
            return;
        }

        while let Some(buf) = sendable_plaintext.pop() {
            if self
                .send_plain_non_buffering(buf.as_slice().into(), Limit::No, false)
                .is_err()
            {
                break;
            }
        }
    }

    // Put m into sendable_tls for writing.
    fn queue_tls_message(&mut self, m: OutboundOpaqueMessage) {
        self.perhaps_write_key_update();
        self.sendable_tls.append(m.encode());
    }

    pub(crate) fn perhaps_write_key_update(&mut self) {
        if let Some(message) = self.queued_key_update_message.take() {
            self.sendable_tls.append(message);
            // OpenSSL reports the answer when it writes it, not when the peer's request is read.
            let events = core::mem::take(&mut self.queued_key_update_events);
            if let Some(trace) = self.message_trace.as_mut() {
                trace.extend(events);
            }
        }
    }

    /// Send a raw TLS message, fragmenting it if needed.
    pub(crate) fn send_msg(&mut self, m: Message<'_>, must_encrypt: bool) {
        if self.pending_middlebox_ccs && !matches!(m.payload, MessagePayload::ChangeCipherSpec(_)) {
            self.pending_middlebox_ccs = false;
            let ccs = Message {
                version: ProtocolVersion::TLSv1_2,
                payload: MessagePayload::ChangeCipherSpec(ChangeCipherSpecPayload {}),
            };
            self.send_msg(ccs, false);
        }
        // Taken before the message is moved. OpenSSL reports a message after its records.
        let event = self.is_message_tracing().then(|| outbound_event(&m)).flatten();
        {
            if let Protocol::Quic = self.protocol {
                if let MessagePayload::Alert(alert) = m.payload {
                    self.quic.alert = Some(alert.description);
                } else {
                    debug_assert!(
                        matches!(
                            m.payload,
                            MessagePayload::Handshake { .. } | MessagePayload::HandshakeFlight(_)
                        ),
                        "QUIC uses TLS for the cryptographic handshake only"
                    );
                    let mut bytes = Vec::new();
                    m.payload.encode(&mut bytes);
                    self.quic
                        .hs_queue
                        .push_back((must_encrypt, bytes));
                }
                return;
            }
        }
        if !must_encrypt {
            let msg = &m.into();
            let iter = self
                .message_fragmenter
                .fragment_message(msg);
            for m in iter {
                let record = m.to_unencrypted_opaque();
                self.trace_record_out(&record, None);
                self.queue_tls_message(record);
            }
        } else {
            self.send_msg_encrypt(m.into());
        }
        if let Some((content_type, bytes)) = event {
            self.trace_message_out(content_type, bytes);
        }
    }

    pub(crate) fn take_received_plaintext(&mut self, bytes: Payload<'_>) {
        self.temper_counters.received_app_data();
        self.received_plaintext
            .append(bytes.into_vec());
    }

    #[cfg(feature = "tls12")]
    pub(crate) fn start_encryption_tls12(&mut self, secrets: &ConnectionSecrets, side: Side) {
        let (dec, enc) = secrets.make_cipher_pair(side);
        self.record_layer
            .prepare_message_encrypter(
                enc,
                secrets
                    .suite()
                    .common
                    .confidentiality_limit,
            );
        self.record_layer
            .prepare_message_decrypter(dec);
    }

    pub(crate) fn missing_extension(&mut self, why: PeerMisbehaved) -> Error {
        self.send_fatal_alert(AlertDescription::MissingExtension, why)
    }

    fn send_warning_alert(&mut self, desc: AlertDescription) {
        warn!("Sending warning alert {desc:?}");
        self.send_warning_alert_no_log(desc);
    }

    pub(crate) fn process_alert(&mut self, alert: &AlertMessagePayload) -> Result<(), Error> {
        // Reject unknown AlertLevels.
        if let AlertLevel::Unknown(_) = alert.level {
            return Err(self.send_fatal_alert(
                AlertDescription::IllegalParameter,
                Error::AlertReceived(alert.description),
            ));
        }

        // If we get a CloseNotify, make a note to declare EOF to our
        // caller.  But do not treat unauthenticated alerts like this.
        if self.may_receive_application_data && alert.description == AlertDescription::CloseNotify {
            self.has_received_close_notify = true;
            return Ok(());
        }

        // Warnings are nonfatal for TLS1.2, but outlawed in TLS1.3
        // (except, for no good reason, user_cancelled).
        let err = Error::AlertReceived(alert.description);
        if alert.level == AlertLevel::Warning {
            self.temper_counters
                .received_warning_alert()?;
            if self.is_tls13() && alert.description != AlertDescription::UserCanceled {
                return Err(self.send_fatal_alert(AlertDescription::DecodeError, err));
            }

            // Some implementations send pointless `user_canceled` alerts, don't log them
            // in release mode (https://bugs.openjdk.org/browse/JDK-8323517).
            if alert.description != AlertDescription::UserCanceled || cfg!(debug_assertions) {
                warn!("TLS alert warning received: {alert:?}");
            }

            return Ok(());
        }

        Err(err)
    }

    pub(crate) fn send_cert_verify_error_alert(&mut self, err: Error) -> Error {
        self.send_fatal_alert(
            match &err {
                Error::InvalidCertificate(e) => e.clone().into(),
                Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
                // A check that failed inside the library, as OpenSSL's `ssl_x509err2alert` sends.
                Error::Other(_) => AlertDescription::InternalError,
                _ => AlertDescription::HandshakeFailure,
            },
            err,
        )
    }

    /// Sends a fatal alert, and lets the handshake go on, as OpenSSL does for a failed certificate
    /// transparency check without `SSL_VERIFY_PEER`.
    pub(crate) fn send_alert_keep_handshake(&mut self, desc: AlertDescription) {
        let m = Message::build_alert(AlertLevel::Fatal, desc);
        self.send_msg(m, self.record_layer.is_encrypting());
    }

    pub(crate) fn send_fatal_alert(
        &mut self,
        desc: AlertDescription,
        err: impl Into<Error>,
    ) -> Error {
        // `sent_fatal_alert` is also set after a `close_notify`, and the peer can still go wrong then.
        debug_assert!(!self.sent_fatal_alert || self.has_sent_close_notify);
        // As OpenSSL does, the middlebox change_cipher_spec is written only with the client's flight
        // after the server's Finished. A failure before that sends the alert alone.
        self.pending_middlebox_ccs = false;
        let m = Message::build_alert(AlertLevel::Fatal, desc);
        self.send_msg(m, self.record_layer.is_encrypting());
        self.sent_fatal_alert = true;
        self.fatal_alert = Some(desc);
        err.into()
    }

    /// The fatal alert that was queued since the last call, if any. The caller reports it to the
    /// application once it has been written.
    pub fn take_fatal_alert(&mut self) -> Option<AlertDescription> {
        self.fatal_alert.take()
    }

    /// Queues a fatal alert, for an error that the application found.
    ///
    /// Does nothing if any `close_notify` or fatal alert was already sent.
    pub fn send_application_alert(&mut self, desc: AlertDescription) {
        if !self.sent_fatal_alert {
            let _ = self.send_fatal_alert(desc, Error::HandshakeNotComplete);
        }
    }

    /// Queues a `close_notify` warning alert to be sent in the next
    /// [`Connection::write_tls`] call.  This informs the peer that the
    /// connection is being closed.
    ///
    /// Does nothing if any `close_notify` or fatal alert was already sent.
    ///
    /// [`Connection::write_tls`]: crate::Connection::write_tls
    pub fn send_close_notify(&mut self) {
        if self.sent_fatal_alert {
            return;
        }
        debug!("Sending warning alert {:?}", AlertDescription::CloseNotify);
        self.sent_fatal_alert = true;
        self.has_sent_close_notify = true;
        self.send_warning_alert_no_log(AlertDescription::CloseNotify);
    }

    pub(crate) fn eager_send_close_notify(
        &mut self,
        outgoing_tls: &mut [u8],
    ) -> Result<usize, EncryptError> {
        self.send_close_notify();
        self.check_required_size(outgoing_tls, [].into_iter())?;
        Ok(self.write_fragments(outgoing_tls, [].into_iter()))
    }

    fn send_warning_alert_no_log(&mut self, desc: AlertDescription) {
        let m = Message::build_alert(AlertLevel::Warning, desc);
        self.send_msg(m, self.record_layer.is_encrypting());
    }

    fn check_required_size<'a>(
        &self,
        outgoing_tls: &mut [u8],
        fragments: impl Iterator<Item = OutboundPlainMessage<'a>>,
    ) -> Result<(), EncryptError> {
        let mut required_size = self.sendable_tls.len();

        for m in fragments {
            required_size += m.encoded_len(&self.record_layer);
        }

        if required_size > outgoing_tls.len() {
            return Err(EncryptError::InsufficientSize(InsufficientSizeError {
                required_size,
            }));
        }

        Ok(())
    }

    fn write_fragments<'a>(
        &mut self,
        outgoing_tls: &mut [u8],
        fragments: impl Iterator<Item = OutboundPlainMessage<'a>>,
    ) -> usize {
        let mut written = 0;

        // Any pre-existing encrypted messages in `sendable_tls` must
        // be output before encrypting any of the `fragments`.
        while let Some(message) = self.sendable_tls.pop() {
            let len = message.len();
            outgoing_tls[written..written + len].copy_from_slice(&message);
            written += len;
        }

        for m in fragments {
            let em = self.encrypt_traced(m).encode();

            let len = em.len();
            outgoing_tls[written..written + len].copy_from_slice(&em);
            written += len;
        }

        written
    }

    /// The largest TLS record that this connection sends from now on, including its header. `None`
    /// is the largest one. This also applies after the handshake, as `SSL_set_max_send_fragment`
    /// does in OpenSSL. A size that is out of range gives an error, and nothing changes.
    pub fn set_max_fragment_size(&mut self, new: Option<usize>) -> Result<(), Error> {
        self.message_fragmenter
            .set_max_fragment_size(new)?;
        self.record_layer
            .set_max_plaintext(self.message_fragmenter.max_fragment_len());
        Ok(())
    }

    /// Pad the TLS 1.3 records that are written from now on to these block sizes, as OpenSSL does.
    pub(crate) fn set_block_padding(&mut self, block: usize, handshake: usize) {
        self.record_layer.set_padding(block, handshake);
    }

    /// Behave as OpenSSL before 3.5 does, where it differs. OpenSSL 3.0 does not report a TLS 1.3
    /// middlebox change_cipher_spec that it reads to the message callback. It also calls the padding
    /// callback for each record, whenever the callback is set, and not only for the keys that were
    /// installed while it was set.
    pub fn set_openssl_before_3_5(&mut self, on: bool) {
        self.openssl_before_3_5 = on;
        self.record_layer.set_padding_at_record(on);
    }

    /// Give the padding of each TLS 1.3 record from a callback, or remove the callback. The
    /// callback replaces the block padding. See `RecordLayer::set_padding_callback`.
    pub fn set_record_padding_callback(
        &mut self,
        callback: Option<record_layer::PaddingCallback>,
    ) {
        self.record_layer.set_padding_callback(callback);
    }

    pub(crate) fn get_alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn_protocol
            .as_ref()
            .map(AsRef::as_ref)
    }

    /// Returns true if the caller should call [`Connection::read_tls`] as soon
    /// as possible.
    ///
    /// If there is pending plaintext data to read with [`Connection::reader`],
    /// this returns false.  If your application respects this mechanism,
    /// only one full TLS message will be buffered by rustls.
    ///
    /// [`Connection::reader`]: crate::Connection::reader
    /// [`Connection::read_tls`]: crate::Connection::read_tls
    pub fn wants_read(&self) -> bool {
        // We want to read more data all the time, except when we have unprocessed plaintext.
        // This provides back-pressure to the TCP buffers. We also don't want to read more after
        // the peer has sent us a close notification.
        //
        // In the handshake case we don't have readable plaintext before the handshake has
        // completed, but also don't want to read if we still have sendable tls.
        self.received_plaintext.is_empty()
            && !self.has_received_close_notify
            && (self.may_send_application_data || self.sendable_tls.is_empty())
    }

    pub(crate) fn current_io_state(&self) -> IoState {
        IoState {
            tls_bytes_to_write: self.sendable_tls.len(),
            plaintext_bytes_to_read: self.received_plaintext.len(),
            peer_has_closed: self.has_received_close_notify,
        }
    }

    pub(crate) fn is_quic(&self) -> bool {
        self.protocol == Protocol::Quic
    }

    /// Server: whether a post-handshake authentication was requested, and its Finished is not
    /// processed yet.
    pub fn client_auth_pending(&self) -> bool {
        self.client_auth_requested
    }

    /// Server: whether the certificates of the last answer came in a CompressedCertificate.
    pub fn client_auth_compressed(&self) -> bool {
        self.client_auth_compressed
    }

    /// Server: whether the client's answer to a request is processed in part. Its next messages must follow.
    pub fn client_auth_answering(&self) -> bool {
        self.client_auth_answering
    }

    /// How many post-handshake authentications are complete: answered (client) or verified (server).
    pub fn post_handshake_auths(&self) -> u32 {
        self.post_handshake_auths
    }

    pub(crate) fn should_update_key(
        &mut self,
        key_update_request: &KeyUpdateRequest,
    ) -> Result<bool, Error> {
        self.temper_counters
            .received_key_update_request()?;

        match key_update_request {
            KeyUpdateRequest::UpdateNotRequested => Ok(false),
            KeyUpdateRequest::UpdateRequested => Ok(self.queued_key_update_message.is_none()),
            _ => Err(self.send_fatal_alert(
                AlertDescription::IllegalParameter,
                InvalidMessage::InvalidKeyUpdate,
            )),
        }
    }

    pub(crate) fn enqueue_key_update_notification(&mut self) {
        let message = PlainMessage::from(Message::build_key_update_notify());
        let bytes = self.is_message_tracing().then(|| message.payload.bytes().to_vec());
        let mark = self.message_trace.as_ref().map(Vec::len);
        self.queued_key_update_message = Some(
            self.encrypt_traced(message.borrow_outbound()).encode(),
        );
        if let Some(bytes) = bytes {
            self.trace_message_out(ContentType::Handshake, bytes);
        }
        // The events of the answer are held back until it is written.
        if let (Some(mark), Some(trace)) = (mark, self.message_trace.as_mut()) {
            self.queued_key_update_events = trace.split_off(mark);
        }
    }

    pub(crate) fn received_tls13_change_cipher_spec(&mut self) -> Result<(), Error> {
        self.temper_counters
            .received_tls13_change_cipher_spec()
    }
}

#[cfg(feature = "std")]
impl CommonState {
    /// Send plaintext application data, fragmenting and
    /// encrypting it as it goes out.
    ///
    /// If internal buffers are too small, or if the traffic keys must be
    /// updated first, this function will not accept all the data.
    pub(crate) fn buffer_plaintext(
        &mut self,
        payload: OutboundChunks<'_>,
        sendable_plaintext: &mut ChunkVecBuffer,
    ) -> Result<usize, Error> {
        self.perhaps_write_key_update();
        self.send_plain(payload, Limit::Yes, sendable_plaintext)
    }

    pub(crate) fn send_early_plaintext(&mut self, data: &[u8]) -> Result<usize, Error> {
        debug_assert!(self.early_traffic);
        debug_assert!(self.record_layer.is_encrypting());

        if data.is_empty() {
            // Don't send empty fragments.
            return Ok(0);
        }

        self.send_appdata_encrypt(data.into(), Limit::Yes, false)
    }

    /// Encrypt and send some plaintext `data`.  `limit` controls
    /// whether the per-connection buffer limits apply.
    ///
    /// Returns the number of bytes written from `data`: this might
    /// be less than `data.len()` if buffer limits were exceeded.
    fn send_plain(
        &mut self,
        payload: OutboundChunks<'_>,
        limit: Limit,
        sendable_plaintext: &mut ChunkVecBuffer,
    ) -> Result<usize, Error> {
        if !self.may_send_application_data {
            // If we haven't completed handshaking, buffer
            // plaintext to send once we do.
            let len = match limit {
                Limit::Yes => sendable_plaintext.append_limited_copy(payload),
                Limit::No => sendable_plaintext.append(payload.to_vec()),
            };
            return Ok(len);
        }

        self.send_plain_non_buffering(payload, limit, true)
    }
}

/// Describes which sort of handshake happened.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum HandshakeKind {
    /// A full handshake.
    ///
    /// This is the typical TLS connection initiation process when resumption is
    /// not yet unavailable, and the initial `ClientHello` was accepted by the server.
    Full,

    /// A full TLS1.3 handshake, with an extra round-trip for a `HelloRetryRequest`.
    ///
    /// The server can respond with a `HelloRetryRequest` if the initial `ClientHello`
    /// is unacceptable for several reasons, the most likely if no supported key
    /// shares were offered by the client.
    FullWithHelloRetryRequest,

    /// A resumed handshake.
    ///
    /// Resumed handshakes involve fewer round trips and less cryptography than
    /// full ones, but can only happen when the peers have previously done a full
    /// handshake together, and then remember data about it.
    Resumed,
}

/// Values of this structure are returned from [`Connection::process_new_packets`]
/// and tell the caller the current I/O state of the TLS connection.
///
/// [`Connection::process_new_packets`]: crate::Connection::process_new_packets
#[derive(Debug, Eq, PartialEq)]
pub struct IoState {
    tls_bytes_to_write: usize,
    plaintext_bytes_to_read: usize,
    peer_has_closed: bool,
}

impl IoState {
    /// How many bytes could be written by [`Connection::write_tls`] if called
    /// right now.  A non-zero value implies [`CommonState::wants_write`].
    ///
    /// [`Connection::write_tls`]: crate::Connection::write_tls
    pub fn tls_bytes_to_write(&self) -> usize {
        self.tls_bytes_to_write
    }

    /// How many plaintext bytes could be obtained via [`std::io::Read`]
    /// without further I/O.
    pub fn plaintext_bytes_to_read(&self) -> usize {
        self.plaintext_bytes_to_read
    }

    /// True if the peer has sent us a close_notify alert.  This is
    /// the TLS mechanism to securely half-close a TLS connection,
    /// and signifies that the peer will not send any further data
    /// on this connection.
    ///
    /// This is also signalled via returning `Ok(0)` from
    /// [`std::io::Read`], after all the received bytes have been
    /// retrieved.
    pub fn peer_has_closed(&self) -> bool {
        self.peer_has_closed
    }
}

pub(crate) trait State<Data>: Send + Sync {
    fn handle<'m>(
        self: Box<Self>,
        cx: &mut Context<'_, Data>,
        message: Message<'m>,
    ) -> Result<Box<dyn State<Data> + 'm>, Error>
    where
        Self: 'm;

    fn export_keying_material(
        &self,
        _output: &mut [u8],
        _label: &[u8],
        _context: Option<&[u8]>,
    ) -> Result<(), Error> {
        Err(Error::HandshakeNotComplete)
    }

    fn extract_secrets(&self) -> Result<PartiallyExtractedSecrets, Error> {
        Err(Error::HandshakeNotComplete)
    }

    fn send_key_update_request(
        &mut self,
        _common: &mut CommonState,
        _request: KeyUpdateRequest,
    ) -> Result<(), Error> {
        Err(Error::HandshakeNotComplete)
    }

    /// Server: queues a `CertificateRequest` for post-handshake authentication. Only the TLS 1.3
    /// traffic state takes one.
    fn request_client_auth(
        &mut self,
        _common: &mut CommonState,
        _request: crate::server::ClientAuthRequest,
    ) -> Result<(), Error> {
        Err(Error::HandshakeNotComplete)
    }

    fn handle_decrypt_error(&self) {}

    fn into_external_state(self: Box<Self>) -> Result<Box<dyn KernelState + 'static>, Error> {
        Err(Error::HandshakeNotComplete)
    }

    fn into_owned(self: Box<Self>) -> Box<dyn State<Data> + 'static>;
}

pub(crate) struct Context<'a, Data> {
    pub(crate) common: &'a mut CommonState,
    pub(crate) data: &'a mut Data,
    /// Buffered plaintext. This is `Some` if any plaintext was written during handshake and `None`
    /// otherwise.
    pub(crate) sendable_plaintext: Option<&'a mut ChunkVecBuffer>,
}

/// Side of the connection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Side {
    /// A client initiates the connection.
    Client,
    /// A server waits for a client to connect.
    Server,
}

impl Side {
    pub(crate) fn peer(&self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub(crate) enum Protocol {
    Tcp,
    Quic,
}

impl Protocol {
    pub(crate) fn supports_version(&self, version: ProtocolVersion) -> bool {
        match self {
            Self::Quic => version == ProtocolVersion::TLSv1_3,
            Self::Tcp => true,
        }
    }
}

enum Limit {
    #[cfg(feature = "std")]
    Yes,
    No,
}

/// Tracking technically-allowed protocol actions
/// that we limit to avoid denial-of-service vectors.
struct TemperCounters {
    allowed_warning_alerts: u8,
    allowed_renegotiation_requests: u8,
    allowed_key_update_requests: u8,
    allowed_middlebox_ccs: u8,
}

impl TemperCounters {
    fn received_warning_alert(&mut self) -> Result<(), Error> {
        match self.allowed_warning_alerts {
            0 => Err(PeerMisbehaved::TooManyWarningAlertsReceived.into()),
            _ => {
                self.allowed_warning_alerts -= 1;
                Ok(())
            }
        }
    }

    fn received_renegotiation_request(&mut self) -> Result<(), Error> {
        match self.allowed_renegotiation_requests {
            0 => Err(PeerMisbehaved::TooManyRenegotiationRequests.into()),
            _ => {
                self.allowed_renegotiation_requests -= 1;
                Ok(())
            }
        }
    }

    fn received_key_update_request(&mut self) -> Result<(), Error> {
        match self.allowed_key_update_requests {
            0 => Err(PeerMisbehaved::TooManyKeyUpdateRequests.into()),
            _ => {
                self.allowed_key_update_requests -= 1;
                Ok(())
            }
        }
    }

    fn received_tls13_change_cipher_spec(&mut self) -> Result<(), Error> {
        match self.allowed_middlebox_ccs {
            0 => Err(PeerMisbehaved::IllegalMiddleboxChangeCipherSpec.into()),
            _ => {
                self.allowed_middlebox_ccs -= 1;
                Ok(())
            }
        }
    }

    fn received_app_data(&mut self) {
        self.allowed_key_update_requests = Self::INITIAL_KEY_UPDATE_REQUESTS;
    }

    // cf. BoringSSL `kMaxKeyUpdates`
    // <https://github.com/google/boringssl/blob/dec5989b793c56ad4dd32173bd2d8595ca78b398/ssl/tls13_both.cc#L35-L38>
    const INITIAL_KEY_UPDATE_REQUESTS: u8 = 32;
}

impl Default for TemperCounters {
    fn default() -> Self {
        Self {
            // cf. BoringSSL `kMaxWarningAlerts`
            // <https://github.com/google/boringssl/blob/dec5989b793c56ad4dd32173bd2d8595ca78b398/ssl/tls_record.cc#L137-L139>
            allowed_warning_alerts: 4,

            // we rebuff renegotiation requests with a `NoRenegotiation` warning alerts.
            // a second request after this is fatal.
            allowed_renegotiation_requests: 1,

            allowed_key_update_requests: Self::INITIAL_KEY_UPDATE_REQUESTS,

            // At most two CCS are allowed: one after each ClientHello (recall a second
            // ClientHello happens after a HelloRetryRequest).
            //
            // note BoringSSL allows up to 32.
            allowed_middlebox_ccs: 2,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) enum KxState {
    #[default]
    None,
    Start(&'static dyn SupportedKxGroup),
    Complete(&'static dyn SupportedKxGroup),
}

impl KxState {
    pub(crate) fn complete(&mut self) {
        debug_assert!(matches!(self, Self::Start(_)));
        if let Self::Start(group) = self {
            *self = Self::Complete(*group);
        }
    }
}

pub(crate) struct HandshakeFlight<'a, const TLS13: bool> {
    pub(crate) transcript: &'a mut HandshakeHash,
    body: Vec<u8>,
}

impl<'a, const TLS13: bool> HandshakeFlight<'a, TLS13> {
    pub(crate) fn new(transcript: &'a mut HandshakeHash) -> Self {
        Self {
            transcript,
            body: Vec::new(),
        }
    }

    pub(crate) fn add(&mut self, hs: HandshakeMessagePayload<'_>) {
        let start_len = self.body.len();
        hs.encode(&mut self.body);
        self.transcript
            .add(&self.body[start_len..]);
    }

    pub(crate) fn finish(self, common: &mut CommonState) {
        send_flight::<TLS13>(common, self.body);
    }
}

/// Send the body of a flight. A connection with a message callback sends each message in its own
/// records, as OpenSSL does, so that the callback sees each record. Otherwise the flight is one
/// message, as it always was.
pub(crate) fn send_flight<const TLS13: bool>(common: &mut CommonState, body: Vec<u8>) {
    let version = match TLS13 {
        true => ProtocolVersion::TLSv1_3,
        false => ProtocolVersion::TLSv1_2,
    };
    if common.is_message_tracing() {
        // A message that is not whole is sent as it is, so that nothing is lost.
        let messages: Vec<Vec<u8>> = crate::msg_trace::split_handshake_messages(&body)
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        if !messages.is_empty() {
            for message in messages {
                common.send_msg(
                    Message {
                        version,
                        payload: MessagePayload::HandshakeFlight(Payload::new(message)),
                    },
                    TLS13,
                );
            }
            return;
        }
    }
    common.send_msg(
        Message {
            version,
            payload: MessagePayload::HandshakeFlight(Payload::new(body)),
        },
        TLS13,
    );
}

#[cfg(test)]
mod flight_tests {
    use alloc::vec;

    use super::*;

    /// The records that a flight of two messages makes, with or without a message callback.
    fn records_for(tracing: bool) -> usize {
        let mut common = CommonState::new(Side::Server);
        common.set_message_trace(tracing);
        // a ServerHelloDone, and a Finished with a 12 byte body
        let mut body = vec![14, 0, 0, 0];
        body.extend([20, 0, 0, 12]);
        body.extend([7; 12]);
        // without keys, so the records are in the clear as in TLS 1.2
        send_flight::<false>(&mut common, body);
        // one chunk may hold several records
        let mut sent = Vec::new();
        while let Some(chunk) = common.sendable_tls.pop() {
            sent.extend(chunk);
        }
        let mut records = 0;
        let mut rest = &sent[..];
        while let [_, _, _, high, low, after @ ..] = rest {
            records += 1;
            rest = &after[usize::from(u16::from_be_bytes([*high, *low]))..];
        }
        records
    }

    #[test]
    fn a_flight_without_a_callback_is_one_record() {
        assert_eq!(records_for(false), 1);
    }

    #[test]
    fn a_flight_with_a_callback_has_a_record_per_message() {
        assert_eq!(records_for(true), 2);
    }
}

#[cfg(feature = "tls12")]
pub(crate) type HandshakeFlightTls12<'a> = HandshakeFlight<'a, false>;
pub(crate) type HandshakeFlightTls13<'a> = HandshakeFlight<'a, true>;

const DEFAULT_RECEIVED_PLAINTEXT_LIMIT: usize = 16 * 1024;
pub(crate) const DEFAULT_BUFFER_LIMIT: usize = 64 * 1024;
