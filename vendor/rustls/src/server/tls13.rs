use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

pub(super) use client_hello::CompleteClientHelloHandling;
use pki_types::{CertificateDer, UnixTime};
use subtle::ConstantTimeEq;

use super::hs::{self, HandshakeHashOrBuffer, ServerContext};
use super::server_conn::ServerConnectionData;
use crate::check::{inappropriate_handshake_message, inappropriate_message};
use crate::common_state::{
    CommonState, HandshakeFlightTls13, HandshakeKind, Protocol, Side, State,
};
use crate::conn::ConnectionRandoms;
use crate::conn::kernel::{Direction, KernelContext, KernelState};
use crate::crypto::hash;
use crate::enums::{
    AlertDescription, CertificateCompressionAlgorithm, ContentType, HandshakeType, ProtocolVersion,
};
use crate::error::{Error, InvalidMessage, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::log::{debug, trace, warn};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::KeyUpdateRequest;
use crate::msgs::base::PayloadU8;
use crate::msgs::handshake::{
    CERTIFICATE_MAX_SIZE_LIMIT, CertificateChain, CertificatePayloadTls13,
    CertificateRequestExtensions, CertificateRequestPayloadTls13, CompressedCertificatePayload,
    HandshakeMessagePayload, HandshakePayload, NewSessionTicketPayloadTls13,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::msgs::persist;
use crate::server::ServerConfig;
use crate::suites::PartiallyExtractedSecrets;
use crate::sync::Arc;
use crate::tls13::key_schedule::{
    KeyScheduleResumption, KeyScheduleTraffic, KeyScheduleTrafficWithClientFinishedPending,
};
use crate::tls13::{
    Tls13CipherSuite, construct_client_verify_message, construct_server_verify_message,
};
use crate::server::ClientAuthRequest;
use crate::{ConnectionTrafficSecrets, compress, rand, verify};

mod client_hello {
    use super::*;
    use crate::compress::CertCompressor;
    use crate::crypto::SupportedKxGroup;
    use crate::enums::SignatureScheme;
    use crate::msgs::base::Payload;
    use crate::msgs::ccs::ChangeCipherSpecPayload;
    use crate::msgs::enums::{Compression, NamedGroup};
    use crate::msgs::handshake::{
        CertificatePayloadTls13, ClientHelloPayload, HelloRetryRequest,
        HelloRetryRequestExtensions, KeyShareEntry, Random, ServerExtensions,
        ServerExtensionsInput, ServerHelloPayload, ServerTicketRequestHint, SessionId,
    };
    use crate::server::common::ActiveCertifiedKey;
    use crate::server::hs::PreviousClientHello;
    use crate::sign;
    use crate::tls13::key_schedule::{
        KeyScheduleEarly, KeyScheduleHandshake, KeySchedulePreHandshake,
    };
    use crate::verify::DigitallySignedStruct;

    #[derive(PartialEq)]
    pub(super) enum EarlyDataDecision {
        Disabled,
        RequestedButRejected,
        Accepted,
    }

    pub(in crate::server) struct CompleteClientHelloHandling {
        pub(in crate::server) config: Arc<ServerConfig>,
        pub(in crate::server) transcript: HandshakeHash,
        pub(in crate::server) suite: &'static Tls13CipherSuite,
        pub(in crate::server) randoms: ConnectionRandoms,
        pub(in crate::server) previous_hello: Option<PreviousClientHello>,
        pub(in crate::server) send_tickets: usize,
        pub(in crate::server) extra_exts: ServerExtensionsInput<'static>,
    }

    /// The most early data that is accepted: the size that the ticket allows, within
    /// `recv_max_early_data`. As OpenSSL, the ticket's size is the one that counts.
    fn accepted_early_data_size(ticket_size: u32, config: &ServerConfig) -> usize {
        (ticket_size as usize).min(config.recv_max_early_data)
    }

    /// `EARLY_DATA_CIPHERTEXT_OVERHEAD` of OpenSSL (`ssl_local.h`): the allowance for the
    /// ciphertext of the skipped records, which is added to the limit as OpenSSL adds it.
    const EARLY_DATA_CIPHERTEXT_OVERHEAD: usize = 6 * (16 + 1) + 2;

    /// The most rejected early data that is skipped, counted over the ciphertext of the records as
    /// OpenSSL counts it (`ossl_early_data_count_ok`, `rec_layer_s3.c` 150-172): the limit is
    /// `recv_max_early_data`, plus the overhead of the records.
    fn skip_early_data_size(config: &ServerConfig) -> usize {
        let limit = match config.recv_max_early_data {
            0 => return 0,
            usize::MAX => max_early_data_size(config.max_early_data_size),
            limit => limit,
        };
        limit + EARLY_DATA_CIPHERTEXT_OVERHEAD
    }

    /// The early secrets of a resumption, which are kept until the early data is decided.
    struct EarlySecretLog {
        wanted: bool,
        lines: crate::lock::Mutex<Vec<(alloc::string::String, Vec<u8>, Vec<u8>)>>,
    }

    impl core::fmt::Debug for EarlySecretLog {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("EarlySecretLog")
        }
    }

    impl crate::KeyLog for EarlySecretLog {
        fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
            if let Some(mut lines) = self.lines.lock() {
                lines.push((alloc::string::ToString::to_string(label), client_random.to_vec(), secret.to_vec()));
            }
        }

        fn will_log(&self, _label: &str) -> bool {
            self.wanted
        }
    }

    /// Logs the early secrets of a resumption if its early data is accepted, and forgets them
    /// otherwise, as OpenSSL does.
    fn release_early_key_logs(cx: &mut ServerContext<'_>, config: &ServerConfig, accepted: bool) {
        for (label, client_random, mut secret) in core::mem::take(&mut cx.data.early_key_logs) {
            if accepted {
                config.key_log.log(&label, &client_random, &secret);
            }
            zeroize::Zeroize::zeroize(&mut secret);
        }
    }

    fn max_early_data_size(configured: u32) -> usize {
        if configured != 0 {
            configured as usize
        } else {
            // The relevant max_early_data_size may in fact be unknowable: if
            // we (the server) have turned off early_data but the client has
            // a stale ticket from when we allowed early_data: we'll naturally
            // reject early_data but need an upper bound on the amount of data
            // to drop.
            //
            // Use a single maximum-sized message.
            16384
        }
    }

    impl CompleteClientHelloHandling {
        fn check_binder(
            &self,
            suite: &'static Tls13CipherSuite,
            client_hello: &Message<'_>,
            psk: &[u8],
            binder: &[u8],
            external: bool,
        ) -> bool {
            let binder_plaintext = match &client_hello.payload {
                MessagePayload::Handshake { parsed, encoded } => &encoded.bytes()[..encoded
                    .bytes()
                    .len()
                    .saturating_sub(parsed.total_binder_length())],
                _ => unreachable!(),
            };

            let handshake_hash = self
                .transcript
                .hash_given(binder_plaintext);

            let key_schedule = KeyScheduleEarly::new(suite, psk);
            let real_binder = match external {
                true => key_schedule.external_psk_binder_key_and_sign_verify_data(&handshake_hash),
                false => key_schedule.resumption_psk_binder_key_and_sign_verify_data(&handshake_hash),
            };

            ConstantTimeEq::ct_eq(real_binder.as_ref(), binder).into()
        }

        fn attempt_tls13_ticket_decryption(
            &mut self,
            ticket: &[u8],
        ) -> Option<persist::ServerSessionValue> {
            if self.config.stateless_tls13() {
                self.config
                    .ticketer
                    .decrypt(ticket)
                    .and_then(|plain| persist::ServerSessionValue::read_bytes(&plain).ok())
            } else {
                self.config
                    .session_storage
                    .take(ticket)
                    .and_then(|plain| persist::ServerSessionValue::read_bytes(&plain).ok())
            }
        }

        pub(in crate::server) fn handle_client_hello(
            mut self,
            cx: &mut ServerContext<'_>,
            server_key: Option<ActiveCertifiedKey<'_>>,
            chm: &Message<'_>,
            client_hello: &ClientHelloPayload,
            selected_kxg: &'static dyn SupportedKxGroup,
            mut sigschemes_ext: Vec<SignatureScheme>,
        ) -> hs::NextStateOrError<'static> {
            if client_hello.compression_methods.len() != 1 {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::OfferedIncorrectCompressions,
                ));
            }

            sigschemes_ext.retain(SignatureScheme::supported_in_tls13);

            let shares_ext = client_hello
                .key_shares
                .as_ref()
                .ok_or_else(|| {
                    cx.common.send_fatal_alert(
                        AlertDescription::HandshakeFailure,
                        PeerIncompatible::KeyShareExtensionRequired,
                    )
                })?;

            if client_hello.has_keyshare_extension_with_duplicates() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::OfferedDuplicateKeyShares,
                ));
            }

            if client_hello.has_certificate_compression_extension_with_duplicates() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::OfferedDuplicateCertificateCompressions,
                ));
            }

            // The algorithms the client offers, in its order. As in OpenSSL, the first one that we
            // may send and that the application compressed for the chain is used.
            let cert_offer: Vec<CertificateCompressionAlgorithm> = client_hello
                .certificate_compression_algorithms
                .as_deref()
                .unwrap_or_default()
                .to_vec();

            let early_data_requested = client_hello
                .early_data_request
                .is_some();
            cx.data.early_data_offered |= early_data_requested;

            // EarlyData extension is illegal in second ClientHello
            if self.previous_hello.is_some() && early_data_requested {
                return Err({
                    cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::EarlyDataAttemptedInSecondClientHello,
                    )
                });
            }

            // See if there is a KeyShare for the selected kx group.
            let chosen_share_and_kxg = shares_ext.iter().find_map(|share| {
                (share.group == selected_kxg.name()).then_some((share, selected_kxg))
            });

            let Some(chosen_share_and_kxg) = chosen_share_and_kxg else {
                // We don't have a suitable key share.  Send a HelloRetryRequest
                // for the mutually_preferred_group.
                self.transcript.add_message(chm);

                if self.previous_hello.is_some() {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::RefusedToFollowHelloRetryRequest,
                    ));
                }

                // As OpenSSL, the offered PSK is looked at on this ClientHello too. A session that the
                // replay check takes is then gone when the second ClientHello comes, so the retry
                // makes a full handshake. Without the check nothing is removed, and the second
                // ClientHello resumes as before.
                if let Some(psk_offer) = &client_hello.preshared_key_offer {
                    if self.config.max_early_data_size > 0 {
                        claim_psk_before_retry(&self.config, psk_offer);
                    }
                }
                emit_hello_retry_request(
                    &mut self.transcript,
                    self.suite,
                    client_hello.session_id,
                    cx.common,
                    selected_kxg.name(),
                );
                emit_fake_ccs(cx.common);

                let skip_early_data = skip_early_data_size(&self.config);

                let next = Box::new(hs::ExpectClientHello {
                    config: self.config,
                    transcript: HandshakeHashOrBuffer::Hash(self.transcript),
                    #[cfg(feature = "tls12")]
                    session_id: SessionId::empty(),
                    #[cfg(feature = "tls12")]
                    using_ems: false,
                    previous_hello: Some(PreviousClientHello {
                        suite: self.suite.common.suite,
                    }),
                    send_tickets: self.send_tickets,
                    extra_exts: self.extra_exts,
                });

                return if early_data_requested {
                    Ok(Box::new(ExpectAndSkipRejectedEarlyData {
                        skip_data_left: skip_early_data,
                        next,
                    }))
                } else {
                    Ok(next)
                };
            };

            let mut chosen_psk_index = None;
            let mut resumedata = None;
            let mut external_psk = None;

            if let Some(psk_offer) = &client_hello.preshared_key_offer {
                // "A client MUST provide a "psk_key_exchange_modes" extension if it
                //  offers a "pre_shared_key" extension. If clients offer
                //  "pre_shared_key" without a "psk_key_exchange_modes" extension,
                //  servers MUST abort the handshake." - RFC8446 4.2.9
                if client_hello
                    .preshared_key_modes
                    .is_none()
                {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::MissingExtension,
                        PeerMisbehaved::MissingPskModesExtension,
                    ));
                }

                if psk_offer.binders.is_empty() {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::DecodeError,
                        PeerMisbehaved::MissingBinderInPskExtension,
                    ));
                }

                if psk_offer.binders.len() != psk_offer.identities.len() {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::PskExtensionWithMismatchedIdsAndBinders,
                    ));
                }

                let now = self.config.current_time()?;

                let psk_dhe = client_hello
                    .preshared_key_modes
                    .as_ref()
                    .is_some_and(|modes| modes.psk_dhe);
                let finder = self.config.external_psk.clone();

                for (i, psk_id) in psk_offer.identities.iter().enumerate() {
                    // An external PSK is looked for before the identity is tried as a ticket, and
                    // only with psk_dhe_ke. A PSK with the wrong hash function is not used.
                    if let (true, Some(finder)) = (psk_dhe, &finder) {
                        let found = finder.find(&psk_id.identity.0).map_err(|_| {
                            cx.common.send_fatal_alert(
                                AlertDescription::InternalError,
                                Error::General("external PSK callback failed".to_owned()),
                            )
                        })?;

                        if let Some(psk) = found.filter(|psk| {
                            psk.hash() == self.suite.common.hash_provider.algorithm()
                        }) {
                            if !self.check_binder(
                                self.suite,
                                chm,
                                psk.secret(),
                                psk_offer.binders[i].as_ref(),
                                true,
                            ) {
                                return Err(cx.common.send_fatal_alert(
                                    AlertDescription::DecryptError,
                                    PeerMisbehaved::IncorrectBinder,
                                ));
                            }

                            chosen_psk_index = Some(i);
                            external_psk = Some(psk);
                            break;
                        }
                    }

                    let maybe_resume_data = self
                        .attempt_tls13_ticket_decryption(&psk_id.identity.0)
                        .map(|resumedata| {
                            resumedata.set_freshness(psk_id.obfuscated_ticket_age, now)
                        })
                        .filter(|resumedata| {
                            hs::can_resume(self.suite.into(), &cx.data.sni, false, resumedata)
                        });

                    let Some(resume) = maybe_resume_data else {
                        continue;
                    };

                    if !self.check_binder(
                        self.suite,
                        chm,
                        &resume.master_secret.0,
                        psk_offer.binders[i].as_ref(),
                        false,
                    ) {
                        return Err(cx.common.send_fatal_alert(
                            AlertDescription::DecryptError,
                            PeerMisbehaved::IncorrectBinder,
                        ));
                    }

                    chosen_psk_index = Some(i);
                    resumedata = Some(resume);
                    break;
                }
            }

            if !client_hello
                .preshared_key_modes
                .as_ref()
                .map(|offer| offer.psk_dhe)
                .unwrap_or_default()
            {
                debug!("Client unwilling to resume, PSK_DHE_KE not offered");
                self.send_tickets = 0;
                chosen_psk_index = None;
                resumedata = None;
                external_psk = None;
            } else {
                // RFC 9149: if the client sent a ticket_request extension and the
                // server has configured a max, honor the client's request.
                self.send_tickets = if self.config.max_tls13_tickets > 0 {
                    if let Some(req) = &client_hello.ticket_request {
                        let requested = usize::from(if resumedata.is_some() {
                            req.resumption_count
                        } else {
                            req.new_session_count
                        });
                        Ord::min(requested, self.config.max_tls13_tickets)
                    } else {
                        self.config.send_tls13_tickets
                    }
                } else {
                    self.config.send_tls13_tickets
                };
            }

            // As in OpenSSL, a resumed connection sends at most one new ticket.
            if resumedata.is_some() {
                self.send_tickets = self.send_tickets.min(1);
            }

            // As in OpenSSL, the application is asked about a full handshake before anything is sent.
            // Then no ticket is sent. TLS 1.3 gives the answer no forward secrecy flag, as OpenSSL does.
            if resumedata.is_none()
                && self
                    .config
                    .resumption
                    .as_ref()
                    .is_some_and(|resumption| resumption.not_resumable(false))
            {
                self.send_tickets = 0;
            }

            if let Some(resume) = &resumedata {
                cx.data.received_resumption_data = Some(resume.application_data.0.clone());
                cx.common
                    .peer_certificates
                    .clone_from(&resume.client_cert_chain);
            }

            // Only a full handshake, with neither a ticket nor an external PSK, needs a certificate.
            let full_handshake = resumedata.is_none() && external_psk.is_none();
            if full_handshake && server_key.is_none() {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::AccessDenied,
                    Error::General("no server certificate chain resolved".to_owned()),
                ));
            }
            self.transcript.add_message(chm);
            let key_schedule = emit_server_hello(
                &mut self.transcript,
                &self.randoms,
                self.suite,
                cx,
                &client_hello.session_id,
                chosen_share_and_kxg,
                chosen_psk_index,
                resumedata
                    .as_ref()
                    .map(|x| &x.master_secret.0[..])
                    .or(external_psk.as_ref().map(|psk| psk.secret())),
                &self.config,
            )?;
            if !self.previous_hello.is_some() {
                emit_fake_ccs(cx.common);
            }

            if full_handshake {
                cx.common
                    .handshake_kind
                    .get_or_insert(HandshakeKind::Full);
            } else {
                cx.common.handshake_kind = Some(HandshakeKind::Resumed);
            }

            cx.common.external_psk_used = external_psk.is_some();

            let mut ocsp_response = server_key.as_ref().and_then(|key| key.get_ocsp());
            let mut flight = HandshakeFlightTls13::new(&mut self.transcript);
            let doing_early_data = emit_encrypted_extensions(
                &mut flight,
                self.suite,
                cx,
                &mut ocsp_response,
                client_hello,
                chosen_psk_index.zip(resumedata.as_ref()),
                self.extra_exts,
                &self.config,
                self.send_tickets,
            )?;

            let doing_client_auth = if full_handshake {
                let Some(server_key) = server_key.as_ref() else {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::AccessDenied,
                        Error::General("no server certificate chain resolved".to_owned()),
                    ));
                };
                let client_auth = emit_certificate_req_tls13(&mut flight, &self.config)?;

                // Certificate transparency: a timestamp is sent with a certificate, which the precompressed
                // message does not have, so that message is not used when there is one.
                let mut scts: Vec<Option<Vec<u8>>> = Vec::new();
                if let (Some(source), true) = (
                    &self.config.sct_source,
                    client_hello.signed_certificate_timestamp_request.is_some(),
                ) {
                    for (index, cert) in server_key.get_cert().iter().enumerate() {
                        match source.tls13_certificate(cert, index) {
                            Ok(sct) => scts.push(sct),
                            Err(alert) => {
                                return Err(cx.common.send_fatal_alert(
                                    alert,
                                    Error::General("custom extension callback failed".to_owned()),
                                ));
                            }
                        }
                    }
                }

                // A server never compresses on its own: only what the application compressed is sent.
                match precompressed_for(
                    &cert_offer,
                    &self.config.cert_compressors,
                    if scts.iter().any(Option::is_some) { &[] } else { server_key.get_precompressed() },
                    server_key.get_cert(),
                    ocsp_response,
                ) {
                    Some(entry) => {
                        if !emit_precompressed_certificate_tls13(&mut flight, entry) {
                            // As OpenSSL does: a message too long for its 24-bit fields fails the handshake.
                            return Err(cx.common.send_fatal_alert(
                                AlertDescription::InternalError,
                                Error::General("compressed certificate is longer than 24 bits".to_owned()),
                            ));
                        }
                    }
                    None => {
                        if !emit_certificate_tls13(&mut flight, server_key.get_cert(), ocsp_response, &scts) {
                            return Err(cx.common.send_fatal_alert(
                                AlertDescription::InternalError,
                                Error::General("certificate extensions are longer than 65535 bytes".to_owned()),
                            ));
                        }
                    }
                }
                emit_certificate_verify_tls13(
                    &mut flight,
                    cx.common,
                    server_key.get_key(),
                    &sigschemes_ext,
                )?;
                client_auth
            } else {
                false
            };

            // If we're not doing early data, then the next messages we receive
            // are encrypted with the handshake keys.
            // OpenSSL logs the early secrets only when the early data is accepted.
            release_early_key_logs(cx, &self.config, doing_early_data == EarlyDataDecision::Accepted);
            match doing_early_data {
                EarlyDataDecision::Disabled => {
                    key_schedule.set_handshake_decrypter(None, cx.common);
                    cx.data.early_data.reject();
                }
                EarlyDataDecision::RequestedButRejected => {
                    debug!(
                        "Client requested early_data, but not accepted: switching to handshake keys with trial decryption"
                    );
                    key_schedule.set_handshake_decrypter(
                        Some(skip_early_data_size(&self.config)),
                        cx.common,
                    );
                    cx.data.early_data.reject();
                }
                EarlyDataDecision::Accepted => {
                    cx.data
                        .early_data
                        .accept(cx.data.early_data_limit);
                }
            }

            cx.common.check_aligned_handshake()?;
            let key_schedule_traffic =
                emit_finished_tls13(flight, &self.randoms, cx, key_schedule, &self.config);

            if !doing_client_auth && self.config.send_half_rtt_data {
                // Application data can be sent immediately after Finished, in one
                // flight.  However, if client auth is enabled, we don't want to send
                // application data to an unauthenticated peer.
                cx.common
                    .start_outgoing_traffic(&mut cx.sendable_plaintext);
            }

            if doing_client_auth {
                if self
                    .config
                    .cert_decompressors
                    .is_empty()
                {
                    Ok(Box::new(ExpectCertificate {
                        config: self.config,
                        transcript: self.transcript,
                        suite: self.suite,
                        key_schedule: key_schedule_traffic,
                        send_tickets: self.send_tickets,
                        message_already_in_transcript: false,
                    }))
                } else {
                    Ok(Box::new(ExpectCertificateOrCompressedCertificate {
                        config: self.config,
                        transcript: self.transcript,
                        suite: self.suite,
                        key_schedule: key_schedule_traffic,
                        send_tickets: self.send_tickets,
                    }))
                }
            } else if doing_early_data == EarlyDataDecision::Accepted && !cx.common.is_quic() {
                // Not used for QUIC: RFC 9001 §8.3: Clients MUST NOT send the EndOfEarlyData
                // message. A server MUST treat receipt of a CRYPTO frame in a 0-RTT packet as a
                // connection error of type PROTOCOL_VIOLATION.
                Ok(Box::new(ExpectEarlyData {
                    config: self.config,
                    transcript: self.transcript,
                    suite: self.suite,
                    key_schedule: key_schedule_traffic,
                    send_tickets: self.send_tickets,
                }))
            } else {
                Ok(Box::new(ExpectFinished {
                    config: self.config,
                    transcript: self.transcript,
                    suite: self.suite,
                    key_schedule: key_schedule_traffic,
                    send_tickets: self.send_tickets,
                }))
            }
        }
    }

    fn emit_server_hello(
        transcript: &mut HandshakeHash,
        randoms: &ConnectionRandoms,
        suite: &'static Tls13CipherSuite,
        cx: &mut ServerContext<'_>,
        session_id: &SessionId,
        share_and_kxgroup: (&KeyShareEntry, &'static dyn SupportedKxGroup),
        chosen_psk_idx: Option<usize>,
        resuming_psk: Option<&[u8]>,
        config: &ServerConfig,
    ) -> Result<KeyScheduleHandshake, Error> {
        // Prepare key exchange; the caller already found the matching SupportedKxGroup
        let (share, kxgroup) = share_and_kxgroup;
        debug_assert_eq!(kxgroup.name(), share.group);
        let ckx = kxgroup
            .start_and_complete(&share.payload.0)
            .map_err(|err| {
                cx.common
                    .send_fatal_alert(AlertDescription::IllegalParameter, err)
            })?;
        cx.common.kx_state.complete();
        cx.common.record_key_exchange(ckx.group, &ckx.pub_key, &share.payload.0);

        let extensions = Box::new(ServerExtensions {
            key_share: Some(KeyShareEntry::new(ckx.group, ckx.pub_key)),
            selected_version: Some(ProtocolVersion::TLSv1_3),
            preshared_key: chosen_psk_idx.map(|idx| idx as u16),
            ..Default::default()
        });

        let sh = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    legacy_version: ProtocolVersion::TLSv1_2,
                    random: Random::from(randoms.server),
                    session_id: *session_id,
                    cipher_suite: suite.common.suite,
                    compression_method: Compression::Null,
                    extensions,
                }),
            )),
        };

        cx.common.check_aligned_handshake()?;

        let client_hello_hash = transcript.hash_given(&[]);

        trace!("sending server hello {sh:?}");
        transcript.add_message(&sh);
        cx.common.server_random = randoms.server;
        cx.common.send_msg(sh, false);

        // Start key schedule
        let key_schedule_pre_handshake = if let Some(psk) = resuming_psk {
            let early_key_schedule = KeyScheduleEarly::new(suite, psk);
            // The early secrets are logged once the early data is decided. See `release_early_key_logs`.
            let early_logs = EarlySecretLog {
                wanted: config.key_log.will_log("CLIENT_EARLY_TRAFFIC_SECRET")
                    || config.key_log.will_log("EARLY_EXPORTER_SECRET"),
                lines: crate::lock::Mutex::new(Vec::new()),
            };
            early_key_schedule.client_early_traffic_secret(
                &client_hello_hash,
                &early_logs,
                &randoms.client,
                cx.common,
            );
            cx.data.early_key_logs = early_logs
                .lines
                .lock()
                .map(|mut lines| core::mem::take(&mut *lines))
                .unwrap_or_default();

            KeySchedulePreHandshake::from(early_key_schedule)
        } else {
            KeySchedulePreHandshake::new(suite)
        };

        // Do key exchange
        let key_schedule = key_schedule_pre_handshake.into_handshake(ckx.secret);

        let handshake_hash = transcript.current_hash();
        let key_schedule = key_schedule.derive_server_handshake_secrets(
            handshake_hash,
            &*config.key_log,
            &randoms.client,
            cx.common,
        );

        Ok(key_schedule)
    }

    fn emit_fake_ccs(common: &mut CommonState) {
        if common.is_quic() {
            return;
        }
        let m = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::ChangeCipherSpec(ChangeCipherSpecPayload {}),
        };
        common.send_msg(m, false);
    }

    /// Looks up the identities of a PSK offer, in order, until one is found, as the PSK extension
    /// does. A session storage that checks for replay takes the session it finds.
    fn claim_psk_before_retry(config: &ServerConfig, offer: &crate::msgs::handshake::PresharedKeyOffer) {
        for identity in offer.identities.iter() {
            let found = if config.stateless_tls13() {
                config
                    .ticketer
                    .decrypt(&identity.identity.0)
                    .is_some()
            } else {
                config.session_storage.take(&identity.identity.0).is_some()
            };
            if found {
                break;
            }
        }
    }

    fn emit_hello_retry_request(
        transcript: &mut HandshakeHash,
        suite: &'static Tls13CipherSuite,
        session_id: SessionId,
        common: &mut CommonState,
        group: NamedGroup,
    ) {
        let req = HelloRetryRequest {
            legacy_version: ProtocolVersion::TLSv1_2,
            session_id,
            cipher_suite: suite.common.suite,
            extensions: HelloRetryRequestExtensions {
                key_share: Some(group),
                supported_versions: Some(ProtocolVersion::TLSv1_3),
                ..Default::default()
            },
        };

        let m = Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::HelloRetryRequest(req),
            )),
        };

        trace!("Requesting retry {m:?}");
        transcript.rollup_for_hrr();
        transcript.add_message(&m);
        common.send_msg(m, false);
        common.handshake_kind = Some(HandshakeKind::FullWithHelloRetryRequest);
    }

    fn decide_if_early_data_allowed(
        cx: &mut ServerContext<'_>,
        client_hello: &ClientHelloPayload,
        resuming: Option<(usize, &persist::ServerSessionValue)>,
        suite: &'static Tls13CipherSuite,
        config: &ServerConfig,
    ) -> EarlyDataDecision {
        let early_data_requested = client_hello
            .early_data_request
            .is_some();
        let rejected_or_disabled = match early_data_requested {
            true => EarlyDataDecision::RequestedButRejected,
            false => EarlyDataDecision::Disabled,
        };

        let Some((psk_index, resume)) = resuming else {
            // never any early data if not resuming.
            return rejected_or_disabled;
        };

        /* Non-zero max_early_data_size controls whether early_data is allowed at all.
         * We also require stateful resumption. */
        // The configured size is what the server advertises, and what it allows at all.
        let early_data_configured = config.max_early_data_size > 0
            && config.early_data_read
            && (!config.stateless_tls13() || config.early_data_replayable);
        let limit = accepted_early_data_size(resume.early_data_size(), config);

        /* "For PSKs provisioned via NewSessionTicket, a server MUST validate
         *  that the ticket age for the selected PSK identity (computed by
         *  subtracting ticket_age_add from PskIdentity.obfuscated_ticket_age
         *  modulo 2^32) is within a small tolerance of the time since the ticket
         *  was issued (see Section 8)." -- this is implemented in ServerSessionValue::set_freshness()
         *  and related.
         *
         * "In order to accept early data, the server [...] MUST verify that the
         *  following values are the same as those associated with the
         *  selected PSK:
         *
         *  - The TLS version number
         *  - The selected cipher suite
         *  - The selected ALPN [RFC7301] protocol, if any"
         *
         * "In order to accept early data, the server MUST have accepted a PSK
         *  cipher suite and selected the first key offered in the client's
         *  "pre_shared_key" extension."
         *
         * (RFC8446, 4.2.10) */
        let early_data_possible = early_data_requested
            && psk_index == 0
            && resume.is_fresh()
            && Some(resume.version) == cx.common.negotiated_version
            && resume.cipher_suite == suite.common.suite
            && resume.alpn.as_ref().map(|p| &p.0[..]) == cx.common.alpn_protocol.as_deref();

        if early_data_configured
            && early_data_possible
            && limit > 0
            && !cx.data.early_data.was_rejected()
            && match &config.resumption {
                Some(resumption) => resumption.allow_early_data(),
                None => true,
            }
        {
            cx.data.early_data_limit = limit;
            EarlyDataDecision::Accepted
        } else {
            if cx.common.is_quic() {
                // Clobber value set in tls13::emit_server_hello
                cx.common.quic.early_secret = None;
            }

            rejected_or_disabled
        }
    }

    fn emit_encrypted_extensions(
        flight: &mut HandshakeFlightTls13<'_>,
        suite: &'static Tls13CipherSuite,
        cx: &mut ServerContext<'_>,
        ocsp_response: &mut Option<&[u8]>,
        hello: &ClientHelloPayload,
        resuming: Option<(usize, &persist::ServerSessionValue)>,
        extra_exts: ServerExtensionsInput<'static>,
        config: &ServerConfig,
        send_tickets: usize,
    ) -> Result<EarlyDataDecision, Error> {
        let mut ep = hs::ExtensionProcessing::new(extra_exts);
        ep.process_common(
            config,
            cx,
            ocsp_response,
            hello,
            resuming.map(|(_, session)| session),
        )?;

        // A QUIC application may give its transport parameters only now. The hook takes the
        // ServerHello out of the queue and sends it, with the handshake secrets. See
        // `TransportParamsHook`.
        if let Some(hook) = cx.common.quic.hook.clone() {
            let initial = cx.common.quic.take_plaintext_handshake();
            let params = hook
                .server_hello(initial, cx.common)
                .map_err(|alert| {
                    cx.common.send_fatal_alert(
                        alert,
                        Error::General("the transport parameters hook failed".to_owned()),
                    )
                })?;
            ep.set_transport_parameters(crate::quic::server_transport_parameters(
                cx.common.quic.version,
                params,
            ));
        }

        // RFC 9149: echo the expected ticket count if the client sent the extension.
        if hello.ticket_request.is_some() && config.max_tls13_tickets > 0 {
            ep.extensions.ticket_request = Some(ServerTicketRequestHint {
                expected_count: Ord::min(send_tickets, usize::from(u8::MAX)) as u8,
            });
        }

        let early_data = decide_if_early_data_allowed(cx, hello, resuming, suite, config);
        if early_data == EarlyDataDecision::Accepted {
            ep.extensions.early_data_ack = Some(());
        }

        let ee = HandshakeMessagePayload(HandshakePayload::EncryptedExtensions(ep.extensions));

        trace!("sending encrypted extensions {ee:?}");
        flight.add(ee);
        Ok(early_data)
    }

    fn emit_certificate_req_tls13(
        flight: &mut HandshakeFlightTls13<'_>,
        config: &ServerConfig,
    ) -> Result<bool, Error> {
        if !config.verifier.offer_client_auth() {
            return Ok(false);
        }

        let cr = certificate_request_payload(config, &*config.verifier, Vec::new());
        let creq = HandshakeMessagePayload(HandshakePayload::CertificateRequestTls13(cr));

        trace!("Sending CertificateRequest {creq:?}");
        flight.add(creq);
        Ok(true)
    }

    /// Returns false when an entry's extensions are too long for their 16-bit length.
    fn emit_certificate_tls13(
        flight: &mut HandshakeFlightTls13<'_>,
        cert_chain: &[CertificateDer<'static>],
        ocsp_response: Option<&[u8]>,
        scts: &[Option<Vec<u8>>],
    ) -> bool {
        let payload = CertificatePayloadTls13::new_with_sct(cert_chain.iter(), ocsp_response, scts);
        for entry in &payload.entries {
            let mut encoded = Vec::new();
            Codec::encode(&entry.extensions, &mut encoded);
            if encoded.len() - 2 > usize::from(u16::MAX) {
                return false;
            }
        }
        let cert = HandshakeMessagePayload(HandshakePayload::CertificateTls13(payload));

        trace!("sending certificate {cert:?}");
        flight.add(cert);
        true
    }

    /// The precomputed message to send for `cert_chain`: the first algorithm that the client
    /// offers, in its order, that we may send and that has a message for this chain. `None` if there
    /// is none, and then the Certificate message is sent.
    fn precompressed_for<'a>(
        offered: &[CertificateCompressionAlgorithm],
        allowed: &[&'static dyn CertCompressor],
        precompressed: &'a [Arc<compress::PrecompressedCertificate>],
        cert_chain: &[CertificateDer<'static>],
        ocsp_response: Option<&[u8]>,
    ) -> Option<&'a compress::PrecompressedCertificate> {
        if precompressed.is_empty() {
            return None;
        }
        let encoding =
            CertificatePayloadTls13::new(cert_chain.iter(), ocsp_response).get_encoding();
        offered.iter().find_map(|alg| {
            if !allowed.iter().any(|compressor| compressor.algorithm() == *alg) {
                return None;
            }
            precompressed
                .iter()
                .find(|entry| {
                    entry.algorithm() == *alg
                        && entry.applies_to(&encoding)
                })
                .map(|entry| &**entry)
        })
    }

    /// Send `entry`. `false` if its lengths do not fit the message.
    fn emit_precompressed_certificate_tls13(
        flight: &mut HandshakeFlightTls13<'_>,
        entry: &compress::PrecompressedCertificate,
    ) -> bool {
        let Some(payload) = entry.payload() else {
            return false;
        };
        let c = HandshakeMessagePayload(HandshakePayload::CompressedCertificate(payload));

        trace!("sending compressed certificate {c:?}");
        flight.add(c);
        true
    }

    fn emit_certificate_verify_tls13(
        flight: &mut HandshakeFlightTls13<'_>,
        common: &mut CommonState,
        signing_key: &dyn sign::SigningKey,
        schemes: &[SignatureScheme],
    ) -> Result<(), Error> {
        let message = construct_server_verify_message(&flight.transcript.current_hash());

        let signer = signing_key
            .choose_scheme(schemes)
            .ok_or_else(|| {
                common.send_fatal_alert(
                    AlertDescription::HandshakeFailure,
                    PeerIncompatible::NoSignatureSchemesInCommon,
                )
            })?;

        let scheme = signer.scheme();
        let sig = signer.sign(message.as_ref())?;

        let cv = DigitallySignedStruct::new(scheme, sig);

        let cv = HandshakeMessagePayload(HandshakePayload::CertificateVerify(cv));

        trace!("sending certificate-verify {cv:?}");
        flight.add(cv);
        Ok(())
    }

    fn emit_finished_tls13(
        mut flight: HandshakeFlightTls13<'_>,
        randoms: &ConnectionRandoms,
        cx: &mut ServerContext<'_>,
        key_schedule: KeyScheduleHandshake,
        config: &ServerConfig,
    ) -> KeyScheduleTrafficWithClientFinishedPending {
        let handshake_hash = flight.transcript.current_hash();
        let verify_data = key_schedule.sign_server_finish(&handshake_hash);
        cx.common.set_sent_finished(verify_data.as_ref());
        let verify_data_payload = Payload::new(verify_data.as_ref());

        let fin = HandshakeMessagePayload(HandshakePayload::Finished(verify_data_payload));

        trace!("sending finished {fin:?}");
        flight.add(fin);
        let hash_at_server_fin = flight.transcript.current_hash();
        flight.finish(cx.common);

        // Now move to application data keys.  Read key change is deferred until
        // the Finish message is received & validated.
        key_schedule.into_traffic_with_client_finished_pending(
            hash_at_server_fin,
            &*config.key_log,
            &randoms.client,
            cx.common,
        )
    }
}

struct ExpectAndSkipRejectedEarlyData {
    skip_data_left: usize,
    next: Box<hs::ExpectClientHello>,
}

impl State<ServerConnectionData> for ExpectAndSkipRejectedEarlyData {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        /* "The server then ignores early data by skipping all records with an external
         *  content type of "application_data" (indicating that they are encrypted),
         *  up to the configured max_early_data_size."
         * (RFC8446, 14.2.10) */
        if let MessagePayload::ApplicationData(skip_data) = &m.payload {
            if skip_data.bytes().len() <= self.skip_data_left {
                self.skip_data_left -= skip_data.bytes().len();
                return Ok(self);
            }
        }

        self.next.handle(cx, m)
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

/// The CertificateRequest payload that asks for a client certificate. Its context is `context`,
/// which is empty in the handshake and random after it, and its algorithms and names come from
/// `verifier` and `config`.
fn certificate_request_payload(
    config: &ServerConfig,
    verifier: &dyn verify::ClientCertVerifier,
    context: Vec<u8>,
) -> CertificateRequestPayloadTls13 {
    CertificateRequestPayloadTls13 {
        context: PayloadU8::new(context),
        extensions: CertificateRequestExtensions {
            signature_algorithms: Some(verifier.supported_verify_schemes()),
            certificate_compression_algorithms: match config.cert_decompressors.as_slice() {
                &[] => None,
                decomps => Some(
                    decomps
                        .iter()
                        .map(|decomp| decomp.algorithm())
                        .collect(),
                ),
            },
            authority_names: match verifier.root_hint_subjects() {
                &[] => None,
                authorities => Some(authorities.to_vec()),
            },
        },
    }
}

/// Checks the context and the extensions of a client's Certificate message. The context must be
/// `context`, which the handshake makes empty and post-handshake authentication makes the one it
/// sent.
fn check_client_certificate_message(
    common: &mut CommonState,
    certp: &CertificatePayloadTls13<'_>,
    context: &[u8],
) -> Result<(), Error> {
    if certp.context.0.as_slice() != context {
        return Err(common.send_fatal_alert(
            AlertDescription::DecodeError,
            InvalidMessage::InvalidCertRequest,
        ));
    }

    // We don't send any CertificateRequest extensions, so any extensions
    // here are illegal.
    if certp
        .entries
        .iter()
        .any(|e| !e.extensions.only_contains(&[]))
    {
        return Err(PeerMisbehaved::UnsolicitedCertExtension.into());
    }
    Ok(())
}

/// Verifies the chain of a client's Certificate message. Returns the chain, or None when the
/// client sent no certificate and the verifier does not require one.
fn verify_client_chain(
    common: &mut CommonState,
    config: &ServerConfig,
    verifier: &dyn verify::ClientCertVerifier,
    client_cert: CertificateChain<'_>,
) -> Result<Option<CertificateChain<'static>>, Error> {
    let Some((end_entity, intermediates)) = client_cert.split_first() else {
        if !verifier.client_auth_mandatory() {
            debug!("client auth requested but no certificate supplied");
            return Ok(None);
        }

        return Err(common.send_fatal_alert(
            AlertDescription::CertificateRequired,
            Error::NoCertificatesPresented,
        ));
    };

    let now = config.current_time()?;

    // A raw public key is one entry with no intermediates.
    let verified = if common.negotiated_client_cert_type == crate::enums::CertificateType::RawPublicKey {
        if !intermediates.is_empty() {
            return Err(common.send_fatal_alert(
                AlertDescription::BadCertificate,
                Error::General("raw public key with intermediate certificates".to_owned()),
            ));
        }
        verifier.verify_client_raw_key(end_entity, now)
    } else {
        verifier.verify_client_cert(end_entity, intermediates, now)
    };
    verified.map_err(|err| common.send_cert_verify_error_alert(err))?;

    Ok(Some(client_cert.into_owned()))
}

/// Verifies a client's CertificateVerify over `handshake_hash`, which is the transcript before that
/// message.
fn verify_client_verify(
    verifier: &dyn verify::ClientCertVerifier,
    handshake_hash: &hash::Output,
    client_cert: &CertificateChain<'_>,
    sig: &verify::DigitallySignedStruct,
) -> Result<verify::HandshakeSignatureValid, Error> {
    let msg = construct_client_verify_message(handshake_hash);
    verifier.verify_tls13_signature(msg.as_ref(), &client_cert[0], sig)
}

/// Decompresses a client's CompressedCertificate (RFC 8879) and reads the Certificate message in
/// it. Each failure sends the alert that OpenSSL sends.
fn decompress_client_certificate(
    common: &mut CommonState,
    config: &ServerConfig,
    compressed_cert: CompressedCertificatePayload<'_>,
) -> Result<CertificatePayloadTls13<'static>, Error> {
    let selected_decompressor = config
        .cert_decompressors
        .iter()
        .find(|item| item.algorithm() == compressed_cert.alg);

    // As OpenSSL does, an algorithm that we do not accept is an illegal parameter.
    let Some(decompressor) = selected_decompressor else {
        return Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::SelectedUnofferedCertCompression,
        ));
    };

    // rustls's own 64 KiB limit and the application's limit, which is OpenSSL's max_cert_list.
    // Both are checked before anything is allocated.
    let limit = config
        .max_uncompressed_cert_len
        .min(CERTIFICATE_MAX_SIZE_LIMIT);
    if compressed_cert.uncompressed_len as usize > limit {
        return Err(common.send_fatal_alert(
            AlertDescription::BadCertificate,
            PeerMisbehaved::CertCompressionTooLarge,
        ));
    }

    // As OpenSSL does, an empty compressed message is a decoding error.
    if compressed_cert.compressed.0.bytes().is_empty() {
        return Err(common.send_fatal_alert(
            AlertDescription::DecodeError,
            PeerMisbehaved::InvalidCertCompression,
        ));
    }

    let mut decompress_buffer = vec![0u8; compressed_cert.uncompressed_len as usize];
    if let Err(compress::DecompressionFailed) =
        decompressor.decompress(compressed_cert.compressed.0.bytes(), &mut decompress_buffer)
    {
        return Err(common.send_fatal_alert(
            AlertDescription::BadCertificate,
            PeerMisbehaved::InvalidCertCompression,
        ));
    }

    let cert_payload = match CertificatePayloadTls13::read(&mut Reader::init(&decompress_buffer)) {
        Ok(cm) => cm,
        Err(err) => {
            return Err(common.send_fatal_alert(AlertDescription::BadCertificate, err));
        }
    };
    trace!(
        "Client certificate decompressed using {:?} ({} bytes -> {})",
        compressed_cert.alg,
        compressed_cert.compressed.0.bytes().len(),
        compressed_cert.uncompressed_len,
    );

    Ok(cert_payload.into_owned())
}

struct ExpectCertificateOrCompressedCertificate {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
}

impl State<ServerConnectionData> for ExpectCertificateOrCompressedCertificate {
    fn handle<'m>(
        self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        match m.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateTls13(..)),
                ..
            } => Box::new(ExpectCertificate {
                config: self.config,
                transcript: self.transcript,
                suite: self.suite,
                key_schedule: self.key_schedule,
                send_tickets: self.send_tickets,
                message_already_in_transcript: false,
            })
            .handle(cx, m),

            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CompressedCertificate(..)),
                ..
            } => Box::new(ExpectCompressedCertificate {
                config: self.config,
                transcript: self.transcript,
                suite: self.suite,
                key_schedule: self.key_schedule,
                send_tickets: self.send_tickets,
            })
            .handle(cx, m),

            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::Handshake],
                &[
                    HandshakeType::Certificate,
                    HandshakeType::CompressedCertificate,
                ],
            )),
        }
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

struct ExpectCompressedCertificate {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
}

impl State<ServerConnectionData> for ExpectCompressedCertificate {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        self.transcript.add_message(&m);
        let compressed_cert = require_handshake_msg_move!(
            m,
            HandshakeType::CompressedCertificate,
            HandshakePayload::CompressedCertificate
        )?;

        let cert_payload = decompress_client_certificate(cx.common, &self.config, compressed_cert)?;
        let m = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::CertificateTls13(cert_payload),
            )),
        };

        Box::new(ExpectCertificate {
            config: self.config,
            transcript: self.transcript,
            suite: self.suite,
            key_schedule: self.key_schedule,
            send_tickets: self.send_tickets,
            message_already_in_transcript: true,
        })
        .handle(cx, m)
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

struct ExpectCertificate {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
    message_already_in_transcript: bool,
}

impl State<ServerConnectionData> for ExpectCertificate {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        if !self.message_already_in_transcript {
            self.transcript.add_message(&m);
        }
        let certp = require_handshake_msg_move!(
            m,
            HandshakeType::Certificate,
            HandshakePayload::CertificateTls13
        )?;

        // RFC 8446: the certificate_request_context in the client's Certificate
        // must match the one in our CertificateRequest, which we always send
        // empty.  The client applies the mirror-image check to the server's
        // Certificate.
        check_client_certificate_message(cx.common, &certp, &[])?;

        let client_cert = match verify_client_chain(
            cx.common,
            &self.config,
            &*self.config.verifier,
            certp.into_certificate_chain(),
        )? {
            Some(client_cert) => client_cert,
            None => {
                self.transcript.abandon_client_auth();
                return Ok(Box::new(ExpectFinished {
                    config: self.config,
                    suite: self.suite,
                    key_schedule: self.key_schedule,
                    transcript: self.transcript,
                    send_tickets: self.send_tickets,
                }));
            }
        };

        Ok(Box::new(ExpectCertificateVerify {
            config: self.config,
            suite: self.suite,
            transcript: self.transcript,
            key_schedule: self.key_schedule,
            client_cert,
            send_tickets: self.send_tickets,
        }))
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

struct ExpectCertificateVerify {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    client_cert: CertificateChain<'static>,
    send_tickets: usize,
}

impl State<ServerConnectionData> for ExpectCertificateVerify {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        let rc = {
            let sig = require_handshake_msg!(
                m,
                HandshakeType::CertificateVerify,
                HandshakePayload::CertificateVerify
            )?;
            let handshake_hash = self.transcript.current_hash();
            self.transcript.abandon_client_auth();
            verify_client_verify(&*self.config.verifier, &handshake_hash, &self.client_cert, sig)
        };

        if let Err(e) = rc {
            return Err(cx
                .common
                .send_cert_verify_error_alert(e));
        }

        trace!("client CertificateVerify OK");
        cx.common.peer_certificates = Some(self.client_cert);

        self.transcript.add_message(&m);
        Ok(Box::new(ExpectFinished {
            config: self.config,
            suite: self.suite,
            key_schedule: self.key_schedule,
            transcript: self.transcript,
            send_tickets: self.send_tickets,
        }))
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

// --- Process (any number of) early ApplicationData messages,
//     followed by a terminating handshake EndOfEarlyData message ---

struct ExpectEarlyData {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
}

impl State<ServerConnectionData> for ExpectEarlyData {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        match m.payload {
            MessagePayload::ApplicationData(payload) => {
                match cx
                    .data
                    .early_data
                    .take_received_plaintext(payload)
                {
                    true => Ok(self),
                    false => Err(cx.common.send_fatal_alert(
                        AlertDescription::UnexpectedMessage,
                        PeerMisbehaved::TooMuchEarlyDataReceived,
                    )),
                }
            }
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::EndOfEarlyData),
                ..
            } => {
                cx.common.check_aligned_handshake()?;
                self.key_schedule
                    .update_decrypter(cx.common);
                cx.data.early_data.finish();
                self.transcript.add_message(&m);
                Ok(Box::new(ExpectFinished {
                    config: self.config,
                    suite: self.suite,
                    key_schedule: self.key_schedule,
                    transcript: self.transcript,
                    send_tickets: self.send_tickets,
                }))
            }
            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::ApplicationData, ContentType::Handshake],
                &[HandshakeType::EndOfEarlyData],
            )),
        }
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

// --- Process client's Finished ---
fn get_server_session_value(
    suite: &'static Tls13CipherSuite,
    resumption: &KeyScheduleResumption,
    cx: &ServerContext<'_>,
    nonce: &[u8],
    time_now: UnixTime,
    age_obfuscation_offset: u32,
    early_data_size: u32,
) -> persist::ServerSessionValue {
    let version = ProtocolVersion::TLSv1_3;

    let secret = resumption.derive_ticket_psk(nonce);

    let mut value = persist::ServerSessionValue::new(
        cx.data.sni.as_ref(),
        version,
        suite.common.suite,
        secret.as_ref(),
        cx.common.peer_certificates.clone(),
        cx.common.alpn_protocol.clone(),
        cx.data.resumption_data.clone(),
        time_now,
        age_obfuscation_offset,
    );
    value.max_fragment_length = cx.common.max_fragment_length();
    value.early_data_size = early_data_size;
    value
}

struct ExpectFinished {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    send_tickets: usize,
}

/// The next session ticket, for the handshake's flight or after a later authentication. None if the
/// application does not want one.
fn new_ticket_message(
        suite: &'static Tls13CipherSuite,
        cx: &ServerContext<'_>,
        resumption: &KeyScheduleResumption,
        config: &ServerConfig,
) -> Result<Option<HandshakeMessagePayload<'static>>, Error> {
        let secure_random = config.provider.secure_random;
        let nonce = rand::random_vec(secure_random, 32)?;
        let age_add = rand::random_u32(secure_random)?;

        let now = config.current_time()?;

        let plain =
            get_server_session_value(suite, resumption, cx, &nonce, now, age_add, config.max_early_data_size)
                .get_encoding();

        let stateless = config.stateless_tls13();
        let (ticket, lifetime) = if stateless {
            let Some(ticket) = config.ticketer.encrypt(&plain) else {
                return Ok(None);
            };
            (ticket, config.ticketer.lifetime())
        } else {
            let id = rand::random_vec(secure_random, 32)?;
            let stored = config
                .session_storage
                .put(id.clone(), plain);
            if !stored {
                trace!("resumption not available; not issuing ticket");
                return Ok(None);
            }
            (id, config.stateful_ticket_lifetime)
        };

        let mut payload = NewSessionTicketPayloadTls13::new(lifetime, age_add, nonce, ticket);

        if config.max_early_data_size > 0 {
            if !stateless || config.early_data_replayable {
                payload.extensions.max_early_data_size = Some(config.max_early_data_size);
            } else {
                // We implement RFC8446 section 8.1: by enforcing that 0-RTT is
                // only possible if using stateful resumption
                warn!("early_data with stateless resumption is not allowed");
            }
        }

        let t = HandshakeMessagePayload(HandshakePayload::NewSessionTicketTls13(payload));
        trace!("sending new ticket {t:?} (stateless: {stateless})");
        Ok(Some(t))
}

impl State<ServerConnectionData> for ExpectFinished {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        let finished =
            require_handshake_msg!(m, HandshakeType::Finished, HandshakePayload::Finished)?;

        let handshake_hash = self.transcript.current_hash();
        let (key_schedule_before_finished, expect_verify_data) = self
            .key_schedule
            .sign_client_finish(&handshake_hash, cx.common);
        cx.common.set_received_finished(expect_verify_data.as_ref());

        let fin = match ConstantTimeEq::ct_eq(expect_verify_data.as_ref(), finished.bytes()).into()
        {
            true => verify::FinishedMessageVerified::assertion(),
            false => {
                return Err(cx
                    .common
                    .send_fatal_alert(AlertDescription::DecryptError, Error::DecryptError));
            }
        };

        // Note: future derivations include Client Finished, but not the
        // main application data keying.
        self.transcript.add_message(&m);

        // The transcript through the client's Finished, for post-handshake authentication. It is
        // copied before any ticket is added to the transcript.
        let pha_transcript = match cx.common.post_handshake_auth_offered && !cx.common.is_quic() {
            true => Some(self.transcript.snapshot()),
            false => None,
        };

        cx.common.check_aligned_handshake()?;

        let (key_schedule_traffic, resumption) =
            key_schedule_before_finished.into_traffic(self.transcript.current_hash());

        let mut flight = HandshakeFlightTls13::new(&mut self.transcript);
        for _ in 0..self.send_tickets {
            if let Some(ticket) = new_ticket_message(self.suite, cx, &resumption, &self.config)? {
                flight.add(ticket);
            }
        }
        flight.finish(cx.common);

        // Application data may now flow, even if we have client auth enabled.
        cx.common
            .start_traffic(&mut cx.sendable_plaintext);

        Ok(match cx.common.is_quic() {
            true => Box::new(ExpectQuicTraffic {
                key_schedule: key_schedule_traffic,
                _fin_verified: fin,
            }),
            false => Box::new(ExpectTraffic {
                config: self.config,
                suite: self.suite,
                key_schedule: key_schedule_traffic,
                post_handshake: pha_transcript.map(|transcript| PostHandshakeAuth {
                    transcript,
                    resumption,
                    pending: None,
                }),
                _fin_verified: fin,
            }),
        })
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

// --- Process traffic ---

/// Post-handshake client authentication, as RFC 8446 section 4.6.2 describes. It is kept only when
/// the client offered the extension.
struct PostHandshakeAuth {
    /// The transcript through the client's Finished. Each authentication starts from a copy of it.
    transcript: HandshakeHash,
    /// Makes the session tickets that follow an authentication.
    resumption: KeyScheduleResumption,
    /// The authentication in progress, if a request was sent.
    pending: Option<PendingClientAuth>,
}

/// An authentication whose request was sent and whose answer is not complete.
struct PendingClientAuth {
    request: ClientAuthRequest,
    /// The random context of the request. The client's answer must echo it.
    context: Vec<u8>,
    /// The transcript of the answer so far: the base, the request, and the messages that came.
    transcript: HandshakeHash,
    stage: ClientAuthStage,
}

/// The messages of an answer that are still to come. Application data and KeyUpdate may come
/// before the Certificate, and never after it.
enum ClientAuthStage {
    /// Waiting for the Certificate, or for a CompressedCertificate.
    Certificate,
    /// The client sent a chain, and its CertificateVerify is to come.
    Verify { chain: CertificateChain<'static> },
    /// The client's Finished is to come. `chain` is None when the client sent no certificate.
    Finished { chain: Option<CertificateChain<'static>> },
}

struct ExpectTraffic {
    config: Arc<ServerConfig>,
    suite: &'static Tls13CipherSuite,
    key_schedule: KeyScheduleTraffic,
    post_handshake: Option<PostHandshakeAuth>,
    _fin_verified: verify::FinishedMessageVerified,
}

impl ExpectTraffic {
    fn handle_key_update(
        &mut self,
        common: &mut CommonState,
        key_update_request: &KeyUpdateRequest,
    ) -> Result<(), Error> {
        if let Protocol::Quic = common.protocol {
            return Err(common.send_fatal_alert(
                AlertDescription::UnexpectedMessage,
                PeerMisbehaved::KeyUpdateReceivedInQuicConnection,
            ));
        }

        common.check_aligned_handshake()?;

        if common.should_update_key(key_update_request)? {
            self.key_schedule
                .update_encrypter_and_notify(common);
        }

        // Update our read-side keys.
        self.key_schedule
            .update_decrypter(common);
        Ok(())
    }

    /// The stage of the authentication in progress, if any.
    fn pending_stage(&self) -> Option<&ClientAuthStage> {
        self.post_handshake
            .as_ref()?
            .pending
            .as_ref()
            .map(|pending| &pending.stage)
    }

    /// Checks that `payload` may come now. Application data and KeyUpdate may come unless the
    /// client's Certificate has come. The messages of an answer come in their order.
    fn check_incoming(&self, payload: &MessagePayload<'_>) -> Result<(), Error> {
        let allowed = match payload {
            MessagePayload::ApplicationData(_)
            | MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::KeyUpdate(_)),
                ..
            } => matches!(self.pending_stage(), None | Some(ClientAuthStage::Certificate)),
            MessagePayload::Handshake {
                parsed:
                    HandshakeMessagePayload(
                        HandshakePayload::CertificateTls13(_)
                        | HandshakePayload::CompressedCertificate(_),
                    ),
                ..
            } => matches!(self.pending_stage(), Some(ClientAuthStage::Certificate)),
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateVerify(_)),
                ..
            } => matches!(self.pending_stage(), Some(ClientAuthStage::Verify { .. })),
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::Finished(_)),
                ..
            } => matches!(self.pending_stage(), Some(ClientAuthStage::Finished { .. })),
            _ => false,
        };

        match allowed {
            true => Ok(()),
            false => Err(inappropriate_handshake_message(
                payload,
                &[ContentType::ApplicationData, ContentType::Handshake],
                &[
                    HandshakeType::KeyUpdate,
                    HandshakeType::Certificate,
                    HandshakeType::CompressedCertificate,
                    HandshakeType::CertificateVerify,
                    HandshakeType::Finished,
                ],
            )),
        }
    }

    /// Processes one message of the client's answer to a request.
    fn handle_client_auth<'m>(
        &mut self,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> Result<(), Error> {
        let config: &ServerConfig = &self.config;
        let key_schedule = &self.key_schedule;
        let Some(post) = self.post_handshake.as_mut() else {
            return Err(Error::General(
                "no post-handshake client authentication is pending".into(),
            ));
        };
        let MessagePayload::Handshake {
            encoded,
            parsed: HandshakeMessagePayload(payload),
            ..
        } = m.payload
        else {
            return Err(Error::General("expected a handshake message".into()));
        };
        let Some(pending) = post.pending.as_mut() else {
            return Err(Error::General(
                "no post-handshake client authentication is pending".into(),
            ));
        };

        let stage = core::mem::replace(&mut pending.stage, ClientAuthStage::Certificate);
        let completed = match (stage, payload) {
            (
                ClientAuthStage::Certificate,
                payload @ (HandshakePayload::CertificateTls13(_)
                | HandshakePayload::CompressedCertificate(_)),
            ) => {
                pending.transcript.add(encoded.bytes());
                cx.common.client_auth_compressed =
                    matches!(payload, HandshakePayload::CompressedCertificate(_));
                let certp = match payload {
                    HandshakePayload::CertificateTls13(certp) => certp,
                    HandshakePayload::CompressedCertificate(compressed) => {
                        decompress_client_certificate(cx.common, config, compressed)?
                    }
                    _ => unreachable!("checked by the match above"),
                };

                check_client_certificate_message(cx.common, &certp, &pending.context)?;
                let chain = verify_client_chain(
                    cx.common,
                    config,
                    &*pending.request.verifier,
                    certp.into_certificate_chain(),
                )?;
                cx.common.client_auth_answering = true;
                pending.stage = match chain {
                    Some(chain) => ClientAuthStage::Verify { chain },
                    None => ClientAuthStage::Finished { chain: None },
                };
                None
            }
            (ClientAuthStage::Verify { chain }, HandshakePayload::CertificateVerify(sig)) => {
                let handshake_hash = pending.transcript.current_hash();
                let rc = verify_client_verify(
                    &*pending.request.verifier,
                    &handshake_hash,
                    &chain,
                    &sig,
                );
                if let Err(e) = rc {
                    return Err(cx
                        .common
                        .send_cert_verify_error_alert(e));
                }

                trace!("client CertificateVerify OK");
                pending.transcript.add(encoded.bytes());
                pending.stage = ClientAuthStage::Finished { chain: Some(chain) };
                None
            }
            (ClientAuthStage::Finished { chain }, HandshakePayload::Finished(finished)) => {
                // The client's Finished uses the current client traffic secret.
                let handshake_hash = pending.transcript.current_hash();
                let expect_verify_data =
                    key_schedule.sign_current_client_finish(&handshake_hash);
                cx.common
                    .set_received_finished(expect_verify_data.as_ref());

                let matches: bool =
                    ConstantTimeEq::ct_eq(expect_verify_data.as_ref(), finished.bytes()).into();
                if !matches {
                    return Err(cx
                        .common
                        .send_fatal_alert(AlertDescription::DecryptError, Error::DecryptError));
                }

                pending.transcript.add(encoded.bytes());
                cx.common.check_aligned_handshake()?;
                if chain.is_some() || !pending.request.keep_peer_certificates {
                    cx.common.peer_certificates = chain;
                }
                cx.common.client_auth_requested = false;
                cx.common.client_auth_answering = false;
                cx.common.post_handshake_auths = cx.common.post_handshake_auths.saturating_add(1);
                Some(())
            }
            _ => {
                return Err(Error::General(
                    "client authentication message out of order".into(),
                ));
            }
        };

        if completed.is_some() {
            // The answer is complete. The session tickets carry its certificates, and they are
            // made with the resumption secret of the handshake.
            let Some(pending) = post.pending.take() else {
                unreachable!("the pending authentication was checked above")
            };
            let tickets = pending.request.tickets;
            let resumption = &post.resumption;
            send_tickets_after_client_auth(cx, self.suite, resumption, config, tickets)?;
        }
        Ok(())
    }
}

/// Sends `count` session tickets after a post-handshake authentication, as one flight.
fn send_tickets_after_client_auth(
    cx: &mut ServerContext<'_>,
    suite: &'static Tls13CipherSuite,
    resumption: &KeyScheduleResumption,
    config: &ServerConfig,
    count: usize,
) -> Result<(), Error> {
    let mut body = Vec::new();
    for _ in 0..count {
        if let Some(ticket) = new_ticket_message(suite, cx, resumption, config)? {
            ticket.encode(&mut body);
        }
    }
    if !body.is_empty() {
        crate::common_state::send_flight::<true>(cx.common, body);
    }
    Ok(())
}

impl State<ServerConnectionData> for ExpectTraffic {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        self.check_incoming(&m.payload)?;
        let version = m.version;
        match m.payload {
            MessagePayload::ApplicationData(payload) => {
                // It may not come between the parts of a handshake message.
                cx.common.check_aligned_handshake()?;
                cx.common
                    .take_received_plaintext(payload)
            }
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::KeyUpdate(key_update)),
                ..
            } => self.handle_key_update(cx.common, &key_update)?,
            payload => self.handle_client_auth(
                cx,
                Message {
                    version,
                    payload,
                },
            )?,
        }

        Ok(self)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.key_schedule
            .export_keying_material(output, label, context)
    }

    fn extract_secrets(&self) -> Result<PartiallyExtractedSecrets, Error> {
        self.key_schedule
            .extract_secrets(Side::Server)
    }

    fn send_key_update_request(
        &mut self,
        common: &mut CommonState,
        request: KeyUpdateRequest,
    ) -> Result<(), Error> {
        self.key_schedule
            .request_key_update_and_update_encrypter(common, request)
    }

    fn request_client_auth(
        &mut self,
        common: &mut CommonState,
        request: ClientAuthRequest,
    ) -> Result<(), Error> {
        let config: &ServerConfig = &self.config;
        let Some(post) = self.post_handshake.as_mut() else {
            return Err(Error::General(
                "the client did not offer post-handshake client authentication".into(),
            ));
        };
        if post.pending.is_some() {
            return Err(Error::General(
                "a post-handshake client authentication is already pending".into(),
            ));
        }

        if !common.aligned_handshake {
            return Err(Error::General(
                "the client has sent only a part of a handshake message".into(),
            ));
        }
        let context = rand::random_vec(config.provider.secure_random, 32)?;
        let creq = HandshakeMessagePayload(HandshakePayload::CertificateRequestTls13(
            certificate_request_payload(config, &*request.verifier, context.clone()),
        ));

        // The request starts from a copy of the base, and it is encrypted with the current keys.
        let mut transcript = post.transcript.snapshot();
        let mut flight = HandshakeFlightTls13::new(&mut transcript);
        flight.add(creq);
        flight.finish(common);

        post.pending = Some(PendingClientAuth {
            request,
            context,
            transcript,
            stage: ClientAuthStage::Certificate,
        });
        common.client_auth_requested = true;
        Ok(())
    }

    fn into_external_state(self: Box<Self>) -> Result<Box<dyn KernelState + 'static>, Error> {
        Ok(self)
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

impl KernelState for ExpectTraffic {
    fn update_secrets(&mut self, dir: Direction) -> Result<ConnectionTrafficSecrets, Error> {
        self.key_schedule
            .refresh_traffic_secret(match dir {
                Direction::Transmit => Side::Server,
                Direction::Receive => Side::Client,
            })
    }

    fn handle_new_session_ticket(
        &mut self,
        _cx: &mut KernelContext<'_>,
        _message: &NewSessionTicketPayloadTls13,
    ) -> Result<(), Error> {
        unreachable!(
            "server connections should never have handle_new_session_ticket called on them"
        )
    }
}

struct ExpectQuicTraffic {
    key_schedule: KeyScheduleTraffic,
    _fin_verified: verify::FinishedMessageVerified,
}

impl State<ServerConnectionData> for ExpectQuicTraffic {
    fn handle<'m>(
        self: Box<Self>,
        _cx: &mut ServerContext<'_>,
        m: Message<'m>,
    ) -> hs::NextStateOrError<'m>
    where
        Self: 'm,
    {
        // reject all messages
        Err(inappropriate_message(&m.payload, &[]))
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.key_schedule
            .export_keying_material(output, label, context)
    }

    fn into_owned(self: Box<Self>) -> hs::NextState<'static> {
        self
    }
}

impl KernelState for ExpectQuicTraffic {
    fn update_secrets(&mut self, _: Direction) -> Result<ConnectionTrafficSecrets, Error> {
        Err(Error::General(
            "QUIC connections do not support key updates".into(),
        ))
    }

    fn handle_new_session_ticket(
        &mut self,
        _cx: &mut KernelContext<'_>,
        _message: &NewSessionTicketPayloadTls13,
    ) -> Result<(), Error> {
        unreachable!("handle_new_session_ticket should not be called for server-side connections")
    }
}
