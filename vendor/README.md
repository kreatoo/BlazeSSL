# Vendored code

`rustls` is [rustls 0.23.49](https://crates.io/crates/rustls/0.23.49) as published, without `Cargo.lock` and
`Cargo.toml.orig`, and with these changes:

- `src/msgs/deframer/buffers.rs`: read whole records, and keep the buffer between them, while the peer sends a lot.
  rustls reads at most 4 KiB at a time and allocates its buffer again for each record.
- `src/record_layer.rs`, `src/msgs/message/outbound.rs`, `src/msgs/message/mod.rs`, `src/msgs/fragmenter.rs`,
  `src/common_state.rs`, `src/crypto/aws_lc_rs/tls13.rs`, `src/crypto/ring/tls13.rs`, `src/client/client_conn.rs`,
  `src/client/builder.rs`, `src/server/server_conn.rs`, `src/server/builder.rs`: pad TLS 1.3 records to block sizes, as
  OpenSSL's `tls13_add_record_padding` does, for `SSL_set_block_padding_ex`. `ClientConfig` and `ServerConfig` have
  `block_padding` and `handshake_padding`, which are 0 by default, so nothing changes unless they are set. The record
  layer sets each `OutboundPlainMessage::padding`, which the TLS 1.3 encrypters write after the content type. TLS 1.2
  records have none.
- `src/webpki/verify.rs`: add `verify_tls12_signature_with_raw_key`, like the function that rustls has for TLS 1.3.
  With a certificate, webpki refuses those of X.509 version 1, which OpenSSL accepts.
- `src/enums.rs`: count the `rsa_pss_pss_*` signature schemes as RSA, so that they work in TLS 1.2.
- `src/server/tls12.rs`: send `handshake_failure` to a client without the certificate that we need. TLS 1.2 does not have
  `certificate_required`.
- `src/client`: add `ResolvesClientCert::has_failed`, for when the application's callback for a certificate fails.
- `src/common_state.rs`: add `send_application_alert`, for when a callback fails after the handshake. Allow a fatal alert
  after a `close_notify`, which stopped debug builds.
- `src/common_state.rs`, `src/conn.rs`, `src/tls13/key_schedule.rs`, `src/client/hs.rs`, `src/client/tls13.rs`,
  `src/server/hs.rs`, `src/server/tls12.rs`, `src/server/tls13.rs`: keep the client and server randoms in `CommonState`,
  and read them with `client_random()` and `server_random()`, for `SSL_get_client_random` and `SSL_get_server_random`.
  Add `refresh_traffic_keys_not_requested`, which sends a `KeyUpdate` that does not ask the peer to update, for
  `SSL_KEY_UPDATE_NOT_REQUESTED`, and `key_update_answer_pending`, which says whether a `KeyUpdate` that answers the peer
  is still to be written. `refresh_traffic_keys` does what it did.

- `src/server/server_conn.rs`, `src/server/builder.rs`, `src/lib.rs`, `src/msgs/handshake.rs`, `src/server/tls12.rs`,
  `src/server/tls13.rs`: the `ServerResumption` trait, and `ServerConfig::resumption`, which is `None` by default, so
  nothing changes unless it is set. Its `not_resumable` method is asked for each full TLS 1.2 or TLS 1.3 handshake before
  ServerHello, before the session ID is chosen, as OpenSSL's `not_resumable_session_cb` is. A `true` answer sends no ticket and no session ID
  acknowledgement, and the TLS 1.3 server sends no tickets. Its `session_id` method chooses the session ID of a TLS 1.2
  session, which must be 1 to 32 bytes (`SessionId::from_bytes`), or says that none is made, because a ticket is expected.
  A resumed TLS 1.3 connection sends at most one new ticket, as OpenSSL does. `tls12.rs` also shows an empty ticket
  extension to the ticketer, as OpenSSL shows `SSL_TICKET_EMPTY`; the answer is not used.

- `src/psk.rs` (new), `src/lib.rs`, `src/common_state.rs`, `src/tls13/key_schedule.rs`, `src/client/{builder,client_conn,hs,tls13}.rs`,
  `src/server/{builder,server_conn,hs,tls13}.rs`: external pre-shared keys for TLS 1.3, as in RFC 8446 section 4.2.11, with
  `psk_dhe_ke` only and no early data. `ClientConfig::external_psk` and `ServerConfig::external_psk` are `None` by default,
  so nothing changes unless they are set. The identity is offered as it is, and the binder key has the label "ext binder".
  A server without a certificate can authenticate with a PSK: the certificate resolver is asked first, and its `None` is an
  error only when no PSK is chosen. `CommonState::external_psk_used` says whether a PSK authenticated the handshake.
  A client with ECH refuses an external PSK, which has no key schedule with ECH.

- `src/psk.rs`, `src/msgs/handshake.rs`, `src/msgs/handshake_test.rs`, `src/tls12/mod.rs`, `src/suites.rs`,
  `src/builder.rs`, `src/common_state.rs`, `src/crypto/aws_lc_rs/{mod,tls12}.rs`, `src/crypto/ring/{mod,tls12}.rs`,
  `src/client/{hs,tls12}.rs`, `src/client/test.rs`, `src/server/{hs,tls12}.rs`: TLS1.2 pre-shared keys, as in RFC 4279
  (`TLS_PSK_WITH_*`), RFC 5489 (`TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256`) and RFC 7905 (ChaCha20 for PSK). The
  suites are in `crypto::{aws_lc_rs,ring}::cipher_suite` and in no default list, so the application must list them. A
  client offers them only when `OffersExternalPsk::offers_tls12` is true, and a server chooses them only when
  `FindsExternalPsk::accepts_tls12` is true, and then needs no certificate. The PSK is `Tls12Psk` on the client, and
  `find_tls12` on the server; the premaster secret is built as in RFC 4279 section 2. A PSK suite sends no
  `Certificate`, `CertificateRequest` or `CertificateVerify`, and its `ServerKeyExchange` is unsigned. No PSK session is
  stored and no ticket is issued for it. `CommonState::external_psk_used`, `tls12_psk_identity` and `tls12_psk_hint`
  say what happened. The `ServerKeyExchange` and `ClientKeyExchange` carry `KeyExchangeAlgorithm::PSK` and `ECDHE_PSK`
  parameters. The certificate path refuses a PSK suite, and the PSK path creates the `ServerCertVerified` and
  `HandshakeSignatureValid` assertions only after it has checked that the suite is a PSK suite that was offered.
  `ServerKeyExchange::dss` is `None` for PSK suites.

- `src/msg_trace.rs` (new), `src/common_state.rs`, `src/conn.rs`, `src/record_layer.rs`, `src/server/hs.rs`,
  `src/server/server_conn.rs`, `src/lib.rs`: the events of OpenSSL's message callback. Record headers, the content type that
  a TLS 1.3 record hides, handshake messages, change_cipher_spec and alerts are kept while `CommonState::set_message_trace`
  is on, and `take_message_events` returns them. Application data is not kept. The records that were queued before tracing
  started, such as a client's ClientHello, are noted when it starts. `CommonState::set_message_trace_version` gives the
  version before negotiation. `Acceptor` and `Accepted` have the same two functions for the ClientHello. Nothing is kept,
  and nothing is copied, unless tracing is on.
- `src/common_state.rs`, `send_flight`: with a message callback, a flight is sent message by message, each with its own
  records, as OpenSSL writes them. Without one, the flight is one message, as before.
- `src/client/tls13.rs`, `src/common_state.rs`: with a message callback, the TLS 1.3 middlebox compatibility
  change_cipher_spec of a client that does not send early data is sent with the client's next message, not right after
  the ServerHello. This is `pending_middlebox_ccs`. Without one, it is sent as before.
- `src/common_state.rs`, `src/msg_trace.rs`, `src/record_layer.rs`: `CommonState::set_openssl_before_3_5`. For OpenSSL 3.0
  to 3.4, a TLS 1.3 middlebox change_cipher_spec that is read is not reported to the message callback, and the padding
  callback applies to every record while it is set. Nothing changes unless it is called.
- `src/record_layer.rs`, `src/common_state.rs`: `CommonState::set_record_padding_callback`, a callback that gives the padding
  of each TLS 1.3 record, for `SSL_set_record_padding_callback`. It replaces the block padding, as OpenSSL does, and it is
  called only from the encryption of a record. It applies to the keys that are installed while it is set. The estimate of a
  record's length, which the unbuffered API uses, gives the most padding that the callback can ask for, and calls nothing.
  Nothing changes unless a callback is set.
- `src/common_state.rs`, `src/client/tls12.rs`, `src/client/tls13.rs`, `src/server/tls12.rs`, `src/server/tls13.rs`: keep the
  `verify_data` of our last `Finished` and of the peer's in `CommonState`, and read them with `sent_finished()` and
  `received_finished()`, for `SSL_get_finished` and `SSL_get_peer_finished`. Nothing else reads them.

- `src/max_fragment.rs` (new), `src/lib.rs`, `src/common_state.rs`, `src/record_layer.rs`, `src/error.rs`,
  `src/conn/kernel.rs`, `src/msgs/handshake.rs`, `src/msgs/persist.rs`, `src/client/{builder,client_conn,hs,tls12,tls13}.rs`,
  `src/server/{hs,tls12,tls13}.rs`: the maximum fragment length extension of RFC 6066, for `SSL_set_tlsext_max_fragment_length`.
  The client offers `ClientConfig::max_fragment_length`, which is `None` by default. The server echoes the code in
  `ServerHello` (TLS 1.2) and in `EncryptedExtensions` (TLS 1.3). The client refuses an echo that it did not offer. A
  code in force sets the largest fragment that we send, and the largest content that we accept (`record_overflow`
  otherwise). A resumed session keeps its code: `ServerSessionValue` has it as its last byte, and the client's session
  values have a field for it. Nothing changes unless a code is set.

- `src/common_state.rs`: `take_fatal_alert`, which gives the last fatal alert that was queued, so that the application
  can be told about it once it is written, for `SSL_CTX_set_info_callback`. Nothing else reads it.

- `src/compress.rs`, `src/crypto/signer.rs`, `src/server/{common,server_conn,builder,tls13}.rs`, `src/client/{client_conn,builder,tls13}.rs`, `src/error.rs`: certificate compression for the messages that the application compresses, for `SSL_compress_certs` and its relatives. `PrecompressedCertificate` is a compressed Certificate message made in advance. `PrecompressedCertificate::compress_chain` makes one from a chain, and it is sent only with that chain. `from_application` keeps data as it is, and it is sent with its key whatever it holds. `CertifiedKey::precompressed` holds them, and it is empty by default. A server sends one only when the client offers its algorithm, the algorithm is in `ServerConfig::cert_compressors`, and the message applies. A server no longer compresses on its own, which rustls did on demand. BlazeSSL is the only user of this copy, so nothing else changes. A client chooses its compression for a client certificate from the server's list, in the server's order, as OpenSSL does. `ServerConfig::max_uncompressed_cert_len` and `ClientConfig::max_uncompressed_cert_len` give an application limit, which is `usize::MAX` by default, in addition to the 64 KiB limit of rustls. A compressed message is checked in this order: the algorithm (an algorithm that is not offered is `illegal_parameter`, `SelectedUnofferedCertCompression`), the limit (`CertCompressionTooLarge`), an empty message (`decode_error`), then the decompression (`InvalidCertCompression`). `PeerMisbehaved` has the new variant `CertCompressionTooLarge`.

- `src/common_state.rs`, `send_fatal_alert`: a fatal alert sent before the client's flight drops the pending middlebox change_cipher_spec, as OpenSSL does. OpenSSL writes that message only after the server's Finished.

- `src/compress.rs`, `src/server/tls13.rs`: lengths are `usize`. `PrecompressedCertificate::payload` gives `None` when a length does not fit 24 bits, and the server then fails the handshake with `internal_error`, as OpenSSL does.

- `src/client/client_conn.rs`, `src/client/builder.rs`, `src/client/hs.rs`, `src/client/tls13.rs`, `src/server/server_conn.rs`, `src/server/builder.rs`, `src/server/tls12.rs`, `src/server/tls13.rs`, `src/msgs/handshake.rs`, `src/msgs/handshake_test.rs`, `src/lib.rs`: the `signed_certificate_timestamp` extension (RFC 6962), for `SSL_set_ct_validation_callback` and `SSL_CTX_add_custom_ext` with type 18. `ClientConfig::sct_receiver` is `None` by default. When it is set, the ClientHello asks for the timestamps, and each one that the server sends (in a TLS 1.2 ServerHello, or in a TLS 1.3 Certificate entry) goes to `SctReceiver::received`. A TLS 1.3 EncryptedExtensions with the extension is refused, as OpenSSL refuses it. A timestamp that arrives without a receiver is refused as unsolicited. `ServerConfig::sct_source` is `None` by default. When it is set and the ClientHello asked, `ServerSctSource` gives the extension for a TLS 1.2 ServerHello (not on resumption when asked to skip it) and for each certificate of a TLS 1.3 Certificate. A certificate with a timestamp is not sent in a precompressed message. The extension's payloads are kept as raw bytes. Nothing changes unless one of the two is set. The TLS 1.2 ServerHello and each TLS 1.3 Certificate entry must fit their 16-bit extension length, or the handshake fails with `internal_error`: `src/server/tls12.rs` and `src/server/tls13.rs` (`emit_certificate_tls13`) check the encoded size, where the codec would otherwise wrap it.
- `src/verify.rs`, `src/common_state.rs`, `src/client/tls12.rs`, `src/client/tls13.rs`: `ServerCertVerifier::alert_after_verify`, which is `None` by default. After the certificate is accepted, a verifier can ask for a fatal alert, which is sent while the handshake goes on, as OpenSSL sends it for a failed certificate transparency check without `SSL_VERIFY_PEER`. `CommonState::send_alert_keep_handshake` writes it. Nothing changes unless a verifier returns an alert.

- `src/client/client_conn.rs`, `src/client/tls13.rs`, `src/client/ech.rs`: Encrypted Client Hello for BlazeSSL, for
  `SSL_set1_echstore`, `SSL_ech_get1_status` and `SSL_ech_get1_retry_config`. `ClientConfig::ech_mode` is public, so that
  an application can set a mode after the builder, which does not restrict the connection to TLS 1.3 for GREASE, as
  `ConfigBuilder::with_ech` does. `ClientConnection::ech_retry_configs` gives the retry configurations that the server
  sent, as an encoded ECHConfigList. They are kept when a rejected offer or a GREASE offer gets
  them. `ClientConnection::ech_retry_authenticated` says whether the server is authenticated up to its `Finished`, and
  they must not be used before. A server that rejects an offer cannot resume, and may choose from the outer ALPN list. `EchConfig::public_name` gives the public name of the selected
  configuration, and `EchConfig::outer_name` gives the outer server name, which is the one that the application set or
  else the public name. `EchConfig::with_outer_name` sets it, and the certificate of a rejected offer is checked against
  it. `EchConfig::with_outer_alpn` sets an outer ALPN list, and the inner hello then keeps its own list, which is not
  compressed. `EchConfig::with_random_config_id` sends a random config ID that differs from the configured one.
  `encode_retry_configs` encodes the list. Nothing changes unless a mode is set.

- `src/quic.rs`, `src/server/tls13.rs`, `src/server/test.rs`: `TransportParamsHook`, and `ServerConnection::set_transport_params_hook`,
  for the transport parameters that a QUIC server gives late, as OpenSSL allows until the `EncryptedExtensions`. rustls calls
  the hook once, after it has made the ServerHello and the handshake keys, and before it makes the `EncryptedExtensions`. The
  hook takes the queued Initial data, which is the ServerHello, sees the connection as it is then, and returns the parameters to send, or an alert that fails the
  handshake. It is not called for a `HelloRetryRequest`. `write_hs` now gives the handshake key change before an encrypted
  message even when the queue starts with one, which the hook can make. Without a hook, nothing changes.
  `server_transport_parameters` builds the extension for both ways.

`git log vendor/rustls` shows them. The first commit there is the published crate. To update rustls, replace the
directory with the new release in one commit, and apply the changes that are still needed in the next.

- `src/cert_type.rs` (new), `src/common_state.rs`, `src/verify.rs`, `src/client/{client_conn,common,hs,tls12,tls13}.rs`,
  `src/server/{hs,server_conn,tls12,tls13}.rs`, `src/lib.rs`: raw public keys, RFC 7250, with lists of certificate types.
  `ServerCertVerifier::server_certificate_types`, `ClientCertVerifier::client_certificate_types`,
  `ResolvesServerCert::server_certificate_types` and `ResolvesClientCert::client_certificate_types` return the list
  that an application configured, most preferred first, or `None`. `resolve_for_type` and `verify_*_raw_key` get the
  negotiated type. Their defaults call `resolve`, `verify_server_cert` and `verify_client_cert`, so other users see no
  change. The lists are reconciled as OpenSSL's `reconcile_cert_type` does it in `ssl/statem/extensions_srvr.c`: the
  server's list has the priority for `server_certificate_type`, the client's for `client_certificate_type`.
  `CommonState::negotiated_server_certificate_type` and `negotiated_client_certificate_type` give the result. A
  configured list is used in TLS 1.3 and 1.2 alike. Without one, a server ignores the client's cert type extensions and
  sends X.509, as OpenSSL does. A server used to refuse a client that offered only raw keys, and now it does not.
  A raw key is never compressed. Nothing changes unless a list is configured.

- `src/server/server_conn.rs`, `src/server/tls13.rs`, `src/server/builder.rs`, `src/tls13/key_schedule.rs`: early data (0-RTT) with OpenSSL's rules, for `SSL_read_early_data` and `SSL_write_early_data`. `ServerConfig` has `early_data_read` (`false` by default, so early data is refused), `recv_max_early_data` (`usize::MAX` by default: the limit of `max_early_data_size`), `early_data_replayable` (`false` by default), and `stateful_tls13_tickets` (`false` by default). A TLS 1.3 server uses `session_storage` for its tickets when `stateful_tls13_tickets` is set, and then tickets are single-use, as OpenSSL's stateful tickets are. The TLS 1.2 tickets still come from `ticketer`. Early data is accepted with a stateless ticket only when `early_data_replayable` is set. `ServerResumption::allow_early_data` (`true` by default) is asked last, as OpenSSL's `allow_early_data_cb` is. Rejected early data is skipped up to `recv_max_early_data`. `ServerConnection::is_early_data_accepted`, `is_early_data_offered` and `is_early_data_pending` give the state, and the end of the early data is recorded by EndOfEarlyData. The key schedule logs `EARLY_EXPORTER_SECRET` as OpenSSL does (`SecretKind::EarlyExporterSecret`). A client's `ClientConfig::enable_early_data` is set by BlazeSSL, not here. Nothing changes for a configuration that does not set these fields.

- `src/msgs/persist.rs`, `src/client/hs.rs`, `src/client/tls13.rs`, `src/conn/kernel.rs`, `src/server/tls13.rs`,
  `src/server/server_conn.rs`, `src/server/builder.rs`, `src/server/test.rs`: early data for BlazeSSL, as OpenSSL 3.x
  has it. A stored TLS 1.3 client ticket keeps the ALPN protocol of its connection (`Tls13ClientSessionValue::alpn`,
  from `KernelContext::alpn`). A server that selects another protocol than the ticket's fails the handshake with
  "early data with another ALPN protocol" (`extensions_clnt.c` 1737 and 2103). `Tls13ClientSessionValue` is `Clone`,
  and `set_epoch` sets the time that its ticket age is measured from, which BlazeSSL sets from the session's time. The
  age on the wire is one second less than the difference, as OpenSSL's `tls_construct_ctos_psk` does, and a TLS 1.3
  ticket whose age is more than its lifetime hint is not offered (`is_too_old`). A TLS 1.2 ticket is judged as before.
  A server's early data is judged with `recv_max_early_data`: it skips rejected records within `recv_max_early_data`
  plus `EARLY_DATA_CIPHERTEXT_OVERHEAD` (104 bytes, `ssl_local.h`), as OpenSSL's `ossl_early_data_count_ok` does.
- `src/common_state.rs`, `src/client/tls13.rs`, `src/client/tls12.rs`, `src/server/tls13.rs`, `src/server/tls12.rs`:
  `CommonState::own_key_share` and `peer_key_share`, which give the group and the public key shares of the key
  exchange, for `SSL_get_tmp_key` and `SSL_get_peer_tmp_key`. `record_key_exchange` keeps one copy of each share when
  a key exchange is made, which is two small allocations per handshake. It does not change the key exchange. The
  private keys are not kept. A resumption without a key exchange has no shares.
- `src/crypto/aws_lc_rs/p521.rs` (new), `src/crypto/aws_lc_rs/mod.rs`: the secp521r1 key exchange group, ECDH on P-521 with
  aws-lc-rs, as `kx_group::SECP521R1`. `kx.rs` has the other ECDH groups, but it is shared with ring, and ring has no P-521.
  The group checks that the peer's point is uncompressed and of 133 bytes. The AWS-LC engine lists it, and the ring engine
  does not. Nothing else changes. The hybrid groups, including SECP384R1MLKEM1024, were already exported by `kx_group`.
- `src/error.rs`: `PeerMisbehaved::SignedHandshakeWithUnofferedCurve`, for BlazeSSL's verifier. In TLS 1.2, OpenSSL refuses an
  ECDSA key on a curve that is not one of the offered groups.
- Post-handshake client authentication (RFC 8446 section 4.6.2), as OpenSSL does it. `ClientConfig::post_handshake_auth`
  is `false` by default. When it is `true`, TLS 1.3 connections send the empty `post_handshake_auth` extension, which
  is not sent with QUIC. `ServerConnection::request_client_auth` (with `ClientAuthRequest`) queues a
  `CertificateRequest` with a random 32 byte context, encrypted with the current traffic keys, and
  `ServerConnection::offers_post_handshake_auth` says whether the client offered the extension. The client answers at
  once with its Certificate, CertificateVerify and Finished, and the answer uses the current client traffic secret. No
  key changes. The transcript of an answer starts from a copy of the hash through the client's Finished
  (`HandshakeHash::snapshot`, as OpenSSL's `pha_dgst`). Tickets and KeyUpdates are not in it. The server keeps a copy of
  the resumption secret only when the client offered the extension. The server accepts application data and KeyUpdate
  between its request and the answer, and nothing but the Certificate, CertificateVerify and Finished after a
  Certificate. A wrong context is a decode error, as OpenSSL sends. `CommonState::post_handshake_auths` and
  `client_auth_pending` count the authentications. The answer is judged by the verifier of the request, and after a
  good answer the server sends the tickets that the request asks for, with the original resumption secret.
  Changed: `src/client/{builder,client_conn,hs,tls13,test}.rs`, `src/server/{hs,server_conn,tls13,test}.rs`,
  `src/common_state.rs`, `src/hash_hs.rs`, `src/tls13/key_schedule.rs`, `src/msgs/handshake.rs`, `src/lib.rs`. The
  handshake's certificate checks and decompression are now shared helpers in `src/server/tls13.rs`.

- `src/crypto/cipher.rs`, `src/tls12/mod.rs`, `src/crypto/aws_lc_rs/{mod,tls12}.rs`, `src/crypto/ring/hash.rs`: MAC keys for
  TLS 1.2 suites that are not AEAD, for the CBC suites. `Tls12AeadAlgorithm::mac_key_len` is zero by default, so nothing
  changes for AEAD suites. When it is not zero, the key block starts with the client's and then the server's MAC key,
  in the order of RFC 5246 section 6.3, and each direction's MAC key is the `iv` argument of the encrypter, the
  decrypter and `extract_keys`. The fixed IV is then empty. This is needed because an AEAD key holds at most 32 bytes,
  and a MAC key can be 48. `crypto::aws_lc_rs::hash` and `crypto::aws_lc_rs::tls12` are public, with `SHA256`,
  `SHA384`, `PRF_SHA256` and `PRF_SHA384`, so that BlazeSSL's engine can build the CBC suites from the same hash and
  PRF values. The ring copy of `hash.rs` is shared by path, so it allows `unreachable_pub`. The key block is zeroized.

`ci/rustls-tests.sh` runs rustls's own unit tests on this copy. Run it after each change here.
