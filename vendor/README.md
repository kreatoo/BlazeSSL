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

`git log vendor/rustls` shows them. The first commit there is the published crate. To update rustls, replace the
directory with the new release in one commit, and apply the changes that are still needed in the next.
