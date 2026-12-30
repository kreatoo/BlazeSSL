# Vendored code

`rustls` is [rustls 0.23.49](https://crates.io/crates/rustls/0.23.49) as published, without `Cargo.lock` and
`Cargo.toml.orig`, and with these changes:

- `src/msgs/deframer/buffers.rs`: read whole records, and keep the buffer between them, while the peer sends a lot.
  rustls reads at most 4 KiB at a time and allocates its buffer again for each record.
- `src/webpki/verify.rs`: add `verify_tls12_signature_with_raw_key`, like the function that rustls has for TLS 1.3.
  With a certificate, webpki refuses those of X.509 version 1, which OpenSSL accepts.
- `src/enums.rs`: count the `rsa_pss_pss_*` signature schemes as RSA, so that they work in TLS 1.2.
- `src/server/tls12.rs`: send `handshake_failure` to a client without the certificate that we need. TLS 1.2 does not have
  `certificate_required`.
- `src/client`: add `ResolvesClientCert::has_failed`, for when the application's callback for a certificate fails.
- `src/common_state.rs`: add `send_application_alert`, for when a callback fails after the handshake. Allow a fatal alert
  after a `close_notify`, which stopped debug builds.

`git log vendor/rustls` shows them. The first commit there is the published crate. To update rustls, replace the
directory with the new release in one commit, and apply the changes that are still needed in the next.
