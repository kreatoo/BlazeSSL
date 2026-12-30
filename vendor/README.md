# Vendored code

`rustls` is [rustls 0.24.0-dev.4](https://crates.io/crates/rustls/0.24.0-dev.4) as published, without `Cargo.lock` and
`Cargo.toml.orig`, and with these changes:

- `src/webpki/verify.rs`: add `verify_tls12_signature_with_raw_key`. With a certificate, webpki refuses those of X.509
  version 1, which OpenSSL accepts. For TLS 1.3, `verify_tls13_signature` takes a raw key already.
- `src/verify.rs`: add `SignatureVerificationInput::new`, to give it such a key.
- `src/crypto/enums.rs`: count the `rsa_pss_pss_*` signature schemes as RSA, so that they work in TLS 1.2.
- `src/server/tls12.rs`: send `handshake_failure` to a client without the certificate that we need. TLS 1.2 does not have
  `certificate_required`.
- `src/server/tls13.rs`, `src/server/config.rs`: add `ServerCredentialResolver::hello_retried`. OpenSSL calls the callback
  for the certificate status again for a second client hello.
- `src/server/mod.rs`: make `ServerSessionKey::new` public, for our tests.
- `src/client`: add `ClientCredentialResolver::has_failed`, for when the application's callback for a certificate fails.
  Add `Tls13Session::max_early_data_size`, `Tls12Session::session_id`, and `ticket` and `lifetime_hint` for
  both.
- `src/server/tls12.rs`: let the store keep a session for longer than 24 hours, as with 0.23.
- `src/conn/mod.rs`: add `NeedsInput::into_connection`, so that a server can continue as a `Connection` after it has
  chosen its configuration.
- `src/conn/send.rs`: add `send_application_alert`, for when a callback fails, also after a `close_notify`. Let the limit
  for fragments count the data and not what encryption adds, as OpenSSL does, so that 16 KiB fit in one record. Do not
  refuse data after a `close_notify`: `SSL_write` does that, except where OpenSSL does not.

`git log vendor/rustls` shows them. The first commit for a version there is the published crate. To update rustls, replace
the directory with the new release in one commit, and apply the changes that are still needed in the next.
