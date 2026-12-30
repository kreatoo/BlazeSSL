# BlazeSSL plan

BlazeSSL builds drop-in `libssl.so.3` and `libssl.so.4` libraries from one source tree. rustls runs the
TLS protocol. The system libcrypto stays in place and handles certificates and private keys.

It is a fork of [rustls-openssl-compat](https://github.com/rustls/rustls-openssl-compat), which provides
part of `libssl.so.3`. Upstream history is kept so fixes can be merged in both directions.

## Targets

| Library | OpenSSL releases | Functions | Symbol versions |
|---|---|---:|---|
| `libssl.so.3` | 3.0 to 3.6 | 607 | `OPENSSL_3.0.0`, `3.2.0`, `3.3.0`, `3.4.0`, `3.5.0` |
| `libssl.so.4` | 4.0 and 4.1 | 628 | `OPENSSL_4.0.0` |

588 functions are common to both. Linux on x86-64 and arm64 comes first.

## Phases

| Phase | Work | Finished when |
|---|---|---|
| 0. Fork | Both builds, test containers, CI | Upstream's tests pass on both builds |
| 1. Repair the base | Callback safety, certificate checks, error reporting, cipher settings, `SSL_ctrl` | A first benchmark runs on both builds |
| 2. First programs | 17 functions: PostgreSQL, libpq, Redis, Valkey, memcached, MariaDB client | Their own TLS tests pass on both builds |
| 3. Servers and languages | 143 functions: HAProxy, Apache, nginx, PHP, Python, Ruby, Node.js | Same, program by program |
| 4. Benchmark and harden | Full OpenSSL comparison, fuzzing, packages | Results on arm64 and x86-64 |
| 5. The tail | 106 functions: Postfix, stunnel, Perl's Net::SSLeay; DTLS | Optional |

The function counts come from scanning 38 real programs. See `docs/research/consumer-usage-4.md`.

## Status

Phases 0, 1 and 2 are finished. Every row below is the output of `ci/test.sh` on x86-64.

| System | OpenSSL | Exported functions | Unit tests | Integration tests | Programs that load |
|---|---|---:|---:|---:|---|
| Ubuntu 24.04 | 3.0 | 607 of 607 | 83 of 83 | 43 of 43 | nginx, haproxy, curl, python3, openssl |
| Debian 13 | 3.5 | 607 of 607 | 83 of 83 | 43 of 43 | nginx, haproxy, curl, python3, openssl |
| Ubuntu 26.10 | 4.0 | 628 of 628 | 83 of 83 | 43 of 43 | nginx, haproxy, curl, python3, openssl |
| Arch | 4.1 | 628 of 628 | 83 of 83 | 43 of 43 | nginx, haproxy, curl, openssl |

Upstream's code at `744124a` passed 20 of 20 integration tests on Ubuntu 24.04 and 11 of 20 on Debian 13. The
22 tests in `tests/compare.rs` are new. Python on Arch still uses OpenSSL 3.

Phase 1:

- [x] Certificate checks through libcrypto, with callbacks
- [x] No Rust reference held while application code runs
- [x] `SSL_get_error`, return values and the error queue
- [x] Cipher strings
- [x] Group lists and signature algorithm lists
- [x] The `SSL_ctrl` commands that programs use
- [x] Protocol versions switched off through `SSL_set_options`
- [x] Client sessions: `SSL_get1_session` and `SSL_set_session`
- [x] First benchmark, see [BENCHMARKS.md](BENCHMARKS.md)
- [x] The choice of crypto library: AWS-LC, see [BENCHMARKS.md](BENCHMARKS.md#engines)

Phase 2:

- [x] Password callbacks, and certificates and keys from files
- [x] Client CA lists
- [x] Key logging and export of keying material
- [x] `SSL_clear`, `SSL_get_fd` and other small functions
- [x] TLS tests of PostgreSQL, Redis, Valkey, memcached, MariaDB and PgBouncer with OpenSSL 3 and 4. Three tests fail, which
  need cipher suites that rustls does not have, see [PROGRAMS.md](PROGRAMS.md)
- [x] Block padding of TLS 1.3 records, with `SSL_set_block_padding` and `SSL_set_block_padding_ex` and their context
  versions. The padding callbacks are refused, see below

## Filling the gaps in rustls

Some of what rustls lacks is worth adding, on top of existing Rust code rather than from scratch: new handshake code is
where security bugs appear. The counts are packages that call the functions, in Debian 13 (3.x) and Arch (4.x), from
`docs/research/program-usage.json`.

| Order | Feature | Debian | Arch | Phase | How |
|---:|---|---:|---:|---|---|
| 1 | Client CA lists | 106 | 57 | 2 | Nothing in rustls is known to be in the way |
| 1 | Key logging | 33 | 35 | 2 | rustls's `KeyLog` |
| 1 | Export of keying material | 23 | 31 | 2 | rustls's exporter |
| 2 | QUIC in other libraries: `SSL_set_quic_tls_cbs` | 0 | 7 | 3 | `rustls::quic`. Works in nginx, curl and libngtcp2, not yet in HAProxy |
| 3 | External pre-shared keys, TLS 1.2 and 1.3 | 27 | 21 | 3 | A patched rustls, see [vendor/README.md](../vendor/README.md). The TLS 1.3 part is done |
| 4 | DTLS 1.2 and 1.3 | 21 | 23 | 5 | [dimpl](https://github.com/algesten/dimpl) |
| - | OpenSSL's own QUIC connections | 2 | 1 | Not planned | `quinn-proto` could do it |
| - | SRP | 6 | 2 | Not planned | |

- **QUIC in other libraries.** `src/quic.rs` does this. `rustls::quic` hides the raw traffic secrets but passes them to
  `KeyLog`. For the callbacks that look at the client hello, rustls's `Acceptor` reads it from TLS records that we make
  up. HAProxy as a server fails: it sets its transport parameters after the `ServerHello`, when rustls has already
  written the `EncryptedExtensions` that contain them.
- **Pre-shared keys.** External PSKs for TLS 1.3 (RFC 8446 section 4.2.11, `psk_dhe_ke`, no early data) are in
  `vendor/rustls` and used by `SSL_set_psk_*_callback`, `SSL_set_psk_use_session_callback`,
  `SSL_set_psk_find_session_callback`, `SSL_SESSION_set1_master_key` and their `SSL_CTX_` versions. rustls has an open
  request (rustls/rustls#174) and an open pull request (rustls/rustls#3490). Carrying the patch means updating it with
  every rustls release. TLS 1.2 PSK suites (RFC 4279, RFC 5487, RFC 5489) are in the same patch: `TLS_PSK_WITH_AES_128_GCM_SHA256`,
  `TLS_PSK_WITH_AES_256_GCM_SHA384`, `TLS_PSK_WITH_CHACHA20_POLY1305_SHA256` and `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256`.
  They use the same callbacks, and they are offered only with one. A TLS 1.2 PSK connection has no certificate and no
  session resumption.
- **DTLS.** dimpl is made for WebRTC: no RSA certificates, no session resumption, and it leaves certificate checks to us.
  RSA at least has to be added, upstream if they want it.
- **OpenSSL's own QUIC connections** need about 40 functions for hardly any programs.
- **SRP** is deprecated in OpenSSL and has only CBC and 3DES suites, which rustls refuses by design.

## Moving to rustls 0.24

0.24 is still a pre-release. We move to it when it is released, with a trial port once it is close. It is a large
change for us, because most types and functions that we use have changed. What it should bring:

- **Faster receiving.** We own the buffers, and decrypted data is copied once instead of twice. This is why we do not use
  the unbuffered API of 0.23, which 0.24 removes. See [BENCHMARKS.md](BENCHMARKS.md#where-the-time-goes-when-receiving).
- **A handshake in steps.** We choose the configuration after the client hello, also for QUIC, and a certificate can be
  checked later, which `SSL_set_retry_verify` needs.
- Fewer changes of our own in `vendor/rustls`.

After the move, run every benchmark in [BENCHMARKS.md](BENCHMARKS.md) again on the same machine, against OpenSSL and the
last version with 0.23. The aim is to receive at least as fast as OpenSSL.

## Before the first release

- Look at the crypto engine again.
- Decide about HAProxy with HTTP/3, which needs a change in rustls.

## Design rules

1. **Export every OpenSSL function.** Functions that are not written yet push an error onto the OpenSSL
   error queue and return that function's failure value. Programs load, and fail only if they use the feature.
2. **Verify certificates with libcrypto**, using the application's own store, parameters and callback.
3. **Hold no Rust reference while application code runs.** Callbacks may call back into the library on the
   same `SSL` or `SSL_CTX`.
4. **Keep rustls behind one module.** The code uses rustls 0.23; 0.24 is still a pre-release.
5. **Use only libcrypto functions that exist in OpenSSL 3.0** (for the 3.x build) **or 4.0** (for the 4.x
   build). Otherwise the library will not load on the older releases of each line.
6. **Take export lists from OpenSSL's own `util/libssl.num`**, never from a hand-written list.

## Features rustls cannot provide today

These fail cleanly instead of working, until [filled in](#filling-the-gaps-in-rustls):

- TLS 1.0 and 1.1, CBC and static-RSA cipher suites, renegotiation, custom extensions (refused by design)
- DTLS, SRP, the PSK suites of TLS 1.2 other than the four above (and 0-RTT with PSKs), post-handshake client authentication, early data (0-RTT)
- Server-side Encrypted Client Hello (on the rustls roadmap)
- OpenSSL's own QUIC connection API

Saved sessions and session tickets are not interchangeable with real OpenSSL.

Smaller differences in sessions:

- A client's session works only inside the process that made it, because rustls 0.23 cannot serialise it.
  `i2d_SSL_SESSION` writes a name for a copy kept in memory, which `d2i_SSL_SESSION` accepts in the same process until
  the session expires, or until 20480 later ones were encoded. `PEM_write_bio_SSL_SESSION` writes the same name.
- `SSL_SESSION_get_master_key` and `SSL_SESSION_print` know the master key only for a server's TLS 1.2 session and for
  a session that the application gave one with `SSL_SESSION_set1_master_key`. For others the length is 0, and the printed
  key is empty.
- With an external PSK, `SSL_get_session` returns the session of the handshake, not the session that held the key, as
  OpenSSL does. For TLS 1.3, `SSL_get_psk_identity` and `SSL_get_psk_identity_hint` return NULL, as OpenSSL does. A
  ticket offered with a PSK is not counted as used.
- A TLS 1.2 PSK connection does not resume, and makes no session that can be resumed: the server sends no session ID and
  no ticket, and the client keeps none. OpenSSL makes a session object for it.
- A client does not offer an external PSK whose hash fits none of its cipher suites. OpenSSL offers it, but no server
  can choose it. A session without a master key is refused as an external PSK, where OpenSSL uses the empty key.
- A server's encoded session has our own format, not OpenSSL's.
- A client offers a session only for the host names, address, email and host flags that its certificate was checked
  for. A ticket that arrives after `SSL_set_session` still belongs to the connection that received it.
- A TLS 1.3 session can be used once. A second use makes a full handshake.
- A server does not resume a session without a client certificate where one is now required. OpenSSL does, within one
  session id context.
- A TLS 1.2 ticket with the built-in keys or a key callback keeps its first lifetime, as in OpenSSL. A server's TLS 1.3
  resumption with a key callback that answers 1 sends no new ticket, also as in OpenSSL; otherwise it sends as many as
  after a full handshake, where OpenSSL sends one.
- A server that verifies clients but has no session id context sends no tickets, as OpenSSL 4.1. Older releases send
  them, and refuse them later.
- The server's session cache holds as many sessions as its size says. OpenSSL holds one fewer.
- There is no early data, no session callback for external pre-shared keys, and `SSL_CTX_sessions` and setting ticket
  application data or a master key are refused.
- An application cannot choose session ids, or decide during a handshake that its session may not be resumed.

Smaller differences in other functions:

- `SSL_state_string` knows only the first state of a handshake, its end, and errors.
- Parameters for finite-field Diffie-Hellman are accepted without effect, because there are no such cipher suites.
- `SSL_get_client_random` and `SSL_get_server_random` may give zeros during a verify callback that runs while the
  ServerHello is being read, and in a server's callbacks before the connection exists. OpenSSL may give the random there.
  With QUIC they return 0, and `SSL_key_update` is refused.
- A `KeyUpdate` that answers the peer and one that the application asks for are two messages when both are sent in one
  write. OpenSSL sends one.
- A client's callback for its certificate cannot ask to be called again later. That fails the handshake.
- `SSL_CTX_new_ex` refuses a property query, because providers do not supply our algorithms.
- `SSL_rstate_string` always says "read header", and `SSL_set_read_ahead` only stores its value.
- There are no compression methods. OpenSSL lists zlib where it was built with it, but does not use it by default.
  `SSL_COMP_get_compression_methods` gives back a list that the application set, which no connection uses.
- An empty `EVP_PKEY` is refused as a private key. OpenSSL takes it, and only `SSL_CTX_check_private_key` fails.
- `SSL_dup` copies the certificate settings of a new `SSL` instead of sharing them with the original, so a later change
  to one does not reach the other. A session is shared, as in OpenSSL.
- `SSL_config` and `SSL_CTX_config` read the file that `OPENSSL_CONF` names, or the default file, when they are called.
  OpenSSL uses the file it loaded when it started, so the two differ if that file has changed since.
- A TLS 1.3 client never sends the names set with `SSL_set0_CA_list`. With `SSL_CERT_FLAG_TLS_STRICT`, a client does not
  check its certificate against the names from the server.

Smaller differences with `SSL_set_quic_tls_cbs`:

- A server must set its transport parameters before it answers the client hello, for example in the callback that gives
  it the client's. OpenSSL allows it until the `EncryptedExtensions`.
- There is no early data. A server may enable it, but does not accept any.
- The peer must send transport parameters, and if either side has ALPN they must agree on a protocol. OpenSSL leaves
  both to the QUIC implementation.
- `TLS_AES_128_GCM_SHA256` must be enabled, even if another suite is used.
- After a retry for another key exchange group, callbacks for the client hello are not called again.

Smaller differences in settings:

- A list of groups or signature algorithms may name some that rustls lacks (X448, P-521, FFDHE, Ed448, SHA-1). They
  are left out, and the call fails only if nothing is left.
- Certificates on other curves than P-256, P-384 and P-521 are not used. A TLS 1.2 client cannot use a server that has
  only a P-521 certificate.
- `SSL_get_extms_support` returns 0 for TLS 1.2, because rustls does not say.
- Our client always asks for a stapled OCSP response. On a server, the callback for it also runs when a session is
  resumed.
- Suite B mode, building chains with `SSL_CTX_build_cert_chain`, and exporting the peer's temporary key are refused.
- The shared signature algorithms come from the table that we sign with, so SHA-224, SHA-1, DSA and Ed448 never appear
  in them, even where OpenSSL's default list has them. The shared list follows the configuration and the version at the
  time of the call, not those at the ClientHello. A client's peer list is the CertificateRequest list that rustls passes
  to its certificate resolver, so schemes that rustls drops for the version are missing. `SSL_check_chain` is refused.
- Message and debug callbacks, read-ahead, split fragments and pipelines are accepted without effect.
- Record padding callbacks are not supported: the record is made while the connection is borrowed, so the application
  cannot be called there. `SSL_set_record_padding_callback` returns 0, and `SSL_CTX_set_record_padding_callback`, which
  returns nothing, makes handshakes fail.
- The groups offered by default are those of OpenSSL 3.5 and later, also in the library for older 3.x releases.

Smaller differences in cipher suites:

- There are nine suites, so the lists of suites are shorter. A cipher string that matches only others, such as
  `MEDIUM` or `SHA`, fails with "no cipher match". Suite B strings are refused.
- With an empty list for TLS 1.3, connections use TLS 1.2 if both sides allow it. In OpenSSL they fail.
- At security levels 4 and 5 every connection is refused.
- `SSL_OP_PRIORITIZE_CHACHA` has no effect.
- Cipher strings also accept standard names such as `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, as in OpenSSL 3.2 and
  later, but not 3.0.
- Cipher settings in the system's `openssl.cnf` are not applied.

Smaller differences in errors:

- After something that is not TLS, such as an HTTP request, OpenSSL 3 lets the application go on with the
  handshake, and it fails later. Ours stays failed, as in OpenSSL 4.
- Where OpenSSL 3.0 and 3.1 differ from 3.2 and later, ours follows the later ones: what `SSL_want` returns when
  nothing waits, `SSL_has_pending` after the peer closed the connection, and `SSL_shutdown` with a write unfinished
  (3.0 breaks the connection, later ones only refuse).
- When a connection ends without a `close_notify`, OpenSSL still sends an alert. rustls has no way to do that. The
  application sees the same error.
- A handshake message over 64 KiB is refused, which is a limit in rustls. OpenSSL accepts certificate chains of
  100 KiB by default.
- For some malformed messages the reason code is the nearest one, not the same one.
- A repeated `SSL_write` may use another buffer even without `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER`.

## Benchmarks

`openssl-bench` runs as one compiled binary against OpenSSL and then BlazeSSL. The small round of phase 1
is in [BENCHMARKS.md](BENCHMARKS.md), with a comparison of crypto engines. The full round is in phase 4. The engine is
looked at again before the first release.
