# BlazeSSL plan

BlazeSSL builds drop-in `libssl.so.3` and `libssl.so.4` libraries from one source tree. rustls runs the TLS
protocol. The system's libcrypto stays in place. It checks certificates and handles private keys.

BlazeSSL is a fork of [rustls-openssl-compat](https://github.com/rustls/rustls-openssl-compat). That project
provides part of `libssl.so.3`. The upstream history is kept, so fixes can be merged in both directions.

The differences from OpenSSL, and the features that do not work, are in the [compatibility](https://kreatoo.github.io/BlazeSSL/ssl/manual/compatibility/index.html) chapter.

## Targets

| Library | OpenSSL releases | Functions | Symbol versions |
|---|---|---:|---|
| `libssl.so.3` | 3.0 to 3.6 | 607 | `OPENSSL_3.0.0`, `3.2.0`, `3.3.0`, `3.4.0`, `3.5.0` |
| `libssl.so.4` | 4.0 and 4.1 | 628 | `OPENSSL_4.0.0` |

588 functions are common to both libraries. Linux on x86-64 and arm64 comes first.

## Phases

| Phase | Work | Finished when |
|---|---|---|
| 0. Fork | Both builds, test containers, CI | Upstream's tests pass on both builds |
| 1. Repair the base | Callback safety, certificate checks, error reporting, cipher settings, `SSL_ctrl` | A first benchmark runs on both builds |
| 2. First programs | 17 functions: PostgreSQL, libpq, Redis, Valkey, memcached, MariaDB client | Their own TLS tests pass on both builds |
| 3. Servers and languages | 143 functions: HAProxy, Apache, nginx, PHP, Python, Ruby, Node.js | Same, program by program |
| 4. Benchmark and harden | Full OpenSSL comparison, fuzzing, packages | Results on arm64 and x86-64 |
| 5. The tail | 106 functions: Postfix, stunnel, Perl's Net::SSLeay, and DTLS | Optional |

The function counts come from a scan of 38 real programs. See [consumer-usage-4.md](https://github.com/kreatoo/BlazeSSL/blob/main/docs/research/consumer-usage-4.md).

## Status

Phases 0, 1 and 2 are done. Each row below is the output of `ci/test.sh` on x86-64.

| System | OpenSSL | Exported functions | Unit tests | Integration tests | Programs that load |
|---|---|---:|---:|---:|---|
| Ubuntu 24.04 | 3.0 | 607 of 607 | 173 of 173 | 137 of 137 | nginx, haproxy, curl, python3, openssl |
| Debian 13 | 3.5 | 607 of 607 | 173 of 173 | 137 of 137 | nginx, haproxy, curl, python3, openssl |
| Ubuntu 26.10 | 4.0 | 628 of 628 | 185 of 185 | 137 of 137 | nginx, haproxy, curl, python3, openssl |
| Arch | 4.1 | 628 of 628 | 185 of 185 | 137 of 137 | nginx, haproxy, curl, openssl |

Upstream's code at `744124a` passed 20 of 20 integration tests on Ubuntu 24.04. It passed 11 of 20 on Debian 13.
The 116 tests in `tests/compare.rs` are new. Python on Arch still uses OpenSSL 3.

Phase 1:

- [x] Certificate checks through libcrypto, with callbacks
- [x] No Rust reference held while application code runs
- [x] `SSL_get_error`, return values and the error queue
- [x] Cipher strings
- [x] Group lists and signature algorithm lists
- [x] The `SSL_ctrl` commands that programs use
- [x] Protocol versions switched off through `SSL_set_options`
- [x] Client sessions: `SSL_get1_session` and `SSL_set_session`
- [x] First benchmark, see [BENCHMARKS](https://kreatoo.github.io/BlazeSSL/ssl/manual/benchmarks/index.html)
- [x] The choice of crypto library: AWS-LC, see [BENCHMARKS](https://kreatoo.github.io/BlazeSSL/ssl/manual/benchmarks/index.html#engines)

Phase 2:

- [x] Password callbacks, and certificates and keys from files
- [x] Client CA lists
- [x] Key logging and export of keying material
- [x] `SSL_clear`, `SSL_get_fd` and other small functions
- [x] TLS tests of PostgreSQL, Redis, Valkey, memcached, MariaDB and PgBouncer with OpenSSL 3 and 4. Three tests
  fail. They need cipher suites that rustls does not have. See [PROGRAMS](https://kreatoo.github.io/BlazeSSL/ssl/manual/programs/index.html).
- [x] TLS tests of Mosquitto with OpenSSL 3 and 4, with pre-shared keys. All pass.
- [x] Block padding of TLS 1.3 records, with `SSL_set_block_padding` and `SSL_set_block_padding_ex` and their
  context versions, and the padding callbacks.
- [x] The security callback and security levels 0 to 4. At level 5, no connection is possible.
- [x] The message callback and `SSL_trace`.
- [x] `SSL_get_finished` and `SSL_get_peer_finished`, and the maximum fragment length.
- [x] DANE.
- [x] Certificate compression.
- [x] Certificate Transparency on the client, and the server's extension for it.
- [x] Raw public keys.
- [x] Early data.
- [x] Encrypted Client Hello for clients, in `libssl.so.4`.
- [x] Post-handshake client authentication.
- [x] TLS tests of Python, Ruby, PHP, Node.js, nginx, Apache, HAProxy and curl. What fails is a legacy protocol, a
  cipher suite that rustls does not have, or a row of the table below.
- [x] Session callbacks: sessions that may not be resumed, session IDs, and application data in tickets.

## The drop-in goal

A program must work with BlazeSSL at once, without a change and without a check of a list of differences first. So
a documented difference is still work to do. Only legacy protocols are exceptions: SSLv3, TLS 1.0, TLS 1.1,
renegotiation, SRP and NPN. They give a clear error.

This is the order of the work. A feature is done when `tests/compare.rs` gives the same output with OpenSSL 3.0,
3.5, 4.0 and 4.1, and the tests of the programs that use it pass.

| Order | Gap | Who notices |
|---:|---|---|
| 1 | Cipher lists that name only suites we lack, when TLS 1.3 is allowed | nginx, Node.js |
| 2 | Callbacks that pause: `SSL_set_retry_verify`, and the client certificate callback | curl, event loops |
| 3 | Sessions in the format of OpenSSL, which other processes can read | Ruby, tools that save sessions |
| 4 | Custom extensions, `serverinfo`, `SSL_check_chain`, `SSL_new_session_ticket`, `SSL_CTX_sessions`, stateless cookies, and the other single functions | Various |
| 5 | Certificates with ML-DSA and with more curves, X448, finite-field groups, and handshake messages over 64 KiB | New, special and long certificates |
| 5 | Compression of certificates with Brotli and zstd | Node.js |
| 6 | Encrypted Client Hello on a server, and early data with QUIC | nginx |
| 7 | DTLS and SRTP | VPN and WebRTC programs |
| 8 | OpenSSL's own QUIC connections | Hardly any program today |

## Filling the gaps in rustls

Some of what rustls lacks is worth adding. Add it on top of existing Rust code, and do not write it from scratch.
New handshake code is where security bugs appear. The counts are packages that call the functions. Debian 13
(3.x) and Arch (4.x) give the counts. The data is in `docs/research/program-usage.json`.

| Order | Feature | Debian | Arch | Phase | How |
|---:|---|---:|---:|---|---|
| 1 | Client CA lists | 106 | 57 | 2 | Nothing in rustls is known to be in the way |
| 1 | Key logging | 33 | 35 | 2 | rustls's `KeyLog` |
| 1 | Export of keying material | 23 | 31 | 2 | rustls's exporter |
| 2 | QUIC in other libraries: `SSL_set_quic_tls_cbs` | 0 | 7 | 3 | `rustls::quic`. Works in nginx, HAProxy, curl and libngtcp2 |
| 3 | External pre-shared keys, TLS 1.2 and 1.3 | 27 | 21 | 3 | Done, with a patched rustls. See [vendor/README.md](https://github.com/kreatoo/BlazeSSL/blob/main/vendor/README.md) |
| 4 | DTLS 1.2 and 1.3 | 21 | 23 | 5 | [dimpl](https://github.com/algesten/dimpl) |
| 5 | OpenSSL's own QUIC connections | 2 | 1 | 5 | `quinn-proto` could do it |
| - | SRP | 6 | 2 | Not planned | |

- **QUIC in other libraries.** `src/quic.rs` does this. `rustls::quic` hides the raw traffic secrets, but it
  passes them to `KeyLog`. For the callbacks that look at the client hello, rustls's `Acceptor` reads the hello
  from TLS records that we make up. HAProxy sets its transport parameters when it gets the handshake write
  secret, which is after the `ServerHello`. OpenSSL accepts them until the `EncryptedExtensions`. A rustls hook
  (`TransportParamsHook`, see [vendor/README.md](https://github.com/kreatoo/BlazeSSL/blob/main/vendor/README.md))
  runs the callbacks for the `ServerHello` and the handshake secrets, and then takes the parameters. This
  works with HAProxy 3.5.
- **Pre-shared keys.** External PSKs for TLS 1.3 (RFC 8446 section 4.2.11, `psk_dhe_ke`, no early data) are in
  `vendor/rustls`. The application uses them through `SSL_set_psk_*_callback`,
  `SSL_set_psk_use_session_callback`, `SSL_set_psk_find_session_callback`, `SSL_SESSION_set1_master_key`, and
  their `SSL_CTX_` versions. rustls has an open request (rustls/rustls#174) and an open pull request
  (rustls/rustls#3490). Carrying the patch means that we update it with every rustls release. The TLS 1.2 PSK
  suites (RFC 4279, RFC 5487, RFC 5489) are in the same patch: `TLS_PSK_WITH_AES_128_GCM_SHA256`,
  `TLS_PSK_WITH_AES_256_GCM_SHA384`, `TLS_PSK_WITH_CHACHA20_POLY1305_SHA256` and
  `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256`. They use the same callbacks, and they are offered only with
  one.
- **DTLS.** dimpl is made for WebRTC. It has no RSA certificates and no session resumption, and it leaves
  certificate checks to us. RSA at least has to be added, upstream if they want it.
- **OpenSSL's own QUIC connections** need about 40 functions, for hardly any programs.
- **SRP** is deprecated in OpenSSL. It has only CBC and 3DES suites, which rustls refuses by design.

## Moving to rustls 0.24

0.24 is still a pre-release. We move to it when it is released. A trial port to the pre-release is in
[pull request 1](https://github.com/kreatoo/BlazeSSL/pull/1). The move is large for us. Most types and functions that we use change in 0.24. It should bring these changes:

- **Faster receiving.** We own the buffers, and decrypted data is copied once instead of twice. This is why we
  do not use the unbuffered API of 0.23, which 0.24 removes. See
  [BENCHMARKS](https://kreatoo.github.io/BlazeSSL/ssl/manual/benchmarks/index.html#where-the-time-goes-when-receiving).
- **A handshake in steps.** We choose the configuration after the client hello, also for QUIC. A certificate can
  be checked later, which `SSL_set_retry_verify` needs.
- Fewer changes of our own in `vendor/rustls`.

After the move, run every benchmark in [BENCHMARKS](https://kreatoo.github.io/BlazeSSL/ssl/manual/benchmarks/index.html) again. Use the same machine. Compare with OpenSSL, and
with the last version that uses 0.23. The aim is to receive at least as fast as OpenSSL.

## Optional FIPS build

BlazeSSL is not FIPS compliant today. An optional build can come after phase 4. It is never the default. BlazeSSL
itself is not certified, also with this build. The build only uses validated modules. An auditor decides if that is enough.

- **Our engine.** It will be a third crypto engine feature, `engine-fips`, next to `engine-aws-lc` and
  `engine-ring`. See the [engine contract](https://github.com/kreatoo/BlazeSSL/blob/main/src/engine.rs). It uses the
  module AWS-LC-FIPS, through rustls's `fips` feature and the crate `aws-lc-fips-sys`, in place of `aws-lc-sys`.
  Before the work starts, check at NIST which version has a certificate. Keep the module's own random number setup.
  We turn off a part of it in the normal build.
- **The system's libcrypto.** It checks certificates, signs, and encrypts session tickets. So it must run with its
  FIPS provider. The build refuses to make a context if the provider is not active.
- **Algorithms.** Allow only what FIPS allows. This excludes ChaCha20-Poly1305 and X25519 alone. TLS 1.2 needs the
  extended master secret.
- **Our own code.** No cryptography outside the two modules. Check the additions in `vendor/rustls`, such as
  pre-shared keys, for this.
- **Tests.** Run all tests in a container whose OpenSSL is in FIPS mode. Test that each forbidden algorithm is
  refused.

## Before the first release

- Look at the crypto engine again.

## Design rules

1. **Export every OpenSSL function.** A function that is not written yet pushes an error onto the OpenSSL error
   queue. It returns that function's failure value. Programs load, and fail only if they use the feature.
2. **Verify certificates with libcrypto**, with the application's own store, parameters and callback.
3. **Hold no Rust reference while application code runs.** A callback may call the library on the same `SSL` or
   `SSL_CTX`.
4. **Keep rustls behind one module.** The code uses rustls 0.23. rustls 0.24 is still a pre-release.
5. **Use only libcrypto functions that exist in OpenSSL 3.0** for the 3.x build, **or in OpenSSL 4.0** for the 4.x
   build. Otherwise the library does not load on the older releases of each line.
6. **Take export lists from OpenSSL's own `util/libssl.num`.** Never use a hand-written list.
7. **Every outside component sits behind one module with a written contract.** Outside components are the crypto
   engine, rustls and libcrypto. Two have this now, with the contract in the header of the module and a check in CI:
   the crypto engine in `src/engine.rs` and `src/engine/`, and libcrypto in `src/libcrypto.rs` and `src/libcrypto/`.
   rustls gets its module with the change to 0.24: the code for 0.23 is spread through `src/`.
8. **Nothing outside `src/engine/` names a backend, or assumes a suite, a group or a capability.** Ask the engine.
   A capability that an engine lacks is refused as OpenSSL refuses a missing thing, with an error on the queue.

## Benchmarks

The method and the results are in [BENCHMARKS](https://kreatoo.github.io/BlazeSSL/ssl/manual/benchmarks/index.html). The small round of phase 1 is there too, with a comparison
of the crypto engines. The full round is in phase 4. The engine is looked at again before the first release.
