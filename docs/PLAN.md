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
| 5. The tail | 106 functions: Postfix, stunnel, libcurl's QUIC, Perl's Net::SSLeay | Optional |

The function counts come from scanning 38 real programs. See `docs/research/consumer-usage-4.md`.

## Status

Phase 0 is finished. Every row below is the output of `ci/test.sh` on x86-64.

| System | OpenSSL | Exported functions | Unit tests | Integration tests | Programs that load |
|---|---|---:|---:|---:|---|
| Ubuntu 24.04 | 3.0 | 607 of 607 | 49 of 49 | 25 of 25 | nginx, haproxy, curl, python3, openssl |
| Debian 13 | 3.5 | 607 of 607 | 49 of 49 | 25 of 25 | nginx, haproxy, curl, python3, openssl |
| Ubuntu 26.10 | 4.0 | 628 of 628 | 49 of 49 | 25 of 25 | nginx, haproxy, curl, python3, openssl |
| Arch | 4.1 | 628 of 628 | 49 of 49 | 25 of 25 | nginx, haproxy, curl, openssl |

Upstream's code at `744124a` passed 20 of 20 integration tests on Ubuntu 24.04 and 11 of 20 on Debian 13. Five
tests, `verify`, `reentrant`, `errors`, `random` and `cipher_strings`, are new. Python on Arch still uses OpenSSL 3.

Phase 1:

- [x] Certificate checks through libcrypto, with callbacks
- [x] No Rust reference held while application code runs
- [x] `SSL_get_error`, return values and the error queue
- [x] Cipher strings
- [ ] Group lists and signature algorithm lists
- [ ] The `SSL_ctrl` commands that programs use
- [ ] Protocol versions switched off through `SSL_set_options`
- [ ] Client sessions: `SSL_get1_session` and `SSL_set_session`
- [ ] First benchmark, and the choice of crypto library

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

These fail cleanly instead of working:

- TLS 1.0 and 1.1, CBC and static-RSA cipher suites, renegotiation, custom extensions (refused by design)
- DTLS, SRP, external pre-shared keys, post-handshake client authentication, early data (0-RTT)
- Server-side Encrypted Client Hello (on the rustls roadmap)
- OpenSSL's own QUIC connection API

Saved sessions and session tickets are not interchangeable with real OpenSSL.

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

`openssl-bench` runs as one compiled binary against OpenSSL and then BlazeSSL. A small round in phase 1
decides between `aws-lc-rs` and the system libcrypto for the TLS cryptography. The full round is in phase 4.
