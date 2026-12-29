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

## Phase 0 reference

Upstream's own tests on x86-64, before the library was split into two builds. Later phase 0 work must not
do worse than the last row for each system.

| System | OpenSSL | Code | Unit tests | Integration tests |
|---|---|---|---:|---:|
| Ubuntu 24.04 | 3.0.13 | Upstream `744124a` | 28 of 28 | 20 of 20 |
| Ubuntu 24.04 | 3.0.13 | `e0330ff` | 35 of 35 | 20 of 20 |
| Debian 13 | 3.5.10 | Upstream `744124a` | 28 of 28 | 11 of 20 |
| Debian 13 | 3.5.10 | `e0330ff` | 35 of 35 | 20 of 20 |

Between the two, `main` gained upstream pull request #152 and the key exchange group fix.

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
- DTLS, SRP, external pre-shared keys, post-handshake client authentication
- Server-side Encrypted Client Hello (on the rustls roadmap)
- OpenSSL's own QUIC connection API

Saved sessions and session tickets are not interchangeable with real OpenSSL.

## Benchmarks

`openssl-bench` runs as one compiled binary against OpenSSL and then BlazeSSL. A small round in phase 1
decides between `aws-lc-rs` and the system libcrypto for the TLS cryptography. The full round is in phase 4.
