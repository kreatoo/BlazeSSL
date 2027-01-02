# Programs' own TLS tests

The TLS tests of these programs ran with OpenSSL, and then with BlazeSSL. Each run checked which library was in
use. The first eight programs ran on 30 December 2026. They were built on arm64, except Mosquitto. Mosquitto and
the programs under [Languages and web servers](#languages-and-web-servers) were built on x86-64. The scripts are in
[ci/programs](https://github.com/kreatoo/BlazeSSL/blob/main/ci/programs).

## OpenSSL 3

Debian 13 with OpenSSL 3.5.10, `libssl.so.3`. The server and the test client both used the library.

| Program | What was run | With OpenSSL | With ours | Our commit |
|---|---|---|---|---|
| PostgreSQL 17.6 | `src/test/ssl` and `ssl_passphrase_callback` | 251 pass | 251 pass | `ece3d45` |
| PgBouncer 1.26.2 | the pytest files that use TLS | 142 pass, 7 skipped | the same | `ece3d45` |
| memcached 1.6.38 | the TLS tests | 34 pass, 1 skipped | the same | `ece3d45` |
| MariaDB 11.4.5 | the SSL tests in `mysql-test` | 14 pass, 1 skipped | 13 pass, 1 fails, 1 skipped | `ece3d45` |
| MariaDB Connector/C 3.4.5 | `tls` and `ssl` | 4 checks of `ssl` fail | the same 4 fail | `ece3d45` |
| Redis 7.4.12 | `runtest --tls` | 3452 pass | 2 tests fail, 3453 checks pass | `f898336` |
| Valkey 8.0.14 | `runtest --tls` | 4108 pass | 2 tests fail, 4123 checks pass | `f898336` |
| Mosquitto 2.1.4 | the test files that use TLS or pre-shared keys | 42 pass | 42 pass | `8a62354` |

## OpenSSL 4

Ubuntu 26.10 with OpenSSL 4.0.3, `libssl.so.4`.

| Program | With OpenSSL | With ours | Our commit |
|---|---|---|---|
| PostgreSQL 17.6 | 248 pass, 3 fail | the same | `05eb394` |
| PgBouncer 1.26.2 | 144 pass, 5 skipped | the same | `05eb394` |
| memcached 1.6.38 | 34 pass, 1 skipped | the same | `05eb394` |
| MariaDB 11.4.5 | 21 pass, 2 fail, 1 skipped | 20 pass, 3 fail, 1 skipped | `ac6f9ff` |
| MariaDB Connector/C 3.4.5 | 4 checks of `ssl` fail | the same 4 fail | `ac6f9ff` |
| Redis 7.4.12 | 3463 pass | 2 tests fail, 3456 checks pass | `ac6f9ff` |
| Valkey 8.0.14 | 4127 pass | 2 tests fail, 4114 checks pass | `ac6f9ff` |
| Mosquitto 2.1.4 | 42 pass | 42 pass | `8a62354` |

- The failures with OpenSSL itself, in PostgreSQL and in MariaDB's `main.ssl_crl`, come from an error message
  that OpenSSL 4 changed. These tests expect the words of the old message.
- The Tcl client of Redis and Valkey used Debian 13's OpenSSL 3, because the client does not exist for OpenSSL 4 and
  Tcl 8.6. Their servers used `libssl.so.4`.
- Of the 42 Mosquitto files, 11 check only options and settings. Three connect with a pre-shared key.
- MariaDB counts the variants of a test separately here. So its numbers differ from the numbers above.

The numbers of checks for Redis and Valkey vary from run to run. A replication test cuts connections at random
for 20 seconds, and counts each cut. The logs with OpenSSL 4 were compared by name. The same tests ran, except
for the two tests below.

## Languages and web servers

These runs took place on 1 and 2 January 2027, with commit `44988a7`. The numbers are tests. For nginx and Apache
they are test files.

Debian 13 with OpenSSL 3.5.10, `libssl.so.3`:

| Program | With OpenSSL | With ours |
|---|---|---|
| Python 3.15.3 | 973 pass, 54 skipped | the same |
| Apache 2.4.72 | 16 pass, 1 fails | the same |
| HAProxy 3.2.31 | 69 pass, 2 fail, 2 skipped | 68 pass, 3 fail, 2 skipped |
| curl 8.24.0 | 131 pass, 22 skipped | 130 pass, 1 fails, 22 skipped |
| nginx 1.31.11 | 135 pass | 128 pass, 7 fail |
| PHP 8.6.1 | 277 pass, 15 skipped | 266 pass, 11 fail, 15 skipped |
| Ruby 4.0.10 | 283 pass | 268 pass, 14 fail, 1 skipped |
| Node.js 26.15.1 | 411 pass, 5 skipped | 374 pass, 37 fail, 5 skipped |

Ubuntu 26.10 with OpenSSL 4.0.3, `libssl.so.4`. HAProxy 3.2.31 does not compile with OpenSSL 4.0:

| Program | With OpenSSL | With ours |
|---|---|---|
| Python 3.15.3 | 972 pass, 55 skipped | the same |
| Apache 2.4.72 | 16 pass, 1 fails | the same |
| curl 8.24.0 | 131 pass, 22 skipped | 130 pass, 1 fails, 22 skipped |
| nginx 1.31.11 | 135 pass | 128 pass, 7 fail |
| PHP 8.6.1 | 276 pass, 16 skipped | 265 pass, 11 fail, 16 skipped |
| Ruby 4.0.10 | 283 pass | 268 pass, 14 fail, 1 skipped |
| Node.js 26.15.1 | 410 pass, 6 skipped | 372 pass, 38 fail, 6 skipped |

## What fails

These tests need cipher suites that BlazeSSL does not have, by design: static RSA, Diffie-Hellman, CBC other than the ECDHE CBC suites, and suites
without a certificate.

- Redis and Valkey: `TLS: Verify tls-ciphers behaves as expected` and `TLS: Verify tls-prefer-server-ciphers
  behaves as expected` use `AES128-SHA256` and `AES256-SHA256`. The first test ends the whole run. So the other
  checks ran with `--skiptest` for these two tests.
- MariaDB: `main.ssl_cipher` uses `AES256-SHA`.
- HAProxy: `ssl_crt-list_filters` uses static RSA.
- nginx: `ssl_certificates`, `ssl_sigalg`, `ssl_stapling` and `stream_ssl_stapling` have a client with the cipher
  list `RSA`. OpenSSL accepts the list, and then uses TLS 1.3.
- Ruby: four tests with Diffie-Hellman, one with static RSA and one without certificates.
- Node.js: about half of the tests that fail.

These tests need legacy protocols, which BlazeSSL leaves out: TLS 1.0, TLS 1.1, renegotiation and NPN.

- PHP: all 11 tests.
- Ruby: the four tests of NPN.
- nginx: `ssl_sni_reneg`.
- Node.js: most of the other tests that fail.

These tests need something that is in the [plan](https://kreatoo.github.io/BlazeSSL/ssl/manual/plan/index.html):

- curl: test 758 uses `SSL_set_retry_verify`.
- nginx: `h3_ssl_early_data` uses early data with QUIC. `ssl_session_ticket_key` reads an encoded session.
- Ruby: four tests read a session that OpenSSL has saved. `test_pqc_sigalg` uses a certificate with ML-DSA.
- Node.js: `test-tls-certificate-compression` compresses with Brotli.

## What these tests found

These mistakes were found, and fixed. Each one has a test in `tests/compare.rs`:

- Certificates of X.509 version 1 were refused.
- Errors had codes but no text.
- `SSL_CTX_check_private_key` always said yes.
- A client did not call the callback of `SSL_CTX_set_cert_cb`.
- `BIO_f_ssl` had no methods. Tcl's TLS client needs them.
- RSA-PSS keys and `TLSv1_2_method` were missing.
- The client hello, server name and ALPN callbacks did nothing when a program set them after `SSL_new`.
- The info callback did not get the start and the end of a handshake. Node.js waits for the end.
- A client offered a TLS 1.3 session only once.
- An object was freed twice when a callback of a `BIO` used the `SSL` that was being freed.
- A thread that wrote could wait for a thread that read from the application's own `BIO`.
- Post-handshake client authentication was missing. Python and Apache use it.
