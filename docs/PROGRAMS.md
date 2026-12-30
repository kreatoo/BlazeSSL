# Programs' own TLS tests

These programs were built on arm64, and their own TLS tests were run with OpenSSL and then with our library, on
30 December 2026. Each time it was checked which library was in use. The scripts are in [ci/programs](../ci/programs).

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

- What fails with OpenSSL itself, in PostgreSQL and in MariaDB's `main.ssl_crl`, expects the words of an error message that
  OpenSSL 4 changed.
- The Tcl client of Redis and Valkey used Debian 13's OpenSSL 3, because it does not exist for OpenSSL 4 and Tcl 8.6. Their
  servers used `libssl.so.4`.
- MariaDB counts variants of a test separately here, so the numbers differ from those above.

The numbers of checks for Redis and Valkey vary from run to run: a test of replication cuts connections at random for 20
seconds, and counts each cut. The logs with OpenSSL 4 were compared by name. The same tests ran, except for the two below.

## What fails

All of these need cipher suites with CBC and static RSA, which rustls does not have on purpose:

- Redis and Valkey: `TLS: Verify tls-ciphers behaves as expected` and `TLS: Verify tls-prefer-server-ciphers behaves as
  expected` use `AES128-SHA256` and `AES256-SHA256`. The first one ends the whole run, so the other checks were run with
  `--skiptest` for these two.
- MariaDB: `main.ssl_cipher` uses `AES256-SHA`.

## What these tests found

They found these mistakes, which are fixed and have tests in `tests/compare.rs`:

- Certificates of X.509 version 1 were refused.
- Errors had codes but no text.
- `SSL_CTX_check_private_key` always said yes.
- A client did not call `SSL_CTX_set_cert_cb`'s callback.
- `BIO_f_ssl` had no methods, which Tcl's TLS client needs.
- RSA-PSS keys and `TLSv1_2_method` were missing.
