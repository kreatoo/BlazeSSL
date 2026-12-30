# Programs' own TLS tests

These programs were built in Debian 13 on arm64, and their own TLS tests were run with OpenSSL 3.5.10 and then with our
`libssl.so.3`, on 30 December 2026. Both the server and the test client used our library, which was checked each time.

| Program | What was run | Checks with OpenSSL | Checks with ours | Our commit |
|---|---|---|---|---|
| PostgreSQL 17.6 | `src/test/ssl` and `ssl_passphrase_callback` | 251 pass | 251 pass | `ece3d45` |
| PgBouncer 1.26.2 | the pytest files that use TLS | 142 pass, 7 skipped | 142 pass, the same 7 skipped | `ece3d45` |
| memcached 1.6.38 | the TLS tests | 34 pass | 34 pass | `ece3d45` |
| MariaDB 11.4.5 | the SSL tests in `mysql-test` | 14 pass | 13 pass, 1 fails | `ece3d45` |
| MariaDB Connector/C 3.4.5 | `tls` and `ssl` | 4 checks fail | the same 4 fail | `ece3d45` |
| Redis 7.4.12 | `runtest --tls` | 3452 pass | 2 tests fail, 3453 checks pass | `f898336` |
| Valkey 8.0.14 | `runtest --tls` | 4108 pass | 2 tests fail, 4123 checks pass | `f898336` |

These results are for `libssl.so.3`. The scripts are in [ci/programs](../ci/programs). PostgreSQL's server, `psql` and Python's
client were Debian's for PgBouncer, and used our library too.

The numbers of checks for Redis and Valkey come from two ways of counting, so they do not compare exactly.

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
