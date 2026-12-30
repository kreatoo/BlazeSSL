# Running real programs against BlazeSSL

Scripts in this directory run a program's own TLS test suite twice inside a
Debian 13 container (OpenSSL 3.5, `libssl.so.3`) or Ubuntu 26.10 container
(OpenSSL 4.0, `libssl.so.4`); each script detects the ABI with
`pkg-config --modversion openssl`:

1. **system** — the system's `libssl.so.3` or `libssl.so.4`
2. **ours** — BlazeSSL's `libssl.so.3` or `libssl.so.4` through `LD_LIBRARY_PATH`
   (without `RUST_LOG`: BlazeSSL warnings go to stderr, and tests that expect
   an empty stderr would otherwise fail from log lines alone)

Each script downloads and checksum-verifies the pinned upstream source
release, builds it with its own TLS options, runs the project's TLS tests,
and prints PASS/FAIL per test (and failing output) for both runs. For the
`ours` run it also prints `LIBSSL_PROOF_OK` after checking with
`LD_DEBUG=libs` and/or `/proc/PID/maps` that BlazeSSL's `libssl.so.3` or `libssl.so.4` is the
library actually loaded.

| Script | Project | Version | TLS test selection |
|---|---|---|---|
| `postgres.sh` | PostgreSQL (server and libpq) | 17.6 | `src/test/ssl` and `src/test/modules/ssl_passphrase_callback`, `PG_TEST_EXTRA=ssl` |
| `redis.sh` | Redis | 7.4.12 | `BUILD_TLS=yes`, `utils/gen-test-certs.sh`, `./runtest --tls` |
| `valkey.sh` | Valkey | 8.0.14 | `BUILD_TLS=yes`, `utils/gen-test-certs.sh`, `./runtest --tls` |
| `memcached.sh` | memcached | 1.6.38 | `--enable-tls`, `SSL_TEST=1 prove -v t/ssl_*.t` |
| `mariadb.sh` | MariaDB server + Connector/C | 11.4.5 / 3.4.5 | `mysql-test-run.pl main.ssl* main.openssl*`; `ctest` `tls` and `ssl` |
| `pgbouncer.sh` | PgBouncer | 1.26.2 | `--with-openssl`; pytest TLS files with Debian `postgresql-17` and `python3-psycopg` |
| `mosquitto.sh` | Mosquitto (broker, library and clients) | 2.1.4 | `WITH_TLS_PSK=yes`; the test files in `test/broker`, `test/lib` and `test/client` that use TLS or pre-shared keys |

## Checksums

All downloads are checked with SHA-256 before use.

- PostgreSQL 17.6: verified against upstream's published
  `postgresql-17.6.tar.bz2.sha256`.
- MariaDB 11.4.5 and Connector/C 3.4.5: verified against upstream's published
  `sha256sums.txt`.
- Redis 7.4.12, Valkey 8.0.14 (GitHub tag archive), memcached 1.6.38,
  PgBouncer 1.26.2: these projects do not publish a checksum file for these
  tarballs; the SHA-256 is pinned in the script from the downloaded tarball
  and verified on every run.
- Mosquitto 2.1.4: the SHA-256 is pinned in the script from the downloaded
  tarball and verified on every run.

## Running

The scripts expect to be run as root inside a Debian 13 container because
they install missing build dependencies with `apt-get` and then drop to an
unprivileged user (`tester`) for the build and tests. They need:

- `BLAZE_LIB_DIR` — directory containing BlazeSSL's `libssl.so.3`
  (default `/opt/blazessl/lib`)
- optional `CACHE_DIR` — directory with already downloaded tarballs
- `WORK_ROOT` / `RESULT_DIR` — scratch and log directories

Example from the repository root (the Debian 13 image used by `ci/test.sh`
already has Rust and OpenSSL 3.5; extra packages are installed by the script):

```sh
docker build -t blazessl-debian-13 -f ci/containers/debian-13.Dockerfile ci/containers
make PROFILE=release target/release/libssl.so.3
mkdir -p blaze-lib && cp target/release/libssl.so.3 blaze-lib/

docker run --rm \
  -v "$PWD":/work -w /work \
  -v "$PWD/blaze-lib":/opt/blazessl/lib:ro \
  -e WORK_ROOT=/work/run -e RESULT_DIR=/work/results/postgres \
  blazessl-debian-13 sh ci/programs/postgres.sh
```

On OpenSSL 4, Redis and Valkey use Debian 13's `tcl-tls 1.8.0-2` and its
`libssl.so.3` for the Tcl test client, while their servers use OpenSSL 4. Their
tests need Tcl 8.6, and Ubuntu 26.10 has the TLS package only for Tcl 9. This
part of the scripts is for arm64.

Except in `mosquitto.sh`, setting `WARN_DIAG=1` adds a separate
`RUST_LOG=warn` diagnostic run (not part of the pass/fail results) and writes the reported unsupported functions
to `<name>-unsupported.txt`.

Results are written under `$RESULT_DIR`:
`run-system/` and `run-ours/` logs, `<name>-system.tests` /
`<name>-ours.tests` result lists, and `<name>-unsupported.txt` with the
functions BlazeSSL reported as not supported during the separate diagnostic run.

These are run by hand, not by GitHub's CI. The results so far, and the failures to
expect, are in [docs/PROGRAMS.md](../../docs/PROGRAMS.md).

No test is changed. For Redis and Valkey there is a third run, `ours-rest`, without
the two tests that need cipher suites which rustls lacks, because the first of them
ends the whole run. In `ours` they still count as failures.
