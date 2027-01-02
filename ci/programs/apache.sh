#!/bin/sh
# Apache httpd 2.4.72 TLS tests from the httpd-tests Perl framework, run twice
# inside a Debian 13 container (OpenSSL 3.5, libssl.so.3) or Ubuntu 26.10
# container (OpenSSL 4.0, libssl.so.4):
#   1. "system": the system's libssl
#   2. "ours":   BlazeSSL's libssl via LD_LIBRARY_PATH (without RUST_LOG)
#
# One httpd, built with mod_ssl and linked dynamically against the system's
# OpenSSL, serves both runs. Test files: t/ssl/*.t and
# t/modules/proxy_websockets_ssl.t, the files of httpd-tests that test TLS.
# The test server runs one file at a time. It is started once per run with
# t/TEST -start-httpd, and each file runs against it.
# mod_http2 has no TLS tests in httpd-tests at this commit, so none run here.
# Prints PASS/FAIL per test file for each run and the failing output.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 or libssl.so.4 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           parallel make jobs (default: nproc)
#   TEST_TIMEOUT   seconds allowed per test file (default 300)
#   SKIP_SYSTEM=1  reuse a previously verified system result
#   WARN_DIAG=1    add a separate RUST_LOG=warn diagnostic run
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=apache
VERSION=2.4.72
TARBALL="httpd-$VERSION.tar.gz"
URL="https://downloads.apache.org/httpd/$TARBALL"
# Published by upstream at $URL.sha256
SHA256=4eafe4aeb1066a1b070c50752524be8ab2a4fad82958148035bc0d05fcce1eb9
# httpd-tests has no release tarball: a pinned commit from GitHub's archive.
# The SHA-256 is pinned from the downloaded archive and verified on every run.
TESTS_REV=c25f7b557ed9be725e57df2703f8b63ebe4fcfa1
TESTS_TARBALL="httpd-tests-$TESTS_REV.tar.gz"
TESTS_URL="https://github.com/apache/httpd-tests/archive/$TESTS_REV.tar.gz"
TESTS_SHA256=5b0cc54968391e35ec7ce46a9399f73735411ad13e4f1224679a7dbc773dadf2
# The Apache-Test Perl library is a git submodule of httpd-tests (commit
# ed33bc9 in c25f7b5). Its GitHub archive is pinned and verified the same way.
APACHE_TEST_REV=ed33bc9265f494ae2fd099a7653da5aa6e173b4d
APACHE_TEST_TARBALL="perl-apache-test-$APACHE_TEST_REV.tar.gz"
APACHE_TEST_URL="https://github.com/apache/perl-apache-test/archive/$APACHE_TEST_REV.tar.gz"
APACHE_TEST_SHA256=3ab159ba3a3d802cfd7173c278fb6fe21527a5b75665b2f332d3ef1bad11689e
PKGS="build-essential pkg-config libapr1-dev libaprutil1-dev libpcre2-dev libnghttp2-dev libssl-dev perl libtest-harness-perl libwww-perl liblwp-protocol-https-perl libio-socket-ssl-perl libnet-ssleay-perl openssl curl ca-certificates procps"

: "${BLAZE_LIB_DIR:=/opt/blazessl/lib}"
: "${WORK_ROOT:=/tmp/blazessl-programs}"
: "${CACHE_DIR:=}"
: "${WORK_DIR:=$WORK_ROOT/$NAME}"
: "${RESULT_DIR:=$WORK_ROOT/results/$NAME}"
: "${TEST_TIMEOUT:=300}"
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 2)}

# Detect the OpenSSL ABI of this container (3 on Debian 13, 4 on Ubuntu 26.10).
SSL_ABI=$(pkg-config --modversion openssl | cut -d. -f1)
case "$SSL_ABI" in
  3|4) ;;
  *) echo "error: unsupported OpenSSL ABI '$SSL_ABI'" >&2; exit 1 ;;
esac
SSL_LIB="libssl.so.$SSL_ABI"
SSL_LIB_RE=$(printf '%s' "$SSL_LIB" | sed 's/\./\\./g')
export SSL_ABI SSL_LIB SSL_LIB_RE
export BLAZE_LIB_DIR WORK_ROOT CACHE_DIR WORK_DIR RESULT_DIR JOBS TEST_TIMEOUT

if [ "$(id -u)" = 0 ]; then
  missing=""
  for p in $PKGS; do
    dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"
  done
  if [ -n "$missing" ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends $missing
  fi
  if ! id tester >/dev/null 2>&1; then
    if getent passwd 1000 >/dev/null 2>&1; then
      useradd -M -s /bin/sh tester
    else
      useradd -M -u 1000 -s /bin/sh tester
    fi
  fi
  mkdir -p "$WORK_DIR" "$RESULT_DIR"
  chown -R tester "$WORK_DIR" "$RESULT_DIR" 2>/dev/null || true
  TESTHOME="$WORK_DIR/home"
  mkdir -p "$TESTHOME"
  chown tester "$TESTHOME"
  exec setpriv --reuid="$(id -u tester)" --regid="$(id -g tester)" --clear-groups \
    env HOME="$TESTHOME" "$0" "$@"
fi

[ -f "$BLAZE_LIB_DIR/$SSL_LIB" ] || {
  echo "error: $BLAZE_LIB_DIR/$SSL_LIB not found" >&2
  exit 1
}
mkdir -p "$WORK_DIR/dl" "$RESULT_DIR"

# fetch URL FILE SHA256: download once (or copy from CACHE_DIR), then verify.
fetch() {
  if [ ! -f "$WORK_DIR/dl/$2" ]; then
    if [ -n "$CACHE_DIR" ] && [ -f "$CACHE_DIR/$2" ]; then
      cp "$CACHE_DIR/$2" "$WORK_DIR/dl/$2"
    else
      curl -fsSL "$1" -o "$WORK_DIR/dl/$2"
    fi
  fi
  echo "$3  $WORK_DIR/dl/$2" | sha256sum -c -
}
fetch "$URL" "$TARBALL" "$SHA256"
fetch "$TESTS_URL" "$TESTS_TARBALL" "$TESTS_SHA256"
fetch "$APACHE_TEST_URL" "$APACHE_TEST_TARBALL" "$APACHE_TEST_SHA256"

SRC="$WORK_DIR/httpd-$VERSION"
PREFIX="$WORK_DIR/install"
HT_SRC="$WORK_DIR/httpd-tests-$TESTS_REV"
cd "$WORK_DIR"
if [ ! -d "$HT_SRC" ]; then
  tar -xzf "$WORK_DIR/dl/$TESTS_TARBALL" -C "$WORK_DIR"
  # The submodule's files go where httpd-tests' Makefile.PL looks for them.
  mkdir -p "$HT_SRC/Apache-Test"
  tar -xzf "$WORK_DIR/dl/$APACHE_TEST_TARBALL" -C "$HT_SRC/Apache-Test" --strip-components=1
fi
if [ ! -f "$SRC/.built" ]; then
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL" -C "$WORK_DIR"
  cd "$SRC"
  echo "building httpd $VERSION with mod_ssl, mod_http2 and mod_proxy..." >&2
  ./configure --prefix="$PREFIX" --enable-mods-shared=most --enable-load-all-modules \
    --enable-ssl=shared --enable-http2=shared --enable-proxy=shared \
    --enable-proxy-http=shared --enable-proxy-http2=shared \
    --enable-proxy-connect=shared --enable-proxy-wstunnel=shared \
    --enable-rewrite=shared \
    > "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1 \
    && make install >> "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  touch .built
fi
cd "$WORK_DIR"

# Apache-Test makes the test CA with the openssl command. In both runs the
# CA is made by the system's openssl, without LD_LIBRARY_PATH, so that only the
# server and the test clients use the library under test.
SYS_OPENSSL=$(command -v openssl)
cat > "$WORK_DIR/openssl-system" <<EOF
#!/bin/sh
unset LD_LIBRARY_PATH LD_DEBUG LD_DEBUG_OUTPUT RUST_LOG
exec "$SYS_OPENSSL" "\$@"
EOF
chmod 755 "$WORK_DIR/openssl-system"
export APACHE_TEST_OPENSSL_CMD="$WORK_DIR/openssl-system"

# The TLS test files, relative to the httpd-tests directory, one per line.
tls_tests() {
  (
    cd "$HT_SRC"
    ls -1 t/ssl/*.t t/modules/proxy_websockets_ssl.t
  ) | sort
}

run_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out/logs" "$out/ld"
  unset RUST_LOG LD_LIBRARY_PATH LD_DEBUG LD_DEBUG_OUTPUT 2>/dev/null || true
  if [ "$mode" != system ]; then
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR"
    export LD_LIBRARY_PATH
  fi
  if [ "$mode" = warn ]; then
    RUST_LOG=warn
    export RUST_LOG
  fi
  # Undefined symbols of httpd and mod_ssl under this run's library (ldd -r).
  (ldd -r "$PREFIX/bin/httpd"; ldd -r "$PREFIX/modules/mod_ssl.so") 2>&1 \
    | grep -i 'undefined symbol' | grep -v -E 'undefined symbol: (ap_|apr_|apu_|ssl_|modssl_)' \
    | sort -u > "$out/undefined-symbols.txt" || true
  echo "$mode: undefined symbols of httpd and mod_ssl with this libssl: $(wc -l < "$out/undefined-symbols.txt")"
  if [ "$mode" = ours ]; then
    # LD_DEBUG writes one file per process; every process with libssl is checked.
    LD_DEBUG=libs LD_DEBUG_OUTPUT="$out/ld/proof"
    export LD_DEBUG LD_DEBUG_OUTPUT
  fi

  # A fresh copy of httpd-tests per run: its generated config and certificates
  # then come from this run's library only.
  RUN_HT="$WORK_DIR/httpd-tests-$mode"
  rm -rf "$RUN_HT"
  cp -a "$HT_SRC" "$RUN_HT"
  cd "$RUN_HT"
  # This module needs functions of mod_session, and the server does not start
  # without them. No TLS test uses it.
  rm -rf c-modules/test_session
  perl Makefile.PL -apxs "$PREFIX/bin/apxs" > "$out/makefile.log" 2>&1 \
    || { tail -n 40 "$out/makefile.log" >&2; exit 1; }
  # The server is started once. A failed start stops the run: each test file
  # would otherwise wait for the server in turn.
  if ! timeout 300 t/TEST -start-httpd > "$out/server.log" 2>&1; then
    echo "error: the test server did not start ($mode); see $out/server.log" >&2
    tail -n 20 "$RUN_HT/t/logs/error_log" >&2 2>/dev/null || true
    exit 1
  fi
  grep -m 1 '^ServerName' "$RUN_HT/t/conf/httpd.conf" >> "$out/server.log" || true

  tls_tests > "$out/tests.list"
  : > "$out/results.raw"
  while read -r t; do
    log="$out/logs/$(echo "$t" | tr / _).log"
    rc=0
    timeout "$TEST_TIMEOUT" t/TEST "$t" > "$log" 2>&1 < /dev/null || rc=$?
    # A file fails on its exit code, or on any failed TAP line in its log.
    if [ "$rc" = 0 ] && ! grep -q -E '^not ok|Failed [0-9]+/|Dubious|Bad plan|Wstat' "$log"; then
      skips=$(grep -c '# skip' "$log" || true)
      if [ "$skips" -gt 0 ]; then echo "PASS $t ($skips skipped)"; else echo "PASS $t"; fi
    else
      echo "FAIL $t (exit $rc)"
    fi >> "$out/results.raw"
  done < "$out/tests.list"
  timeout 120 t/TEST -stop-httpd >> "$out/server.log" 2>&1 || true
  cd "$WORK_DIR"

  sort -k2 "$out/results.raw" > "$RESULT_DIR/$NAME-$mode.tests"
  unset LD_DEBUG LD_DEBUG_OUTPUT 2>/dev/null || true

  if [ "$mode" = ours ]; then
    grep -rhoE "calling init: [^ ]*$SSL_LIB_RE" "$out/ld" 2>/dev/null | sort | uniq -c > "$out/libssl-proof.log" || true
    cat "$out/libssl-proof.log"
    ours_line="calling init: $BLAZE_LIB_DIR/$SSL_LIB"
    if grep -qF "$ours_line" "$out/libssl-proof.log" \
      && ! grep -vF "$ours_line" "$out/libssl-proof.log" | grep -q .; then
      echo "LIBSSL_PROOF_OK: every process with libssl loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED: a process did not load $BLAZE_LIB_DIR/$SSL_LIB" >&2
    fi
  fi
  rm -rf "$out/ld"
  unset RUST_LOG LD_LIBRARY_PATH 2>/dev/null || true

  if [ "$mode" = warn ]; then
    return 0
  fi
  echo "=== $NAME ($VERSION) $mode run ==="
  cat "$RESULT_DIR/$NAME-$mode.tests"
  echo "--- output of failing tests ($mode) ---"
  sed -n 's/^FAIL \([^ ]*\).*/\1/p' "$RESULT_DIR/$NAME-$mode.tests" | while read -r t; do
    echo "## $t"
    tail -n 60 "$out/logs/$(echo "$t" | tr / _).log"
  done
}

count() { grep -c "^$2 " "$1" || true; }

compare_runs() {
  echo "=== $NAME ($VERSION): tests whose result differs (system vs ours) ==="
  diffs=$(awk '
    FNR == NR { sys[$2] = $1; next }
    { ours[$2] = $1 }
    END {
      for (t in sys) {
        o = (t in ours) ? ours[t] : "MISSING"
        if (sys[t] != o) printf "DIFF %s: system=%s ours=%s\n", t, sys[t], o
      }
      for (t in ours) if (!(t in sys)) printf "DIFF %s: system=MISSING ours=%s\n", t, ours[t]
    }' "$RESULT_DIR/$NAME-system.tests" "$RESULT_DIR/$NAME-ours.tests" | sort)
  if [ -n "$diffs" ]; then echo "$diffs"; else echo "(none)"; fi
  echo "system: $(count "$RESULT_DIR/$NAME-system.tests" PASS) pass, $(count "$RESULT_DIR/$NAME-system.tests" FAIL) fail"
  echo "ours:   $(count "$RESULT_DIR/$NAME-ours.tests" PASS) pass, $(count "$RESULT_DIR/$NAME-ours.tests" FAIL) fail"
}

# SKIP_SYSTEM=1 reuses a previously verified system run (system OpenSSL is unchanged).
if [ "${SKIP_SYSTEM:-0}" = 1 ] && [ -s "$RESULT_DIR/$NAME-system.tests" ]; then
  echo "=== $NAME ($VERSION) system run: retained from previous run (SKIP_SYSTEM=1) ==="
  cat "$RESULT_DIR/$NAME-system.tests"
else
  run_mode system
fi
run_mode ours
compare_runs

# The primary runs never set RUST_LOG. WARN_DIAG=1 adds a separate RUST_LOG=warn
# run, used only to list the functions reported as not supported.
if [ "${WARN_DIAG:-0}" = 1 ]; then
  echo "=== $NAME separate RUST_LOG=warn diagnostic run ===" >&2
  run_mode warn
  grep -rhoE '[A-Za-z0-9_][A-Za-z0-9_ -]* is not supported' "$RESULT_DIR/run-warn/logs" \
    "$RESULT_DIR/run-ours/logs" 2>/dev/null | sort -u > "$RESULT_DIR/$NAME-unsupported.txt" || true
  echo "=== $NAME functions reported as not supported (separate RUST_LOG=warn diagnostic) ==="
  if [ -s "$RESULT_DIR/$NAME-unsupported.txt" ]; then cat "$RESULT_DIR/$NAME-unsupported.txt"; else echo "(none)"; fi
fi
echo "done: $NAME"
