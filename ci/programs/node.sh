#!/bin/sh
# Node.js 26.15.1 TLS tests, run twice inside a Debian 13 container
# (OpenSSL 3.5, libssl.so.3) or Ubuntu 26.10 container (OpenSSL 4.0, libssl.so.4):
#   1. "system": the system's libssl.so.3 or libssl.so.4
#   2. "ours":   BlazeSSL's libssl through LD_LIBRARY_PATH (without RUST_LOG)
#
# Build: ./configure --shared-openssl --with-intl=system-icu, then make.
# The node binary is dynamically linked to the system libssl and libcrypto,
# and both runs use the same binary.
#
# Test selection: files in test/parallel only, run by tools/test.py.
#   - names test-tls-*, test-https-*, test-double-tls-*, test-tls13-*,
#     test-warn-tls-*, or
#   - files whose text matches TLS_RE (TLS or HTTPS modules, secure
#     servers and sockets, http2 over TLS, keylog).
#   - test-*dtls* files are excluded (DTLS: compatibility.md).
# Tests that skip because the build lacks a feature (QUIC) print "# skip"
# and are reported as SKIP in both runs.
#
# Prints PASS/FAIL/SKIP per test for each run, failing-test output, and a
# summary of results that differ between system and ours.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 or libssl.so.4 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           parallel test jobs and build jobs (default: nproc)
#   SKIP_SYSTEM=1  reuse a previously verified system run
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=node
VERSION=26.15.1
TARBALL="node-v$VERSION.tar.gz"
URL="https://nodejs.org/dist/v$VERSION/$TARBALL"
# Upstream publishes this value in https://nodejs.org/dist/v26.15.1/SHASUMS256.txt.
# It is verified on every run.
SHA256=3808a6e303b9b02b02e559560489b21ea4e893defa0fbe2e99340ca551b928aa
PKGS="build-essential python3 pkg-config libssl-dev libicu-dev openssl curl ca-certificates"
# Per-test timeout (seconds) and timeout for the whole test run of one mode.
TEST_TIMEOUT=120
SUITE_TIMEOUT=2400
# Grep pattern for test files that use TLS (ERE, matched against test text).
TLS_RE='require[(].(node:)?(tls|https).[)]|tls-connect|fixtures[.]path[(].tls|createSecureServer|createSecureContext|TLSSocket|SecureContext|secureConnect|secure: *true|Http2SecureServer|ALPNProtocols|tls[.][A-Za-z]|secureProtocol|keylog|connect[(].https:|https[.](request|get|createServer|Agent)'

: "${BLAZE_LIB_DIR:=/opt/blazessl/lib}"
: "${WORK_ROOT:=/tmp/blazessl-programs}"
: "${CACHE_DIR:=}"
: "${WORK_DIR:=$WORK_ROOT/$NAME}"
: "${RESULT_DIR:=$WORK_ROOT/results/$NAME}"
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
export BLAZE_LIB_DIR WORK_ROOT CACHE_DIR WORK_DIR RESULT_DIR JOBS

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

if [ ! -f "$WORK_DIR/dl/$TARBALL" ]; then
  if [ -n "$CACHE_DIR" ] && [ -f "$CACHE_DIR/$TARBALL" ]; then
    cp "$CACHE_DIR/$TARBALL" "$WORK_DIR/dl/$TARBALL"
  else
    curl -fsSL "$URL" -o "$WORK_DIR/dl/$TARBALL"
  fi
fi
echo "$SHA256  $WORK_DIR/dl/$TARBALL" | sha256sum -c -

SRC="$WORK_DIR/node-v$VERSION"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building Node.js $VERSION with --shared-openssl (this takes a long time)..." >&2
  ./configure --shared-openssl --with-intl=system-icu > "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  touch .built
fi

# From here on a failing step must not stop the script: the results that exist
# are still compared and the summary is always printed. The build above still stops.
set +e

# Selected tests, one per line, as test.py names them (parallel/test-name).
select_tests() {
  cd "$SRC/test/parallel"
  {
    ls | grep -E '^test-(tls|https|double-tls|tls13|warn-tls)-' || true
    grep -l -E "$TLS_RE" test-*.js test-*.mjs test-*.cjs 2>/dev/null || true
  } | grep -v 'dtls' | sed -E 's/\.(c|m)?js$//' | sort -u \
    | sed 's|^|parallel/|' > "$RESULT_DIR/$NAME-selected.txt"
  cd "$SRC"
  echo "selected $(wc -l < "$RESULT_DIR/$NAME-selected.txt" | tr -d ' ') tests (test/parallel, TLS rule)"
}
select_tests

# One line per test: "PASS|FAIL|SKIP parallel/name". A selected test with
# no TAP line (for example, a run cut short by the timeout) is a FAIL.
parse_tap() {
  awk -v sel="$2" '
    /^(not )?ok [0-9]+ parallel\// {
      name = $0
      sub(/^(not )?ok [0-9]+ /, "", name)
      sub(/ # .*$/, "", name)
      if ($0 ~ /^not ok/) st[name] = "FAIL"
      else if ($0 ~ / # [Ss][Kk][Ii][Pp]/) st[name] = "SKIP"
      else st[name] = "PASS"
    }
    END {
      while ((getline line < sel) > 0) {
        if (line in st) print st[line], line
        else print "FAIL", line, "(no result)"
      }
    }' "$1" > "$3"
}

run_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out"
  unset RUST_LOG 2>/dev/null || true
  if [ "$mode" = ours ]; then
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR"
    export LD_LIBRARY_PATH
  else
    unset LD_LIBRARY_PATH 2>/dev/null || true
  fi

  # Each test is limited to TEST_TIMEOUT seconds by test.py. The whole run is
  # limited to SUITE_TIMEOUT seconds; a hang there is reported as FAIL.
  cd "$SRC"
  rc=0
  # shellcheck disable=SC2046
  timeout "$SUITE_TIMEOUT" python3 tools/test.py -p tap --logfile "$out/tap.log" \
    -t "$TEST_TIMEOUT" -j "$JOBS" $(cat "$RESULT_DIR/$NAME-selected.txt") \
    > "$out/test.stdout" 2>&1 || rc=$?
  echo "$rc" > "$out/test.rc"
  [ -f "$out/tap.log" ] || : > "$out/tap.log"

  if [ "$mode" = ours ]; then
    # Prove that the node binary loads BlazeSSL's libssl (LD_DEBUG is set only
    # for this command, not for the tests).
    proof="$out/libssl-proof.log"
    LD_DEBUG=libs LD_LIBRARY_PATH="$BLAZE_LIB_DIR" "$SRC/out/Release/node" \
      -p process.versions.openssl > "$out/node-openssl-version.txt" 2> "$proof" || true
    echo "node process.versions.openssl: $(cat "$out/node-openssl-version.txt" 2>/dev/null)"
    grep -E "calling init: .*$SSL_LIB_RE" "$proof" | sort | uniq -c || true
    if grep -F -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof" \
      && ! grep -E "calling init: .*$SSL_LIB_RE" "$proof" | grep -v -F "$BLAZE_LIB_DIR/" | grep -q .; then
      echo "LIBSSL_PROOF_OK: node loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)" \
        | tee "$RESULT_DIR/$NAME-proof.txt"
    else
      echo "LIBSSL_PROOF_FAILED: node did not load $BLAZE_LIB_DIR/$SSL_LIB" \
        | tee "$RESULT_DIR/$NAME-proof.txt" >&2
    fi
  fi

  parse_tap "$out/tap.log" "$RESULT_DIR/$NAME-selected.txt" "$RESULT_DIR/$NAME-$mode.tests"

  echo "=== $NAME ($VERSION) $mode run ==="
  cat "$RESULT_DIR/$NAME-$mode.tests"
  echo "--- totals ($mode) ---"
  awk '{ c[$1]++ } END { for (k in c) printf "%s: %d\n", k, c[k] }' \
    "$RESULT_DIR/$NAME-$mode.tests" | sort
  echo "--- output of failing tests ($mode) ---"
  awk '
    /^not ok /   { p = 1; n = 0; print "## " $0; next }
    /^  \.\.\.$/ { p = 0; next }
    p            { if (n < 60) print; n++ }
  ' "$out/tap.log"
  echo "--- test.py exit code ($mode): $(cat "$out/test.rc") ---"
  tail -n 5 "$out/test.stdout" || true
}

# SKIP_SYSTEM=1 reuses a previously verified system run (system OpenSSL is
# unchanged), while the BlazeSSL run still runs.
if [ "${SKIP_SYSTEM:-0}" = 1 ] && [ -s "$RESULT_DIR/$NAME-system.tests" ]; then
  echo "=== $NAME ($VERSION) system run: retained from previous run (SKIP_SYSTEM=1) ==="
  cat "$RESULT_DIR/$NAME-system.tests"
else
  run_mode system
fi
run_mode ours

echo "=== $NAME summary: results that differ between system and ours ==="
awk 'NR == FNR { sys[$2] = $1; next }
     ($2 in sys) && sys[$2] != $1 { print $2 ": system=" sys[$2] " ours=" $1; n++ }
     END { if (n == 0) print "(none)" }' \
  "$RESULT_DIR/$NAME-system.tests" "$RESULT_DIR/$NAME-ours.tests"
echo "--- totals system: $(awk '$1=="PASS"{p++} $1=="FAIL"{f++} $1=="SKIP"{s++} END{printf "PASS=%d FAIL=%d SKIP=%d", p, f, s}' "$RESULT_DIR/$NAME-system.tests")"
echo "--- totals ours:   $(awk '$1=="PASS"{p++} $1=="FAIL"{f++} $1=="SKIP"{s++} END{printf "PASS=%d FAIL=%d SKIP=%d", p, f, s}' "$RESULT_DIR/$NAME-ours.tests")"
cat "$RESULT_DIR/$NAME-proof.txt" 2>/dev/null || echo "LIBSSL_PROOF_FAILED: no proof recorded"
echo "done: $NAME"
