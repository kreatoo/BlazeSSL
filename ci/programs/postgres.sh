#!/bin/sh
# PostgreSQL 17.6 TLS test suites, run twice inside a Debian 13 container
# (OpenSSL 3.5, libssl.so.3):
#   1. "system": the system's libssl.so.3
#   2. "ours":   BlazeSSL's libssl.so.3 via LD_LIBRARY_PATH (without RUST_LOG; WARN_DIAG=1 enables a separate RUST_LOG=warn diagnostic run)
#
# Suites: src/test/ssl (PG_TEST_EXTRA=ssl) and, when present,
# src/test/modules/ssl_passphrase_callback (PG_TEST_EXTRA=ssl).
# Prints PASS/FAIL per TAP test file for each run plus failing TAP lines.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           parallel make jobs (default: nproc)
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=postgres
VERSION=17.6
TARBALL="postgresql-$VERSION.tar.bz2"
URL="https://ftp.postgresql.org/pub/source/v$VERSION/$TARBALL"
# Published by upstream at $URL.sha256
SHA256=e0630a3600aea27511715563259ec2111cd5f4353a4b040e0be827f94cd7a8b0
PKGS="build-essential bison flex libreadline-dev zlib1g-dev libipc-run-perl tcl perl libssl-dev pkg-config curl ca-certificates bzip2"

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

SRC="$WORK_DIR/postgresql-$VERSION"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xjf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building PostgreSQL $VERSION..." >&2
  ./configure --prefix="$WORK_DIR/install" --enable-tap-tests --with-openssl \
      --without-readline --without-icu > "$RESULT_DIR/build.log" 2>&1
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1
  touch .built
fi

run_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out"
  if [ "$mode" = ours ]; then
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LD_LIBRARY_PATH
    unset RUST_LOG 2>/dev/null || true
  else
    unset LD_LIBRARY_PATH 2>/dev/null || true
    unset RUST_LOG 2>/dev/null || true
  fi

  set +e
  make -C "$SRC/src/test/ssl" check PG_TEST_EXTRA=ssl > "$out/ssl.log" 2>&1
  echo $? > "$out/ssl.rc"
  cp -a "$SRC/src/test/ssl/tmp_check/log" "$out/ssl-server-logs" 2>/dev/null || true
  if [ -f "$SRC/src/test/ssl/tmp_check/regression.diffs" ]; then
    cp -a "$SRC/src/test/ssl/tmp_check/regression.diffs" "$out/ssl-regression.diffs" 2>/dev/null || true
  fi

  if [ -d "$SRC/src/test/modules/ssl_passphrase_callback" ]; then
    make -C "$SRC/src/test/modules/ssl_passphrase_callback" check PG_TEST_EXTRA=ssl \
      > "$out/ssl_passphrase_callback.log" 2>&1
    echo $? > "$out/ssl_passphrase_callback.rc"
    cp -a "$SRC/src/test/modules/ssl_passphrase_callback/tmp_check/log" \
      "$out/passphrase-server-logs" 2>/dev/null || true
  fi

  if [ "$mode" = ours ]; then
    # Prove the dynamic loader picks BlazeSSL's libssl.so.3 for the binaries
    # the test suites just used (LD_DEBUG=libs output).
    PSQL=$(find "$SRC/tmp_install" -type f -name psql 2>/dev/null | head -n 1)
    POSTGRES=$(find "$SRC/tmp_install" -type f -path '*/bin/postgres' 2>/dev/null | head -n 1)
    LIBPQDIR=$(dirname "$(find "$SRC/tmp_install" -type f -name 'libpq.so.5' 2>/dev/null | head -n 1)")
    proof="$out/libssl-proof.log"
    : > "$proof"
    for bin in "$PSQL" "$POSTGRES"; do
      [ -n "$bin" ] || continue
      LD_DEBUG=libs LD_LIBRARY_PATH="$BLAZE_LIB_DIR:$LIBPQDIR" "$bin" --version \
        > /dev/null 2>> "$proof"
    done
    if grep -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof"; then
      grep -E "calling init: .*$SSL_LIB_RE" "$proof" | sort -u
      echo "LIBSSL_PROOF_OK: psql/postgres loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED: $BLAZE_LIB_DIR/$SSL_LIB not seen in LD_DEBUG output" >&2
      grep -E "$SSL_LIB_RE" "$proof" | head -n 10 >&2 || true
    fi
  fi
  set -e

  : > "$RESULT_DIR/$NAME-$mode.tests"
  for log in "$out/ssl.log" "$out/ssl_passphrase_callback.log"; do
    [ -f "$log" ] || continue
    awk '/^t\/[^ ]+\.pl / && $0 !~ /\(Wstat:/ && $0 ~ / \.+ / {
           f=$1; ok=($0 ~ / ok$/);
           print (ok ? "PASS " : "FAIL ") f
         }' "$log" >> "$RESULT_DIR/$NAME-$mode.tests"
  done

  echo "=== $NAME ($VERSION) $mode run ==="
  if [ -s "$RESULT_DIR/$NAME-$mode.tests" ]; then
    cat "$RESULT_DIR/$NAME-$mode.tests"
  else
    echo "(no TAP test results parsed; see $out)"
  fi
  echo "--- failing TAP lines ($mode) ---"
  grep -hE '^not ok |^# ' "$out/ssl.log" "$out/ssl_passphrase_callback.log" 2>/dev/null | head -n 200 || true
  echo "--- exit codes ($mode): ssl=$(cat "$out/ssl.rc" 2>/dev/null || echo n/a) passphrase=$(cat "$out/ssl_passphrase_callback.rc" 2>/dev/null || echo n/a) ---"
}

# SKIP_SYSTEM=1 reuses a previously verified system run (system OpenSSL is
# unchanged), while still running both the primary BlazeSSL run and diagnostics.
if [ "${SKIP_SYSTEM:-0}" = 1 ] && [ -s "$RESULT_DIR/$NAME-system.tests" ]; then
  echo "=== $NAME ($VERSION) system run: retained from previous run (SKIP_SYSTEM=1) ==="
  cat "$RESULT_DIR/$NAME-system.tests"
else
  run_mode system
fi
run_mode ours

# The primary runs never set RUST_LOG: BlazeSSL writes warnings to stderr and
# tests that expect an empty stderr would otherwise fail from log lines alone.
# A separate diagnostic run with RUST_LOG=warn (WARN_DIAG=1) is used only to
# identify which functions were reported as not supported.
if [ "${WARN_DIAG:-0}" = 1 ]; then
  echo "=== postgres separate RUST_LOG=warn diagnostic run ===" >&2
  LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  RUST_LOG=warn
  export LD_LIBRARY_PATH RUST_LOG
  cd "$SRC"
  make -C src/test/ssl check PG_TEST_EXTRA=ssl > "$RESULT_DIR/$NAME-warn.log" 2>&1 || true
  WARN_GREP_EXTRA="$SRC/src/test/ssl/tmp_check/log"
  unset RUST_LOG 2>/dev/null || true
fi
{
  grep -rhoE '[A-Za-z0-9_][A-Za-z0-9_ -]* is not supported' \
    "$RESULT_DIR/run-ours" "$RESULT_DIR/$NAME-warn.log" ${WARN_GREP_EXTRA:+"$WARN_GREP_EXTRA"} 2>/dev/null || true
  grep -rhoE 'reason: Unsupported, string: Some\("[^"]+"\)' \
    "$RESULT_DIR/run-ours" "$RESULT_DIR/$NAME-warn.log" ${WARN_GREP_EXTRA:+"$WARN_GREP_EXTRA"} 2>/dev/null \
    | sed -E 's/.*Some\("([^"]+)"\)/\1 is not supported/' || true
  grep -rhoE 'unimplemented (SSL|SSL_CTX)_[A-Za-z0-9_]+' \
    "$RESULT_DIR/run-ours" "$RESULT_DIR/$NAME-warn.log" ${WARN_GREP_EXTRA:+"$WARN_GREP_EXTRA"} 2>/dev/null \
    | sed -E 's/^unimplemented //; s/$/ (unimplemented)/' || true
  grep -rhoE '(SSL|SSL_CTX)_[A-Za-z0-9_]+ not implemented; callback will not be called' \
    "$RESULT_DIR/run-ours" "$RESULT_DIR/$NAME-warn.log" ${WARN_GREP_EXTRA:+"$WARN_GREP_EXTRA"} 2>/dev/null \
    | sed -E 's/; callback.*/ (not implemented)/' || true
} | sort -u > "$RESULT_DIR/$NAME-unsupported.txt"
echo "=== postgres functions reported as not supported (separate RUST_LOG=warn diagnostic) ==="
if [ -s "$RESULT_DIR/$NAME-unsupported.txt" ]; then
  cat "$RESULT_DIR/$NAME-unsupported.txt"
else
  echo "(none)"
fi
echo "done: postgres"
