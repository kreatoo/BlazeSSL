#!/bin/sh
# Mosquitto 2.1.4 TLS tests, with pre-shared keys, run twice inside a Debian 13
# container (OpenSSL 3.5, libssl.so.3) or Ubuntu 26.10 container (OpenSSL 4.0, libssl.so.4):
#   1. "system": the system's libssl.so.3
#   2. "ours":   BlazeSSL's libssl.so.3 via LD_LIBRARY_PATH (without RUST_LOG)
#
# Runs the broker, library and client tests that use TLS, one after another.
# Prints PASS/FAIL per test file for each run.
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

NAME=mosquitto
VERSION=2.1.4
TARBALL="mosquitto-$VERSION.tar.gz"
URL="https://mosquitto.org/files/source/$TARBALL"
# The SHA-256 is pinned from the downloaded tarball and verified on every run.
SHA256=ca30b26ccd3041c0e11fc407fe4f2e62bc445e8d8dea94a083cc60c09bd5ea30
PKGS="build-essential libssl-dev libcjson-dev libsqlite3-dev libmicrohttpd-dev libedit-dev libargon2-dev uthash-dev libcunit1-dev libgmock-dev pkg-config python3 python3-psutil curl ca-certificates procps"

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

SRC="$WORK_DIR/mosquitto-$VERSION"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building mosquitto $VERSION with TLS and TLS-PSK..." >&2
  make -j"$JOBS" WITH_DOCS=no WITH_TLS=yes WITH_TLS_PSK=yes > "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  for d in broker lib client; do
    make -C "test/$d" WITH_DOCS=no test-compile >> "$RESULT_DIR/build.log" 2>&1 \
      || { echo "warning: test-compile in test/$d failed" >&2; tail -n 20 "$RESULT_DIR/build.log" >&2; }
  done
  touch .built
fi

# test_dir/test_file, one per line: everything that uses TLS.
tls_tests() {
  cd "$SRC/test"
  ls broker/08-*.py broker/09-plugin-evt-psk-key.py broker/16-config-parse-errors-tls*.py \
    broker/21-proxy-v2-ssl-*.py lib/08-*.py client/*-tls*.py 2>/dev/null | sort
}

run_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out"
  unset RUST_LOG LD_LIBRARY_PATH 2>/dev/null || true
  if [ "$mode" = ours ]; then
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR"
    export LD_LIBRARY_PATH
  fi

  : > "$RESULT_DIR/$NAME-$mode.tests"
  for t in $(tls_tests); do
    log="$out/$(echo "$t" | tr / _).log"
    # LD_DEBUG_OUTPUT writes one file for each process, so the output of the tests does not change.
    mkdir -p "$out/ld"
    rc=0
    (cd "$SRC/test/${t%/*}" && LD_DEBUG=libs LD_DEBUG_OUTPUT="$out/ld/$(basename "$t")" \
      timeout 120 "./${t##*/}") > "$log" 2>&1 || rc=$?
    if [ "$rc" = 0 ]; then echo "PASS $t"; else echo "FAIL $t (exit $rc)"; fi
  done > "$RESULT_DIR/$NAME-$mode.tests"

  if [ "$mode" = ours ]; then
    # Every process of a test that loaded libssl must have loaded ours.
    grep -rhoE "calling init: .*$SSL_LIB_RE" "$out/ld" | sort | uniq -c > "$out/libssl-proof.log" || true
    cat "$out/libssl-proof.log"
    if grep -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$out/libssl-proof.log" \
      && ! grep -v "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$out/libssl-proof.log" | grep -q .; then
      echo "LIBSSL_PROOF_OK: every process with libssl loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED: a process did not load $BLAZE_LIB_DIR/$SSL_LIB" >&2
    fi
  fi
  rm -rf "$out/ld"

  echo "=== $NAME ($VERSION) $mode run ==="
  cat "$RESULT_DIR/$NAME-$mode.tests"
  echo "--- output of failing tests ($mode) ---"
  sed -n 's/^FAIL \([^ ]*\).*/\1/p' "$RESULT_DIR/$NAME-$mode.tests" | while read -r t; do
    echo "## $t"
    tail -n 30 "$out/$(echo "$t" | tr / _).log"
  done
}

if [ "${SKIP_SYSTEM:-0}" = 1 ] && [ -s "$RESULT_DIR/$NAME-system.tests" ]; then
  echo "=== $NAME ($VERSION) system run: retained from previous run (SKIP_SYSTEM=1) ==="
  cat "$RESULT_DIR/$NAME-system.tests"
else
  run_mode system
fi
run_mode ours
echo "done: $NAME"
