#!/bin/sh
# memcached 1.6.38 TLS tests (t/ssl_*.t), run twice inside a Debian 13
# container (OpenSSL 3.5, libssl.so.3):
#   1. "system": the system's libssl.so.3
#   2. "ours":   BlazeSSL's libssl.so.3 via LD_LIBRARY_PATH (without RUST_LOG)
#
# Builds with --enable-tls and runs prove -v t/ssl_*.t with SSL_TEST=1.
# Prints PASS/FAIL per test file and per TAP assertion for each run.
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

NAME=memcached
VERSION=1.6.38
TARBALL="memcached-$VERSION.tar.gz"
URL="https://memcached.org/files/$TARBALL"
# memcached.org does not publish a checksum file; the SHA-256 below is pinned
# from the downloaded tarball and verified on every run.
SHA256=334d792294e37738796b5b03375c47bb6db283b1152e2ea4ccb720152dd17c66
PKGS="build-essential libevent-dev libssl-dev perl libio-socket-ssl-perl curl ca-certificates procps"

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

SRC="$WORK_DIR/memcached-$VERSION"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building memcached $VERSION with --enable-tls..." >&2
  ./configure --enable-tls > "$RESULT_DIR/build.log" 2>&1
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1
  make -j"$JOBS" memcached-debug >> "$RESULT_DIR/build.log" 2>&1 || true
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
  cd "$SRC"
  SSL_TEST=1 prove -v t/ssl_*.t > "$out/prove.log" 2>&1
  echo $? > "$out/prove.rc"

  if [ "$mode" = ours ]; then
    proof="$out/libssl-proof.log"
    LD_DEBUG=libs "$SRC/memcached-debug" --version > /dev/null 2> "$proof"
    LD_DEBUG=libs perl -MIO::Socket::SSL -e 1 > /dev/null 2>> "$proof"
    if grep -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof"; then
      grep -E "calling init: .*$SSL_LIB_RE" "$proof" | sort -u
      echo "LIBSSL_PROOF_OK: perl IO::Socket::SSL test client loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
      echo "LIBSSL_PROOF_OK: memcached-debug loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED (LD_DEBUG): $BLAZE_LIB_DIR/$SSL_LIB not seen" >&2
    fi
    # Also verify the mapping of a live TLS listener.
    "$SRC/memcached-debug" -Z -p 11299 -U 0 \
      -o ssl_chain_cert="$SRC/t/server_crt.pem",ssl_key="$SRC/t/server_key.pem" \
      > "$out/memcached-proof.log" 2>&1 &
    mpid=$!
    sleep 1
    if [ -r "/proc/$mpid/maps" ]; then
      line=$(grep -E "$SSL_LIB_RE" "/proc/$mpid/maps" 2>/dev/null | head -n 1 || true)
      if [ -n "$line" ]; then
        echo "$line"
        case "$line" in
          *"$BLAZE_LIB_DIR/$SSL_LIB"*) echo "LIBSSL_PROOF_OK: /proc/$mpid/maps shows $BLAZE_LIB_DIR/$SSL_LIB" ;;
          *) echo "LIBSSL_PROOF_FAILED: /proc/$mpid/maps shows $line" >&2 ;;
        esac
      else
        echo "LIBSSL_PROOF_FAILED: $SSL_LIB not in /proc/$mpid/maps" >&2
      fi
    else
      echo "LIBSSL_PROOF_FAILED: could not start memcached TLS listener" >&2
      cat "$out/memcached-proof.log" >&2 || true
    fi
    kill "$mpid" 2>/dev/null || true
    wait "$mpid" 2>/dev/null || true
  fi
  set -e

  : > "$RESULT_DIR/$NAME-$mode.tests"
  # prove summary lines, one per test file.
  awk '/^t\/ssl_[^ ]+\.t / && $0 !~ /\(Wstat:/ { if (f != "") print "FAIL " f; f=$1; next }
       f != "" && ($0 == "ok" || $0 == "not ok") {
         print ($0 == "ok" ? "PASS " : "FAIL ") f; f=""
       }
       END { if (f != "") print "FAIL " f }' "$out/prove.log" >> "$RESULT_DIR/$NAME-$mode.tests"
  # Individual TAP assertion results (prove -v prints them).
  awk '/^(ok|not ok) [0-9]+/ {
         st=($0 ~ /^ok /) ? "PASS" : "FAIL";
         print st " assertion: " $0
       }' "$out/prove.log" >> "$RESULT_DIR/$NAME-$mode.tests"

  echo "=== $NAME ($VERSION) $mode run ==="
  if [ -s "$RESULT_DIR/$NAME-$mode.tests" ]; then
    cat "$RESULT_DIR/$NAME-$mode.tests"
  else
    echo "(no TAP results parsed; see $out/prove.log)"
  fi
  echo "--- failing TAP output ($mode) ---"
  grep -n -E '^not ok |^# ' "$out/prove.log" | head -n 300 || true
  echo "--- prove exit code ($mode): $(cat "$out/prove.rc") ---"
  tail -n 20 "$out/prove.log" || true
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
  echo "=== memcached separate RUST_LOG=warn diagnostic run ===" >&2
  LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  RUST_LOG=warn
  export LD_LIBRARY_PATH RUST_LOG
  cd "$SRC"
  SSL_TEST=1 prove -v t/ssl_*.t > "$RESULT_DIR/$NAME-warn.log" 2>&1 || true
  WARN_GREP_EXTRA=""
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
echo "=== memcached functions reported as not supported (separate RUST_LOG=warn diagnostic) ==="
if [ -s "$RESULT_DIR/$NAME-unsupported.txt" ]; then
  cat "$RESULT_DIR/$NAME-unsupported.txt"
else
  echo "(none)"
fi
echo "done: memcached"
