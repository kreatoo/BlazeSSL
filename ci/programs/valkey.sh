#!/bin/sh
# Valkey 8.0.14 TLS test suite, run twice inside a Debian 13 container
# (OpenSSL 3.5, libssl.so.3):
#   1. "system": the system's libssl.so.3
#   2. "ours":   BlazeSSL's libssl.so.3 via LD_LIBRARY_PATH (without RUST_LOG)
#
# Builds with BUILD_TLS=yes, runs utils/gen-test-certs.sh, then ./runtest --tls.
# Prints PASS/FAIL per test for each run plus the failure output of failing tests.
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

NAME=valkey
VERSION=8.0.14
TARBALL="valkey-$VERSION.tar.gz"
URL="https://github.com/valkey-io/valkey/archive/refs/tags/$VERSION.tar.gz"
# Valkey publishes binary tarball checksums, but not one for the GitHub source
# archive; the SHA-256 below is pinned from the downloaded tag archive and
# verified on every run.
SHA256=a7258b90c79586d2b74300457932f2c6610d0eb568d944f1704c8093d8b1123e
PKGS="build-essential pkg-config libssl-dev tcl tcl-tls tcl8.6 curl ca-certificates procps"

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
if [ "$SSL_ABI" = 4 ]; then
  TCLLIBPATH=/opt/debian-tcltls/tcltk/aarch64-linux-gnu
  export TCLLIBPATH
fi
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
  if [ "$SSL_ABI" = 4 ]; then
    # Ubuntu 26.10's tcl-tls 2.0.1 is Tcl-9-only. Use Debian 13's exact
    # tcl-tls 1.8.0-2 package plus its libssl.so.3/libcrypto.so.3 from
    # libssl3t64, in a private prefix where only the Tcl test client finds
    # them (different sonames from the servers' libssl.so.4). arm64 only.
    if [ ! -f /opt/debian-tcltls/lib/libssl.so.3 ]; then
      for deb in tcl-tls_1.8.0-2_arm64.deb libssl3t64_3.5.10-1_deb13u1_arm64.deb; do
        url="https://deb.debian.org/debian/pool/main/t/tcltls/$deb"
        sha=5e6357a7581cdfdc50636be4cb8e7c5accd34c6e5c2383331836b206777e591b
        [ "$deb" = libssl3t64_3.5.10-1_deb13u1_arm64.deb ] && \
          url="https://deb.debian.org/debian-security/pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_arm64.deb" && \
          sha=4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56
        if [ ! -f "/tmp/$deb" ]; then
          if [ -n "${CACHE_DIR:-}" ] && [ -f "$CACHE_DIR/$deb" ]; then
            cp "$CACHE_DIR/$deb" "/tmp/$deb"
          else
            curl -fsSL "$url" -o "/tmp/$deb"
          fi
        fi
        echo "$sha  /tmp/$deb" | sha256sum -c -
      done
      mkdir -p /opt/debian-tcltls/lib /opt/debian-tcltls/tcltk/aarch64-linux-gnu /tmp/deb-extract
      dpkg-deb -x /tmp/tcl-tls_1.8.0-2_arm64.deb /tmp/deb-extract
      dpkg-deb -x /tmp/libssl3t64_3.5.10-1_deb13u1_arm64.deb /tmp/deb-extract
      cp -a /tmp/deb-extract/usr/lib/tcltk/aarch64-linux-gnu/tls1.8.0 \
        /opt/debian-tcltls/tcltk/aarch64-linux-gnu/
      cp -a /tmp/deb-extract/usr/lib/aarch64-linux-gnu/libssl.so.3 \
        /tmp/deb-extract/usr/lib/aarch64-linux-gnu/libcrypto.so.3 /opt/debian-tcltls/lib/
      rm -rf /tmp/deb-extract
    fi
    # Remove Ubuntu's Tcl-9-only tcl-tls so "package require tls" (no version)
    # in the test helpers selects Debian's tcl-tls 1.8.0-2.
    rm -rf /usr/lib/tcltk/aarch64-linux-gnu/tcltls2.0.1 /usr/lib/tls1.8.0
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

SRC="$WORK_DIR/valkey-$VERSION"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building Valkey $VERSION with BUILD_TLS=yes..." >&2
  make -j"$JOBS" BUILD_TLS=yes > "$RESULT_DIR/build.log" 2>&1
  touch .built
fi

cd "$SRC"
[ -d tests/tls ] || ./utils/gen-test-certs.sh > "$RESULT_DIR/gen-test-certs.log" 2>&1

# run_mode MODE [RUNTEST_ARGUMENT...]
run_mode() {
  mode=$1
  shift
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out"
  if [ "$mode" != system ]; then
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LD_LIBRARY_PATH
    unset RUST_LOG 2>/dev/null || true
  else
    unset LD_LIBRARY_PATH 2>/dev/null || true
    unset RUST_LOG 2>/dev/null || true
  fi
  if [ "$SSL_ABI" = 4 ]; then
    LD_LIBRARY_PATH="/opt/debian-tcltls/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LD_LIBRARY_PATH TCLLIBPATH=/opt/debian-tcltls/tcltk/aarch64-linux-gnu
  fi

  set +e
  cd "$SRC"
  ./runtest --tls "$@" > "$out/runtest.log" 2>&1
  echo $? > "$out/runtest.rc"
  # Keep the server/client stderr logs the test framework leaves behind.
  cp -a tests/tmp "$out/tests-tmp" 2>/dev/null || true

  if [ "$mode" = ours ]; then
    proof="$out/libssl-proof.log"
    LD_DEBUG=libs "$SRC/src/valkey-server" --version > /dev/null 2> "$proof"
    printf 'package require tls\n' | LD_DEBUG=libs tclsh > /dev/null 2> "$out/ld-debug-tcl.log"
    # With OpenSSL 4 the test client keeps its own OpenSSL 3, see above.
    if [ "$SSL_ABI" = 4 ]; then
      client_lib=/opt/debian-tcltls/lib/libssl.so.3
    else
      client_lib="$BLAZE_LIB_DIR/$SSL_LIB"
    fi
    loaded=$(sed -n 's/.*calling init: \(.*libssl\.so\.[34]\)$/\1/p' "$out/ld-debug-tcl.log" | sort -u)
    if [ "$loaded" = "$client_lib" ]; then
      echo "LIBSSL_PROOF_OK: tcl-tls test client loaded $client_lib and no other libssl"
    else
      echo "LIBSSL_PROOF_FAILED: tcl-tls test client loaded '$loaded', not $client_lib" >&2
    fi
    if grep -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof"; then
      grep -E "calling init: .*$SSL_LIB_RE" "$proof" | sort -u
      echo "LIBSSL_PROOF_OK: valkey-server loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED (LD_DEBUG): $BLAZE_LIB_DIR/$SSL_LIB not seen" >&2
    fi
    # Also show the mapped libssl.so.3 of a real TLS listener via /proc/PID/maps.
    "$SRC/src/valkey-server" --port 0 --tls-port 26380 \
      --tls-cert-file "$SRC/tests/tls/valkey.crt" \
      --tls-key-file "$SRC/tests/tls/valkey.key" \
      --tls-ca-cert-file "$SRC/tests/tls/ca.crt" \
      --tls-auth-clients no --save '' --appendonly no --dir "$out" \
      --daemonize yes --pidfile "$out/valkey-proof.pid" --logfile "$out/valkey-proof.log" >/dev/null 2>&1
    i=0
    while [ $i -lt 40 ] && [ ! -s "$out/valkey-proof.pid" ]; do i=$((i + 1)); sleep 0.1; done
    if [ -s "$out/valkey-proof.pid" ]; then
      pid=$(cat "$out/valkey-proof.pid")
      line=$(grep -E "$SSL_LIB_RE" "/proc/$pid/maps" 2>/dev/null | head -n 1 || true)
      if [ -n "$line" ]; then
        echo "$line"
        case "$line" in
          *"$BLAZE_LIB_DIR/$SSL_LIB"*) echo "LIBSSL_PROOF_OK: /proc/$pid/maps shows $BLAZE_LIB_DIR/$SSL_LIB" ;;
          *) echo "LIBSSL_PROOF_FAILED: /proc/$pid/maps shows $line" >&2 ;;
        esac
      else
        echo "LIBSSL_PROOF_FAILED: $SSL_LIB not in /proc/$pid/maps" >&2
      fi
      kill "$pid" 2>/dev/null || true
    else
      echo "LIBSSL_PROOF_FAILED: could not start valkey-server TLS listener" >&2
    fi
  fi
  set -e

  # Parse test_helper output: "Testing <file>", then "[ok]: <name>", "[err]: ...".
  awk '
    /^Testing / { file=$2; next }
    /^\[ok\]: / { n=substr($0, 8); print "PASS " (file ? file ": " : "") n; next }
    /^\[err\]: / { n=substr($0, 8); print "FAIL " (file ? file ": " : "") n; next }
    /^\[exception\]: / { n=substr($0, 13); print "FAIL " (file ? file ": " : "") "[exception] " n; next }
    /^\[skip\]: / { n=substr($0, 9); print "SKIP " (file ? file ": " : "") n; next }
    /^\[ignore\]: / { n=substr($0, 11); print "IGNORE " (file ? file ": " : "") n; next }
  ' "$out/runtest.log" > "$RESULT_DIR/$NAME-$mode.tests"

  echo "=== $NAME ($VERSION) $mode run ==="
  if [ -s "$RESULT_DIR/$NAME-$mode.tests" ]; then
    cat "$RESULT_DIR/$NAME-$mode.tests"
  else
    echo "(no test results parsed; see $out/runtest.log)"
  fi
  echo "--- test summary ($mode) ---"
  awk '{ c[$1]++ } END { for (k in c) printf "%s: %d\n", k, c[k] }' \
    "$RESULT_DIR/$NAME-$mode.tests" | sort || true
  echo "--- failing test output ($mode) ---"
  if grep -qE '^\[(err|exception)\]' "$out/runtest.log"; then
    grep -n -B1 -A25 -E '^\[(err|exception)\]' "$out/runtest.log" | head -n 400 || true
  else
    echo "(none)"
  fi
  echo "--- runtest exit code ($mode): $(cat "$out/runtest.rc") ---"
  tail -n 30 "$out/runtest.log" || true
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

# Two tests need cipher suites with CBC and static RSA, which rustls does not
# have on purpose. They count as failures, but the first one ends the whole run
# above. So run the rest of the suite once more without them.
run_mode ours-rest \
  --skiptest "TLS: Verify tls-ciphers behaves as expected" \
  --skiptest "TLS: Verify tls-prefer-server-ciphers behaves as expected"

# The primary runs never set RUST_LOG: BlazeSSL writes warnings to stderr and
# tests that expect an empty stderr would otherwise fail from log lines alone.
# A separate diagnostic run with RUST_LOG=warn (WARN_DIAG=1) is used only to
# identify which functions were reported as not supported.
if [ "${WARN_DIAG:-0}" = 1 ]; then
  echo "=== valkey separate RUST_LOG=warn diagnostic run ===" >&2
  LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  [ "$SSL_ABI" = 4 ] && LD_LIBRARY_PATH="/opt/debian-tcltls/lib:$LD_LIBRARY_PATH"
  RUST_LOG=warn
  export LD_LIBRARY_PATH RUST_LOG
  cd "$SRC"
  ./runtest --tls --single unit/introspection > "$RESULT_DIR/$NAME-warn.log" 2>&1 || true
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
echo "=== valkey functions reported as not supported (separate RUST_LOG=warn diagnostic) ==="
if [ -s "$RESULT_DIR/$NAME-unsupported.txt" ]; then
  cat "$RESULT_DIR/$NAME-unsupported.txt"
else
  echo "(none)"
fi
echo "done: valkey"
