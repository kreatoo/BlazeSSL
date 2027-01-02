#!/bin/sh
# nginx 1.31.11 TLS tests from the nginx-tests repository, run twice inside a
# Debian 13 container (OpenSSL 3.5, libssl.so.3) or Ubuntu 26.10 container
# (OpenSSL 4.0, libssl.so.4):
#   1. "system": the system's libssl
#   2. "ours":   BlazeSSL's libssl via LD_LIBRARY_PATH (without RUST_LOG)
#
# One nginx binary, linked dynamically against the system's OpenSSL, serves
# both runs. Test files: the nginx-tests *.t files named ssl_*, stream_ssl_*,
# h2_ssl*, proxy_ssl_*, stream_proxy_ssl*, mail_ssl* or h3_*, plus every other
# *.t file that uses a TLS or QUIC directive (ssl, ssl_*, quic, http3).
# Prints PASS/FAIL per test file for each run and the failing output.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 or libssl.so.4 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           test files run in parallel (default: nproc)
#   TEST_TIMEOUT   seconds allowed per test file (default 600)
#   SKIP_SYSTEM=1  reuse a previously verified system result
#   WARN_DIAG=1    add a separate RUST_LOG=warn diagnostic run
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=nginx
VERSION=1.31.11
TARBALL="nginx-$VERSION.tar.gz"
URL="https://nginx.org/download/$TARBALL"
# nginx.org publishes no SHA-256 file for this tarball. The SHA-256 is pinned
# from the downloaded tarball and verified on every run.
SHA256=70a9423c0adb82c6092ce2aed7b724c0fb5a50ca15749b1be36f5d76eb19915e
# nginx-tests has no release tarball: a pinned commit from GitHub's archive.
# The SHA-256 is pinned from the downloaded archive and verified on every run.
TESTS_REV=e58585462434eef96da3348d75956e7e34e0454a
TESTS_TARBALL="nginx-tests-$TESTS_REV.tar.gz"
TESTS_URL="https://github.com/nginx/nginx-tests/archive/$TESTS_REV.tar.gz"
TESTS_SHA256=094ee7d9cb9eacdd5fc506a9e6ff74ee171bfc449ff5d1a72494c57db6bf7be5
PKGS="build-essential pkg-config libpcre2-dev zlib1g-dev libssl-dev libperl-dev perl libtest-harness-perl libio-socket-ssl-perl libnet-ssleay-perl libcryptx-perl openssl curl ca-certificates procps"
# Modules the nginx-tests TLS files need: HTTP/2 and HTTP/3 (QUIC), mail and
# stream TLS, and the Perl module for ssl_certificate_perl.t.
MODULES="--with-http_ssl_module --with-http_v2_module --with-http_v3_module
  --with-http_realip_module --with-http_addition_module --with-http_sub_module
  --with-http_dav_module --with-http_flv_module --with-http_mp4_module
  --with-http_gunzip_module --with-http_gzip_static_module
  --with-http_auth_request_module --with-http_random_index_module
  --with-http_secure_link_module --with-http_degradation_module
  --with-http_slice_module --with-http_stub_status_module --with-http_perl_module
  --with-mail --with-mail_ssl_module --with-stream --with-stream_ssl_module
  --with-stream_ssl_preread_module --with-stream_realip_module --with-threads
  --with-file-aio"

: "${BLAZE_LIB_DIR:=/opt/blazessl/lib}"
: "${WORK_ROOT:=/tmp/blazessl-programs}"
: "${CACHE_DIR:=}"
: "${WORK_DIR:=$WORK_ROOT/$NAME}"
: "${RESULT_DIR:=$WORK_ROOT/results/$NAME}"
: "${TEST_TIMEOUT:=600}"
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

SRC="$WORK_DIR/nginx-$VERSION"
TESTS_SRC="$WORK_DIR/nginx-tests-$TESTS_REV"
cd "$WORK_DIR"
[ -d "$TESTS_SRC" ] || tar -xzf "$WORK_DIR/dl/$TESTS_TARBALL" -C "$WORK_DIR"
if [ ! -f "$SRC/.built" ]; then
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL" -C "$WORK_DIR"
  cd "$SRC"
  echo "building nginx $VERSION with TLS, HTTP/2, HTTP/3, mail and stream..." >&2
  # shellcheck disable=SC2086
  ./configure --prefix="$WORK_DIR/install" $MODULES > "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  touch .built
fi
cd "$WORK_DIR"

export SRC TESTS_SRC TEST_NGINX_BINARY="$SRC/objs/nginx"

# The TLS test files, one per line.
tls_tests() {
  (
    cd "$TESTS_SRC"
    {
      ls -1 *.t | grep -E '^(ssl_|stream_ssl_|h2_ssl|proxy_ssl_|stream_proxy_ssl|mail_ssl|h3_)' || true
      grep -l -E '\bssl\b|ssl_|quic|http3' *.t || true
    } | sort -u
  )
}

# run-one.sh TEST OUT: runs one test file with prove, prints one result line.
cat > "$WORK_DIR/run-one.sh" <<'EOF'
#!/bin/sh
t=$1
out=$2
log="$out/logs/$t.log"
rc=0
(cd "$TESTS_SRC" && timeout "$TEST_TIMEOUT" prove -v "$t") > "$log" 2>&1 || rc=$?
if [ "$rc" = 0 ]; then
  skips=$(grep -c '# skip' "$log" || true)
  if [ "$skips" -gt 0 ]; then echo "PASS $t ($skips skipped)"; else echo "PASS $t"; fi
else
  echo "FAIL $t (exit $rc)"
fi
EOF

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
    TEST_NGINX_CATLOG=1
    export RUST_LOG TEST_NGINX_CATLOG
  fi
  # Undefined symbols of the binary under this run's library (ldd -r).
  ldd -r "$SRC/objs/nginx" 2>&1 | grep -i 'undefined symbol' | sort -u > "$out/undefined-symbols.txt" || true
  echo "$mode: undefined symbols of nginx with this libssl: $(wc -l < "$out/undefined-symbols.txt")"
  if [ "$mode" = ours ]; then
    # LD_DEBUG writes one file per process; every process with libssl is checked.
    LD_DEBUG=libs LD_DEBUG_OUTPUT="$out/ld/proof"
    export LD_DEBUG LD_DEBUG_OUTPUT
  fi

  tls_tests > "$out/tests.list"
  xargs -P "$JOBS" -I{} sh "$WORK_DIR/run-one.sh" {} "$out" < "$out/tests.list" > "$out/results.raw" || true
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
  unset RUST_LOG LD_LIBRARY_PATH TEST_NGINX_CATLOG 2>/dev/null || true

  if [ "$mode" = warn ]; then
    return 0
  fi
  echo "=== $NAME ($VERSION) $mode run ==="
  cat "$RESULT_DIR/$NAME-$mode.tests"
  echo "--- output of failing tests ($mode) ---"
  sed -n 's/^FAIL \([^ ]*\).*/\1/p' "$RESULT_DIR/$NAME-$mode.tests" | while read -r t; do
    echo "## $t"
    tail -n 40 "$out/logs/$t.log"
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
