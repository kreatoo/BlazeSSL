#!/bin/sh
# HAProxy 3.2.31 TLS regression tests (reg-tests with vtest), run twice inside
# a Debian 13 container (OpenSSL 3.5, libssl.so.3) or Ubuntu 26.10 container
# (OpenSSL 4.0, libssl.so.4):
#   1. "system": the system's libssl
#   2. "ours":   BlazeSSL's libssl via LD_LIBRARY_PATH (without RUST_LOG)
#
# One haproxy binary and one vtest binary, both linked dynamically against the
# system's OpenSSL, serve both runs. Test files: every reg-tests/*.vtc file
# whose text mentions ssl, tls, crt or quic (this includes all of reg-tests/ssl).
# Each file runs through scripts/run-regtests.sh with REGTESTS_TYPES=any, so no
# test type is left out. Prints PASS/FAIL/SKIP/NOTRUN per file for each run and
# the failing output.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 or libssl.so.4 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           test files run in parallel (default: nproc)
#   TEST_TIMEOUT   seconds allowed per test file (default 900)
#   SKIP_SYSTEM=1  reuse a previously verified system result
#   WARN_DIAG=1    add a separate RUST_LOG=warn diagnostic run
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=haproxy
VERSION=3.2.31
TARBALL="haproxy-$VERSION.tar.gz"
URL="https://www.haproxy.org/download/3.2/src/$TARBALL"
# Published by upstream in https://www.haproxy.org/download/3.2/src/SHA256SUMS.
SHA256=74779f18382b71097b422342cdf336bffc31a306a8934049706ba4090a17f83d
# VTest2 (vtest) has no release tarball. Its source is pinned by git commit from
# the project's own forge, which git checks on every run.
VTEST_REPO=https://code.vinyl-cache.org/vtest/VTest2
VTEST_COMMIT=6c8b4653035782067d0ae3c23822152aeef563ad
PKGS="build-essential pkg-config libssl-dev libpcre2-dev zlib1g-dev liblua5.4-dev socat openssl git curl ca-certificates procps"

: "${BLAZE_LIB_DIR:=/opt/blazessl/lib}"
: "${WORK_ROOT:=/tmp/blazessl-programs}"
: "${CACHE_DIR:=}"
: "${WORK_DIR:=$WORK_ROOT/$NAME}"
: "${RESULT_DIR:=$WORK_ROOT/results/$NAME}"
: "${TEST_TIMEOUT:=900}"
: "${VTEST_TIMEOUT:=60}"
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
export BLAZE_LIB_DIR WORK_ROOT CACHE_DIR WORK_DIR RESULT_DIR JOBS TEST_TIMEOUT VTEST_TIMEOUT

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

SRC="$WORK_DIR/haproxy-$VERSION"
cd "$WORK_DIR"
if [ ! -f "$SRC/.built" ]; then
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building haproxy $VERSION with OpenSSL, QUIC, Lua, PCRE2 and zlib..." >&2
  make -j"$JOBS" TARGET=linux-glibc USE_OPENSSL=1 USE_QUIC=1 USE_LUA=1 \
    USE_PCRE2=1 USE_ZLIB=1 > "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  touch .built
fi
cd "$WORK_DIR"

VTEST_SRC="$WORK_DIR/VTest2"
if [ ! -f "$VTEST_SRC/.built" ]; then
  [ -d "$VTEST_SRC" ] || git clone -q "$VTEST_REPO" "$VTEST_SRC"
  git -C "$VTEST_SRC" checkout -q "$VTEST_COMMIT"
  [ "$(git -C "$VTEST_SRC" rev-parse HEAD)" = "$VTEST_COMMIT" ] \
    || { echo "error: VTest2 checkout is not $VTEST_COMMIT" >&2; exit 1; }
  echo "building vtest (VTest2 $VTEST_COMMIT)..." >&2
  make -C "$VTEST_SRC" vtest > "$RESULT_DIR/vtest-build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/vtest-build.log" >&2; exit 1; }
  touch "$VTEST_SRC/.built"
fi

export SRC VTEST_SRC HAPROXY_PROGRAM="$SRC/haproxy" VTEST_PROGRAM="$VTEST_SRC/vtest"
# All test types, as in the project's "make reg-tests" with REGTESTS_TYPES=any:
# without it, tests of type "broken" or "devel" are not run at all.
REGTESTS_TYPES=any
# run-regtests.sh uses "-dW" by default, which refuses to start haproxy on any
# warning. The system's OpenSSL (3.5 or 4.0) warns on some of the test configs,
# so the system run failed to start haproxy in these tests. Both runs use the
# same options here, and the warnings are kept in $RESULT_DIR/run-*/warnings.txt.
HAPROXY_ARGS="-dM -dI"
export REGTESTS_TYPES HAPROXY_ARGS

# The TLS regression files, relative to $SRC, one per line.
vtc_tests() {
  (
    cd "$SRC"
    find reg-tests -name '*.vtc' | sort | xargs grep -l -i -E 'ssl|tls|crt|quic' || true
  ) | sort -u
}

# run-one.sh TEST OUT: runs one VTC file through run-regtests.sh, prints one result line.
cat > "$WORK_DIR/run-one.sh" <<'EOF'
#!/bin/sh
# run-one.sh TEST OUT: runs one VTC file through run-regtests.sh and prints
# one result line. The run-regtests.sh summary line decides the result.
t=$1
out=$2
id=$(echo "$t" | tr / _)
log="$out/logs/$id.log"
tmp="$out/tmp/$id"
mkdir -p "$tmp"
rc=0
# The tests bind unix sockets below TMPDIR, and their paths may have 107 bytes at most.
short=$(mktemp -d /tmp/h.XXXXXX)
(cd "$SRC" && TMPDIR="$short" timeout "$TEST_TIMEOUT" sh scripts/run-regtests.sh "$t") > "$log" 2>&1 || rc=$?
find "$short" -type f -name LOG -exec cp --parents {} "$tmp" \; 2>/dev/null || true
rm -rf "$short"
sum=$(grep -E '^[0-9]+ tests failed, [0-9]+ tests skipped, [0-9]+ tests passed' "$log" | tail -n 1 || true)
case "$sum" in
  "0 tests failed, 0 tests skipped, 1 tests passed"*) echo "PASS $t" ;;
  "0 tests failed, 1 tests skipped, 0 tests passed"*) echo "SKIP $t" ;;
  "1 tests failed, "*) echo "FAIL $t (exit $rc)" ;;
  *) echo "NOTRUN $t (exit $rc)" ;;
esac
EOF

run_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out/logs" "$out/ld" "$out/tmp"
  # Per-test directories of run-regtests.sh (vtc.* logs of haproxy and vtest) are kept.
  unset RUST_LOG LD_LIBRARY_PATH LD_DEBUG LD_DEBUG_OUTPUT 2>/dev/null || true
  if [ "$mode" != system ]; then
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR"
    export LD_LIBRARY_PATH
  fi
  if [ "$mode" = warn ]; then
    RUST_LOG=warn
    export RUST_LOG
  fi
  # Undefined symbols of haproxy and vtest under this run's library (ldd -r).
  (ldd -r "$SRC/haproxy"; ldd -r "$VTEST_SRC/vtest") 2>&1 | grep -i 'undefined symbol' \
    | sort -u > "$out/undefined-symbols.txt" || true
  echo "$mode: undefined symbols of haproxy and vtest with this libssl: $(wc -l < "$out/undefined-symbols.txt")"
  if [ "$mode" = ours ]; then
    # LD_DEBUG writes one file per process; every process with libssl is checked.
    LD_DEBUG=libs LD_DEBUG_OUTPUT="$out/ld/proof"
    export LD_DEBUG LD_DEBUG_OUTPUT
  fi

  vtc_tests > "$out/tests.list"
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
  grep -rhE '\[(WARNING|ALERT)\]' "$out/tmp" 2>/dev/null | sed 's/^[^]]*\] *//' | sort | uniq -c \
    > "$out/warnings.txt" || true
  echo "$mode: haproxy warnings in the test logs: $(awk '{ n += $1 } END { print n + 0 }' "$out/warnings.txt")"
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
    grep -rh -A 12 '^---- ' "$out/tmp/$(echo "$t" | tr / _)" 2>/dev/null | head -n 60 || true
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
  for m in system ours; do
    echo "$m: $(count "$RESULT_DIR/$NAME-$m.tests" PASS) pass, $(count "$RESULT_DIR/$NAME-$m.tests" FAIL) fail," \
      "$(count "$RESULT_DIR/$NAME-$m.tests" SKIP) skip, $(count "$RESULT_DIR/$NAME-$m.tests" NOTRUN) not run"
  done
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
