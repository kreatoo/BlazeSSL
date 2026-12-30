#!/bin/sh
# PgBouncer 1.26.2 TLS test suite, run twice inside a Debian 13 container
# (OpenSSL 3.5, libssl.so.3):
#   1. "system": the system's libssl.so.3
#   2. "ours":   BlazeSSL's libssl.so.3 via LD_LIBRARY_PATH (without RUST_LOG)
#
# Builds PgBouncer with --with-openssl, uses Debian's postgresql-17 binaries
# (initdb, pg_ctl, postgres, psql) and Debian's python3-psycopg (psycopg 3,
# linked against system libpq5 -> libssl.so.3), and runs the pytest files that
# exercise TLS: test_ssl.py, test_ssl_eof.py, test_ssl_pending.py,
# test_auth.py, test_limits.py, test_timeouts.py.
# Prints PASS/FAIL/SKIP per pytest node for each run plus failing output.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           parallel make jobs (default: nproc)
#   SKIP_SYSTEM=1  reuse a previously verified system result
#   WARN_DIAG=1    add a separate RUST_LOG=warn diagnostic run
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=pgbouncer
VERSION=1.26.2
TARBALL="pgbouncer-$VERSION.tar.gz"
URL="https://github.com/pgbouncer/pgbouncer/releases/download/pgbouncer_1_26_2/$TARBALL"
# PgBouncer does not publish a checksum file for its release tarball; the
# SHA-256 below is pinned from the downloaded tarball and verified on every run.
SHA256=bc3c7241160cda1648d34a89bea317b2a0be5db0a276b4232b4a880d603956d7
PG_BIN=/usr/lib/postgresql/17/bin
TEST_FILES="test/test_ssl.py test/test_ssl_eof.py test/test_ssl_pending.py test/test_auth.py test/test_limits.py test/test_timeouts.py"
PKGS="build-essential pkg-config libevent-dev libssl-dev python3-psycopg python3-pytest python3-pytest-asyncio python3-pytest-timeout python3-pytest-xdist python3-filelock curl ca-certificates procps pandoc"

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
export BLAZE_LIB_DIR WORK_ROOT CACHE_DIR WORK_DIR RESULT_DIR JOBS PG_BIN TEST_FILES

if [ "$(id -u)" = 0 ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  pg_pkg=$(apt-cache search --names-only '^postgresql-[0-9]+$' 2>/dev/null | awk '{print $1}' | sort -V | tail -n 1)
  [ -n "$pg_pkg" ] || pg_pkg=postgresql-17
  PKGS="$PKGS $pg_pkg"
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

SRC="$WORK_DIR/pgbouncer-$VERSION"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building PgBouncer $VERSION with --with-openssl..." >&2
  ./configure --with-openssl > "$RESULT_DIR/build.log" 2>&1
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1
  touch .built
fi

if [ ! -x "$PG_BIN/initdb" ]; then
  latest=$(find /usr/lib/postgresql -maxdepth 3 -type f -name initdb 2>/dev/null | sort -V | tail -n 1)
  [ -n "$latest" ] && PG_BIN=$(dirname "$latest")
fi
PATH="$PG_BIN:$PATH"
BOUNCER_EXE="$SRC/pgbouncer"
export PATH BOUNCER_EXE

# Record /proc/PID/maps lines of the real pgbouncer and postgres processes
# spawned by pytest while the suite runs.
watch_maps() {
  python3 -c '
import os, sys, time
ssl_lib = os.environ["SSL_LIB"]
out = open(sys.argv[1], "w")
seen = set()
deadline = time.time() + 900
while time.time() < deadline:
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            cmd = open("/proc/" + pid + "/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
            if "pgbouncer" not in cmd and "postgres" not in cmd:
                continue
            for line in open("/proc/" + pid + "/maps"):
                if ssl_lib in line and (pid, line) not in seen:
                    seen.add((pid, line))
                    out.write("pid=%s cmd=%s %s" % (pid, cmd[:120], line))
                    out.flush()
        except OSError:
            pass
    time.sleep(0.5)
' "$1" &
  echo $! > "$2"
}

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
  if [ "$mode" = ours ]; then
    watch_maps "$out/maps-proof.log" "$out/maps-watcher.pid"
    watcher=$(cat "$out/maps-watcher.pid")
  fi
  python3 -m pytest -v $TEST_FILES > "$out/pytest.log" 2>&1
  echo $? > "$out/pytest.rc"
  if [ "$mode" = ours ] && [ -n "${watcher:-}" ]; then
    kill "$watcher" 2>/dev/null || true
    wait "$watcher" 2>/dev/null || true
  fi

  if [ "$mode" = ours ]; then
    for spec in "pgbouncer:$SRC/pgbouncer" "postgres:$PG_BIN/postgres" "psql:$PG_BIN/psql"; do
      label=${spec%%:*}
      bin=${spec#*:}
      [ -x "$bin" ] || continue
      proof="$out/ld-debug-$label.log"
      LD_DEBUG=libs "$bin" --version > /dev/null 2> "$proof"
      if grep -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof"; then
        grep -E "calling init: .*$SSL_LIB_RE" "$proof" | head -n 1
        echo "LIBSSL_PROOF_OK: $label loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
      else
        echo "LIBSSL_PROOF_FAILED: $label did not load $BLAZE_LIB_DIR/$SSL_LIB" >&2
      fi
    done
    proof="$out/ld-debug-psycopg.log"
    LD_DEBUG=libs python3 -c 'import psycopg; print(psycopg.pq.version())' > /dev/null 2> "$proof"
    if grep -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof"; then
      grep -E "calling init: .*$SSL_LIB_RE" "$proof" | head -n 1
      echo "LIBSSL_PROOF_OK: python3-psycopg loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED: python3-psycopg did not load $BLAZE_LIB_DIR/$SSL_LIB" >&2
    fi
    if grep -q "$BLAZE_LIB_DIR/$SSL_LIB" "$out/maps-proof.log"; then
      grep "$BLAZE_LIB_DIR/$SSL_LIB" "$out/maps-proof.log" | sort -u | head -n 6
      echo "LIBSSL_PROOF_OK: /proc/PID/maps of pytest-spawned pgbouncer/postgres shows $BLAZE_LIB_DIR/$SSL_LIB"
    else
      echo "LIBSSL_PROOF_FAILED: /proc/PID/maps did not show $BLAZE_LIB_DIR/$SSL_LIB" >&2
    fi
  fi
  set -e

  : > "$RESULT_DIR/$NAME-$mode.tests"
  awk '/^test\/[^ ]+\.py::/ {
         for (i=1; i<=NF; i++) {
           if ($i == "PASSED" || $i == "XPASS") { print "PASS " $1; break }
           if ($i == "FAILED" || $i == "ERROR") { print "FAIL " $1; break }
           if ($i == "SKIPPED" || $i == "XFAIL") { print "SKIP " $1; break }
         }
       }' "$out/pytest.log" >> "$RESULT_DIR/$NAME-$mode.tests"

  echo "=== $NAME ($VERSION) $mode run ==="
  if [ -s "$RESULT_DIR/$NAME-$mode.tests" ]; then
    cat "$RESULT_DIR/$NAME-$mode.tests"
  else
    echo "(no pytest results parsed; see $out/pytest.log)"
  fi
  echo "--- test summary ($mode) ---"
  awk '{ c[$1]++ } END { for (k in c) printf "%s: %d\n", k, c[k] }' \
    "$RESULT_DIR/$NAME-$mode.tests" | sort || true
  echo "--- failing pytest output ($mode) ---"
  grep -n -E '^FAILED |^ERROR |^E +|^_+ test|^_+ ERROR|^pytest\.|Error:|AssertionError|OperationalError' "$out/pytest.log" | head -n 400 || true
  echo "--- pytest exit code ($mode): $(cat "$out/pytest.rc") ---"
  tail -n 30 "$out/pytest.log" || true
}

# The primary runs never set RUST_LOG: BlazeSSL writes warnings to stderr, and
# tests that expect an empty stderr would otherwise fail from log lines alone.
if [ "${SKIP_SYSTEM:-0}" = 1 ] && [ -s "$RESULT_DIR/$NAME-system.tests" ]; then
  echo "=== $NAME ($VERSION) system run: retained from previous run (SKIP_SYSTEM=1) ==="
  cat "$RESULT_DIR/$NAME-system.tests"
else
  run_mode system
fi
run_mode ours

# A separate diagnostic run with RUST_LOG=warn (WARN_DIAG=1) is used only to
# identify which functions were reported as not supported.
if [ "${WARN_DIAG:-0}" = 1 ]; then
  echo "=== $NAME separate RUST_LOG=warn diagnostic run ===" >&2
  LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  RUST_LOG=warn
  export LD_LIBRARY_PATH RUST_LOG
  cd "$SRC"
  python3 -m pytest -v test/test_ssl.py > "$RESULT_DIR/$NAME-warn.log" 2>&1 || true
  unset RUST_LOG 2>/dev/null || true
fi
{
  grep -rhoE '^\[[^]]+\] (WARN|ERROR) +ssl::[^]]+\] .*' \
    "$RESULT_DIR/run-ours" "$RESULT_DIR/$NAME-warn.log" 2>/dev/null \
  | sed -nE 's/.*\[[^]]+\] (WARN|ERROR) +ssl::[^]]+\] //p' \
  | {
      grep -oE '[A-Za-z0-9_][A-Za-z0-9_ -]* is not supported' || true
      grep -oE 'reason: Unsupported, string: Some\("[^"]+"\)' \
        | sed -E 's/.*Some\("([^"]+)"\)/\1 is not supported/' || true
      grep -oE 'unimplemented (SSL|SSL_CTX)_[A-Za-z0-9_]+' \
        | sed -E 's/^unimplemented //; s/$/ (unimplemented)/' || true
      grep -oE '(SSL|SSL_CTX)_[A-Za-z0-9_]+ not implemented; callback will not be called' \
        | sed -E 's/; callback.*/ (not implemented)/' || true
    }
} | sort -u > "$RESULT_DIR/$NAME-unsupported.txt"
echo "=== $NAME functions reported as not supported (separate RUST_LOG=warn diagnostic) ==="
if [ -s "$RESULT_DIR/$NAME-unsupported.txt" ]; then
  cat "$RESULT_DIR/$NAME-unsupported.txt"
else
  echo "(none)"
fi
echo "done: pgbouncer"
