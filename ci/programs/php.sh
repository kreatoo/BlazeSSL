#!/bin/sh
# PHP 8.6.1 TLS tests, run twice inside a Debian 13 container (OpenSSL 3.5,
# libssl.so.3) or Ubuntu 26.10 container (OpenSSL 4.0, libssl.so.4):
#   1. "system": the system's libssl.so.3 or libssl.so.4
#   2. "ours":   BlazeSSL's libssl.so.3 or libssl.so.4 via LD_LIBRARY_PATH (without RUST_LOG)
#
# PHP 8.6.1 has OpenSSL 4 gates in ext/openssl (0x40000000 checks in openssl.c and
# php_openssl_backend.h); there is no version refusal. One build is used for both
# runs: the CLI, with the openssl extension linked to the system libssl/libcrypto.
#
# Test selection (one list for both runs, in $RESULT_DIR/php-tests.list):
#   - every ext/openssl/tests/*.phpt, except EXCLUDE below;
#   - ext/standard/tests and ext/sockets/tests *.phpt that need the openssl
#     extension (--EXTENSIONS--) and match TLS_RE: ssl://, tls://, tlsv1.0-1.3,
#     stream_socket_enable_crypto, STREAM_CRYPTO_METHOD_, crypto_method, https://.
# EXCLUDE: tests that contact public internet hosts. They cannot run here, and they
# are left out of both runs. bug65538_002, bug79589 and bug80067 skip unless
# SKIP_ONLINE_TESTS is unset and fetch from internet hosts; gh21031 fetches
# https://cs.php.net/.
#
# Results come from run-tests.php -W (one "RESULT<TAB>test" line per test). Every
# test in the list gets a line; a test with no result is a FAIL. Tests run one at a
# time (no -j): some tests write fixed temporary file names.
#
# SHA-256 below was computed by the author from the php.net download. Upstream
# publishes a detached PGP signature (.asc), but no SHA-256 on the downloads page,
# so the value is not checked against a published file.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 or .so.4 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           parallel make jobs (default: nproc)
#   SKIP_SYSTEM=1  reuse a previously verified system result
#   WARN_DIAG=1    add a separate RUST_LOG=warn diagnostic run
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=php
VERSION=8.6.1
TARBALL="php-$VERSION.tar.xz"
URL="https://www.php.net/distributions/$TARBALL"
SHA256=0f10e14e6ba8727db99623ec63f71db63f7057bb64553b6da5b6332673cb95dd
# Needed by configure (--with-sodium) and the build; the tarball has its own generated parser.
PKGS="build-essential pkg-config libssl-dev libsodium-dev curl ca-certificates xz-utils"
# Tests that contact public internet hosts (see the header).
EXCLUDE="ext/openssl/tests/bug65538_002.phpt ext/openssl/tests/bug79589.phpt \
ext/openssl/tests/gh21031.phpt ext/standard/tests/network/bug80067.phpt"
TLS_RE='ssl://|tls://|tlsv1\.[0-3]|stream_socket_enable_crypto|STREAM_CRYPTO_METHOD_|crypto_method|https://'
TEST_TIMEOUT=120
RUN_LIMIT=1500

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

SRC="$WORK_DIR/php-$VERSION"
PHP="$SRC/sapi/cli/php"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xJf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building PHP $VERSION (CLI, openssl, phar, sodium, argon2 only)..." >&2
  ./configure --disable-all --enable-cli --disable-cgi --disable-phpdbg \
      --with-openssl --with-openssl-argon2 --with-sodium --enable-phar \
      > "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  touch .built
fi

# From here on a failing step must not stop the script: the results that exist
# are still compared and the summary is always printed. The build above still stops.
set +e

# The test list, relative to the source tree. Same list for both runs.
LIST="$RESULT_DIR/$NAME-tests.list"
make_list() {
  cd "$SRC"
  {
    ls ext/openssl/tests/*.phpt
    grep -rlE "$TLS_RE" ext/standard/tests ext/sockets/tests --include='*.phpt' | sort |
    while read -r f; do
      if awk '/^--[A-Z_]+--/ { s = ($0 == "--EXTENSIONS--"); next }
              s && $0 == "openssl" { ok = 1 }
              END { exit !ok }' "$f"; then
        echo "$f"
      fi
    done
  } | sort -u | while read -r f; do
    case " $EXCLUDE " in
      *" $f "*) continue ;;
    esac
    echo "$f"
  done > "$LIST"
  echo "selected $(wc -l < "$LIST" | tr -d ' ') tests" >&2
}
make_list

# Copies the output of failing tests, then prints it. File names are made
# from letters, digits and ._- only, so odd test names stay safe.
show_failures() {
  out=$1
  sed -n 's/^FAIL \([^ ]*\).*/\1/p' "$RESULT_DIR/$NAME-$out.tests" | while read -r t; do
    base=${t%.phpt}
    key=$(printf '%s' "$t" | tr -c 'A-Za-z0-9._-' '_')
    for ext in diff out log; do
      if [ -f "$SRC/$base.$ext" ]; then
        cp -- "$SRC/$base.$ext" "$RESULT_DIR/run-$out/fail/$key.$ext" || true
      fi
    done
    echo "## $t"
    if [ -f "$RESULT_DIR/run-$out/fail/$key.diff" ]; then
      head -n 60 "$RESULT_DIR/run-$out/fail/$key.diff"
    elif [ -f "$RESULT_DIR/run-$out/fail/$key.out" ]; then
      tail -n 30 "$RESULT_DIR/run-$out/fail/$key.out"
    else
      echo "(no .diff, .out or .log from run-tests)"
    fi
  done
}

PROOF="not checked"
run_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out/ld" "$out/fail" "$out/php-n"
  unset RUST_LOG 2>/dev/null || true
  # The LD_* settings go to the run-tests command only (through env), so the
  # script's own tools run with the system libraries and no loader trace.
  if [ "$mode" = ours ]; then
    set -- env LD_LIBRARY_PATH="$BLAZE_LIB_DIR" LD_DEBUG=libs LD_DEBUG_OUTPUT="$out/ld/ld"
  else
    set -- env -u LD_LIBRARY_PATH -u LD_DEBUG -u LD_DEBUG_OUTPUT
  fi

  # Remove output left by an earlier run, so only this run's files are read.
  while read -r t; do
    base=${t%.phpt}
    rm -f "$SRC/$base.diff" "$SRC/$base.out" "$SRC/$base.log"
  done < "$LIST"

  cd "$SRC"
  : > "$out/results.tsv"
  set +e
  timeout "$RUN_LIMIT" "$@" "$PHP" run-tests.php -q --no-color --no-progress --offline \
    --set-timeout "$TEST_TIMEOUT" -p "$PHP" -W "$out/results.tsv" -r "$LIST" \
    > "$out/run-tests.log" 2>&1
  echo $? > "$out/run-tests.rc"

  awk 'BEGIN { FS = "\t" }
       FILENAME == ARGV[1] { res[$2] = $1; next }
       {
         t = $0
         r = (t in res) ? res[t] : "NORESULT"
         if (r == "PASSED") { print "PASS " t; next }
         if (r == "SKIPPED") s = "SKIP"
         else if (r == "XFAILED") s = "XFAIL"
         else s = "FAIL"
         print s " " t " (" r ")"
       }' "$out/results.tsv" "$LIST" > "$RESULT_DIR/$NAME-$mode.tests"

  if [ "$mode" = ours ]; then
    # php -n: the CLI must load BlazeSSL's libssl.
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR" LD_DEBUG=libs LD_DEBUG_OUTPUT="$out/php-n/ld" \
      "$PHP" -n -r 'echo OPENSSL_VERSION_TEXT, "\n";' > "$out/php-n/version.txt" 2>&1 || true
    cat "$out/php-n/version.txt"
    n_php=$(grep -rhoF "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$out/php-n" | wc -l | tr -d ' ')
    # Every process of the test run that loaded libssl must have loaded BlazeSSL's.
    n_ours=$(grep -rhoF "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$out/ld" | wc -l | tr -d ' ')
    n_other=$(grep -rhoE "calling init: [^ ]*$SSL_LIB_RE" "$out/ld" |
      grep -vF "calling init: $BLAZE_LIB_DIR/$SSL_LIB" | wc -l | tr -d ' ')
    echo "libssl loads: php -n=$n_php, test run ours=$n_ours, other=$n_other"
    if [ "$n_php" -gt 0 ] && [ "$n_ours" -gt 0 ] && [ "$n_other" -eq 0 ]; then
      PROOF="LIBSSL_PROOF_OK"
      echo "LIBSSL_PROOF_OK: php and every test process loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      PROOF="LIBSSL_PROOF_FAILED"
      echo "LIBSSL_PROOF_FAILED: a php process did not load $BLAZE_LIB_DIR/$SSL_LIB" >&2
    fi
    rm -rf "$out/ld" "$out/php-n/ld"
  fi

  echo "=== $NAME ($VERSION) $mode run ==="
  cat "$RESULT_DIR/$NAME-$mode.tests"
  echo "--- totals ($mode) ---"
  awk '{ c[$1]++ } END { for (k in c) printf "%s: %d\n", k, c[k] }' \
    "$RESULT_DIR/$NAME-$mode.tests" | sort
  echo "--- output of failing tests ($mode) ---"
  show_failures "$mode"
  echo "--- run-tests exit code ($mode): $(cat "$out/run-tests.rc") (124 = run limit hit) ---"
  tail -n 5 "$out/run-tests.log" || true
}

if [ "${SKIP_SYSTEM:-0}" = 1 ] && [ -s "$RESULT_DIR/$NAME-system.tests" ]; then
  echo "=== $NAME ($VERSION) system run: retained from previous run (SKIP_SYSTEM=1) ==="
  cat "$RESULT_DIR/$NAME-system.tests"
else
  run_mode system
fi
run_mode ours

# A separate diagnostic run with RUST_LOG=warn (WARN_DIAG=1) is used only to
# identify which functions were reported as not supported. Not part of the results.
if [ "${WARN_DIAG:-0}" = 1 ]; then
  echo "=== $NAME separate RUST_LOG=warn diagnostic run ===" >&2
  cd "$SRC"
  set +e
  LD_LIBRARY_PATH="$BLAZE_LIB_DIR" RUST_LOG=warn timeout "$RUN_LIMIT" "$PHP" run-tests.php \
    -q --no-color --no-progress --offline --set-timeout "$TEST_TIMEOUT" --keep-all \
    -p "$PHP" -r "$LIST" > "$RESULT_DIR/$NAME-warn.log" 2>&1
  unset RUST_LOG 2>/dev/null || true
  find ext/openssl/tests ext/standard/tests ext/sockets/tests -name '*.out' -newer "$LIST" \
    -exec cat {} + > "$RESULT_DIR/$NAME-warn-out.txt" 2>/dev/null || true
fi
if [ "${WARN_DIAG:-0}" = 1 ]; then
  {
    grep -rhoE '[A-Za-z0-9_][A-Za-z0-9_ -]* is not supported' \
      "$RESULT_DIR/$NAME-warn.log" "$RESULT_DIR/$NAME-warn-out.txt" 2>/dev/null || true
    grep -rhoE 'reason: Unsupported, string: Some\("[^"]+"\)' \
      "$RESULT_DIR/$NAME-warn.log" "$RESULT_DIR/$NAME-warn-out.txt" 2>/dev/null \
      | sed -E 's/.*Some\("([^"]+)"\)/\1 is not supported/' || true
    grep -rhoE 'unimplemented (SSL|SSL_CTX)_[A-Za-z0-9_]+' \
      "$RESULT_DIR/$NAME-warn.log" "$RESULT_DIR/$NAME-warn-out.txt" 2>/dev/null \
      | sed -E 's/^unimplemented //; s/$/ (unimplemented)/' || true
    grep -rhoE '(SSL|SSL_CTX)_[A-Za-z0-9_]+ not implemented; callback will not be called' \
      "$RESULT_DIR/$NAME-warn.log" "$RESULT_DIR/$NAME-warn-out.txt" 2>/dev/null \
      | sed -E 's/; callback.*/ (not implemented)/' || true
  } | sort -u > "$RESULT_DIR/$NAME-unsupported.txt"
  echo "=== $NAME functions reported as not supported (separate RUST_LOG=warn diagnostic) ==="
  if [ -s "$RESULT_DIR/$NAME-unsupported.txt" ]; then
    cat "$RESULT_DIR/$NAME-unsupported.txt"
  else
    echo "(none)"
  fi
fi

# Summary: every test whose result differs between the two runs.
echo "=== $NAME summary: system vs ours ($PROOF) ==="
awk 'NR == FNR { sys[$2] = $0; next }
     {
       if (sys[$2] != $0) {
         print "system: " sys[$2]
         print "ours:   " $0
         n++
       }
     }
     END { printf "tests whose result differs: %d\n", n + 0 }' \
  "$RESULT_DIR/$NAME-system.tests" "$RESULT_DIR/$NAME-ours.tests"
echo "done: $NAME"
