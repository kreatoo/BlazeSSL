#!/bin/sh
# MariaDB 11.4.5 server + Connector/C 3.4.5 TLS tests, run twice inside a
# Debian 13 container (OpenSSL 3.5, libssl.so.3):
#   1. "system": the system's libssl.so.3
#   2. "ours":   BlazeSSL's libssl.so.3 via LD_LIBRARY_PATH (without RUST_LOG)
#
# MariaDB server: mysql-test-run.pl on main.ssl* and main.openssl* tests.
# Connector/C:    ctest TLS tests "tls" (dummy TLS server) and "ssl" (against a
#                 MariaDB server started with the mysql-test certificates).
# Prints PASS/FAIL per test for each run plus failing test output.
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

NAME=mariadb
MARIADB_VERSION=11.4.5
MARIADB_TARBALL="mariadb-$MARIADB_VERSION.tar.gz"
MARIADB_URL="https://archive.mariadb.org/mariadb-$MARIADB_VERSION/source/$MARIADB_TARBALL"
# Published by upstream at .../source/sha256sums.txt
MARIADB_SHA256=ff6595f8c482f9921e39b97fa1122377a69f0dcbd92553c6b9032cbf0e9b5354

CC_VERSION=3.4.5
CC_TARBALL="mariadb-connector-c-$CC_VERSION-src.tar.gz"
CC_URL="https://archive.mariadb.org/connector-c-$CC_VERSION/$CC_TARBALL"
# Published by upstream at .../connector-c-$CC_VERSION/sha256sums.txt
CC_SHA256=b17e193816cb25c3364c2cc92a0ad3f1d0ad9f0f484dc76b8e7bdb5b50eac1a3

PKGS="build-essential bison flex cmake libaio-dev libncurses-dev libpam0g-dev libnuma-dev libcurl4-openssl-dev libedit-dev libevent-dev libdbi-perl libdbd-mysql-perl libterm-readkey-perl libipc-run-perl libjson-perl liblz4-dev libzstd-dev libsnappy-dev libarchive-dev libbz2-dev liblzma-dev libxml2-dev uuid-dev libssl-dev pkg-config perl rsync procps gettext zlib1g-dev python3 python3-openssl python3-cryptography python3-pip openssl ca-certificates curl"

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

fetch() {
  url=$1; file=$2; sha=$3
  if [ ! -f "$WORK_DIR/dl/$file" ]; then
    if [ -n "$CACHE_DIR" ] && [ -f "$CACHE_DIR/$file" ]; then
      cp "$CACHE_DIR/$file" "$WORK_DIR/dl/$file"
    else
      curl -fsSL "$url" -o "$WORK_DIR/dl/$file"
    fi
  fi
  echo "$sha  $WORK_DIR/dl/$file" | sha256sum -c -
}
fetch "$MARIADB_URL" "$MARIADB_TARBALL" "$MARIADB_SHA256"
fetch "$CC_URL" "$CC_TARBALL" "$CC_SHA256"

# ---------- MariaDB server build ----------
SRC="$WORK_DIR/mariadb-$MARIADB_VERSION"
BUILD="$WORK_DIR/build-mariadb"
INSTALL="$WORK_DIR/install-mariadb"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$MARIADB_TARBALL"
  echo "building MariaDB $MARIADB_VERSION..." >&2
  cmake -S "$SRC" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DCMAKE_INSTALL_PREFIX="$INSTALL" \
    -DWITH_SSL=system -DWITH_UNIT_TESTS=OFF -DWITH_EMBEDDED_SERVER=OFF \
    -DWITH_MARIABACKUP=OFF -DWITH_SYSTEMD=no -DINSTALL_MYSQLTESTDIR=mysql-test \
    -DPLUGIN_TOKUDB=NO -DPLUGIN_ROCKSDB=NO -DPLUGIN_MROONGA=NO \
    -DPLUGIN_SPIDER=NO -DPLUGIN_CONNECT=NO -DPLUGIN_COLUMNSTORE=NO \
    -DPLUGIN_OQGRAPH=NO -DPLUGIN_S3=NO -DPLUGIN_SPHINX=NO \
    > "$RESULT_DIR/build-mariadb.log" 2>&1
  cmake --build "$BUILD" -j "$JOBS" >> "$RESULT_DIR/build-mariadb.log" 2>&1
  cmake --build "$BUILD" --target install >> "$RESULT_DIR/build-mariadb.log" 2>&1
  touch "$SRC/.built"
fi

# ---------- Connector/C build ----------
CCSRC="$WORK_DIR/mariadb-connector-c-$CC_VERSION-src"
CCBUILD="$WORK_DIR/build-connector-c"
# Certificate directory the Connector/C ssl test reads (CERT_PATH).
CERTS="$WORK_DIR/connector-certs"
if [ ! -f "$CCSRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$CCSRC" ] || tar -xzf "$WORK_DIR/dl/$CC_TARBALL"
  mkdir -p "$CERTS"
  cp "$SRC/mysql-test/std_data/cacert.pem" \
     "$SRC/mysql-test/std_data/server-cert.pem" \
     "$SRC/mysql-test/std_data/server-key.pem" \
     "$SRC/mysql-test/std_data/server-cert.crl" \
     "$SRC/mysql-test/std_data/client-cert.pem" \
     "$SRC/mysql-test/std_data/client-key.pem" "$CERTS/"
  openssl x509 -in "$CERTS/server-cert.pem" -noout -fingerprint -sha1 \
    | sed 's/^.*=//' > "$CERTS/server-cert.sha1"
  openssl pkey -in "$CERTS/client-key.pem" -aes256 \
    -out "$CERTS/client-key-enc.pem" -passout pass:qwerty
  echo "building Connector/C $CC_VERSION..." >&2
  # -DRUN_TLS=1 builds the connector's tls test (normally enabled when pip
  # sees pyOpenSSL); python3-openssl provides the module it imports.
  cmake -S "$CCSRC" -B "$CCBUILD" -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DWITH_SSL=OPENSSL -DRUN_TLS=1 -DCERT_PATH="$CERTS" -DCMAKE_C_STANDARD=17 \
    > "$RESULT_DIR/build-connector.log" 2>&1
  cmake --build "$CCBUILD" -j "$JOBS" >> "$RESULT_DIR/build-connector.log" 2>&1
  touch "$CCSRC/.built"
fi

set_mode_env() {
  mode=$1
  if [ "$mode" = ours ]; then
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LD_LIBRARY_PATH
    unset RUST_LOG 2>/dev/null || true
  else
    unset LD_LIBRARY_PATH 2>/dev/null || true
    unset RUST_LOG 2>/dev/null || true
  fi
}

run_mtr_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out"
  set_mode_env "$mode"

  TESTS=$(cd "$SRC/mysql-test" && ls main/ssl*.test main/openssl*.test 2>/dev/null \
    | sed 's|^main/||; s|\.test$||; s|^|main.|' | tr '\n' ' ')

  set +e
  cd "$BUILD/mysql-test"
  ./mysql-test-run.pl --force --parallel=1 --retry=0 \
    --vardir="$out/mtr-var" $TESTS > "$out/mtr.log" 2>&1
  echo $? > "$out/mtr.rc"

  if [ "$mode" = ours ]; then
    proof="$out/libssl-proof.log"
    : > "$proof"
    LIBDIRS=$(find "$INSTALL/lib" -type d -name mariadb 2>/dev/null | head -n 1)
    for bin in "$INSTALL/bin/mariadb" "$BUILD/client/mariadb" "$BUILD/sql/mariadbd"; do
      [ -x "$bin" ] || continue
      LD_DEBUG=libs LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LIBDIRS:+:$LIBDIRS}" \
        "$bin" --version > /dev/null 2>> "$proof"
    done
    if grep -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof"; then
      grep -E "calling init: .*$SSL_LIB_RE" "$proof" | sort -u
      echo "LIBSSL_PROOF_OK: MariaDB binaries loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED: $BLAZE_LIB_DIR/$SSL_LIB not seen in LD_DEBUG output" >&2
      grep -E "$SSL_LIB_RE" "$proof" | head -n 10 >&2 || true
    fi
  fi
  set -e

  : > "$RESULT_DIR/$NAME-$mode.tests"
  grep -E "^main\.[^ ]+( '[^']+')?[[:space:]]+\[ (pass|fail|skipped|disabled) \]" "$out/mtr.log" 2>/dev/null \
    | sed -E "s/^(main\.[^ ]+( '[^']+')?)[[:space:]]+\[ (pass|fail|skipped|disabled) \].*/\3 \1/" \
    | awk '{ st=toupper($1); if (st=="PASS") print "PASS " $2; else if (st=="FAIL") print "FAIL " $2; else print "SKIP " $2 " (" $1 ")" }' \
    >> "$RESULT_DIR/$NAME-$mode.tests" || true

  echo "=== $NAME server ($MARIADB_VERSION) $mode run ==="
  if [ -s "$RESULT_DIR/$NAME-$mode.tests" ]; then
    cat "$RESULT_DIR/$NAME-$mode.tests"
  else
    echo "(no mtr results parsed; see $out/mtr.log)"
  fi
  echo "--- mtr summary ($mode) ---"
  awk '{ c[$1]++ } END { for (k in c) printf "%s: %d\n", k, c[k] }' \
    "$RESULT_DIR/$NAME-$mode.tests" | sort || true
  echo "--- failing mtr output ($mode) ---"
  grep -n -E "^main\.[^ ]+( '[^']+')?[[:space:]]+\[ fail \]|^Failed test|Result content mismatch|^--- |^\+\+\+ |^@@" "$out/mtr.log" \
    | head -n 400 || true
  echo "--- mtr exit code ($mode): $(cat "$out/mtr.rc") ---"
}

run_connector_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  mkdir -p "$out"
  set_mode_env "$mode"

  port=3407
  [ "$mode" = ours ] && port=3408
  data="$out/conn-data"
  rm -rf "$data"
  mkdir -p "$data"

  set +e
  "$BUILD/scripts/mariadb-install-db" --no-defaults --basedir="$INSTALL" \
    --datadir="$data" --auth-root-authentication-method=normal \
    > "$out/conn-install-db.log" 2>&1
  "$INSTALL/bin/mariadbd" --no-defaults --basedir="$INSTALL" --datadir="$data" \
    --socket="$out/conn.sock" --port="$port" --bind-address=127.0.0.1 \
    --pid-file="$out/conn.pid" --log-error="$out/conn.err" \
    --ssl-ca="$CERTS/cacert.pem" --ssl-cert="$CERTS/server-cert.pem" \
    --ssl-key="$CERTS/server-key.pem" > "$out/conn-server.out" 2>&1 &
  spid=$!

  i=0
  while [ $i -lt 100 ] && [ ! -S "$out/conn.sock" ]; do i=$((i + 1)); sleep 0.1; done
  "$INSTALL/bin/mariadb" --no-defaults --socket="$out/conn.sock" -u root \
    -e "CREATE USER IF NOT EXISTS 'root'@'127.0.0.1' IDENTIFIED BY ''; GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1' WITH GRANT OPTION; CREATE DATABASE IF NOT EXISTS test; FLUSH PRIVILEGES;" \
    > "$out/conn-init.log" 2>&1

  if [ -r "/proc/$spid/maps" ]; then
    line=$(grep -E "$SSL_LIB_RE" "/proc/$spid/maps" 2>/dev/null | head -n 1 || true)
    if [ -n "$line" ]; then
      echo "$line"
      if [ "$mode" = ours ]; then
        case "$line" in
          *"$BLAZE_LIB_DIR/$SSL_LIB"*) echo "LIBSSL_PROOF_OK: /proc/$spid/maps (mariadbd) shows $BLAZE_LIB_DIR/$SSL_LIB" ;;
          *) echo "LIBSSL_PROOF_FAILED: /proc/$spid/maps shows $line" >&2 ;;
        esac
      fi
    else
      echo "LIBSSL_PROOF_FAILED: $SSL_LIB not in /proc/$spid/maps" >&2
    fi
  else
    echo "LIBSSL_PROOF_FAILED: mariadbd did not stay running" >&2
    cat "$out/conn.err" 2>/dev/null | tail -n 20 >&2 || true
  fi

  cd "$CCBUILD/unittest/libmariadb"
  MARIADB_CC_TEST=1 MYSQL_TEST_HOST=127.0.0.1 MYSQL_TEST_PORT="$port" \
    MYSQL_TEST_SSL_PORT="$port" MYSQL_TEST_USER=root MYSQL_TEST_PASSWD= \
    MYSQL_TEST_DB=test MYSQL_TEST_TLS=1 \
    ctest -V -R '^(tls|ssl)$' > "$out/ctest.log" 2>&1
  echo $? > "$out/ctest.rc"

  if [ "$mode" = ours ]; then
    proof="$out/libssl-proof-connector.log"
    LIBDIRS=$(find "$INSTALL/lib" -type d -name mariadb 2>/dev/null | head -n 1)
    LD_DEBUG=libs LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LIBDIRS:+:$LIBDIRS}" \
      "$INSTALL/bin/mariadb" --version > /dev/null 2> "$proof"
    if grep -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof"; then
      grep -E "calling init: .*$SSL_LIB_RE" "$proof" | sort -u
      echo "LIBSSL_PROOF_OK: mariadb client loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED: connector client did not load $BLAZE_LIB_DIR/$SSL_LIB" >&2
    fi
  fi
  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true
  set -e

  : > "$RESULT_DIR/$NAME-$mode-connector.tests"
  # ctest summary lines: "1/2 Test #1: tls ... Passed"
  awk '/Test +#[0-9]+: [A-Za-z0-9_]+/ {
         name=""; st="";
         for (i=1; i<=NF; i++) {
           if ($i ~ /^#/) { name=$(i+1); sub(/:$/, "", name) }
           if ($i == "Passed" || $i == "Failed" || $i == "***Failed" || $i == "***Timeout") st=$i;
         }
         if (name != "") print (st == "Passed" ? "PASS " : "FAIL ") name
       }' "$out/ctest.log" >> "$RESULT_DIR/$NAME-$mode-connector.tests"
  # Individual TAP checks printed by the connector test binaries (ctest -V
  # prefixes each line with "N: ").
  sed -E 's/^[0-9]+: //' "$out/ctest.log" \
    | awk '/^(ok|not ok) [0-9]+ - / {
             st=($0 ~ /^ok /) ? "PASS" : "FAIL";
             sub(/^(ok|not ok) [0-9]+ - /, "");
             print st " connector: " $0
           }' >> "$RESULT_DIR/$NAME-$mode-connector.tests"

  echo "=== $NAME Connector/C ($CC_VERSION) $mode run ==="
  if [ -s "$RESULT_DIR/$NAME-$mode-connector.tests" ]; then
    cat "$RESULT_DIR/$NAME-$mode-connector.tests"
  else
    echo "(no ctest results parsed; see $out/ctest.log)"
  fi
  echo "--- failing connector output ($mode) ---"
  sed -E 's/^[0-9]+: //' "$out/ctest.log" \
    | grep -n -E '^not ok |^# |Failed|SEGFAULT|Timeout' | head -n 300 || true
  echo "--- ctest exit code ($mode): $(cat "$out/ctest.rc") ---"
  tail -n 20 "$out/ctest.log" || true
}

# SKIP_SYSTEM=1 reuses previously verified system results while still running
# the primary BlazeSSL runs and diagnostics.
if [ "${SKIP_SYSTEM:-0}" = 1 ] \
   && [ -s "$RESULT_DIR/$NAME-system.tests" ] \
   && [ -s "$RESULT_DIR/$NAME-system-connector.tests" ]; then
  echo "=== $NAME system runs: retained from previous run (SKIP_SYSTEM=1) ==="
  cat "$RESULT_DIR/$NAME-system.tests" "$RESULT_DIR/$NAME-system-connector.tests"
else
  run_mtr_mode system
  run_connector_mode system
fi
run_mtr_mode ours
run_connector_mode ours

# The primary runs never set RUST_LOG: BlazeSSL writes warnings to stderr and
# tests that expect an empty stderr would otherwise fail from log lines alone.
# A separate diagnostic run with RUST_LOG=warn (WARN_DIAG=1) is used only to
# identify which functions were reported as not supported.
if [ "${WARN_DIAG:-0}" = 1 ]; then
  echo "=== mariadb separate RUST_LOG=warn diagnostic run ===" >&2
  LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  RUST_LOG=warn
  export LD_LIBRARY_PATH RUST_LOG
  cd "$BUILD/mysql-test"
  ./mysql-test-run.pl --force --parallel=1 --vardir="$RESULT_DIR/warn-mtr-var" \
    main.ssl main.openssl_1 > "$RESULT_DIR/$NAME-warn.log" 2>&1 || true
  (cd "$CCBUILD/unittest/libmariadb" && MARIADB_CC_TEST=1 \
    MYSQL_TEST_HOST=127.0.0.1 MYSQL_TEST_PORT=3408 MYSQL_TEST_SSL_PORT=3408 \
    MYSQL_TEST_USER=root MYSQL_TEST_PASSWD= MYSQL_TEST_DB=test MYSQL_TEST_TLS=1 \
    ctest -V -R '^(tls|ssl)$' >> "$RESULT_DIR/$NAME-warn.log" 2>&1) || true
  WARN_GREP_EXTRA="$RESULT_DIR/warn-mtr-var/log"
  unset RUST_LOG 2>/dev/null || true
fi
{
  grep -rhoE '^\[[^]]+\] (WARN|ERROR) +ssl::[^]]+\] .*' \
    "$RESULT_DIR/run-ours" "$RESULT_DIR/$NAME-warn.log" ${WARN_GREP_EXTRA:+"$WARN_GREP_EXTRA"} 2>/dev/null \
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
echo "=== mariadb functions reported as not supported (separate RUST_LOG=warn diagnostic) ==="
if [ -s "$RESULT_DIR/$NAME-unsupported.txt" ]; then
  cat "$RESULT_DIR/$NAME-unsupported.txt"
else
  echo "(none)"
fi
echo "done: mariadb"
