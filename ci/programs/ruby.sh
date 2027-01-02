#!/bin/sh
# Ruby 4.0.10 openssl gem and net/http TLS tests, run twice inside a Debian 13
# container (OpenSSL 3.5, libssl.so.3) or Ubuntu 26.10 container (OpenSSL 4.0,
# libssl.so.4):
#   1. "system": the system's libssl
#   2. "ours":   BlazeSSL's libssl via LD_LIBRARY_PATH (without RUST_LOG)
#
# The same Ruby build (its openssl extension is linked dynamically against the
# system OpenSSL) runs both times. Test files, chosen because they open TLS
# connections (grep for SSL, TLS, use_ssl and OpenSSL::SSL):
#   test/openssl/test_ssl.rb, test_ssl_session.rb, test_pair.rb
#   test/net/http/test_http.rb (its use_ssl tests), test_https.rb, test_https_proxy.rb
# Each file runs on its own with Ruby's test runner, as "make test-all" calls it. The files run in
# parallel, and every test gets a PASS, FAIL or SKIP line.
# Prints PASS/FAIL/SKIP per test for each run, failing output, and the tests
# whose result differs between the two runs.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 or libssl.so.4 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           parallel make jobs (default: nproc)
#   SKIP_SYSTEM=1  reuse a previously verified system result
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=ruby
VERSION=4.0.10
TARBALL="ruby-$VERSION.tar.gz"
URL="https://cache.ruby-lang.org/pub/ruby/4.0/$TARBALL"
# Published by upstream on the ruby-lang.org downloads page (sha256 for 4.0.10).
SHA256=b53eef3371fa5d3e3b74340edcd015f06d5d8853968d4e539a5264fce41ed9f1
PKGS="build-essential pkg-config libssl-dev zlib1g-dev libffi-dev libyaml-dev python3 curl ca-certificates procps"
RUBY_TESTS="test/openssl/test_ssl.rb test/openssl/test_ssl_session.rb test/openssl/test_pair.rb test/net/http/test_http.rb test/net/http/test_https.rb test/net/http/test_https_proxy.rb"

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

SRC="$WORK_DIR/ruby-$VERSION"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building Ruby $VERSION against $SSL_LIB..." >&2
  ./configure --disable-install-doc > "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  touch .built
fi

# The openssl extension must be linked against the system's libssl.
OSSL_EXT_DIR=$(dirname "$(find "$SRC/.ext" -name openssl.so 2>/dev/null | head -n 1)")
[ -f "$OSSL_EXT_DIR/openssl.so" ] || { echo "error: openssl extension not built" >&2; exit 1; }
ldd "$OSSL_EXT_DIR/openssl.so" | grep -q "$SSL_LIB_RE" \
  || { echo "error: openssl.so is not linked against $SSL_LIB" >&2; exit 1; }

# Turn the verbose output of Ruby's test runner into "PASS|FAIL|SKIP name" lines. Each test that ran has a
# line "[n/m] Class#test = time s". The failures, errors and skips follow in numbered blocks. A run without
# its final summary line counts as FAIL. Failing output goes to PREFIX-failures.txt.
parse_log() {
  env -u LD_LIBRARY_PATH python3 - "$1" "$2" "$3" <<'EOF'
import re
import sys

log, rc, prefix = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(log, encoding="utf-8", errors="replace").read()
results, failures = {}, []
for name in re.findall(r"^\[ *\d+/\d+\] (\S+) = ", text, re.M):
    results[name] = "PASS"
blocks = re.split(r"^ *\d+\) (Failure|Error|Skipped):\n", text, flags=re.M)
for kind, body in zip(blocks[1::2], blocks[2::2]):
    name = body.split()[0].rstrip(":")
    results[name] = "SKIP" if kind == "Skipped" else "FAIL"
    if kind != "Skipped":
        failures.append("## %s\n%s" % (name, "\n".join(body.splitlines()[:40])))
summary = re.search(r"^(\d+) tests, \d+ assertions, \d+ failures, \d+ errors, \d+ skips", text, re.M)
if not summary or int(summary.group(1)) != len(results) or (rc != "0" and not failures):
    results["file:" + prefix.rsplit("/", 1)[-1]] = "FAIL"
    failures.append("## runner\nexit code %s, %d results, summary: %s\n%s"
                    % (rc, len(results), summary and summary.group(0), text[-2000:]))
with open(prefix + ".tests", "w") as f:
    for k in sorted(results):
        f.write("%s %s\n" % (results[k], k))
with open(prefix + "-failures.txt", "w") as f:
    f.write("\n".join(failures) + ("\n" if failures else ""))
EOF
}

run_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out"
  unset RUST_LOG 2>/dev/null || true
  if [ "$mode" = ours ]; then
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LD_LIBRARY_PATH
    # Prove that the openssl extension loads BlazeSSL's library.
    proof="$out/libssl-proof.log"
    LD_DEBUG=libs "$SRC/ruby" --disable-gems -I "$SRC/lib" -I "$SRC/ext/openssl/lib" \
      -I "$OSSL_EXT_DIR" -e 'require "openssl"; puts OpenSSL::OPENSSL_LIBRARY_VERSION' \
      > "$out/proof-stdout.txt" 2> "$proof" || true
    others=$(grep -E "calling init: .*$SSL_LIB_RE\$" "$proof" \
      | grep -v -F "calling init: $BLAZE_LIB_DIR/$SSL_LIB" || true)
    grep -E "calling init: .*$SSL_LIB_RE\$" "$proof" | sort | uniq -c || true
    if grep -q -F "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof" && [ -z "$others" ]; then
      echo "LIBSSL_PROOF_OK: openssl extension loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED: openssl extension did not load $BLAZE_LIB_DIR/$SSL_LIB" >&2
    fi
  else
    unset LD_LIBRARY_PATH 2>/dev/null || true
  fi

  set +e
  cd "$SRC"
  for t in $RUBY_TESTS; do
    n=$(echo "$t" | tr / _)
    # The command that "make test-all" runs, without make, so that the files can run side by side.
    ( timeout 1500 ./ruby --disable-gems -I lib -I . -I .ext/common \
        tool/runruby.rb --extout=.ext -- --disable-gems test/runner.rb \
        --ruby="$SRC/ruby --disable-gems" --excludes-dir=test/.excludes --show-skip -v "$t" \
        > "$out/$n.log" 2>&1
      echo $? > "$out/$n.rc" ) &
  done
  wait
  set -e

  : > "$RESULT_DIR/$NAME-$mode.tests"
  for t in $RUBY_TESTS; do
    n=$(echo "$t" | tr / _)
    rc=$(cat "$out/$n.rc" 2>/dev/null || echo 124)
    parse_log "$out/$n.log" "$rc" "$out/$n"
    cat "$out/$n.tests" >> "$RESULT_DIR/$NAME-$mode.tests"
  done

  echo "=== $NAME ($VERSION) $mode run ==="
  cat "$RESULT_DIR/$NAME-$mode.tests"
  echo "--- output of failing tests ($mode) ---"
  for t in $RUBY_TESTS; do
    n=$(echo "$t" | tr / _)
    head -n 300 "$out/$n-failures.txt" 2>/dev/null || true
  done
  echo "--- exit codes ($mode) ---"
  for t in $RUBY_TESTS; do
    n=$(echo "$t" | tr / _)
    echo "$t: $(cat "$out/$n.rc" 2>/dev/null || echo n/a)"
  done
}

# SKIP_SYSTEM=1 reuses a previously verified system run (the system OpenSSL is unchanged).
if [ "${SKIP_SYSTEM:-0}" = 1 ] && [ -s "$RESULT_DIR/$NAME-system.tests" ]; then
  echo "=== $NAME ($VERSION) system run: retained from previous run (SKIP_SYSTEM=1) ==="
  cat "$RESULT_DIR/$NAME-system.tests"
else
  run_mode system
fi
run_mode ours

echo "=== $NAME summary ==="
for mode in system ours; do
  printf '%s: ' "$mode"
  awk '{ c[$1]++ } END { for (k in c) printf "%s=%d ", k, c[k]; print "" }' \
    "$RESULT_DIR/$NAME-$mode.tests"
done
echo "--- tests whose result differs (system vs ours) ---"
awk '
  FILENAME == ARGV[1] { s[$2] = $1; next }
  { o[$2] = $1 }
  END {
    for (t in s) {
      n = (t in o) ? o[t] : "MISSING"
      if (s[t] != n) print "  " t ": system=" s[t] " ours=" n
    }
    for (t in o) if (!(t in s)) print "  " t ": system=MISSING ours=" o[t]
  }' "$RESULT_DIR/$NAME-system.tests" "$RESULT_DIR/$NAME-ours.tests" | sort
echo "done: $NAME"
