#!/bin/sh
# CPython 3.15.3 TLS tests, run twice inside a Debian 13 container (OpenSSL 3.5,
# libssl.so.3) or Ubuntu 26.10 container (OpenSSL 4.0, libssl.so.4):
#   1. "system": the system's libssl
#   2. "ours":   BlazeSSL's libssl via LD_LIBRARY_PATH (without RUST_LOG)
#
# The same CPython build (linked dynamically against the system OpenSSL) runs both times.
# Test selection (CPython's own tests, run with "python -m test"):
#   whole modules that test TLS: test_ssl, test_httplib, test_urllib2_localnet,
#     test_ftplib, test_poplib, test_imaplib, test_asyncio.test_ssl,
#     test_asyncio.test_sslproto;
#   test_hashlib, whole, because it must still work with libcrypto alone;
#   test_asyncio.test_events, test_streams and test_base_events, only the tests
#     whose names contain "ssl" or "tls" (regrtest -m), because the rest of
#     these modules does not use TLS.
# Prints PASS/FAIL/SKIP per test for each run, failing output, and the tests
# whose result differs between the two runs.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 or libssl.so.4 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           regrtest worker processes (default: nproc)
#   SKIP_SYSTEM=1  reuse a previously verified system result
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=python
VERSION=3.15.3
TARBALL="Python-$VERSION.tgz"
URL="https://www.python.org/ftp/python/$VERSION/$TARBALL"
# python.org publishes no SHA-256 file for this release. The SHA-256 below was
# computed from the tarball download and is verified on every run.
SHA256=c2ff884704a084b8c9ef7b63f4ab2f1c533901fad36be52cfac6835be8e6baf6
PKGS="build-essential pkg-config libssl-dev zlib1g-dev libffi-dev libbz2-dev liblzma-dev libsqlite3-dev python3 curl ca-certificates procps"
WHOLE_MODULES="test_ssl test_httplib test_urllib2_localnet test_ftplib test_poplib test_imaplib test_hashlib test_asyncio.test_ssl test_asyncio.test_sslproto"
# This test uses one connection from two threads. If it hangs, the whole module has no results. So it runs
# on its own, in both runs.
ALONE="test_thread_recv_while_main_thread_sends"
FILTERED_MODULES="test_asyncio.test_events test_asyncio.test_streams test_asyncio.test_base_events"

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

SRC="$WORK_DIR/Python-$VERSION"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xzf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building CPython $VERSION against $SSL_LIB..." >&2
  ./configure > "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  touch .built
fi

# The _ssl extension must be linked against the system's libssl, so that the
# same binary picks BlazeSSL up through LD_LIBRARY_PATH.
SSL_MOD=$(find "$SRC/build" -name '_ssl*.so' 2>/dev/null | head -n 1)
[ -n "$SSL_MOD" ] || { echo "error: _ssl extension not built" >&2; exit 1; }
ldd "$SSL_MOD" | grep -q "$SSL_LIB_RE" \
  || { echo "error: _ssl is not linked against $SSL_LIB" >&2; exit 1; }

# Parse a regrtest JUnit XML file into "PASS|FAIL|SKIP name" lines. A module
# with no result in the XML counts as FAIL. Failing output goes to PREFIX-failures.txt.
parse_junit() {
  env -u LD_LIBRARY_PATH python3 - "$1" "$2" "$3" <<'EOF'
import sys
import xml.etree.ElementTree as ET

xml_path, modules, prefix = sys.argv[1], sys.argv[2].split(), sys.argv[3]
results, failures = {}, []
try:
    cases = list(ET.parse(xml_path).getroot().iter("testcase"))
except (OSError, ET.ParseError) as exc:
    cases = []
    failures.append("## xml\n%s" % exc)
for tc in cases:
    name = tc.get("name", "?").replace(" ", "_")
    kids = {c.tag: c for c in tc}
    bad = kids.get("failure", kids.get("error"))
    if bad is not None:
        results[name] = "FAIL"
        text = (bad.get("message", "") + "\n" + (bad.text or "")).strip()
        failures.append("## %s\n%s" % (name, "\n".join(text.splitlines()[:60])))
    elif "skipped" in kids:
        results[name] = "SKIP"
    else:
        results[name] = "PASS"
for m in modules:
    if not any(k == m or k.startswith(m + ".") or k.startswith("test." + m + ".")
               or k == "test." + m for k in results):
        results[m] = "FAIL"
        failures.append("## %s\nno per-test result in the XML; see the log" % m)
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
    # Prove that the interpreter's _ssl loads BlazeSSL's library.
    proof="$out/libssl-proof.log"
    LD_DEBUG=libs "$SRC/python" -c 'import ssl, _hashlib; print(ssl.OPENSSL_VERSION)' \
      > "$out/proof-stdout.txt" 2> "$proof" || true
    others=$(grep -E "calling init: .*$SSL_LIB_RE\$" "$proof" \
      | grep -v -F "calling init: $BLAZE_LIB_DIR/$SSL_LIB" || true)
    grep -E "calling init: .*$SSL_LIB_RE\$" "$proof" | sort | uniq -c || true
    if grep -q -F "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof" && [ -z "$others" ]; then
      echo "LIBSSL_PROOF_OK: _ssl loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)"
    else
      echo "LIBSSL_PROOF_FAILED: _ssl did not load $BLAZE_LIB_DIR/$SSL_LIB" >&2
    fi
  else
    unset LD_LIBRARY_PATH 2>/dev/null || true
  fi

  cd "$SRC"
  set +e
  timeout 1800 ./python -m test -j"$JOBS" --timeout=300 --junit-xml="$out/whole.xml" \
    -i "$ALONE" $WHOLE_MODULES > "$out/whole.log" 2>&1
  echo $? > "$out/whole.rc"
  timeout 900 ./python -m test -j"$JOBS" --timeout=300 --junit-xml="$out/filtered.xml" \
    -m '*ssl*' -m '*SSL*' -m '*tls*' -m '*TLS*' $FILTERED_MODULES > "$out/filtered.log" 2>&1
  echo $? > "$out/filtered.rc"
  timeout 120 ./python -m test --timeout=60 --junit-xml="$out/alone.xml" -m "$ALONE" test_ssl \
    > "$out/alone.log" 2>&1
  echo $? > "$out/alone.rc"
  set -e

  parse_junit "$out/whole.xml" "$WHOLE_MODULES" "$out/whole"
  parse_junit "$out/filtered.xml" "$FILTERED_MODULES" "$out/filtered"
  parse_junit "$out/alone.xml" "test_ssl.ThreadedTests.$ALONE" "$out/alone"
  cat "$out/whole.tests" "$out/filtered.tests" "$out/alone.tests" | sort -k2 > "$RESULT_DIR/$NAME-$mode.tests"

  echo "=== $NAME ($VERSION) $mode run ==="
  cat "$RESULT_DIR/$NAME-$mode.tests"
  echo "--- output of failing tests ($mode) ---"
  cat "$out/whole-failures.txt" "$out/filtered-failures.txt" "$out/alone-failures.txt" | head -n 600
  echo "--- regrtest exit codes ($mode): whole=$(cat "$out/whole.rc") filtered=$(cat "$out/filtered.rc") ---"
  echo "--- tail of whole-module log ($mode) ---"
  tail -n 20 "$out/whole.log"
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
