#!/bin/sh
# curl 8.24.0 TLS tests, run twice inside a Debian 13 container
# (OpenSSL 3.5, libssl.so.3) or Ubuntu 26.10 container (OpenSSL 4.0, libssl.so.4):
#   1. "system": the system's libssl
#   2. "ours":   BlazeSSL's libssl via LD_LIBRARY_PATH (without RUST_LOG)
#
# Source: https://curl.se/download/curl-8.24.0.tar.xz
# The SHA-256 is pinned from the downloaded tarball. curl.se did not publish a
# .sha256 file at the path tried, so the pin is the only check.
#
# Build: ./configure --with-openssl (system libssl, found by pkg-config) with
# --enable-debug, so the "Debug" tests run. ECH is built only when the system
# libssl has it (OpenSSL 4.0 and later). Test servers: make -C tests.
#
# Test selection: tests/data/testNNNN files that match one rule in select_tests:
#   - a TLS keyword (HTTPS, FTPS, SMTPS, IMAPS, POP3S, MQTTS, GOPHERS, TLS,
#     mTLS, STARTTLS, ECH..., httpsrr, ...)
#   - a TLS server (https, https-proxy, https-mtls, ftps, smtps, imaps,
#     pop3s, mqtts, gophers)
#   - a TLS URL (https, ftps, smtps, imaps, pop3s, mqtts, gophers, wss)
#   - a TLS option (--cacert, --cert, --pinnedpubkey, --tls-max, --tlsv1*, ...)
# Explicit exclusions, the same in both runs: 2043 (needs internet access).
# Other tests that cannot run here are left to runtests, which reports them as
# not run (feature, server or keyword missing in this build).
#
# Run: runtests.pl -a (keep going), -am (PASS/FAIL per test), -S (logs of each
# test, for the failing output), -n (no valgrind), -m=60 (curl --max-time),
# -jN. Tests run in chunks of CHUNK_SIZE. Each chunk has a CHUNK_TIMEOUT, so a
# hang fails its tests and the script goes on.
#
# Not included: the pytest HTTP suite in tests/http. It needs pinned pip
# packages (pytest 9.2.0, pytest-xdist 3.8.0, cryptography 50.0.2, ...), apache2
# with mod_ssl and apxs, caddy, vsftpd and nghttpx with HTTP/3. Those were not
# checked as apt packages on both releases.
#
# Environment:
#   BLAZE_LIB_DIR  directory containing BlazeSSL's libssl.so.3 or .so.4 (default /opt/blazessl/lib)
#   CACHE_DIR      optional directory with pre-downloaded tarballs
#   WORK_ROOT      scratch directory (default /tmp/blazessl-programs)
#   RESULT_DIR     where logs and result lists are written
#   JOBS           parallel make and runtests jobs (default: nproc)
#   CHUNK_SIZE     tests per runtests call (default 10)
#   CHUNK_TIMEOUT  seconds allowed per runtests call (default 300)
#   SKIP_SYSTEM=1  reuse a previously verified system result
# Run as root inside the container: installs missing build dependencies,
# then drops to an unprivileged user for the build and tests.
set -eu

NAME=curl
VERSION=8.24.0
TARBALL="curl-$VERSION.tar.xz"
URL="https://curl.se/download/$TARBALL"
# The SHA-256 is pinned from the downloaded tarball and verified on every run.
SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
PKGS="build-essential pkg-config libssl-dev libnghttp2-dev libpsl-dev nghttp2-proxy perl python3 openssl stunnel4 procps curl ca-certificates xz-utils"

: "${BLAZE_LIB_DIR:=/opt/blazessl/lib}"
: "${WORK_ROOT:=/tmp/blazessl-programs}"
: "${CACHE_DIR:=}"
: "${WORK_DIR:=$WORK_ROOT/$NAME}"
: "${RESULT_DIR:=$WORK_ROOT/results/$NAME}"
: "${CHUNK_SIZE:=10}"
: "${CHUNK_TIMEOUT:=300}"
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
export BLAZE_LIB_DIR WORK_ROOT CACHE_DIR WORK_DIR RESULT_DIR JOBS CHUNK_SIZE CHUNK_TIMEOUT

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

SRC="$WORK_DIR/curl-$VERSION"
if [ ! -f "$SRC/.built" ]; then
  cd "$WORK_DIR"
  [ -d "$SRC" ] || tar -xJf "$WORK_DIR/dl/$TARBALL"
  cd "$SRC"
  echo "building curl $VERSION with the system OpenSSL (libssl $SSL_ABI)..." >&2
  ./configure --with-openssl --enable-debug --disable-docs > "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  make -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  make -C tests -j"$JOBS" >> "$RESULT_DIR/build.log" 2>&1 \
    || { tail -n 40 "$RESULT_DIR/build.log" >&2; exit 1; }
  touch .built
fi

# Prints the numbers of the TLS tests, one per line (rule in the header).
select_tests() {
  python3 - "$SRC/tests/data" <<'PYEOF'
import glob, os, re, sys

TLS_KW = {"https", "https get", "https put", "https rr", "https proxy",
          "https proxy basic auth", "ftps", "smtps", "imaps", "pop3s", "mqtts",
          "gophers", "tls", "mtls", "starttls", "ech grease",
          "ech try real and fail", "httpsrr", "cipher_suite", "rustls",
          "openssl", "curlinfo_tls_session", "--tls-max", "--ssl-sessions",
          "ssls-import"}
TLS_SRV = {"https", "https-proxy", "https-mtls", "ftps", "smtps", "imaps",
           "pop3s", "mqtts", "gophers"}
TLS_URL = re.compile(r'(^|[\s"\'])(https|ftps|smtps|imaps|pop3s|mqtts|gophers|wss)://')
TLS_OPT = {"--cacert", "--cert", "--pinnedpubkey", "--tls-max", "--ciphers",
           "--tls13-ciphers", "--ech", "--ssl", "--ssl-reqd", "--ssl-sessions",
           "--proxy-cacert", "--proxy-cert", "--ftp-ssl", "--crlfile",
           "--cert-status", "--proxy-insecure", "--doh-insecure", "--capath", "-k"}
TLS_OPT_PREFIX = ("--tlsv1", "--proxy-tlsv1", "--tls13", "--proxy-tls13", "--sslv")

def section(text, tag):
    m = re.search("<%s>(.*?)</%s>" % (tag, tag), text, re.S)
    return m.group(1) if m else ""

numbers = []
for path in glob.glob(os.path.join(sys.argv[1], "test[0-9]*")):
    m = re.fullmatch(r"test(\d+)", os.path.basename(path))
    if not m:
        continue
    text = open(path, errors="replace").read()
    kws = [k.strip().lower() for k in section(text, "keywords").split("\n") if k.strip()]
    client = section(text, "client")
    srvs = [s.split()[0] for s in section(client, "server").split("\n") if s.strip()]
    toks = client.split()
    if (any(k in TLS_KW for k in kws)
            or any(s in TLS_SRV for s in srvs)
            or TLS_URL.search(client)
            or any(t.split("=")[0] in TLS_OPT or t.startswith(TLS_OPT_PREFIX) for t in toks)):
        numbers.append(int(m.group(1)))
for n in sorted(numbers):
    print(n)
PYEOF
}

# Runs one mode: runtests in chunks, then the result list.
run_mode() {
  mode=$1
  out="$RESULT_DIR/run-$mode"
  rm -rf "$out"
  mkdir -p "$out"
  unset RUST_LOG 2>/dev/null || true
  # LD_LIBRARY_PATH goes to the runtests command only (through env), so the
  # script's own tools run with the system libraries.
  if [ "$mode" = ours ]; then
    set -- env LD_LIBRARY_PATH="$BLAZE_LIB_DIR"
  else
    set -- env -u LD_LIBRARY_PATH
  fi

  if [ "$mode" = ours ]; then
    # Prove that curl loads BlazeSSL's libssl (curl -V loads libcurl and libssl).
    proof="$out/ld-debug-curl.log"
    LD_LIBRARY_PATH="$BLAZE_LIB_DIR" LD_DEBUG=libs "$SRC/src/curl" -V > /dev/null 2> "$proof" || true
    if grep -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB" "$proof" \
      && ! grep -E "calling init: .*$SSL_LIB_RE" "$proof" \
           | grep -v -q "calling init: $BLAZE_LIB_DIR/$SSL_LIB"; then
      grep -E "calling init: .*$SSL_LIB_RE" "$proof" | sort -u
      echo "LIBSSL_PROOF_OK: curl -V loaded $BLAZE_LIB_DIR/$SSL_LIB (LD_DEBUG=libs)" \
        | tee "$RESULT_DIR/$NAME-proof.txt"
    else
      echo "LIBSSL_PROOF_FAILED: curl -V did not load $BLAZE_LIB_DIR/$SSL_LIB" \
        | tee "$RESULT_DIR/$NAME-proof.txt" >&2
    fi
  fi

  # Chunks: the whole list, split into files of CHUNK_SIZE numbers.
  i=0
  : > "$out/chunk-status.txt"
  for part in "$CHUNK_DIR"/part-*; do
    i=$((i + 1))
    nums=$(tr '\n' ' ' < "$part")
    log="$out/chunk-$i.log"
    rc=0
    # The numbers are plain integers, so word splitting is intended here.
    # shellcheck disable=SC2086
    (cd "$SRC/tests" && timeout -k 10 "$CHUNK_TIMEOUT" "$@" perl runtests.pl \
        -a -am -S -n -m=60 -j"$JOBS" $nums) > "$log" 2>&1 || rc=$?
    echo "$i $rc $nums" >> "$out/chunk-status.txt"
    # Stop any server left by a killed run before the next chunk.
    pkill -u "$(id -u)" -f "$SRC/tests/" 2>/dev/null || true
  done

  OUT="$out" RESULT_DIR="$RESULT_DIR" NAME="$NAME" MODE="$mode" \
  SEL="$RESULT_DIR/$NAME-selected.txt" EXCL="$RESULT_DIR/$NAME-excluded.txt" \
  python3 - <<'PYEOF'
import os, re

out = os.environ["OUT"]
res = os.environ["RESULT_DIR"]
name = os.environ["NAME"]
mode = os.environ["MODE"]
sel = [l.split()[0] for l in open(os.environ["SEL"]) if l.strip()]
excl = {}
for l in open(os.environ["EXCL"]):
    p = l.split(None, 1)
    if p:
        excl[p[0]] = p[1].strip() if len(p) > 1 else "excluded"

found = {}      # number -> (PASS|FAIL, name)
owner = {}      # number -> chunk index
killed = set()  # chunk indexes that hit the timeout
logs = {}       # chunk index -> log text
for l in open(os.path.join(out, "chunk-status.txt")):
    p = l.split()
    if len(p) < 2:
        continue
    idx, rc, nums = p[0], p[1], p[2:]
    logp = os.path.join(out, "chunk-%s.log" % idx)
    text = open(logp, errors="replace").read() if os.path.exists(logp) else ""
    logs[idx] = text
    if rc in ("124", "137"):
        killed.add(idx)
    for n in nums:
        owner[n] = idx
    for line in text.splitlines():
        # "PASS: 1 - name" and "FAIL 1: 'name' keywords"
        m = re.match(r"^(PASS|FAIL):? (\d+)(?: -|:) (.*)$", line)
        if m and m.group(2) not in found:
            found[m.group(2)] = (m.group(1), m.group(3))

hdr = re.compile(r"^== Contents of files in the .* after test (\d+)\s*$")

def log_section(text, n):
    lines = text.splitlines()
    starts = [(i, int(m.group(1))) for i, m in
              ((i, hdr.match(x)) for i, x in enumerate(lines)) if m]
    for k, (i, num) in enumerate(starts):
        if num == n:
            end = starts[k + 1][0] if k + 1 < len(starts) else len(lines)
            return lines[i:end][-80:]
    return []

rows = []
for n in sel:
    if n in excl:
        rows.append(("SKIP", n, excl[n], None))
    elif n in found:
        kind, nm = found[n]
        rows.append((kind, n, nm, owner.get(n)))
    elif owner.get(n) in killed:
        rows.append(("FAIL", n, "timeout: runtests killed before it was reported", owner.get(n)))
    else:
        rows.append(("SKIP", n, "not run by runtests (feature, server or keyword missing here)", None))

with open(os.path.join(res, "%s-%s.tests" % (name, mode)), "w") as f:
    for kind, n, nm, _ in rows:
        f.write("%s %s %s\n" % (kind, n, nm))

print("=== %s (8.24.0) %s run ===" % (name, mode))
for kind, n, nm, _ in rows:
    print("%s %s %s" % (kind, n, nm))
counts = {}
for kind, _, _, _ in rows:
    counts[kind] = counts.get(kind, 0) + 1
print("--- summary (%s): PASS %d, FAIL %d, SKIP %d ---" % (
    mode, counts.get("PASS", 0), counts.get("FAIL", 0), counts.get("SKIP", 0)))
print("--- output of failing tests (%s) ---" % mode)
for kind, n, nm, idx in rows:
    if kind != "FAIL":
        continue
    print("## %s %s" % (n, nm))
    if idx is not None and idx in killed:
        print("\n".join(logs[idx].splitlines()[-40:]))
    elif idx is not None:
        sec = log_section(logs[idx], int(n))
        print("\n".join(sec) if sec else "(no log section found; see %s/chunk-%s.log)" % (out, idx))
PYEOF
}

# From here on a failing step must not stop the script: the results that exist
# are still compared and the summary is always printed. The build above still stops.
set +e

# Selection and chunks are shared by both runs.
CHUNK_DIR="$WORK_DIR/chunks"
rm -rf "$CHUNK_DIR"
mkdir -p "$CHUNK_DIR"
select_tests > "$RESULT_DIR/$NAME-all-selected.txt"
# Explicit exclusions, the same in both runs.
printf '%s\n' "2043 needs internet access (revoked.badssl.com); the container has no network" \
  > "$RESULT_DIR/$NAME-excluded.txt"
cut -d' ' -f1 "$RESULT_DIR/$NAME-excluded.txt" > "$RESULT_DIR/$NAME-excluded-numbers.txt"
grep -v -x -f "$RESULT_DIR/$NAME-excluded-numbers.txt" "$RESULT_DIR/$NAME-all-selected.txt" \
  > "$RESULT_DIR/$NAME-selected.txt"
split -l "$CHUNK_SIZE" "$RESULT_DIR/$NAME-selected.txt" "$CHUNK_DIR/part-"
echo "selected: $(wc -l < "$RESULT_DIR/$NAME-selected.txt" | tr -d ' ') TLS tests (+ $(wc -l < "$RESULT_DIR/$NAME-excluded.txt" | tr -d ' ') excluded)" >&2

if [ "${SKIP_SYSTEM:-0}" = 1 ] && [ -s "$RESULT_DIR/$NAME-system.tests" ]; then
  echo "=== $NAME ($VERSION) system run: retained from previous run (SKIP_SYSTEM=1) ==="
  cat "$RESULT_DIR/$NAME-system.tests"
else
  run_mode system
fi
run_mode ours

# Tests whose result differs between the two runs.
RESULT_DIR="$RESULT_DIR" NAME="$NAME" python3 - <<'PYEOF'
import os

res = os.environ["RESULT_DIR"]
name = os.environ["NAME"]

def load(mode):
    d = {}
    p = os.path.join(res, "%s-%s.tests" % (name, mode))
    if os.path.exists(p):
        for l in open(p):
            parts = l.split(None, 2)
            if len(parts) >= 2:
                d[parts[1]] = (parts[0], parts[2].strip() if len(parts) > 2 else "")
    return d

sysd = load("system")
ours = load("ours")
print("=== %s summary: tests whose result differs between system and ours ===" % name)
diffs = 0
for n in sorted(set(sysd) | set(ours), key=lambda x: int(x)):
    a = sysd.get(n, ("missing", ""))[0]
    b = ours.get(n, ("missing", ""))[0]
    if a != b:
        diffs += 1
        nm = ours.get(n, sysd.get(n, ("", "")))[1]
        print("DIFF %s system=%s ours=%s %s" % (n, a, b, nm))
if diffs == 0:
    print("(none)")
print("--- totals: system %d tests, ours %d tests, %d differ ---" % (len(sysd), len(ours), diffs))
PYEOF
if [ -f "$RESULT_DIR/$NAME-proof.txt" ]; then
  cat "$RESULT_DIR/$NAME-proof.txt"
fi
echo "done: $NAME"
