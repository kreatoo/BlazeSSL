#!/bin/sh
# Runs rustls's own unit tests on the patched copy in vendor/rustls.
#
# The crate that is published, and so vendor/rustls, has no test data. This takes the data from
# rustls's repository, at the release that vendor/rustls is based on.
#
# usage: ci/rustls-tests.sh [cargo test arguments]
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/vendor/rustls/Cargo.toml" | head -n 1)
: "${WORK_DIR:=$ROOT/target/rustls-tests}"
: "${CARGO_TARGET_DIR:=$ROOT/target/rustls-tests-target}"
export CARGO_TARGET_DIR

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"
git -c advice.detachedHead=false clone -q --depth 1 -b "v/$VERSION" \
  https://github.com/rustls/rustls "$WORK_DIR/rustls"

cp -R "$WORK_DIR/rustls/rustls/src/testdata" "$WORK_DIR/testdata"
rm -rf "$WORK_DIR/rustls/rustls/src"
cp -R "$ROOT/vendor/rustls/src" "$WORK_DIR/rustls/rustls/src"
cp -R "$WORK_DIR/testdata" "$WORK_DIR/rustls/rustls/src/testdata"
# Our own tests in there use BlazeSSL's certificates, by a path from vendor/rustls.
cp -R "$ROOT/test-ca" "$WORK_DIR/test-ca"

cd "$WORK_DIR/rustls/rustls"
cargo test --lib "$@"
