#!/bin/sh
# Build a test container and run the test suite inside it.
#
# Usage: [ENGINE=ring] ci/test.sh NAME
# Names: ubuntu-24.04, debian-13, ubuntu-26.10, arch
# ENGINE is aws-lc (the default) or ring. With ring, the container also runs clippy.
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: $0 NAME" >&2
  exit 2
fi

name=$1
engine=${ENGINE:-aws-lc}
case "$engine" in
aws-lc | ring) ;;
*)
  echo "error: unknown ENGINE '$engine', use aws-lc or ring" >&2
  exit 2
  ;;
esac
case "$name" in
ubuntu-24.04 | debian-13 | ubuntu-26.10 | arch) ;;
*)
  echo "error: unknown container '$name'" >&2
  exit 2
  ;;
esac

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dockerfile="$root/ci/containers/$name.Dockerfile"
if [ ! -f "$dockerfile" ]; then
  echo "error: missing $dockerfile" >&2
  exit 1
fi

if [ -n "${CONTAINER:-}" ]; then
  container=$CONTAINER
elif command -v docker >/dev/null 2>&1; then
  container=docker
elif command -v podman >/dev/null 2>&1; then
  container=podman
else
  echo "error: neither docker nor podman found; set CONTAINER to override" >&2
  exit 1
fi

if ! "$container" --version >/dev/null 2>&1; then
  echo "error: container command '$container' is not usable" >&2
  exit 1
fi

image="blaze-test-env-$name"
"$container" build --tag "$image" --file "$dockerfile" "$root/ci/containers"

# Keep cargo's downloaded crates and the build directory in named volumes so
# repeat runs do not re-download or recompile dependencies from scratch.
# Stream the source tree in on stdin instead of bind-mounting it, which works
# even when the container engine does not share the source directory.
profile=${PROFILE:-debug}
tarball=$(mktemp "${TMPDIR:-/tmp}/blaze-test-env-src.XXXXXX")
trap 'rm -f "$tarball"' EXIT HUP INT TERM
COPYFILE_DISABLE=1 tar --no-xattrs --exclude=./target --exclude=./.git -C "$root" -cf "$tarball" .

if ! "$container" run --rm -i \
    --name "blaze-test-env-$name-run" \
    -v "blaze-test-env-cargo-$name:/cargo" \
    -v "blaze-test-env-target-$name:/src/target" \
    -w /src \
    -e CARGO_HOME=/cargo \
    -e PROFILE="$profile" \
    -e ENGINE="$engine" \
    "$image" \
    sh -eu -c '
      # With new times (-m), so that cargo and make never take an older build for this source.
      tar -xmf - -C /src
      exec 0</dev/null
      cd /src

      status=0

      if [ "$ENGINE" != aws-lc ]; then
        rustup component add clippy || status=1
        make ENGINE="$ENGINE" PROFILE="$PROFILE" clippy || status=1
      fi
      make ENGINE="$ENGINE" PROFILE="$PROFILE" test || status=1
      make ENGINE="$ENGINE" PROFILE="$PROFILE" integration || status=1

      abi=$(pkg-config --modversion openssl | cut -d. -f1)
      lib="target/$PROFILE/libssl.so.$abi"

      if [ -f admin/abi-check.py ]; then
        python3 admin/abi-check.py "$lib" || status=1
      else
        echo "WARNING: admin/abi-check.py does not exist yet; skipping abi-check" >&2
      fi

      if [ -f ci/load-test.sh ]; then
        ci/load-test.sh "target/$PROFILE" || status=1
      else
        echo "WARNING: ci/load-test.sh does not exist yet; skipping load-test" >&2
      fi

      exit "$status"
    ' < "$tarball"; then
  exit 1
fi
