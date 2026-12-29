#!/bin/sh
set -e

# When BLAZESSL_LIBSSL_DIR is set, put our libssl.so.<abi> first on the
# library path.  The ABI comes from the installed OpenSSL headers unless the
# caller already derived it.
if [ -n "${BLAZESSL_LIBSSL_DIR:-}" ]; then
  abi="${BLAZESSL_ABI:-$(pkg-config --modversion openssl | cut -d. -f1)}"
  case "$abi" in
  3 | 4) ;;
  *)
    echo "tests/maybe-valgrind.sh: cannot determine OpenSSL ABI (got '$abi')" >&2
    exit 1
    ;;
  esac
  lib="$BLAZESSL_LIBSSL_DIR/libssl.so.$abi"
  if [ ! -e "$lib" ]; then
    echo "tests/maybe-valgrind.sh: $lib not found (run make test or make integration first)" >&2
    exit 1
  fi
  LD_LIBRARY_PATH="$BLAZESSL_LIBSSL_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  export LD_LIBRARY_PATH
fi
exec $VALGRIND "$@"
