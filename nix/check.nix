# A handshake between `openssl s_server` and a curl that was built with OpenSSL, both with BlazeSSL.
{
  lib,
  runCommand,
  stdenv,
  curl,
  openssl,
}:

let
  abi = lib.versions.major openssl.version;
in
runCommand "blazessl-handshake" { nativeBuildInputs = [ (lib.getBin stdenv.cc.libc) ]; } ''
  uses_blazessl() {
    path=$(ldd "$1" | sed -n 's/.*libssl\.so\.${abi} => \([^ ]*\).*/\1/p')
    echo "$1 uses $path"
    grep -q rustls "$path"
    test "$(ldd "$1" | grep -c libcrypto)" = 1
  }
  uses_blazessl ${openssl.bin}/bin/openssl
  uses_blazessl ${curl}/bin/curl

  export HOME=$PWD
  ${openssl.bin}/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout key.pem -out cert.pem -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost
  ${openssl.bin}/bin/openssl s_server -accept 4433 -key key.pem -cert cert.pem -www > server.log 2>&1 &
  trap "kill $!" EXIT

  for version in 1.2 1.3; do
    ${curl}/bin/curl --silent --show-error --retry 20 --retry-delay 1 --retry-connrefused \
      --cacert cert.pem --tlsv$version --tls-max $version https://localhost:4433/ > page.html
    grep "TLSv$version" page.html
  done
  touch $out
''
