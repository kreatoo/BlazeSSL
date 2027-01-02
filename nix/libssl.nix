# BlazeSSL's libssl.so.3 or libssl.so.4. The version comes from `openssl`, which also has the libcrypto it uses.
{
  lib,
  stdenv,
  rustPlatform,
  lld,
  patchelf,
  pkg-config,
  openssl,
}:

let
  abi = lib.versions.major openssl.version;
in
rustPlatform.buildRustPackage {
  pname = "blazessl";
  version = (lib.importTOML ../Cargo.toml).package.version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../build.rs
      ../.cargo
      ../abi
      ../src
      ../vendor
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [
    lld
    patchelf
    pkg-config
  ];
  buildInputs = [ openssl ];

  env = {
    BLAZESSL_ABI = abi;
    # See .cargo/config.toml.
    AWS_LC_SYS_NO_JITTER_ENTROPY = "1";
  };

  # nixpkgs asks for a system AWS-LC. The crate's own version is the one that is tested here.
  preBuild = ''
    unset AWS_LC_SYS_USE_SYSTEM
  '';

  # The tests need OpenSSL programs, certificates and sockets. CI runs them, see ci/test.sh.
  doCheck = false;

  installPhase = ''
    runHook preInstall
    lib=$(find target -path '*/release/libssl.so' -print -quit)
    install -Dm755 "$lib" $out/lib/libssl.so.${abi}
    ln -s libssl.so.${abi} $out/lib/libssl.so
    # lld does not get the library path that the linker of nixpkgs adds.
    patchelf --set-rpath ${
      lib.makeLibraryPath [
        openssl
        stdenv.cc.cc
      ]
    } $out/lib/libssl.so.${abi}
    runHook postInstall
  '';

  meta = {
    description = "Drop-in replacement for OpenSSL's libssl, built on rustls";
    homepage = "https://github.com/kreatoo/BlazeSSL";
    license = lib.licenses.asl20;
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
