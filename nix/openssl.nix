# The package `openssl` with BlazeSSL's libssl in place of its own. All else is a copy: libcrypto, the headers,
# the `openssl` command and the manual pages.
#
# The name and the outputs are the same as those of `openssl`. So each path has the same length, and it can
# replace the original inside files that are already built. That is also what `replaceDependencies` needs.
{
  lib,
  stdenvNoCC,
  openssl,
  libssl,
}:

let
  abi = lib.versions.major openssl.version;
  # The debug symbols are those of OpenSSL's own libssl.
  outputs = lib.remove "debug" openssl.outputs;
in
assert lib.assertMsg (lib.elem abi [
  "3"
  "4"
]) "BlazeSSL replaces OpenSSL 3 and 4, not ${openssl.version}";
stdenvNoCC.mkDerivation {
  inherit (openssl) pname version;
  inherit outputs;
  __structuredAttrs = true;

  originals = lib.genAttrs outputs (output: "${openssl.${output}}");

  dontUnpack = true;
  # The files are finished already.
  dontFixup = true;

  installPhase = ''
    runHook preInstall

    expressions=()
    for output in "''${!originals[@]}"; do
      expressions+=(-e "s|''${originals[$output]}|''${outputs[$output]}|g")
    done

    for output in "''${!originals[@]}"; do
      target=''${outputs[$output]}
      cp -a "''${originals[$output]}" "$target"
      chmod -R u+w "$target"
    done

    install -m755 ${libssl}/lib/libssl.so.${abi} "$out/lib/libssl.so.${abi}"

    for output in "''${!originals[@]}"; do
      target=''${outputs[$output]}
      # Same length, so this is safe in programs too.
      find "$target" -type f -print0 | xargs -0 -r sed -i "''${expressions[@]}"
      find "$target" -type l -print0 | while IFS= read -r -d "" link; do
        ln -sfn "$(readlink "$link" | sed "''${expressions[@]}")" "$link"
      done
    done

    runHook postInstall
  '';

  # Two copies of OpenSSL in one program would be a mistake.
  outputChecks = lib.genAttrs outputs (_: {
    disallowedReferences = map (output: openssl.${output}) outputs;
  });

  passthru = (openssl.passthru or { }) // {
    inherit libssl;
    original = openssl;
  };

  meta = {
    inherit (openssl.meta) outputsToInstall;
    description = "OpenSSL with BlazeSSL's libssl";
    homepage = "https://github.com/kreatoo/BlazeSSL";
    license = [
      lib.licenses.asl20
      openssl.meta.license
    ];
    mainProgram = "openssl";
    inherit (libssl.meta) platforms;
  };
}
