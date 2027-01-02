{
  description = "BlazeSSL: a drop-in replacement for OpenSSL's libssl, built on rustls";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # BlazeSSL's library alone, for the libcrypto of `openssl`.
      libsslFor = pkgs: openssl: pkgs.callPackage ./nix/libssl.nix { inherit openssl; };

      # The package `openssl` with BlazeSSL's libssl in it.
      opensslFor =
        pkgs: openssl:
        pkgs.callPackage ./nix/openssl.nix {
          inherit openssl;
          libssl = libsslFor pkgs openssl;
        }
        // {
          # Packages change the options of OpenSSL with this.
          override = args: opensslFor pkgs (openssl.override args);
        };

      # `package` with BlazeSSL in place of `openssl`. Nothing is compiled again.
      useIn =
        pkgs:
        {
          package,
          openssl ? pkgs.openssl,
        }:
        pkgs.replaceDependencies {
          drv = package;
          replacements = map (r: {
            oldDependency = r.original;
            newDependency = r.replacement;
          }) (replacementsFor pkgs openssl);
        };

      # Each output of `openssl` that has the library or programs that use it.
      replacementsFor =
        pkgs: openssl:
        map (output: {
          original = openssl.${output};
          replacement = (opensslFor pkgs openssl).${output};
        }) (lib.intersectLists [ "out" "bin" ] openssl.outputs);
    in
    {
      lib = {
        inherit
          libsslFor
          opensslFor
          replacementsFor
          useIn
          ;
      };

      packages = forAllSystems (pkgs: {
        default = opensslFor pkgs pkgs.openssl;
        openssl = opensslFor pkgs pkgs.openssl;
        libssl = libsslFor pkgs pkgs.openssl;
      });

      # Everything that uses `pkgs.openssl` is built again with BlazeSSL. The package comes from this flake's
      # nixpkgs: one from `final` would need itself, because the Rust toolchain uses OpenSSL.
      overlays.default = final: _prev: {
        inherit (self.packages.${final.stdenv.hostPlatform.system}) openssl;
      };

      # Replaces OpenSSL in a whole NixOS system, and compiles only BlazeSSL.
      nixosModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.security.blazessl;
        in
        {
          options.security.blazessl = {
            enable = lib.mkEnableOption "BlazeSSL in place of OpenSSL's libssl in the whole system";
            packages = lib.mkOption {
              type = lib.types.listOf lib.types.package;
              default = [ pkgs.openssl ];
              defaultText = lib.literalExpression "[ pkgs.openssl ]";
              description = "The OpenSSL packages to replace. Each must be version 3 or 4.";
            };
          };
          config = lib.mkIf cfg.enable {
            system.replaceDependencies.replacements = lib.concatMap (replacementsFor pkgs) cfg.packages;
          };
        };

      checks = forAllSystems (
        pkgs:
        let
          openssl = opensslFor pkgs pkgs.openssl;
        in
        {
          inherit openssl;
          handshake = pkgs.callPackage ./nix/check.nix {
            inherit openssl;
            curl = useIn pkgs { package = pkgs.curl.bin; };
          };
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ (libsslFor pkgs pkgs.openssl) ];
          packages = [
            pkgs.clippy
            pkgs.rustfmt
          ];
          AWS_LC_SYS_NO_JITTER_ENTROPY = "1";
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
