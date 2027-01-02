# Using BlazeSSL

This chapter is for people who run programs with BlazeSSL. It covers the build, the first run, the checks, logging and packages.

## Requirements

Install these before you build:

- Rust 1.88 or later. `rust-version` in `Cargo.toml` sets the minimum.
- `lld`. The build links with `-fuse-ld=lld`.
- `pkg-config`.
- The OpenSSL development headers, version 3.x or 4.x. The build reads the library version from these headers.
- The build tools that `aws-lc-sys` needs. See its documentation.
- `make`, and a C compiler for the test programs.

The package list of the Ubuntu 26.10 container is in `ci/containers/ubuntu-26.10.Dockerfile`. It is a working set.

BlazeSSL needs the system's libcrypto at run time. Do not remove it.

## Build the library

1. Install the requirements.
2. Run `make` in the repository. It builds the library and the test programs.
3. Find the library. A debug build is at `target/debug/libssl.so.N`, where `N` is `3` or `4`.

For a release build, run `make PROFILE=release`. The library is then at `target/release/libssl.so.N`.

Use `make` and not only `cargo build`. `make` copies the library to the name that the programs ask for. Cargo writes it as `libssl.so`.

The debug profile compiles the C test programs with AddressSanitizer and UndefinedBehaviorSanitizer. It does not change the library.

## Build for both ABIs

The ABI is the major version of OpenSSL in the headers that `pkg-config` finds. OpenSSL 3.x gives `libssl.so.3`. OpenSSL 4.x gives `libssl.so.4`. The build stops if `BLAZESSL_ABI` does not match the headers.

To build both libraries:

1. Make `pkg-config` find the OpenSSL 3.x headers. Run `make`. The result is `libssl.so.3`.
2. Run `make clean`.
3. Make `pkg-config` find the OpenSSL 4.x headers. Run `make`. The result is `libssl.so.4`.

The CI uses one container for each system in `ci/containers`. For example, `ubuntu-24.04` has OpenSSL 3.0, and `ubuntu-26.10` has OpenSSL 4.0.

## Run a program with BlazeSSL

A program that was built against OpenSSL asks the loader for `libssl.so.N`. Put the directory of BlazeSSL's library first in `LD_LIBRARY_PATH`. The loader then finds BlazeSSL's library before the system's library.

```shell
$ LD_LIBRARY_PATH=$PWD/target/debug ./my-program
```

Replace `./my-program` with your program. Use the `N` that matches your build.

## Check that BlazeSSL runs

Check the library that the loader opens. These checks need the glibc loader.

Print the loader's search with `LD_DEBUG`:

```shell
$ LD_LIBRARY_PATH=$PWD/target/debug LD_DEBUG=libs ./my-program 2>&1 | grep libssl
```

The path of `libssl.so.N` must be the directory of BlazeSSL's library.

Or print the libraries that the program uses with `ldd`:

```shell
$ LD_LIBRARY_PATH=$PWD/target/debug ldd ./my-program | grep libssl
```

`ci/load-test.sh` runs these checks for several programs. It takes the directory of the library as its argument.

## Logging

BlazeSSL uses `env_logger`. It reads the `RUST_LOG` variable. Logs go to standard error.

- Without `RUST_LOG`, logging is off.
- `RUST_LOG=warn` shows a message when a program calls a function that is not written yet. The message says that the function is not supported.
- `RUST_LOG=trace` shows each entry point, with its arguments and its result. A debug build writes these lines. A release build does not.

## The cryptography backend

rustls uses one crypto engine for the cipher suites, the key exchange groups and the signatures. Build it with a cargo feature. Exactly one must be on:

- `engine-aws-lc`, the default. It is AWS-LC. It has the post-quantum groups.
- `engine-ring`. It is ring 0.17. It has no post-quantum groups, no P-521 group, and no ECDSA with P-521. See [compatibility](https://kreatoo.github.io/BlazeSSL/ssl/manual/compatibility/index.html#crypto-engines).

To build the ring engine:

```shell
make ENGINE=ring
```

or, without `make`:

```shell
cargo build --no-default-features --features engine-ring
```

A build with no feature, or with two, stops with an error. The ring build does not contain AWS-LC. Check it with `cargo tree --no-default-features --features engine-ring`.

Session tickets, private keys and certificate chains use the system's libcrypto, whatever the engine is. The contract of an engine is in [src/engine.rs](https://github.com/kreatoo/BlazeSSL/blob/main/src/engine.rs). The results of each backend are in the [benchmarks](https://kreatoo.github.io/BlazeSSL/ssl/manual/benchmarks/index.html#engines) chapter.

## Early data

A server accepts early data only when it calls `SSL_set_max_early_data` or `SSL_CTX_set_max_early_data`, and then `SSL_read_early_data`. An attacker can record early data and send it again. With the default settings, a server accepts it once for each ticket.

An application with its own session cache must help. Its get callback must give out a session once, and remove it in the same step. If the get and the removal are two steps, two connections can get the same session at the same time. Then both can accept the same early data. OpenSSL has the same limit.

`SSL_OP_NO_ANTI_REPLAY` turns this protection off.

## Encrypted Client Hello

A client offers Encrypted Client Hello (ECH) when it has an ECHConfigList for the server. The list comes from the `ech` parameter of the server's HTTPS DNS record, in base64, or in binary. Give it to the connection in one of two ways.

```c
/* The list, as it is. OpenSSL accepts base64 or binary here. */
SSL_set1_ech_config_list(ssl, ecl, ecl_len);

/* Or a store, which can also come from a PEM file with OSSL_ECHSTORE_read_pem. */
OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
OSSL_ECHSTORE_read_echconfiglist(es, bio);
SSL_CTX_set1_echstore(ctx, es);
OSSL_ECHSTORE_free(es);
```

Set the inner name with `SSL_set_tlsext_host_name` as usual. It is the name that is encrypted. The handshake is TLS 1.3 only.

The connection fails before it sends anything if ECH cannot be used. This is so with an empty store, without TLS 1.3, or if no configuration has a suite that BlazeSSL has. The inner name is never sent in clear then.

After the handshake, `SSL_ech_get1_status` says what happened. `SSL_ECH_STATUS_SUCCESS` (1) means the server accepted the offer. `SSL_ECH_STATUS_FAILED_ECH` (-105) means the server rejected it, and `SSL_ech_get1_retry_config` gives the configurations to retry with. BlazeSSL gives them only if the server has proved that it is the public name. If you use `SSL_CTX_set_cert_verify_callback`, your callback must check the public name after a rejection. Free the names that the call gives with `OPENSSL_free`.

To hide that the client uses ECH at all, set `SSL_OP_ECH_GREASE`. A connection without a configuration then sends a GREASE extension. If the status is `SSL_ECH_STATUS_GREASE_ECH` (3), the server sent configurations. Do not use them: RFC 9849 tells a client to ignore them. Get the configurations from DNS. Choose the GREASE suite with `SSL_ech_set1_grease_suite`, or keep the default.

A server cannot use ECH with BlazeSSL. Do not give a server a store, and do not expect a server to decrypt the inner name. See [compatibility](https://kreatoo.github.io/BlazeSSL/ssl/manual/compatibility/index.html) for the refused functions.

## Build notes

`.cargo/config.toml` sets `AWS_LC_SYS_NO_JITTER_ENTROPY=1`. Cargo reads this file only when it runs in the repository. Without the setting, each new process loses about 30 ms in its first connection. `build.rs` prints a warning when the variable is not set.

## Distribution packages

`make package-deb` and `make package-rpm` build packages with `nfpm`. Set the `NFPM` variable if `nfpm` is not in `PATH`. The packages go to `target/dist`. `make package` builds both.

The packages install the library in `/usr/lib/x86_64-linux-gnu/rustls-libssl/`, and the programs in `/usr/bin/`. These programs are in `dist/bin/`:

- `with-rustls-libssl` sets `LD_LIBRARY_PATH` and runs the command that you give it.
- `rustls-libssl-nginx` turns the library on or off for the nginx service. It uses a systemd drop-in file.

`dist/nfpm.yaml` names the x86-64 library path. The `test-package-*` targets run the packages in containers, and need Docker.

## Nix

`flake.nix` gives a package that replaces nixpkgs' `openssl`. It has BlazeSSL's libssl, and OpenSSL's own libcrypto, headers and `openssl` command. It supports `x86_64-linux` and `aarch64-linux`.

Add the flake to your inputs:

```nix
inputs.blazessl.url = "github:kreatoo/BlazeSSL";
inputs.blazessl.inputs.nixpkgs.follows = "nixpkgs";
```

Then use one of these ways.

**A whole NixOS system.** Add the module, and turn it on:

```nix
modules = [
  blazessl.nixosModules.default
  { security.blazessl.enable = true; }
];
```

Nix compiles BlazeSSL only. In all other programs, it replaces the path of OpenSSL. To go back, set the option to `false`, or start an older generation of the system. If the system has more than one OpenSSL, list them all in `security.blazessl.packages`. The default is `[ pkgs.openssl ]`.

**One program.** This does not compile the program again:

```nix
blazessl.lib.useIn pkgs { package = pkgs.curl.bin; }
```

Give the output that has the program, such as `curl.bin`. If the program uses another OpenSSL, add `openssl = pkgs.openssl_3_5;`.

**An overlay.** `blazessl.overlays.default` replaces `pkgs.openssl`. Nix then compiles every package that uses OpenSSL again, which takes very long. Use it only if you must build against the package.

**A build of your own.** Use `blazessl.packages.${system}.openssl` in `buildInputs`, in place of `pkgs.openssl`.

These limits apply:

- A program that contains libssl (static linking) keeps OpenSSL's code.
- The module and `useIn` read build results during evaluation. They do not work if `allow-import-from-derivation` is off.

`nix flake check` builds the package. It also makes TLS 1.2 and TLS 1.3 connections with curl and the `openssl` command. `nix develop` opens a shell with the build tools.

## Run the tests

- `make test` runs the unit tests.
- `make integration` runs the tests that need the built library.

The [contributing](https://kreatoo.github.io/BlazeSSL/ssl/manual/contributing/index.html) chapter describes each kind of test.
