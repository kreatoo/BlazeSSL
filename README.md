<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/BlazeSSL-dark.svg">
    <img alt="BlazeSSL" src="assets/BlazeSSL.svg" width="432">
  </picture>
</h1>

BlazeSSL builds drop-in replacements for OpenSSL's `libssl.so.3` and `libssl.so.4`. Programs that are built
against OpenSSL can use [rustls](https://github.com/rustls/rustls) without a rebuild. The system's libcrypto is
still required. Replacing it too is [planned](https://kreatoo.github.io/BlazeSSL/ssl/manual/libcrypto/index.html).

**Status: early development. Do not use it for anything that matters yet.**

Read the documentation at [kreatoo.github.io/BlazeSSL/ssl](https://kreatoo.github.io/BlazeSSL/ssl/).
It has the [build and usage guide](https://kreatoo.github.io/BlazeSSL/ssl/manual/using/index.html),
the [compatibility notes](https://kreatoo.github.io/BlazeSSL/ssl/manual/compatibility/index.html),
the [plan](https://kreatoo.github.io/BlazeSSL/ssl/manual/plan/index.html) and the
[function matrix](https://kreatoo.github.io/BlazeSSL/ssl/manual/functions/index.html).

## Building

You need Rust, `lld`, `pkg-config` and the OpenSSL development headers.

```shell
$ make test
```

On Nix, use the flake. The [guide](https://kreatoo.github.io/BlazeSSL/ssl/manual/using/index.html#nix) shows how to
replace OpenSSL in one program or in a whole NixOS system.

BlazeSSL is a modified fork of
[rustls-openssl-compat](https://github.com/rustls/rustls-openssl-compat) by the rustls project.

## License

Apache-2.0, the same as upstream. See [LICENSE](LICENSE).
