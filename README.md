<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/BlazeSSL-dark.svg">
    <img alt="BlazeSSL" src="assets/BlazeSSL.svg" width="432">
  </picture>
</h1>

BlazeSSL builds drop-in replacements for OpenSSL's `libssl.so.3` and `libssl.so.4`, so programs that are
already compiled against OpenSSL can use [rustls](https://github.com/rustls/rustls) without being rebuilt.
The system's libcrypto is still required. Replacing it too is [planned](docs/PLAN-libcrypto.md).

**Status: early development. Do not use it for anything that matters yet.**

BlazeSSL is a modified fork of
[rustls-openssl-compat](https://github.com/rustls/rustls-openssl-compat) by the rustls project.

- [Plan](docs/PLAN.md): targets, phases, design rules, and what will not work
- [Programs' own TLS tests](docs/PROGRAMS.md): PostgreSQL, Redis, Valkey, memcached and MariaDB
- [Research](docs/research): the OpenSSL binary contract, rustls feature gaps, and which functions real programs use
- [Function matrix](MATRIX.md)

## Building

You need Rust, `lld`, `pkg-config` and the OpenSSL development headers.

```shell
$ make test
```

## License

Apache-2.0, the same as upstream. See [LICENSE](LICENSE).
