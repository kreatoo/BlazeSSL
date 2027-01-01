# Contributing

This chapter is for people who work on BlazeSSL. It describes the rules, how to add a function, the kinds of test, and the scripts.

## Rules

Read the [design rules](https://kreatoo.github.io/BlazeSSL/ssl/manual/plan/index.html#design-rules) in the plan before you change the code. The rules say what the library must do, and which OpenSSL functions it may use.

## Add a function

This example shows the steps with `SSL_certs_clear`. The function is in `src/entry/files.rs`.

1. Find the name in `abi/openssl-3.num` and `abi/openssl-4.num`. The build exports only the names in these files.
2. Read the OpenSSL manual page. The [function matrix](https://kreatoo.github.io/BlazeSSL/ssl/manual/functions/index.html) has a link for each function.
3. Write the function with the `entry!` macro. Put it in a file in `src/entry/` that matches the topic. The name starts with `_`. The build renames it.

   ```rust,ignore
   entry! {
       pub fn _SSL_certs_clear(object: *mut SSL) {
           if let Some(object) = clone_arc(object) {
               object.get_mut().auth_keys.clear();
           }
       }
   }
   ```

4. If `abi/failure-values.txt` has a line for the function, remove the line. The build stops if the line stays. `build.rs` no longer writes a stub for the name.
5. Add a test. `tests/load_keys.c` calls `SSL_certs_clear`. `tests/compare.rs` runs that program against OpenSSL and against BlazeSSL, and compares the output.
6. Run `make test` and `make integration`.
7. Run `admin/matrix.py`. It writes `MATRIX.md` and `docs/manual/functions.md`.
8. Run the formatters and clippy, as in the next section.
9. Commit the change.

## DANE

The DANE state is in `src/libcrypto/dane.rs`. It uses the layout of OpenSSL's `include/internal/dane.h`, which is not public. Three places depend on it:

- The `const` asserts in `src/libcrypto/sys/dane.rs`. They check the size and the offsets. A change fails the build.
- `KNOWN_LIBCRYPTO_VERSIONS` in `src/libcrypto/dane.rs`. It is the range of libcrypto releases whose layout was checked: 3.0 to 4.1. Change it only after you check the headers of a new release. The functions that turn DANE on refuse any other release.
- `tests/dane.c` prints the offsets of its own copy of the structs, and `dane_tlsa` runs OpenSSL's data. A layout change in OpenSSL shows there.

## Add or change a crypto engine

The crypto engine is the code that rustls uses for cipher suites, key exchange groups and signatures. The contract of an engine is in `src/engine.rs`: what it must have, what it may lack, and the `RECORD_PADDING` constant. The current engines are `src/engine/aws_lc.rs` (the default) and `src/engine/ring.rs`.

To add an engine, for example `rustls-foo`:

1. Add the module `src/engine/foo.rs` with the five items of the contract: `provider()`, `CIPHER_SUITES`, `psk_cipher_suites()`, `GROUPS` and `RECORD_PADDING`. Set `RECORD_PADDING` to `true` only if the vendored rustls encrypters of that provider write `OutboundPlainMessage::padding`. Check `vendor/rustls/src/crypto/<provider>/tls13.rs`.
2. In `src/engine.rs`, add the `mod` and the `use ... as backend` lines under a new `#[cfg(feature = "engine-foo")]`. The `compile_error!` lines must still list exactly one feature.
3. In `Cargo.toml`, add `engine-foo = ["rustls/<provider feature>"]`. Do not add it to `default`.
4. In the `Makefile`, add the name to the `ENGINE` check.
5. Keep the backend's name inside `src/engine/` and `src/engine.rs`. `admin/check-engine-names.py` fails if another file names it in code.
6. Build and test with `ENGINE=foo ci/test.sh debian-13`, and add a job to `.github/workflows/ci.yml` like `engine-ring`.
7. Read the capabilities. `tests/engine.c capabilities` prints the optional parts that the library has. A case that needs a part that only OpenSSL has must ask for it with `engine_lacks` (in C) or `skip_without` (in `tests/runner.rs`). The harness skips the case in both programs, and prints the reason. Add a new capability to `capabilities()` in `tests/engine.c` when a new gap appears. Do not add test names to CI. The default engine, AWS-LC, must have every capability: when the build has `engine-aws-lc`, the comparison and integration tests panic if the probe finds a gap. So a lost group or key type is a failure, not a skip.
8. Update the chapters: `compatibility.md` for each difference, and `using.md` for the feature.

Do not change a comparison to hide a difference. Fix it, or record it in `compatibility.md` with its cause in OpenSSL's source.

## Kinds of test

- Unit tests. Each module has a `mod tests`. `make test` runs them.
- Comparison tests. `tests/compare.rs` builds a C program in `tests/`. It runs the program against OpenSSL and against BlazeSSL. The output must be the same. These tests need the built library, and `make integration` runs them. A case that needs a part which the engine lacks is skipped in both runs, and prints why. See the engine section above. `make ENGINE=ring integration` runs the same tests with the ring engine.
- Integration tests. `tests/runner.rs` runs the C programs with a client and a server. The tests are ignored by default. `make integration` runs them.
- Program tests. The scripts in `ci/programs/` run the TLS tests of real programs. Each script runs them with OpenSSL and with BlazeSSL. `ci/test.sh` runs the tests in a container.
- Miri tests. CI runs `cargo miri test`. Miri cannot run C code, so `src/libcrypto/miri.rs` has Rust versions of the libcrypto functions that the library calls. Only Miri builds use that module. CI sets `MIRIFLAGS=-Zmiri-disable-isolation`, because session expiry reads the clock.

## Formatting and checks

- `cargo fmt` formats the Rust code.
- `admin/format` formats `src/entry.rs` and `src/entry/`. It changes `entry!` to `mod entry` for the formatter, and changes it back.
- `make format` formats the C files with `clang-format`. `make format-check` only checks them.
- `cargo clippy --locked --no-deps --all-targets -- -D warnings -A unknown-lints` is the clippy check of CI.
- `admin/abi-check.py LIBRARY` checks the exported names and versions of a built library against `abi/`.
- `make doc` builds this documentation. Warnings are errors.

## Scripts

- `admin/check-engine-names.py` fails if a file outside `src/engine` names a crypto backend in code. CI runs it.
- `admin/check-libcrypto-calls.py` fails if a file outside `src/libcrypto` declares a C function or uses the crate `openssl-sys`. CI runs it.
- `admin/matrix.py` writes the function matrix. The table lists each function, the programs that use it, and whether it is written. It reads the links from `abi/openssl-manpages.txt`.
- `admin/scan-programs.py` lists the functions that installed programs use. It is the source of the counts in the [plan](https://kreatoo.github.io/BlazeSSL/ssl/manual/plan/index.html).

## Documentation

The manual is in `docs/manual/`. `src/manual.rs` includes each chapter. The files `PLAN.md`, `PROGRAMS.md`, `BENCHMARKS.md` and `PLAN-libcrypto.md` are included too. Edit them in `docs/`.

Write links in these files as full URLs. Rustdoc does not resolve a relative link to a file in the repository. Use the GitHub URL for a file, and the site URL for a chapter.

Give each code block a language, such as `text`, `shell`, `c`, or `rust,ignore`. Rustdoc treats a block without a language as Rust.
