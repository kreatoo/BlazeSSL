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

The DANE state is in `src/dane.rs`. It uses the layout of OpenSSL's `include/internal/dane.h`, which is not public. Three places depend on it:

- The `const` asserts at the top of `src/dane.rs`. They check the size and the offsets. A change fails the build.
- `KNOWN_LIBCRYPTO_VERSIONS` in `src/dane.rs`. It is the range of libcrypto releases whose layout was checked: 3.0 to 4.1. Change it only after you check the headers of a new release. The functions that turn DANE on refuse any other release.
- `tests/dane.c` prints the offsets of its own copy of the structs, and `dane_tlsa` runs OpenSSL's data. A layout change in OpenSSL shows there.

## Kinds of test

- Unit tests. Each module has a `mod tests`. `make test` runs them.
- Comparison tests. `tests/compare.rs` builds a C program in `tests/`. It runs the program against OpenSSL and against BlazeSSL. The output must be the same. These tests need the built library, and `make integration` runs them.
- Integration tests. `tests/runner.rs` runs the C programs with a client and a server. The tests are ignored by default. `make integration` runs them.
- Program tests. The scripts in `ci/programs/` run the TLS tests of real programs. Each script runs them with OpenSSL and with BlazeSSL. `ci/test.sh` runs the tests in a container.
- Miri tests. CI runs `cargo miri test`. Miri cannot run C code, so `src/miri.rs` has Rust versions of the libcrypto functions that the library calls. Only Miri builds use that module. CI sets `MIRIFLAGS=-Zmiri-disable-isolation`, because session expiry reads the clock.

## Formatting and checks

- `cargo fmt` formats the Rust code.
- `admin/format` formats `src/entry.rs` and `src/entry/`. It changes `entry!` to `mod entry` for the formatter, and changes it back.
- `make format` formats the C files with `clang-format`. `make format-check` only checks them.
- `cargo clippy --locked --no-deps --all-targets -- -D warnings -A unknown-lints` is the clippy check of CI.
- `admin/abi-check.py LIBRARY` checks the exported names and versions of a built library against `abi/`.
- `make doc` builds this documentation. Warnings are errors.

## Scripts

- `admin/matrix.py` writes the function matrix. The table lists each function, the programs that use it, and whether it is written. It reads the links from `abi/openssl-manpages.txt`.
- `admin/scan-programs.py` lists the functions that installed programs use. It is the source of the counts in the [plan](https://kreatoo.github.io/BlazeSSL/ssl/manual/plan/index.html).

## Documentation

The manual is in `docs/manual/`. `src/manual.rs` includes each chapter. The files `PLAN.md`, `PROGRAMS.md`, `BENCHMARKS.md` and `PLAN-libcrypto.md` are included too. Edit them in `docs/`.

Write links in these files as full URLs. Rustdoc does not resolve a relative link to a file in the repository. Use the GitHub URL for a file, and the site URL for a chapter.

Give each code block a language, such as `text`, `shell`, `c`, or `rust,ignore`. Rustdoc treats a block without a language as Rust.
