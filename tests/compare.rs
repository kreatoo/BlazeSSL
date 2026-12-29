//! C programs whose output must be the same with OpenSSL's libssl and with ours.
//!
//! Like the tests in `runner.rs`, these need a built library, so they are ignored by default and
//! run by `make integration`.

use std::env;
use std::process::Command;

use pretty_assertions::assert_eq;

#[test]
#[ignore]
fn verify() {
    compare("verify");
}

#[test]
#[ignore]
fn reentrant() {
    compare("reentrant");
}

#[test]
#[ignore]
fn errors() {
    compare("errors");
}

#[test]
#[ignore]
fn random() {
    compare("random");
}

#[test]
#[ignore]
fn cipher_strings() {
    compare("cipher_strings");
}

/// Build `tests/{name}.c`, and run it with each library.
fn compare(name: &str) {
    let program = format!("{}/{name}", env!("CARGO_TARGET_TMPDIR"));
    let flags = Command::new("pkg-config")
        .args(["--cflags", "--libs", "openssl"])
        .output()
        .unwrap();
    let flags = String::from_utf8(flags.stdout).unwrap();
    let built = Command::new("cc")
        .args(["-Werror", "-Wall", "-Wextra", "-g", "-pthread", "-o"])
        .args([&program, &format!("tests/{name}.c")])
        .args(flags.split_whitespace())
        .status()
        .unwrap();
    assert!(built.success());

    let ours = env::var("LD_LIBRARY_PATH").expect("set LD_LIBRARY_PATH to the built library");
    assert_eq!(output(&program, ""), output(&program, &ours));
}

/// Run `program` with the given library directory first in the search path.
fn output(program: &str, library_path: &str) -> String {
    let output = Command::new(program)
        .env("LD_LIBRARY_PATH", library_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{program} failed with {}:\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}
