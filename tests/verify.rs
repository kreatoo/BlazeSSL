//! Certificate verification must behave the same with OpenSSL's libssl and with ours.
//!
//! Like the tests in `runner.rs`, this needs a built library, so it is ignored by default and run by
//! `make integration`.

use std::env;
use std::process::Command;

use pretty_assertions::assert_eq;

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

#[test]
#[ignore]
fn verify() {
    let program = concat!(env!("CARGO_TARGET_TMPDIR"), "/verify");
    let flags = Command::new("pkg-config")
        .args(["--cflags", "--libs", "openssl"])
        .output()
        .unwrap();
    let flags = String::from_utf8(flags.stdout).unwrap();
    let built = Command::new("cc")
        .args(["-Werror", "-Wall", "-Wextra", "-g", "-o", program])
        .arg("tests/verify.c")
        .args(flags.split_whitespace())
        .status()
        .unwrap();
    assert!(built.success());

    let ours = env::var("LD_LIBRARY_PATH").expect("set LD_LIBRARY_PATH to the built library");
    assert_eq!(output(program, ""), output(program, &ours));
}
