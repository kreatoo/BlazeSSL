//! C programs whose output must be the same with OpenSSL's libssl and with ours.
//!
//! Like the tests in `runner.rs`, these need a built library, so they are ignored by default and
//! run by `make integration`.

use std::env;
use std::process::Command;

use pretty_assertions::assert_eq;

#[test]
#[ignore]
fn dup() {
    compare("dup");
}

#[test]
#[ignore]
fn selection() {
    compare("selection");
}

#[test]
#[ignore]
fn settings() {
    compare("settings");
}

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
fn client_hello() {
    compare("client_hello");
}

#[test]
#[ignore]
fn files() {
    compare("files");
}

#[test]
#[ignore]
fn load_keys() {
    compare("load_keys");
}

#[test]
#[ignore]
fn quic() {
    compare("quic");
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

#[test]
#[ignore]
fn client_session() {
    compare("client_session");
}

#[test]
#[ignore]
fn server_session() {
    compare("server_session");
}

#[test]
#[ignore]
fn session_text() {
    compare("session_text");
}

#[test]
#[ignore]
fn ca_lists() {
    compare("ca_lists");
}

#[test]
#[ignore]
fn old_certs() {
    compare("old_certs");
}

#[test]
#[ignore]
fn rsa_pss() {
    compare("rsa_pss");
}

#[test]
#[ignore]
fn ssl_bio() {
    compare("ssl_bio");
}

#[test]
#[ignore]
fn client_cert() {
    compare("client_cert");
}

#[test]
#[ignore]
fn fixed_version() {
    compare("fixed_version");
}

#[test]
#[ignore]
fn key_match() {
    compare("key_match");
}

#[test]
#[ignore]
fn names() {
    compare("names");
}

#[test]
#[ignore]
fn info() {
    compare("info");
}

#[test]
#[ignore]
fn padding() {
    compare("padding");
}

#[test]
#[ignore]
fn psk() {
    compare("psk");
}

#[test]
#[ignore]
fn psk12() {
    compare("psk12");
}

#[test]
#[ignore]
fn sigalgs() {
    compare("sigalgs");
}

#[test]
#[ignore]
fn handshake_values() {
    compare("handshake_values");
}

/// Where we are stricter than OpenSSL on purpose: a session is only offered for the names it was
/// made for, and a late ticket stays with the connection that received it.
#[test]
#[ignore]
fn client_session_names() {
    // Its own name, so that the two tests do not build the same file.
    let program = build("client_session", "client_session_names");
    let expected = ["1.2", "1.3"].map(|version| {
        // TLS 1.2 sends the certificate in its first flight, before the change of names, and has
        // its ticket before the application gets to replace the session.
        format!(
            "names ({version})\n  host other.localhost: 0\n  host (none): 0\n  \
             host localhost: 1\n  another expected name: 0, verify result 0\n  \
             set during the handshake, not expected: 0\n  expected: 1\n  \
             other flags: 0\n  an email: 0\n  after a late ticket: host {}\n",
            if version == "1.2" {
                "other.localhost"
            } else {
                "localhost"
            }
        )
    });
    let ours = library_path();
    assert_eq!(output(&program, &["names"], &ours), expected.concat());
}

/// What ours deliberately answers differently, so there is nothing to compare with.
#[test]
#[ignore]
fn extended_master_secret_is_not_claimed() {
    let program = build("selection", "selection-alone");
    let ours = library_path();
    let output = Command::new(program)
        .arg("ours")
        .env("LD_LIBRARY_PATH", ours)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "connected 1\nextended master secret 0\n"
    );
}

/// Build `tests/{name}.c` as `output_name`, and return its path.
fn build(name: &str, output_name: &str) -> String {
    let program = format!("{}/{output_name}", env!("CARGO_TARGET_TMPDIR"));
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
    program
}

/// Build `tests/{name}.c`, and run it with each library.
fn compare(name: &str) {
    let program = build(name, name);
    let ours = library_path();
    assert_eq!(output(&program, &[], ""), output(&program, &[], &ours));
}

fn library_path() -> String {
    env::var("LD_LIBRARY_PATH").expect("set LD_LIBRARY_PATH to the built library")
}

/// Run `program` with the given library directory first in the search path.
fn output(program: &str, args: &[&str], library_path: &str) -> String {
    let output = Command::new(program)
        .args(args)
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
