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
fn finished() {
    compare("finished");
}

#[test]
#[ignore]
fn max_fragment_settings() {
    compare_with("max_fragment", &["settings"]);
}

#[test]
#[ignore]
fn max_fragment_tickets() {
    compare_with("max_fragment", &["tickets"]);
}

#[test]
#[ignore]
fn max_fragment_cache() {
    compare_with("max_fragment", &["cache"]);
}

#[test]
#[ignore]
fn max_fragment_tls13() {
    compare_with("max_fragment", &["tls13"]);
}

#[test]
#[ignore]
fn max_fragment_wrong() {
    compare_with("max_fragment", &["wrong"]);
}

/// The output that BlazeSSL gives when the server does not resume. OpenSSL 3.0 fails here
/// because of a bug in its write buffers (see docs/manual/compatibility.md), so this case is
/// compared with this text and not with OpenSSL.
#[test]
#[ignore]
fn max_fragment_fresh_server() {
    blazessl_only("max_fragment", &["fresh"], "TLS 1.2 tickets, first 3, second none, fresh server\n  first: codes 3, 3\n  second: handshake ok, reused 0, 0, codes 0, 0\n  client wrote 10000 (1 records, first 10024, last 10024, largest 10024), read 10000, same 1\n  server wrote 3000 (1 records, first 3024, last 3024, largest 3024), read 3000, same 1\nTLS 1.2 tickets, first 1, second 1, fresh server\n  first: codes 1, 1\n  second: handshake ok, reused 0, 0, codes 1, 1\n  client wrote 10000 (20 records, first 536, last 296, largest 536), read 10000, same 1\n  server wrote 3000 (6 records, first 536, last 464, largest 536), read 3000, same 1\nTLS 1.3, first 3, second none, fresh server\n  first: codes 3, 3\n  second: handshake ok, reused 0, 0, codes 0, 0\n  client wrote 10000 (1 records, first 10017, last 10017, largest 10017), read 10000, same 1\n  server wrote 3000 (1 records, first 3017, last 3017, largest 3017), read 3000, same 1\n");
}

#[test]
#[ignore]
fn padding() {
    compare("padding");
}

/// The padding callback. Its arguments, the records it pads, and the callback is not called for
/// TLS 1.2 or after the keys are set.
#[test]
#[ignore]
fn padding_callback() {
    compare("padding_callback");
}

/// The message callback, in four groups. Each group is one comparison, so that a difference is short.
#[test]
#[ignore]
fn messages_tls13() {
    compare_args("messages", "messages_tls13", &["tls13"]);
}

#[test]
#[ignore]
fn messages_tls12() {
    compare_args("messages", "messages_tls12", &["tls12"]);
}

#[test]
#[ignore]
fn messages_callbacks() {
    compare_args("messages", "messages_callbacks", &["callbacks"]);
}

#[test]
#[ignore]
fn messages_failures() {
    compare_args("messages", "messages_failures", &["failures"]);
}

#[test]
#[ignore]
fn messages_retry() {
    compare_args("messages", "messages_retry", &["retry"]);
}

#[test]
#[ignore]
fn messages_client_cert_tls13() {
    compare_args("messages", "messages_client_cert_tls13", &["clientcert13"]);
}

#[test]
#[ignore]
fn messages_client_cert_tls12() {
    compare_args("messages", "messages_client_cert_tls12", &["clientcert12"]);
}

#[test]
#[ignore]
fn messages_resumption() {
    compare_args("messages", "messages_resumption", &["resumption"]);
}

#[test]
#[ignore]
fn messages_key_update_notify() {
    compare_args(
        "messages",
        "messages_key_update_notify",
        &["keyupdate_notify"],
    );
}

#[test]
#[ignore]
fn messages_key_update_request() {
    compare_args(
        "messages",
        "messages_key_update_request",
        &["keyupdate_request"],
    );
}

/// SSL_trace. Fixed messages of every kind, on fresh objects and on connected ones.
#[test]
#[ignore]
fn trace_direct() {
    compare_first_difference("trace", "trace_direct", &["direct"]);
}

/// SSL_trace with each message cut at every length.
#[test]
#[ignore]
fn trace_cut() {
    compare_first_difference("trace", "trace_cut", &["cut"]);
}

/// SSL_trace as the message callback of a live handshake, with the hex dumps masked.
#[test]
#[ignore]
fn trace_live() {
    compare_first_difference("trace", "trace_live", &["live"]);
}

#[test]
#[ignore]
fn resumption() {
    compare("resumption");
}

#[test]
#[ignore]
fn resumption_cache() {
    compare("resumption_cache");
}

/// A session for another name, or for another cipher suite, is not resumed here. So the session of
/// the new connection, and the ticket it makes, must not carry the application data of the first
/// session. OpenSSL resumes these, so they are not compared with it.
#[test]
#[ignore]
fn resumption_other() {
    let program = build("resumption_cache", "resumption_cache_other");
    let out = output(&program, &["other"], &library_path());
    assert_eq!(out.matches("third: done 1").count(), 4, "{out}");
    assert_eq!(out.matches("leak: ").count(), 4, "{out}");
    for line in out.lines() {
        if line.starts_with("[2]  generate") || line.starts_with("[3]  decrypt") {
            assert!(!line.contains("tenant A"), "{out}");
        }
    }
}

#[test]
#[ignore]
fn security() {
    compare("security");
}

#[test]
#[ignore]
fn extensions() {
    compare("extensions");
}

#[test]
#[ignore]
fn chains() {
    compare("chains");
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

/// The DANE settings: the printed state, the TLSA records and the error reasons.
#[test]
#[ignore]
fn dane_settings() {
    compare_args("dane", "dane_settings", &["settings"]);
}

/// DANE handshakes on TLS 1.2, with the resumption and dup/clear cases that follow them.
#[test]
#[ignore]
fn dane_handshake_tls12() {
    compare_args("dane", "dane_handshake_tls12", &["handshake12"]);
}

/// DANE handshakes on TLS 1.3, with the resumption and dup/clear cases that follow them.
#[test]
#[ignore]
fn dane_handshake_tls13() {
    compare_args("dane", "dane_handshake_tls13", &["handshake13"]);
}

/// The layout of the DANE structs, as libcrypto reads them on 64-bit systems. The Rust constants
/// in `src/dane.rs` must agree with this text.
#[test]
#[ignore]
fn dane_layout() {
    let program = build("dane", "dane_layout");
    let out = output(&program, &["layout"], &library_path());
    assert_eq!(
        out,
        "record size 32 usage 0 selector 1 mtype 2 data 8 dlen 16 spki 24\n\
         ctx size 32 mdevp 0 mdord 8 mdmax 16 flags 24\n\
         ssl size 64 dctx 0 trecs 8 certs 16 mtlsa 24 mcert 32 umask 40 mdpth 44 pdpth 48 flags 56\n"
    );
}

/// OpenSSL's trusted-EE test of danetest.c, with a bare DANE-TA public key.
#[test]
#[ignore]
fn dane_trusted_ee() {
    compare_args(
        "dane_tlsa",
        "dane_tlsa_trusted",
        &[
            "example.com",
            "tests/danetest.pem",
            "tests/danetest.in",
            "trusted",
        ],
    );
}

/// The data-driven test of OpenSSL's danetest.c, with its own data and the same checks.
#[test]
#[ignore]
fn dane_tlsa() {
    compare_args(
        "dane_tlsa",
        "dane_tlsa",
        &["example.com", "tests/danetest.pem", "tests/danetest.in"],
    );
}

/// Sessions across DANE settings. OpenSSL resumes these, and BlazeSSL does not, so the output is
/// checked against BlazeSSL alone: no session is resumed when the TLSA records differ or DANE is
/// on for one side only.
#[test]
#[ignore]
fn dane_session_names() {
    let program = build("dane", "dane_differences");
    let out = output(&program, &["differences"], &library_path());
    assert_eq!(out.matches("connected 1").count(), 6, "{out}");
    assert_eq!(out.matches("reused 0").count(), 6, "{out}");
    assert!(!out.contains("reused 1"), "{out}");
}

/// The NULL arguments of the DANE functions. OpenSSL 3.0.22 crashes on a NULL `SSL` in
/// `SSL_dane_tlsa_add` (ssl/ssl_lib.c:1139), so these are checked against BlazeSSL alone.
#[test]
#[ignore]
fn dane_nulls() {
    let program = build("dane", "dane_nulls");
    let out = output(&program, &["nulls"], &library_path());
    assert_eq!(
        out,
        "null dane enable: 0\nnull get0: null\nnull authority: -1\nnull tlsa get0: -1\n\
         null flags: 0\nnull clear flags: 0\nnull tlsa add: 0\n"
    );
}

/// The SNI text for the names that rustls cannot hold. OpenSSL keeps the text as it was given
/// (ssl/s3_lib.c, SSL_CTRL_SET_TLSEXT_HOSTNAME). BlazeSSL keeps a rustls server name, so a trailing
/// dot is removed and a wildcard is refused. Checked against BlazeSSL alone.
#[test]
#[ignore]
fn dane_names_rustls() {
    let program = build("dane", "dane_names_rustls");
    let out = output(&program, &["names_rustls"], &library_path());
    assert_eq!(out, "sni: example.com\nsni: (none)\n");
}

/// Resumption with DANE on, which must resume: the same records resume, and a connection without
/// DANE resumes the same session, so a harness that never resumes fails here.
#[test]
#[ignore]
fn dane_resumption() {
    let program = build("dane", "dane_resumption");
    for mode in ["handshake12", "handshake13"] {
        let out = output(&program, &[mode], &library_path());
        let version = if mode == "handshake12" { "1.2" } else { "1.3" };
        assert!(
            out.contains("control without DANE: connected 1, reused 1"),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "resume same records, TLS {version}: connected 1, reused 1, verify 0"
            )),
            "{out}"
        );
    }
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
        .output()
        .unwrap();
    // The compiler's messages go with the failure, so that they are in the log.
    assert!(
        built.status.success(),
        "cc failed for tests/{name}.c:\n{}",
        String::from_utf8_lossy(&built.stderr)
    );
    program
}

/// Build `tests/{name}.c` as `output_name`, and compare its output for `args` with each library.
fn compare_args(name: &str, output_name: &str, args: &[&str]) {
    let program = build(name, output_name);
    let ours = library_path();
    assert_eq!(output(&program, args, ""), output(&program, args, &ours));
}

/// Like `compare_args`, but a difference prints the first lines that differ, with the lines before
/// them, so that the log shows it. The outputs must be equal, as with `compare_args`.
fn compare_first_difference(name: &str, output_name: &str, args: &[&str]) {
    let program = build(name, output_name);
    let ours = library_path();
    let expected = output(&program, args, "");
    let actual = output(&program, args, &ours);
    if expected == actual {
        return;
    }
    let mut line = 0;
    let (mut e, mut a) = (expected.lines(), actual.lines());
    loop {
        match (e.next(), a.next()) {
            (Some(x), Some(y)) if x == y => line += 1,
            (x, y) => {
                eprintln!("first difference at line {}", line + 1);
                eprintln!("OpenSSL: {x:?}");
                eprintln!("BlazeSSL: {y:?}");
                break;
            }
        }
    }
    panic!("outputs differ");
}

/// Build `tests/{name}.c`, and run it with each library.
fn compare(name: &str) {
    let program = build(name, name);
    let ours = library_path();
    assert_eq!(output(&program, &[], ""), output(&program, &[], &ours));
}

/// Like `compare`, with arguments for the program.
fn compare_with(name: &str, args: &[&str]) {
    let program = build(name, &format!("{name}_{}", args.join("_")));
    let ours = library_path();
    assert_eq!(output(&program, args, ""), output(&program, args, &ours));
}

/// Run the program with BlazeSSL only, and check its output against `expected`.
fn blazessl_only(name: &str, args: &[&str], expected: &str) {
    let program = build(name, &format!("{name}_{}", args.join("_")));
    assert_eq!(output(&program, args, &library_path()), expected);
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
