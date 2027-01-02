//! C programs whose output must be the same with OpenSSL's libssl and with ours.
//!
//! Like the tests in `runner.rs`, these need a built library, so they are ignored by default and
//! run by `make integration`.

use std::env;
use std::process::Command;
use std::sync::OnceLock;

use pretty_assertions::assert_eq;

mod common;

/// `SSL_CONF_cmd` on the commands of OpenSSL's table, with good and bad values, for each flag set, on a
/// context, on an SSL and with neither. Each case is a process of its own.
#[test]
#[ignore]
fn conf_cmds() {
    const TARGETS: [&str; 3] = ["ctx", "ssl", "none"];
    const FLAG_SETS: [&str; 9] = [
        "file-client",
        "file-server",
        "file-both",
        "file-server-cert",
        "file-client-show",
        "cmdline-server-show",
        "cmdline-client-cert",
        "file-server-private",
        "none",
    ];
    let program = build("conf_cmds", "conf_cmds");
    for target in TARGETS {
        for flags in FLAG_SETS {
            compare_program(&program, &[target, flags]);
        }
    }
}

/// The `system_default` set of openssl.cnf, applied by `SSL_CTX_new`, and the handshake that follows
/// from it. Each case is a process of its own, as OpenSSL reads the configuration on first use.
#[test]
#[ignore]
fn system_config() {
    let program = build("system_config", "system_config");
    for case in [
        "minimum",
        "maximum",
        "options",
        "cipher_level",
        "ciphersuites",
        "groups",
        "sigalgs",
        "fedora",
        "unknown",
        "no_set",
        "handshake",
    ] {
        compare_program(&program, &[case]);
    }
}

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

/// The certificate callback and the certificate that nginx's SNI, stapling and callbacks use.
#[test]
#[ignore]
fn nginx_certs() {
    compare("nginx_certs");
}

/// Handshakes with the groups that every engine has, with both libraries, in TLS 1.2 and 1.3.
#[test]
#[ignore]
fn engine_handshakes() {
    compare_with("engine", &["handshakes"]);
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

/// Post-handshake client authentication: the errors of `SSL_verify_client_post_handshake`, the
/// request and the answer with each way of sending the request, the callbacks, the sessions and
/// tickets after an authentication, and `SSL_CONF_cmd` with `VerifyMode`. See `tests/pha.c`.
#[test]
#[ignore]
fn post_handshake_auth() {
    compare("pha");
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

/// Encrypted Client Hello: the OSSL_ECHSTORE functions and the client settings that match OpenSSL's.
/// The outputs must be the same. OpenSSL 3 has no ECH, and then both print one line.
#[test]
#[ignore]
fn ech_store() {
    compare("ech_store");
}

/// The parts of Encrypted Client Hello that BlazeSSL refuses. OpenSSL does them, so only BlazeSSL
/// runs. Each refusal is 0 with the reason shown, and changes nothing.
#[test]
#[ignore]
fn ech_refused() {
    let program = build("ech_refused", "ech_refused");
    let out = output(&program, &[], &library_path());
    if openssl_version() < (4, 0) {
        assert_eq!(out, "skipped: ECH is in OpenSSL 4 only\n");
        return;
    }
    for line in [
        "server ctx set1_echstore 0 reason 524556",
        "server ssl set1_echstore 0 reason 524556",
        "server ssl set1_ech_config_list 0 reason 524556",
        "server ctx null clears 1",
        "server status -103",
        "server names (null) (null)",
        "generic ctx set1_echstore 1",
        "accept queued 0 reason 524556",
        "accept wrote 0",
        "outer name 1 reason 0",
        "servername after refused names set",
        "no_outer 0 reason 524556",
        "outer name only 1 reason 0",
        "no outer only 0 reason 524556",
        "outer alpn 1 reason 0",
        "outer alpn empty 0 reason 786690",
        "ctx outer alpn 1 reason 0",
        "grease type 0 reason 524556",
        "callback cleared, queued 0",
        "callback set 0 reason 0",
        "ctx callback set 0 reason 0",
        "status -103 names (null)",
        "tls12 only -1 reason 524556",
        "tls12 only -1 error 1 wrote 7",
        "empty store -1 wrote 7",
        "empty store -1 reason 524556",
    ] {
        assert!(
            out.lines().any(|l| l == line),
            "missing {line:?} in:\n{out}"
        );
    }
    assert!(
        out.lines().any(|l| l.starts_with("accept -1 error")),
        "{out}"
    );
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

/// The ECDHE CBC suites, which are off by default: handshakes and application data in both directions,
/// with sizes from 0 to 40000 bytes, for each suite with its RSA or ECDSA certificate. See `tests/cbc.c`.
#[test]
#[ignore]
fn cbc_pairs() {
    compare_with("cbc", &["pairs"]);
}

/// A record of a CBC connection that is changed in flight: the server's reason, the alert it sends, and
/// what the client reads.
#[test]
#[ignore]
fn cbc_tamper() {
    compare_with("cbc", &["tamper"]);
}

/// Resumption of the CBC suites, with tickets and with session IDs.
#[test]
#[ignore]
fn cbc_resume() {
    compare_with("cbc", &["resume"]);
}

/// Cipher lists that name the CBC suites exactly, or remove them by name: the suites that each list gives,
/// and the handshakes with RSA and ECDSA servers. OpenSSL is the reference.
#[test]
#[ignore]
fn cbc_ciphers() {
    compare_with("cbc", &["ciphers"]);
}

/// The names, bits, NIDs, description and security level results of each CBC suite.
#[test]
#[ignore]
fn cbc_properties() {
    compare_with("cbc", &["properties"]);
}

/// Cipher lists with aliases. OpenSSL adds the CBC suites to ALL, DEFAULT, HIGH and AES128, and
/// we do not, so this is checked against BlazeSSL alone: the count of CBC suites in each list.
/// The reason is in docs/manual/compatibility.md.
#[test]
#[ignore]
fn cbc_aliases() {
    if engine_gaps().split(',').any(|gap| gap == "cbc") {
        println!("skipped cbc_aliases: the crypto engine lacks cbc, which OpenSSL has");
        return;
    }
    let program = build("cbc", "cbc_aliases");
    let out = output(&program, &["aliases"], &library_path());
    for (list, count) in [
        ("DEFAULT", "0"),
        ("HIGH", "0"),
        ("AES128", "0"),
        ("!SHA1", "0"),
        ("!ECDHE-RSA-AES128-SHA", "0"),
        ("ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA384:-AES", "0"),
        ("ALL:ECDHE-RSA-AES128-SHA", "1"),
        (
            "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA384:@STRENGTH",
            "2",
        ),
    ] {
        assert_eq!(cbc_count(&out, list), Some(count), "{list} in:\n{out}");
    }
}

/// Each CBC suite between OpenSSL and BlazeSSL, in both roles. Both ends must print what they print
/// when OpenSSL talks to itself.
#[test]
#[ignore]
fn cbc_between_libraries() {
    if engine_gaps().split(',').any(|gap| gap == "cbc") {
        println!("skipped cbc_between_libraries: the crypto engine lacks cbc, which OpenSSL has");
        return;
    }
    let program = build("cbc", "cbc_between_libraries");
    let ours = library_path();
    for suite in CBC_SUITES {
        let expected = cbc_connection(&program, suite, "", "");
        for (server, client) in [("", ours.as_str()), (ours.as_str(), "")] {
            let actual = cbc_connection(&program, suite, server, client);
            assert_eq!(
                expected, actual,
                "{suite}, server {server:?}, client {client:?}"
            );
        }
    }
}

/// The outputs of a server and a client, which are `tests/cbc.c` with these library paths.
fn cbc_connection(program: &str, suite: &str, server: &str, client: &str) -> [String; 2] {
    let port = next_port().to_string();
    let start = |mode: &str, library_path: &str| {
        Command::new(program)
            .args([mode, port.as_str(), suite])
            .env("LD_LIBRARY_PATH", library_path)
            .env("BLAZESSL_ENGINE_GAPS", engine_gaps())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("failed to start the cbc program")
    };
    let server = start("serve", server);
    let client = start("connect", client);
    // The client ends first, and a server without a client is closed by it.
    [client, server].map(|end| {
        let out = end.wait_with_output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "{suite}: {text}");
        text
    })
}

/// The ECDHE CBC suites, as OpenSSL names them.
const CBC_SUITES: [&str; 8] = [
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-ECDSA-AES256-SHA",
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES256-SHA",
    "ECDHE-ECDSA-AES128-SHA256",
    "ECDHE-RSA-AES128-SHA256",
    "ECDHE-ECDSA-AES256-SHA384",
    "ECDHE-RSA-AES256-SHA384",
];

/// The count of CBC suites that the line of `list` in the output of `cbc aliases` gives, or None.
fn cbc_count<'a>(out: &'a str, list: &str) -> Option<&'a str> {
    let head = format!("list \"{list}\": ");
    out.lines()
        .find(|line| line.starts_with(&head))
        .and_then(|line| line.rsplit_once(", cbc "))
        .map(|(_, count)| count)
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

/// Whether the OpenSSL that the tests build against has raw public keys, which OpenSSL 3.2 added.
fn has_raw_keys() -> bool {
    let version = Command::new("pkg-config")
        .args(["--modversion", "openssl"])
        .output()
        .unwrap();
    let text = String::from_utf8(version.stdout).unwrap();
    let mut parts = text
        .trim()
        .split('.')
        .map(|part| part.parse::<u32>().unwrap_or(0));
    let (major, minor) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    (major, minor) >= (3, 2)
}

/// Like `compare`, but a difference prints every line that is not the same, by line number, so that
/// one run shows all of them.
fn compare_all_differences(name: &str) {
    let program = build(name, name);
    let expected = output(&program, &[], "");
    let actual = output(&program, &[], &library_path());
    if expected == actual {
        return;
    }
    let (e, a): (Vec<&str>, Vec<&str>) = (expected.lines().collect(), actual.lines().collect());
    // The last line of the OpenSSL output that is not indented: the scenario that the line is in.
    let mut header = "";
    for index in 0..e.len().max(a.len()) {
        let (left, right) = (e.get(index), a.get(index));
        if let Some(line) = left {
            if !line.starts_with(' ') {
                header = line;
            }
        }
        if left != right {
            eprintln!(
                "line {} ({header}): OpenSSL {left:?} | BlazeSSL {right:?}",
                index + 1
            );
        }
    }
    panic!("outputs differ");
}

#[test]
#[ignore]
fn rpk() {
    if has_raw_keys() {
        compare_all_differences("rpk");
    } else {
        // Before 3.2 there is nothing to compare with. BlazeSSL refuses the functions.
        blazessl_only(
            "rpk_old",
            &[],
            "present: 1 1\nset1 client: 0\nerror queued: 1\nexpected: 0\n",
        );
    }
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

/// Whether the program is built without certificate compression, which is before OpenSSL 3.2.
fn cert_comp_skipped(program: &str) -> bool {
    let skipped = output(program, &["probe"], "").starts_with("skipped");
    if skipped {
        eprintln!("skipped: no certificate compression before OpenSSL 3.2");
    }
    skipped
}

/// The algorithms that both libraries compress certificates with, by the output of `cert_comp probe`.
fn common_cert_comp_algorithms(program: &str) -> Vec<String> {
    let ours = output(program, &["probe"], &library_path());
    let theirs = output(program, &["probe"], "");
    (1..=3)
        .filter(|alg| {
            let line = format!("compress {alg} 1");
            ours.lines().any(|l| l == line) && theirs.lines().any(|l| l == line)
        })
        .map(|alg| alg.to_string())
        .collect()
}

/// The OCSP case, the security case, and the brotli and zstd messages that a server sends
/// ready-made. BlazeSSL alone: OpenSSL differs on purpose, see docs/manual/compatibility.md.
#[test]
#[ignore]
fn cert_comp_blazessl() {
    let program = build("cert_comp", "cert_comp_blazessl");
    if cert_comp_skipped(&program) {
        return;
    }
    let ours = output(&program, &["blazessl"], &library_path());
    assert_eq!(
        ours,
        "ocsp connected: 1\nocsp compressed sent: 0\nocsp client length: 8\n\
         security compress: 1\nsecurity connected: 0\nsecurity compressed sent: 0\n\
         brotli set: 1\nbrotli connected: 1\nbrotli compressed sent: 1\nbrotli algorithm: 2\n\
         zstd set: 1\nzstd connected: 1\nzstd compressed sent: 1\nzstd algorithm: 3\n"
    );
}

/// The lines that differ between two outputs, as a longest-common-subsequence diff. `-` marks a line
/// that only `expected` has, and `+` a line that only `actual` has.
fn line_diff(expected: &str, actual: &str) -> Vec<String> {
    let a: Vec<&str> = expected.lines().collect();
    let b: Vec<&str> = actual.lines().collect();
    let (n, m) = (a.len(), b.len());
    // `lcs[i][j]` is the length of the longest common subsequence of `a[i..]` and `b[j..]`.
    let mut lcs = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    // Each line is marked: a space for a line in both, `-` or `+` for one of them.
    let mut marked: Vec<String> = Vec::new();
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            marked.push(format!("  {}", a[i]));
            i += 1;
            j += 1;
        } else if j < m && (i == n || lcs[i][j + 1] >= lcs[i + 1][j]) {
            marked.push(format!("+ {}", b[j]));
            j += 1;
        } else {
            marked.push(format!("- {}", a[i]));
            i += 1;
        }
    }
    // The changes, with three lines of context before each. A line is printed once.
    let mut out = Vec::new();
    let mut shown = 0;
    for (k, line) in marked.iter().enumerate() {
        if line.starts_with("  ") {
            continue;
        }
        let from = k.saturating_sub(3).max(shown);
        out.extend(marked[from..k].iter().cloned());
        out.push(line.clone());
        shown = k + 1;
    }
    out
}

/// Certificate compression. The program uses only the algorithms that both libraries compress
/// with: a library built without brotli does not offer it, and BlazeSSL cannot compress zstd.
#[test]
#[ignore]
fn cert_comp() {
    let program = build("cert_comp", "cert_comp");
    if cert_comp_skipped(&program) {
        return;
    }
    let algs = common_cert_comp_algorithms(&program);
    assert!(
        !algs.is_empty(),
        "no algorithm is compressed by both libraries"
    );
    let args: Vec<&str> = algs.iter().map(String::as_str).collect();
    let expected = output(&program, &args, "");
    let actual = output(&program, &args, &library_path());
    if expected != actual {
        // A line diff, so that one run shows every difference: `-` is OpenSSL's line, `+` is ours.
        let changes = line_diff(&expected, &actual);
        for change in changes.iter().take(200) {
            eprintln!("{change}");
        }
        panic!(
            "certificate compression differs from OpenSSL: {} lines",
            changes.len()
        );
    }
}

/// zstd can be decompressed, but BlazeSSL cannot compress with it. OpenSSL can, so this is not a
/// comparison. See `docs/manual/compatibility.md`.
#[test]
#[ignore]
fn cert_comp_zstd() {
    let program = build("cert_comp", "cert_comp_zstd");
    if cert_comp_skipped(&program) {
        return;
    }
    let ours = output(&program, &["zstd"], &library_path());
    assert_eq!(ours, "== zstd\nprefs: 1\ncompress: 0\nqueued: 1\n");
}

#[test]
#[ignore]
fn padding() {
    compare("padding");
}

/// Early data: what the client and the server see, with TLS 1.3 and TLS 1.2, and the failures.
#[test]
#[ignore]
fn early_data() {
    compare("early_data");
}

/// Replays of the first flight: the anti-replay rules, with external caches and the internal one,
/// with and without the lookup and the store, and the callbacks that do not remove.
#[test]
#[ignore]
fn early_replay() {
    compare("early_replay");
}

/// Eight threads present the same first flight at once: exactly one may be accepted per round.
#[test]
#[ignore]
fn early_threads() {
    compare("early_threads");
}

/// Threads that connect while another thread changes the `SSL_CTX`. See `tests/ctx_threads.c`.
#[test]
#[ignore]
fn ctx_threads() {
    compare("ctx_threads");
}

/// The major and minor version of the OpenSSL that the build uses, from pkg-config.
fn openssl_version() -> (u32, u32) {
    let out = Command::new("pkg-config")
        .args(["--modversion", "openssl"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let mut parts = text
        .trim()
        .split('.')
        .map(|p| p.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

/// Early data with the forgetting callbacks and an internal store: the second use is accepted by
/// OpenSSL 3.0.13 and refused by OpenSSL 3.5 and later, and by BlazeSSL. From 3.5 this is a
/// comparison. Before 3.5 BlazeSSL's output is checked against the refusal written here.
/// The reason is in docs/manual/compatibility.md.
#[test]
#[ignore]
fn early_reuse() {
    if openssl_version() >= (3, 5) {
        compare("early_reuse");
        return;
    }
    let program = build("early_reuse", "early_reuse");
    let ours = output(&program, &[], &library_path());
    assert_eq!(
        ours,
        "forgetting-less callbacks, internal store, first use\n  early data: secret-data\n  \
         early data stopped, ssl error 1, reason 294\n  status: accepted\n\
         forgetting-less callbacks, internal store, second use\n  early data finished\n  \
         status: rejected\n",
        "BlazeSSL alone, against OpenSSL before 3.5"
    );
}

/// The race of the external cache with an internal store: the add and the removal are two steps,
/// so the number of winners in a round depends on the timing. Reported with BlazeSSL alone; the
/// counts are printed for the record.
#[test]
#[ignore]
fn early_race() {
    let program = build("early_race", "early_race");
    let ours = output(&program, &[], &library_path());
    print!("{ours}");
}

/// Early data that is larger than the buffers, both ways, and each byte once.
#[test]
#[ignore]
fn early_large() {
    compare("early_large");
}

/// The same through small buffers. OpenSSL fails there with "too much early data", because it counts
/// a record again for each retry.
#[test]
#[ignore]
fn early_large_retries() {
    blazessl_only(
        "early_large",
        &["small"],
        "large early data, 0 bytes in the pair\n  client wrote 300000\n  client wrote 1000\n  \
         server read 301000, first 1, second 1, bad 0\n  server wrote 300000\n  \
         client read 300000, right 1, handshakes 1 1, bad 0\n  status 2 2\n\
         large early data, 3000 bytes in the pair\n  client wrote 300000\n  client wrote 1000\n  \
         server read 301000, first 1, second 1, bad 0\n  server wrote 300000\n  \
         client read 300000, right 1, handshakes 1 1, bad 0\n  status 2 2\n\
         retry with another buffer\n  first: 0, waits 1\n  \
         other buffer: 0, error 1, reason 127\n",
    );
}

/// Partial I/O over a small BIO pair: the outcomes must be the same as OpenSSL's.
#[test]
#[ignore]
fn early_partial() {
    compare("early_partial");
}

/// Early data cases: the SNI and ALPN checks, the age window, what can be read while early data
/// waits, the limit of rejected data, and the reuse of a session without early data.
#[test]
#[ignore]
fn early_cases() {
    compare("early_cases");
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

/// A server with a list of ALPN protocols and a callback, and the client's chain after a resumption.
#[test]
#[ignore]
fn server_details() {
    compare("server_details");
}

#[test]
#[ignore]
fn node_sessions() {
    compare("node_sessions");
}

/// Offers of one session, decoded again or as the same object, with the client cache on and off,
/// the new session callback of a server, and the encoding of its session, as Node makes them.
#[test]
#[ignore]
fn node_session_offers() {
    compare_with("node_sessions", &["offers"]);
}

/// The reasons and alerts of the failed handshakes that the Node.js TLS tests check. See `tests/node_errors.c`.
#[test]
#[ignore]
fn node_errors_handshake() {
    let program = build("node_errors", "node_errors_handshake");
    for case in ["sigalgs", "ciphers", "empty-sni", "compression"] {
        compare_program(&program, &[case]);
    }
}

/// Bytes that are not TLS after the handshake: the reason, and the alert that the client reads.
#[test]
#[ignore]
fn node_errors_after_handshake() {
    let program = build("node_errors", "node_errors_after_handshake");
    for case in ["after-ff", "after-length", "after-version", "after-http"] {
        compare_program(&program, &[case]);
    }
}

/// Bytes that are not TLS before the handshake, including plain HTTP to a TLS port.
#[test]
#[ignore]
fn node_errors_before_handshake() {
    let program = build("node_errors", "node_errors_before_handshake");
    for case in [
        "before-ff",
        "before-http",
        "before-options",
        "before-length",
    ] {
        compare_program(&program, &[case]);
    }
}

/// Server names, OCSP requests and records, as the Node.js TLS tests use them.
#[test]
#[ignore]
fn node_records() {
    compare("node_records");
}

/// One thread reads from an `SSL` while another writes to it, on a blocking socket.
#[test]
#[ignore]
fn two_threads() {
    compare("two_threads");
}

/// Key updates while another thread waits to write. OpenSSL is not safe here, so only BlazeSSL runs.
#[test]
#[ignore]
fn two_threads_key_updates() {
    let program = build("two_threads", "two_threads_key_updates");
    assert_eq!(
        output(&program, &["key-updates"], &library_path()),
        "writer waits 1\nserver read 4000000 wrong 0, writer 4000000 wrong 0\nafter: 1\n"
    );
}

/// A read waits in the application's own BIO, and another thread writes meanwhile. The peer answers only
/// after that write, so a connection that waits for the read would hang.
#[test]
#[ignore]
fn two_threads_own_bio() {
    compare_with("two_threads", &["own-bio"]);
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

/// The temporary keys of a connection, on both sides, over TLS 1.2 and 1.3 and resumption, with the
/// ECDHE groups and the hybrid ML-KEM groups. The outputs must be the same.
#[test]
#[ignore]
fn tmp_key() {
    compare("tmp_key");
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
/// The signature schemes that the two sides accept, with lists that differ, over TLS 1.2 and 1.3.
#[test]
#[ignore]
fn client_sigalgs() {
    compare("client_sigalgs");
}

/// The host name checks of DANE-EE records with an X.509 certificate, and of raw keys.
#[test]
#[ignore]
fn dane_names() {
    compare_args("dane", "dane_names", &["names_cases"]);
}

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
/// in `src/libcrypto/sys/dane.rs` must agree with this text.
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

/// The SNI text for a name with a trailing dot, and for one that rustls cannot hold. OpenSSL keeps both as
/// they were given (ssl/s3_lib.c, SSL_CTRL_SET_TLSEXT_HOSTNAME). BlazeSSL removes the dot. Checked against
/// BlazeSSL alone.
#[test]
#[ignore]
fn dane_names_rustls() {
    let program = build("dane", "dane_names_rustls");
    let out = output(&program, &["names_rustls"], &library_path());
    assert_eq!(out, "sni: example.com\nsni: *.example.com\n");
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
    let mut before: Vec<&str> = Vec::new();
    let (mut e, mut a) = (expected.lines(), actual.lines());
    loop {
        match (e.next(), a.next()) {
            (Some(x), Some(y)) if x == y => {
                line += 1;
                before.push(x);
            }
            (x, y) => {
                eprintln!("first difference at line {}", line + 1);
                for text in before.iter().rev().take(4).rev() {
                    eprintln!("  before: {text}");
                }
                eprintln!("OpenSSL: {x:?}");
                eprintln!("BlazeSSL: {y:?}");
                // The lines after the difference, from both sides, for the context.
                for (left, right) in e.by_ref().zip(a.by_ref()).take(4) {
                    eprintln!("  after OpenSSL: {left}");
                    eprintln!("  after BlazeSSL: {right}");
                }
                break;
            }
        }
    }
    panic!("outputs differ");
}

/// Build `tests/{name}.c`, and run it with each library.
fn compare(name: &str) {
    compare_first_difference(name, name, &[]);
}

/// Like `compare`, with arguments for the program.
fn compare_with(name: &str, args: &[&str]) {
    compare_first_difference(name, &format!("{name}_{}", args.join("_")), args);
}

/// Run `program` with `args` with each library, and check that the outputs are the same.
fn compare_program(program: &str, args: &[&str]) {
    let ours = library_path();
    let expected = output(program, args, "");
    let actual = output(program, args, &ours);
    assert_eq!(expected, actual, "outputs differ for {args:?}");
}

/// Run the program with BlazeSSL only, and check its output against `expected`.
fn blazessl_only(name: &str, args: &[&str], expected: &str) {
    let program = build(name, &format!("{name}_{}", args.join("_")));
    assert_eq!(output(&program, args, &library_path()), expected);
}

/// The capabilities that OpenSSL has and BlazeSSL's crypto engine lacks, found by
/// `tests/engine.c capabilities`. The C programs skip the cases that need one, in both runs, and
/// print the reason. See `tests/common/mod.rs`.
///
/// The default engine, AWS-LC, must have all of them. If it lacks one, that is a regression, and
/// the skips would hide it, so this panics.
fn engine_gaps() -> &'static str {
    static GAPS: OnceLock<String> = OnceLock::new();
    GAPS.get_or_init(|| {
        let probe = build("engine", "engine");
        let openssl = capabilities(&probe, "");
        let blazessl = capabilities(&probe, &library_path());
        let gaps = common::gaps(&openssl, &blazessl);
        assert!(
            !cfg!(feature = "default") || gaps.is_empty(),
            "the default engine (AWS-LC) lacks {gaps}, which OpenSSL has: a regression"
        );
        if !gaps.is_empty() {
            eprintln!(
                "BlazeSSL's crypto engine lacks {gaps}, which OpenSSL has: those cases are skipped"
            );
        }
        gaps
    })
}

fn capabilities(probe: &str, library_path: &str) -> String {
    let output = Command::new(probe)
        .arg("capabilities")
        .env("LD_LIBRARY_PATH", library_path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{probe} capabilities failed");
    String::from_utf8(output.stdout).unwrap()
}

fn library_path() -> String {
    env::var("LD_LIBRARY_PATH").expect("set LD_LIBRARY_PATH to the built library")
}

/// Run `program` with the given library directory first in the search path.
fn output(program: &str, args: &[&str], library_path: &str) -> String {
    let output = Command::new(program)
        .args(args)
        .env("LD_LIBRARY_PATH", library_path)
        .env("BLAZESSL_ENGINE_GAPS", engine_gaps())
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

/// The CT API: the callbacks, the enable functions, the log list and the registration of extension 18.
#[test]
#[ignore]
fn ct_api() {
    compare_first_difference("ct", "ct_api", &["api"]);
}

/// Certificate Transparency handshakes on TLS 1.2: the SCTs in the certificate, the OCSP response
/// and the TLS extension, the callbacks, the server's extension 18, resumption and DANE.
#[test]
#[ignore]
fn ct_tls12() {
    compare_first_difference("ct", "ct_tls12", &["tls12"]);
}

/// The same as `ct_tls12` on TLS 1.3, where the SCTs of the server come in its Certificate message.
#[test]
#[ignore]
fn ct_tls13() {
    compare_first_difference("ct", "ct_tls13", &["tls13"]);
}

/// The server's parse callback for extension 18, which HAProxy registers.
#[test]
#[ignore]
fn ct_parse() {
    compare_first_difference("ct", "ct_parse", &["parse"]);
}

/// The registrations that BlazeSSL refuses on purpose, and OpenSSL accepts. The output differs by
/// design, so it is checked against BlazeSSL alone. See docs/manual/compatibility.md.
#[test]
#[ignore]
fn ct_refused() {
    let program = build("ct", "ct_refused");
    let out = output(&program, &["refused"], &library_path());
    assert_eq!(out, "other extension type: 0\n");
}

/// The logs and the callback of a check are read when it runs: the logs are replaced between calls and in the
/// callback, and the callback is set or removed after the first flights.
#[test]
#[ignore]
fn ct_live() {
    compare_first_difference("ct", "ct_live", &["live"]);
}

/// `SSL_dup` copies the connection's CT callback on OpenSSL 3.5 and later, and the copy is checked.
#[test]
#[ignore]
fn ct_dup() {
    compare_first_difference("ct", "ct_dup", &["dup"]);
}

/// Extension 18 of 65536 bytes, and of 65530 bytes, in the ServerHello of TLS 1.2 and the Certificate of TLS 1.3.
#[test]
#[ignore]
fn ct_limits() {
    compare_first_difference("ct", "ct_limits", &["limits"]);
}

/// An extension 18 that the ClientHello did not ask for, in a TLS 1.2 ServerHello, is refused before Finished.
#[test]
#[ignore]
fn ct_unsolicited() {
    compare_first_difference("ct", "ct_unsolicited", &["unsolicited"]);
}

/// The error queue after a CT alert under VERIFY_NONE, where the handshake goes on. OpenSSL keeps its CT
/// error queued, and BlazeSSL's queue is empty, because `operation` pops the queue when a call waits. That is
/// a known difference (docs/manual/compatibility.md), so BlazeSSL is checked alone against its own output.
#[test]
#[ignore]
fn ct_queue() {
    let program = build("ct", "ct_queue");
    let out = output(&program, &["queue"], &library_path());
    assert_eq!(
        out,
        "== error queue after a CT alert, VERIFY_NONE, tls 12\nclient call: -1, want read 1\nqueue error: none\nverify: 71\n\
         == error queue after a CT alert, VERIFY_NONE, tls 13\nclient call: 1, want read 0\nqueue error: none\nverify: 71\n"
    );
}

/// Extension 18 of 65530 bytes in a TLS 1.3 Certificate. The Certificate is over 64 KiB, which vendored rustls
/// refuses (`CERTIFICATE_MAX_SIZE_LIMIT`, vendor/rustls/src/msgs/handshake.rs), while OpenSSL accepts it. That is
/// a known difference (docs/manual/compatibility.md), so BlazeSSL is checked alone.
#[test]
#[ignore]
fn ct_limits_tls13_edge() {
    let program = build("ct", "ct_edge13");
    let out = output(&program, &["edge13"], &library_path());
    assert_eq!(
        out,
        "== extension edge, tls 13\nclient: failed\nclient error: none\nverify: 0\nafter scts: null\nserver ext calls: 1, frees: 1\n"
    );
}

/// Extension 18 of 65530 bytes in a TLS 1.2 ServerHello. BlazeSSL sends `internal_error`, and OpenSSL sends no
/// alert, a known difference (docs/manual/compatibility.md), so BlazeSSL is checked alone.
#[test]
#[ignore]
fn ct_limits_tls12_edge() {
    let program = build("ct", "ct_edge12");
    let out = output(&program, &["edge12"], &library_path());
    assert_eq!(
        out,
        "== extension edge, tls 12, alert\nclient: failed\nclient error: lib 20 reason 786695\n"
    );
}

/// A NULL buffer with a length for extension 18. OpenSSL has no defined output, so BlazeSSL alone is run.
#[test]
#[ignore]
fn ct_null_extension() {
    let program = build("ct", "ct_null_extension");
    let out = output(&program, &["null_extension"], &library_path());
    assert_eq!(out, "null extension: failed\nserver ext calls: 1\n");
}

/// Encrypted Client Hello from BlazeSSL and from OpenSSL, to `openssl s_server` with an ECH key. The
/// server is the same in both runs of a case, so the outputs must be the same. OpenSSL 3 has no ECH.
#[test]
#[ignore]
fn ech_client() {
    if openssl_version() < (4, 0) {
        println!("skipped ech_client: ECH is in OpenSSL 4 only");
        return;
    }
    if engine_gaps().split(',').any(|gap| gap == "ech") {
        println!("skipped ech_client: the crypto engine lacks ech, which OpenSSL has");
        return;
    }
    let program = build("ech_client", "ech_client");
    let key = format!("{}/ech_key.pem", env!("CARGO_TARGET_TMPDIR"));
    let made = Command::new(&program)
        .args(["keygen", &key])
        .env("LD_LIBRARY_PATH", "")
        .output()
        .unwrap();
    assert!(made.status.success(), "keygen failed");

    // Each case: the server's extra arguments, whether the server has the ECH key, and the lines
    // that BlazeSSL must print, as OpenSSL's rules give them. Both outputs must be the same.
    let cases: [(&str, &[&str], bool, &[&str]); 13] = [
        (
            "accepted",
            &[],
            true,
            &[
                "status 1",
                "inner localhost",
                "outer localhost",
                "verify 0",
                "retry 1 0",
            ],
        ),
        (
            "rejected",
            &[],
            true,
            &[
                "status -105",
                "inner localhost",
                "outer localhost",
                "verify 0",
            ],
        ),
        (
            "rejected_outer_name",
            &[],
            true,
            &["status -106", "retry 0 0"],
        ),
        // The application checks no name. The public name counts all the same: otherwise anyone with
        // a trusted certificate could hand out retry configurations, and read the inner name.
        (
            "rejected_no_host",
            &[],
            true,
            &["status -106", "verify 62", "retry 0 0"],
        ),
        (
            "callback",
            &[],
            true,
            &["callback, text 1, status 1", "status 1"],
        ),
        ("callback_rejected", &[], true, &["status -105"]),
        // OpenSSL has the same error twice on its queue.
        (
            "own_callback_refuses",
            &[],
            true,
            &["connect -1 error 1, called 1"],
        ),
        // The server chooses from the outer list. OpenSSL 4.0.4 fails then, with a bad extension.
        (
            "own_outer_alpn_rejected",
            &["-alpn", "open"],
            true,
            &["outer alpn 1", "status -105"],
        ),
        // BlazeSSL alone: OpenSSL cannot connect again after SSL_clear. The names of the application
        // count again, and the certificate does not have them.
        (
            "own_clear_after_rejection",
            &[],
            true,
            &[
                "first status -105",
                "connect -1 error 1, called 0",
                "verify 62",
            ],
        ),
        (
            "grease",
            &[],
            true,
            &["status 3", "inner (null)", "outer (null)", "verify 0"],
        ),
        (
            "hrr",
            &["-groups", "P-256"],
            true,
            &[
                "status 1",
                "inner localhost",
                "outer localhost",
                "verify 0",
                "retry 1 0",
            ],
        ),
        (
            "wrong_inner",
            &[],
            true,
            &["status -102", "inner other.example", "outer localhost"],
        ),
        (
            "no_ech_server",
            &[],
            false,
            &["status 0", "inner localhost", "outer localhost"],
        ),
    ];
    let mut report = String::new();
    for (case, extra, server_has_key, expected) in cases {
        let (openssl, openssl_server) = ech_case(&program, case, extra, server_has_key, &key, "");
        let (blazessl, _) = ech_case(&program, case, extra, server_has_key, &key, &library_path());
        let mut problems = Vec::new();
        if openssl != blazessl && !case.starts_with("own_") {
            problems.push("the outputs differ".to_string());
        }
        for line in expected {
            if !blazessl.lines().any(|l| l == *line) {
                problems.push(format!("missing {line:?}"));
            }
        }
        if (case == "rejected" || case == "grease")
            && !blazessl
                .lines()
                .any(|l| l.starts_with("retry 1 ") && !l.ends_with(" 0"))
        {
            problems.push("no retry configurations".to_string());
        }
        if !problems.is_empty() {
            report.push_str(&format!(
                "== case {case}: {}\n-- OpenSSL client:\n{openssl}-- BlazeSSL client:\n{blazessl}-- OpenSSL server:\n{openssl_server}\n",
                problems.join(", ")
            ));
        }
    }
    assert!(report.is_empty(), "{report}");
}

/// One case: start `openssl s_server`, run the client with `library_path`. Returns the client's
/// output, and the server's output (its last lines).
fn ech_case(
    program: &str,
    case: &str,
    extra: &[&str],
    server_has_key: bool,
    key: &str,
    library_path: &str,
) -> (String, String) {
    let port = next_port();
    let accept = format!("127.0.0.1:{port}");
    let mut server = vec![
        "s_server",
        "-cert",
        "test-ca/rsa/end.cert",
        "-cert_chain",
        "test-ca/rsa/inter.cert",
        "-key",
        "test-ca/rsa/end.key",
        "-accept",
        accept.as_str(),
        // Without `-quiet`, `s_server` reads stdin, and stops at its end.
        "-quiet",
    ];
    if server_has_key {
        server.extend(["-ech_key", key]);
    }
    server.extend(extra);
    let child = Command::new("openssl")
        .args(&server)
        .env("LD_LIBRARY_PATH", "")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to start openssl s_server");
    let mut server = child;
    // The server starts in well under a second. It is not probed, because a probe that closes at
    // once may end `s_server`.
    std::thread::sleep(std::time::Duration::from_secs(1));
    let output = Command::new(program)
        .args(["connect", &port.to_string(), case, key])
        .env("LD_LIBRARY_PATH", library_path)
        .output()
        .expect("failed to run ech_client");
    let _ = server.kill();
    let served = server.wait_with_output().map_or_else(
        |_| String::new(),
        |out| {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let lines: Vec<&str> = text.lines().collect();
            lines[lines.len().saturating_sub(12)..].join("\n") + "\n"
        },
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success() && !stdout.is_empty(),
        "{case} failed with {}, stdout {stdout:?}, stderr {:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    (stdout, served)
}

/// A port for a server, which is not used by another case of this run.
fn next_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(6555);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

/// Where Encrypted Client Hello shows the inner name on the wire, for many ways of using it. Each
/// case runs against `openssl s_server` with the ECH key, and the BlazeSSL and OpenSSL outputs must
/// be the same. `plain` is a control: without ECH the inner name is in clear, and must be seen.
#[test]
#[ignore]
fn ech_leaks() {
    if openssl_version() < (4, 0) {
        println!("skipped ech_leaks: ECH is in OpenSSL 4 only");
        return;
    }
    if engine_gaps().split(',').any(|gap| gap == "ech") {
        println!("skipped ech_leaks: the crypto engine lacks ech, which OpenSSL has");
        return;
    }
    let program = build("ech_leaks", "ech_leaks");
    let key = format!("{}/ech_leaks_key.pem", env!("CARGO_TARGET_TMPDIR"));
    let made = Command::new(build("ech_client", "ech_client"))
        .args(["keygen", &key])
        .env("LD_LIBRARY_PATH", "")
        .output()
        .unwrap();
    assert!(made.status.success(), "keygen failed");

    // Each case: the server's extra arguments.
    let cases: [(&str, &[&str]); 16] = [
        ("accepted", &[]),
        ("rejected", &[]),
        ("grease", &[]),
        ("hrr", &["-groups", "P-256"]),
        ("hrr_rejected", &["-groups", "P-256"]),
        ("ignore_cid", &[]),
        ("resume_ech", &[]),
        ("resume_plain_to_ech", &[]),
        ("resume_ech_to_plain", &[]),
        ("early_ech", &["-early_data"]),
        ("early_rejected", &["-early_data"]),
        ("clear_reuse", &[]),
        ("dup", &[]),
        ("tls12_enabled", &[]),
        ("tls12_server", &["-tls1_2"]),
        ("plain", &[]),
    ];
    let mut problems = String::new();
    for (case, extra) in cases {
        let (openssl, _) = ech_case(&program, case, extra, true, &key, "");
        let (blazessl, _) = ech_case(&program, case, extra, true, &key, &library_path());
        // OpenSSL cannot connect again with ECH after SSL_clear.
        let same = match case {
            "clear_reuse" => blazessl.contains("after SSL_clear: connect ok status 1 "),
            // The hello after a HelloRetryRequest that rejects is in clear. OpenSSL has a
            // pre_shared_key in it, and fails without retry configurations.
            "hrr_rejected" => {
                blazessl.contains("connect failed status -105 ")
                    && blazessl.contains("hellos 2, ticket in the second 0, hidden protocol 0")
            }
            _ => openssl == blazessl,
        };
        if !same {
            problems.push_str(&format!(
                "== case {case}: the outputs differ\n-- OpenSSL:\n{openssl}-- BlazeSSL:\n{blazessl}"
            ));
        }
        for line in blazessl.lines() {
            let leaked = line.contains("inner in clear yes");
            let allowed = match case {
                "plain" => true,
                "resume_plain_to_ech" => line.starts_with("first:"),
                "resume_ech_to_plain" => line.starts_with("resumed:"),
                // GREASE has no configuration, so there is nothing to hide the name with.
                "grease" => true,
                _ => false,
            };
            if leaked && !allowed {
                problems.push_str(&format!(
                    "== case {case}: the inner name is in clear: {line}\n"
                ));
            }
        }
        if case == "plain" && !blazessl.lines().any(|l| l.contains("inner in clear yes")) {
            problems.push_str("== the control case does not show the inner name\n");
        }
        if case == "ignore_cid" && !blazessl.contains("outer id configured no") {
            problems.push_str("== ignore_cid: the outer config ID is the configured one\n");
        }
        if case == "accepted" && !blazessl.contains("outer id configured yes") {
            problems.push_str("== accepted: the outer config ID is not the configured one\n");
        }
    }
    assert!(problems.is_empty(), "{problems}");
}
