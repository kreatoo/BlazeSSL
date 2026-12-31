use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let abi = detect_abi();

    println!("cargo:rustc-check-cfg=cfg(ossl_abi, values(\"3\", \"4\"))");
    println!("cargo:rustc-cfg=ossl_abi=\"{abi}\"");
    println!("cargo:rustc-check-cfg=cfg(blazessl_openssl_before_3_5)");
    if openssl_before_3_5() {
        println!("cargo:rustc-cfg=blazessl_openssl_before_3_5");
    }
    println!("cargo:rerun-if-env-changed=BLAZESSL_ABI");
    println!("cargo:rerun-if-env-changed=DEP_OPENSSL_VERSION_NUMBER");
    println!("cargo:rerun-if-changed=build.rs");

    // `.cargo/config.toml` sets this, but cargo only reads that file when it runs in this directory.
    println!("cargo:rerun-if-env-changed=AWS_LC_SYS_NO_JITTER_ENTROPY");
    if env::var("AWS_LC_SYS_NO_JITTER_ENTROPY").as_deref() != Ok("1") {
        println!(
            "cargo:warning=set AWS_LC_SYS_NO_JITTER_ENTROPY=1, or each new process loses 30 ms"
        );
    }

    let num_files = [
        manifest_dir.join("abi/openssl-3.num"),
        manifest_dir.join("abi/openssl-4.num"),
    ];
    for num_file in &num_files {
        println!("cargo:rerun-if-changed={}", num_file.display());
    }
    let num_file = manifest_dir.join(format!("abi/openssl-{abi}.num"));
    let exports = parse_num(&num_file);
    let known_names = collect_num_names(&num_files);

    let src_dir = manifest_dir.join("src");
    println!("cargo:rerun-if-changed={}", src_dir.display());
    let implemented = scan_implemented(&src_dir);

    let failure_file = manifest_dir.join("abi/failure-values.txt");
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("abi").display()
    );
    println!("cargo:rerun-if-changed={}", failure_file.display());
    let failures = read_failure_values(&failure_file, &known_names);

    write_unimplemented(&exports, &implemented, &failures);
    write_reasons(&manifest_dir.join(format!("abi/ssl-reasons-{abi}.txt")));

    if cfg!(target_os = "linux") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,--soname=libssl.so.{abi}");

        // libcrypto keeps pointers into our error strings, so never unload.
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");

        // We require lld, because ld only supports one --version-script
        // and rustc uses it for its own purposes (and provides no API for us).
        println!("cargo:rustc-cdylib-link-arg=-fuse-ld=lld");

        let filename = write_version_file(&exports);
        println!("cargo:rustc-cdylib-link-arg=-Wl,--version-script={filename}");

        for symbol in exports.names() {
            // Rename underscore-prefixed symbols (produced by rust code) to
            // unprefixed symbols (manipulated by our version file).
            println!("cargo:rustc-cdylib-link-arg=-Wl,--defsym={symbol}=_{symbol}");
        }
    }
}

/// The text of libssl's reason codes, for libcrypto. See `src/error.rs`.
fn write_reasons(path: &Path) {
    let content = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    let reasons: String = content
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (code, text) = line
                .split_once(' ')
                .unwrap_or_else(|| panic!("{}: malformed line: {line}", path.display()));
            format!("    reason({code}, c{text:?}),\n")
        })
        .collect();
    let out_dir = env::var("OUT_DIR").unwrap();
    fs::write(
        Path::new(&out_dir).join("reasons.rs"),
        format!("&[\n{reasons}    END,\n]\n"),
    )
    .unwrap();
}

/// Pick the ABI from the OpenSSL headers openssl-sys found, with an optional
/// Whether the OpenSSL headers are 3.0 to 3.4. The message callback and the record padding callback
/// differ before OpenSSL 3.5. `src/msg_callback.rs` says how, and it was compared with 3.0.
fn openssl_before_3_5() -> bool {
    let raw = env::var("DEP_OPENSSL_VERSION_NUMBER").unwrap_or_default();
    let hex = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    match u64::from_str_radix(hex, 16) {
        Ok(version) => version >> 28 == 3 && (version >> 20) & 0xff < 5,
        Err(_) => false,
    }
}

/// BLAZESSL_ABI cross-check.
fn detect_abi() -> u8 {
    let raw = env::var("DEP_OPENSSL_VERSION_NUMBER").expect(
        "DEP_OPENSSL_VERSION_NUMBER is not set; openssl-sys must be a dependency and must find OpenSSL 3.x or 4.x headers",
    );
    let hex = raw.trim();
    let hex = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex);
    let version = u64::from_str_radix(hex, 16)
        .unwrap_or_else(|_| panic!("invalid DEP_OPENSSL_VERSION_NUMBER {raw:?}"));
    let major = version >> 28;
    let abi = match major {
        3 => 3,
        4 => 4,
        _ => panic!(
            "BlazeSSL supports OpenSSL 3.x and 4.x, but openssl-sys found OpenSSL major version {major} (DEP_OPENSSL_VERSION_NUMBER={raw}); point OPENSSL_DIR at OpenSSL 3.x or 4.x headers"
        ),
    };

    if let Ok(requested) = env::var("BLAZESSL_ABI") {
        let requested_abi = match requested.trim() {
            "3" => 3,
            "4" => 4,
            other => panic!("BLAZESSL_ABI must be 3 or 4, not {other:?}"),
        };
        if requested_abi != abi {
            panic!(
                "BLAZESSL_ABI={requested_abi} disagrees with the OpenSSL {major}.x headers found by openssl-sys (ABI {abi}); unset BLAZESSL_ABI or point OPENSSL_DIR at OpenSSL {requested_abi}.x headers"
            );
        }
    }

    abi
}

struct NumExports {
    /// Version nodes in introduction order, each with its exported symbols.
    nodes: Vec<(String, Vec<String>)>,
}

impl NumExports {
    fn names(&self) -> impl Iterator<Item = &str> {
        self.nodes
            .iter()
            .flat_map(|(_, names)| names.iter().map(String::as_str))
    }
}

fn parse_num(path: &Path) -> NumExports {
    let content = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    let mut nodes: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen = HashSet::new();

    for (index, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (name, version, flags) = match fields.as_slice() {
            [name, _ordinal, version, flags, ..] => (*name, *version, *flags),
            _ => panic!(
                "{}:{}: malformed .num line: {line}",
                path.display(),
                index + 1
            ),
        };
        if !flags.starts_with("EXIST:") {
            continue;
        }
        if !seen.insert(name.to_string()) {
            continue;
        }
        let node = format!("OPENSSL_{}", version.replace('_', "."));
        match nodes.iter_mut().find(|(existing, _)| *existing == node) {
            Some((_, names)) => names.push(name.to_string()),
            None => nodes.push((node, vec![name.to_string()])),
        }
    }

    if nodes.is_empty() {
        panic!("no exported symbols in {}", path.display());
    }
    NumExports { nodes }
}

fn write_version_file(exports: &NumExports) -> String {
    let out_dir = env::var("OUT_DIR").unwrap();
    let dest = Path::new(&out_dir).join("versions.map");

    let mut content = String::new();
    let mut previous: Option<&str> = None;
    for (index, (node, symbols)) in exports.nodes.iter().enumerate() {
        content.push_str(&format!("{node} {{\n"));
        content.push_str("    global:\n");
        for symbol in symbols {
            content.push_str(&format!("        {symbol};\n"));
        }
        if index + 1 == exports.nodes.len() {
            content.push_str("    local:\n");
            content.push_str("        *;\n");
        }
        match previous {
            Some(previous) => content.push_str(&format!("}} {previous};\n")),
            None => content.push_str("};\n"),
        }
        previous = Some(node);
    }

    fs::write(&dest, content).unwrap();
    dest.to_str().unwrap().to_string()
}

fn collect_num_names(paths: &[PathBuf]) -> HashSet<String> {
    let mut names = HashSet::new();
    for path in paths {
        let content = fs::read_to_string(path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.split_whitespace().next() {
                names.insert(name.to_string());
            }
        }
    }
    names
}

/// What an unimplemented function does when called. See `abi/failure-values.txt`.
#[derive(Default)]
struct Failure {
    value: i64,
    /// Output arguments to clear, as (position counted from 1, size in bytes).
    outputs: Vec<(usize, usize)>,
    /// The kind of object, `ctx` or `ssl`, that must not connect once this was called.
    refuse: Option<&'static str>,
}

fn read_failure_values(path: &Path, known_names: &HashSet<String>) -> HashMap<String, Failure> {
    let content = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));

    let mut values = HashMap::new();
    for (index, raw) in content.lines().enumerate() {
        let line = raw.trim();
        let line_no = index + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let data = line
            .split_once('#')
            .map_or(line, |(before, _)| before)
            .trim();
        let fields: Vec<&str> = data.split_whitespace().collect();
        if fields.len() < 2 {
            panic!(
                "{}:{}: malformed failure-values line: {line}",
                path.display(),
                line_no
            );
        }
        let name = fields[0];
        if !known_names.contains(name) {
            panic!(
                "{}:{}: {name} is not in either .num file",
                path.display(),
                line_no
            );
        }
        let value = parse_failure_value(fields[1]).unwrap_or_else(|| {
            panic!(
                "{}:{}: invalid failure value {:?} for {name}",
                path.display(),
                line_no,
                fields[1]
            )
        });

        let mut failure = Failure {
            value,
            ..Failure::default()
        };
        for field in &fields[2..] {
            if let Some(out) = field.strip_prefix("out=") {
                failure.outputs = parse_outputs(out).unwrap_or_else(|| {
                    panic!(
                        "{}:{}: malformed out field {field:?} for {name}",
                        path.display(),
                        line_no
                    )
                });
            } else if let Some(refuse) = field.strip_prefix("refuse=") {
                failure.refuse = Some(parse_refuse(refuse).unwrap_or_else(|| {
                    panic!(
                        "{}:{}: malformed refuse field {field:?} for {name}",
                        path.display(),
                        line_no
                    )
                }));
            } else {
                panic!(
                    "{}:{}: unrecognised field {field:?} for {name}",
                    path.display(),
                    line_no
                );
            }
        }

        if values.insert(name.to_string(), failure).is_some() {
            panic!(
                "{}:{}: duplicate failure value for {name}",
                path.display(),
                line_no
            );
        }
    }
    values
}

/// Arguments past this are not passed in registers on every platform we support.
const MAX_ARGUMENT: usize = 6;

fn parse_outputs(spec: &str) -> Option<Vec<(usize, usize)>> {
    spec.split(',')
        .map(|item| {
            let (position, size) = match item.strip_suffix('p') {
                Some(position) => (position, 8),
                None => (item.strip_suffix('i')?, 4),
            };
            let position = position.parse().ok()?;
            (1..=MAX_ARGUMENT)
                .contains(&position)
                .then_some((position, size))
        })
        .collect()
}

fn parse_refuse(spec: &str) -> Option<&'static str> {
    match spec {
        "ctx" => Some("ctx"),
        "ssl" => Some("ssl"),
        _ => None,
    }
}

fn parse_failure_value(raw: &str) -> Option<i64> {
    if raw.eq_ignore_ascii_case("NULL") {
        return Some(0);
    }
    let (negative, rest) = match raw.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    let magnitude = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        // Values above i64::MAX (such as UINT64_MAX) are kept as their
        // bit pattern, which is what an isize return passes back.
        rest.parse::<u64>().ok()?
    };
    if negative {
        Some(0u64.wrapping_sub(magnitude) as i64)
    } else {
        Some(magnitude as i64)
    }
}

fn write_unimplemented(
    exports: &NumExports,
    implemented: &HashSet<String>,
    failures: &HashMap<String, Failure>,
) {
    let out_dir = env::var("OUT_DIR").unwrap();
    let dest = Path::new(&out_dir).join("unimplemented.rs");
    let mut content = String::from("// Generated by build.rs from the matching .num file.\n");
    let mut rust_names: Vec<&str> = implemented.iter().map(String::as_str).collect();
    let default = Failure::default();
    if let Some(name) = failures.keys().find(|name| implemented.contains(*name)) {
        panic!("{name} is implemented, so remove it from abi/failure-values.txt");
    }

    for symbol in exports.names() {
        if implemented.contains(symbol) {
            continue;
        }
        rust_names.push(symbol);
        content.push_str(&stub_source(
            symbol,
            failures.get(symbol).unwrap_or(&default),
        ));
    }

    // The underscore-prefixed Rust symbols only exist so the linker can
    // define the public aliases with --defsym.  Mark them hidden so they
    // are not exported alongside those aliases.
    rust_names.sort_unstable();
    content.push_str("#[cfg(target_os = \"linux\")]\n");
    content.push_str("core::arch::global_asm!(r#\"\n");
    for name in rust_names {
        content.push_str(&format!(".hidden _{name}\n"));
    }
    content.push_str("\"#);\n");

    fs::write(&dest, content).unwrap();
}

/// The Rust source of one stub. Its helpers are in `src/unimplemented.rs`.
fn stub_source(symbol: &str, failure: &Failure) -> String {
    let refuse_args = if failure.refuse.is_some() { 2 } else { 0 };
    let last_arg = failure
        .outputs
        .iter()
        .map(|(position, _)| *position)
        .chain([refuse_args])
        .max()
        .unwrap_or(0);
    let used = |position: usize| {
        failure
            .outputs
            .iter()
            .any(|(output, _)| *output == position)
            || position <= refuse_args
    };
    let args = (1..=last_arg)
        .map(|position| {
            let prefix = if used(position) { "" } else { "_" };
            format!("{prefix}a{position}: *mut c_void")
        })
        .collect::<Vec<_>>()
        .join(", ");

    let mut body = String::new();
    for (position, size) in &failure.outputs {
        body.push_str(&format!(
            "        unsafe {{ clear_output(a{position}, {size}) }};\n"
        ));
    }
    match failure.refuse {
        Some(object) => body.push_str(&format!(
            "        refuse_{object}(a1, \"{symbol}\", !a2.is_null());\n"
        )),
        None => body.push_str(&format!("        unsupported(\"{symbol}\");\n")),
    }

    format!(
        "#[no_mangle]\npub extern \"C\" fn _{symbol}({args}) -> isize {{\n    \
         crate::error::ffi_panic_boundary! {{\n{body}        {value}isize\n    }}\n}}\n\n",
        value = failure.value,
    )
}

fn scan_implemented(src_dir: &Path) -> HashSet<String> {
    let mut found = HashSet::new();
    let mut files = Vec::new();
    collect_rs_files(src_dir, &mut files);
    files.sort();
    for file in files {
        println!("cargo:rerun-if-changed={}", file.display());
        let source = fs::read_to_string(&file)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", file.display()));
        scan_source(&source, &file, &mut found);
    }
    found
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read directory {}: {err}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn scan_source(source: &str, path: &Path, found: &mut HashSet<String>) {
    let bytes = sanitize(source);
    let mut i = 0;
    while i < bytes.len() {
        if is_ident_start(bytes[i]) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let ident = &bytes[start..i];
            if ident == b"entry" || ident == b"entry_stub" {
                let mut j = i;
                skip_ws(&bytes, &mut j);
                if bytes.get(j) == Some(&b'!') {
                    j += 1;
                    skip_ws(&bytes, &mut j);
                    if bytes.get(j) == Some(&b'{') {
                        let end = matching_brace(&bytes, j).unwrap_or_else(|| {
                            panic!("{}: unterminated entry macro", path.display())
                        });
                        let name = find_entry_fn(&bytes[j + 1..end]).unwrap_or_else(|| {
                            panic!("{}: entry macro without pub fn _NAME", path.display())
                        });
                        found.insert(name);
                    }
                }
            }
        } else {
            i += 1;
        }
    }
}

fn matching_brace(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (index, byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_entry_fn(block: &[u8]) -> Option<String> {
    let mut i = 0;
    while let Some(token) = next_ident(block, &mut i) {
        if token != b"pub" {
            continue;
        }
        let keyword = next_ident(block, &mut i)?;
        if keyword != b"fn" {
            continue;
        }
        let name = next_ident(block, &mut i)?;
        if name.len() > 1 && name[0] == b'_' {
            return Some(String::from_utf8(name[1..].to_vec()).unwrap());
        }
    }
    None
}

fn next_ident<'a>(bytes: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    while *i < bytes.len() && !is_ident_start(bytes[*i]) {
        *i += 1;
    }
    if *i >= bytes.len() {
        return None;
    }
    let start = *i;
    *i += 1;
    while *i < bytes.len() && is_ident_continue(bytes[*i]) {
        *i += 1;
    }
    Some(&bytes[start..*i])
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Replace comments, strings and char literals with spaces so macro scanning
/// only sees real tokens. Newlines are kept so line structure survives.
fn sanitize(source: &str) -> Vec<u8> {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let mut depth = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if bytes[i] != b'\n' {
                        out[i] = b' ';
                    }
                    i += 1;
                }
            }
        } else if bytes[i] == b'"' {
            out[i] = b' ';
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    out[i] = b' ';
                    i += 1;
                    if i < bytes.len() {
                        if bytes[i] != b'\n' {
                            out[i] = b' ';
                        }
                        i += 1;
                    }
                } else if bytes[i] == b'"' {
                    out[i] = b' ';
                    i += 1;
                    break;
                } else {
                    if bytes[i] != b'\n' {
                        out[i] = b' ';
                    }
                    i += 1;
                }
            }
        } else if bytes[i] == b'\'' {
            let char_len = if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'\'' {
                    Some(j - i + 1)
                } else {
                    None
                }
            } else if i + 2 < bytes.len() && bytes[i + 2] == b'\'' && bytes[i + 1] != b'\n' {
                Some(3)
            } else {
                None
            };
            if let Some(len) = char_len {
                for byte in &mut out[i..i + len] {
                    if *byte != b'\n' {
                        *byte = b' ';
                    }
                }
                i += len;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}
