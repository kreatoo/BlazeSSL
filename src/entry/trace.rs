//! `SSL_trace`: a readable log of the TLS messages, written to a BIO. It is a port of
//! `ssl/t1_trce.c`, and the functions here have the names of that file.
//!
//! The decoders read the bytes of a peer, so every read is bounds checked. A message that does not
//! parse stops with `false`, and the caller prints "Message length parse error!", as C does.
//!
//! The text of the tables comes from `trace_tables.rs`, which is generated from the OpenSSL trees.
//! A name is looked up for the libcrypto version at run time. The certificates are printed by
//! libcrypto, and the BIO receives the bytes in the order they are written.
//!
//! The SSL is read once, for the server flag, the version and the key exchange of the negotiated
//! cipher. Its borrow ends before anything is written, because the BIO may be the application's.
//!
//! DTLS and QUIC are not in this build. A BlazeSSL `SSL` is always TLS, so the DTLS branches of
//! `t1_trce.c` are not written. The TLS 1.2 and 1.3 branches are.

use core::ffi::{c_char, c_int, c_long, c_ulong, c_void};
use core::ptr;
use std::ffi::CStr;

use openssl_sys::{OpenSSL_version_num, X509};

use super::trace_tables::{self as tables, Row};
use super::*;
use crate::bio::BIO;
use crate::constants::{
    alert_desc_to_long_string, alert_level_to_long_string, NID_KX_ECDHE, NID_KX_ECDHE_PSK,
    NID_KX_PSK,
};
use crate::x509::X509_NAME;
use crate::SslCipher;

extern "C" {
    fn BIO_write(bio: *mut BIO, data: *const c_void, len: c_int) -> c_int;
    fn BIO_dump_indent(bio: *mut BIO, data: *const c_char, len: c_int, indent: c_int) -> c_int;
    fn X509_new_ex(libctx: *mut c_void, propq: *const c_char) -> *mut X509;
    fn d2i_X509(a: *mut *mut X509, pp: *mut *const u8, length: c_long) -> *mut X509;
    fn X509_free(a: *mut X509);
    fn X509_print_ex(bp: *mut BIO, x: *mut X509, nmflag: c_ulong, cflag: c_ulong) -> c_int;
    fn PEM_write_bio_X509(bp: *mut BIO, x: *mut X509) -> c_int;
    fn d2i_X509_NAME(a: *mut *mut X509_NAME, pp: *mut *const u8, length: c_long) -> *mut X509_NAME;
    fn X509_NAME_print_ex(
        out: *mut BIO,
        nm: *const X509_NAME,
        indent: c_int,
        flags: c_ulong,
    ) -> c_int;
    fn X509_NAME_free(a: *mut X509_NAME);
}

/// `XN_FLAG_ONELINE`, from the headers of OpenSSL 3.0 and 4.0.
const XN_FLAG_ONELINE: c_ulong = 0x0082_031F;

/// The largest indent that the trace uses, which `BIO_indent` takes as its maximum.
const MAX_INDENT: i32 = 80;

const TLS1_2: u32 = 0x0303;
const TLS1_3: u32 = 0x0304;
const DTLS1_3: u32 = 0xfefc;

/// The first libcrypto versions whose trace differs from the one before, in the ways that
/// `Printer::modern` and `Printer::dtls13_hello` name.
const OPENSSL_3_5: u32 = 0x3050_0000;
const OPENSSL_4_1: u32 = 0x4010_0000;
/// `TLS_ANY_VERSION`, the version of an `SSL` before its cipher is chosen.
const TLS_ANY: u32 = 0x1_0000;

/// Record content types, and the pseudo types that OpenSSL passes to the callback.
const RT_CHANGE_CIPHER_SPEC: i32 = 20;
const RT_ALERT: i32 = 21;
const RT_HANDSHAKE: i32 = 22;
const RT_HEADER: i32 = 0x100;
const RT_INNER_CONTENT_TYPE: i32 = 0x101;
const RT_HEADER_LENGTH: usize = 5;

/// Handshake message types.
const MT_CLIENT_HELLO: i32 = 1;
const MT_SERVER_HELLO: i32 = 2;
const MT_HELLO_VERIFY_REQUEST: i32 = 3;
const MT_NEWSESSION_TICKET: i32 = 4;
const MT_END_OF_EARLY_DATA: i32 = 5;
const MT_ENCRYPTED_EXTENSIONS: i32 = 8;
const MT_CERTIFICATE: i32 = 11;
const MT_SERVER_KEY_EXCHANGE: i32 = 12;
const MT_CERTIFICATE_REQUEST: i32 = 13;
const MT_SERVER_DONE: i32 = 14;
const MT_CERTIFICATE_VERIFY: i32 = 15;
const MT_CLIENT_KEY_EXCHANGE: i32 = 16;
const MT_FINISHED: i32 = 20;
const MT_KEY_UPDATE: i32 = 24;
const MT_COMPRESSED_CERTIFICATE: i32 = 25;

/// Extension types that the trace decodes. The others are dumped.
const TLSEXT_TYPE_MAX_FRAGMENT_LENGTH: i32 = 1;
const TLSEXT_TYPE_SUPPORTED_GROUPS: i32 = 10;
const TLSEXT_TYPE_EC_POINT_FORMATS: i32 = 11;
const TLSEXT_TYPE_SIGNATURE_ALGORITHMS: i32 = 13;
const TLSEXT_TYPE_ALPN: i32 = 16;
const TLSEXT_TYPE_CLIENT_CERT_TYPE: i32 = 19;
const TLSEXT_TYPE_SERVER_CERT_TYPE: i32 = 20;
const TLSEXT_TYPE_COMPRESS_CERTIFICATE: i32 = 27;
const TLSEXT_TYPE_SESSION_TICKET: i32 = 35;
const TLSEXT_TYPE_EARLY_DATA: i32 = 42;
const TLSEXT_TYPE_SUPPORTED_VERSIONS: i32 = 43;
const TLSEXT_TYPE_PSK_KEX_MODES: i32 = 45;
const TLSEXT_TYPE_KEY_SHARE: i32 = 51;
const TLSEXT_TYPE_RENEGOTIATE: i32 = 0xff01;

/// The key exchange of the negotiated cipher, as `ssl_get_keyex` names it. BlazeSSL negotiates
/// only these: TLS 1.3 suites have none, and the others are ECDHE, PSK and ECDHE with PSK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyEx {
    Unknown,
    Ecdhe,
    Psk,
    EcdhePsk,
}

impl KeyEx {
    fn name(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Ecdhe => "ECDHE",
            Self::Psk => "PSK",
            Self::EcdhePsk => "ECDHEPSK",
        }
    }

    /// `id & SSL_PSK`
    fn is_psk(self) -> bool {
        matches!(self, Self::Psk | Self::EcdhePsk)
    }

    /// The key exchanges with an elliptic curve point.
    fn has_ecdh(self) -> bool {
        matches!(self, Self::Ecdhe | Self::EcdhePsk)
    }
}

/// The state of the connection that the decoders read.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Conn {
    pub(crate) server: bool,
    /// The largest uncompressed certificate message, from `SSL_CTX_set_max_cert_list`.
    pub(crate) max_cert_list: usize,
    /// The version that the connection uses, or `TLS_ANY` before a cipher is chosen.
    pub(crate) version: u32,
    pub(crate) kx: KeyEx,
}

impl Conn {
    /// The state of `ssl` now. The caller must not hold a borrow of the `SSL` after this.
    pub(crate) fn of(ssl: &crate::Ssl) -> Self {
        let cipher = ssl
            .get_negotiated_cipher_suite_id()
            .and_then(SslCipher::find_by_id);
        let (version, kx) = match cipher {
            Some(cipher) => (version_of(cipher.version), kx_of(cipher.kx)),
            None => (TLS_ANY, KeyEx::Unknown),
        };
        Self {
            max_cert_list: crate::cert_comp::limit(ssl.max_cert_list),
            server: ssl.is_server(),
            version,
            kx,
        }
    }
}

fn version_of(name: &CStr) -> u32 {
    match name.to_bytes() {
        b"TLSv1.3" => TLS1_3,
        b"TLSv1.2" => TLS1_2,
        _ => TLS_ANY,
    }
}

fn kx_of(kx: i32) -> KeyEx {
    match kx {
        NID_KX_ECDHE => KeyEx::Ecdhe,
        NID_KX_PSK => KeyEx::Psk,
        NID_KX_ECDHE_PSK => KeyEx::EcdhePsk,
        _ => KeyEx::Unknown,
    }
}

/// Whether this libcrypto version prints "UNPARSABLE". Before the releases below, the trace wrote
/// "UNPARSEABLE". Version numbers are 0xMNN00PP0, so the patch level is in bits 4 to 11.
fn spells_unparsable(version: u32) -> bool {
    let major = version >> 28;
    let minor = (version >> 20) & 0xff;
    let patch = (version >> 4) & 0xff;
    match (major, minor) {
        (3, 0) => patch >= 19,
        (3, 1) | (3, 2) => false,
        (3, 3) => patch >= 6,
        (3, 4) => patch >= 4,
        (3, 5) => patch >= 5,
        (3, 6) => patch >= 1,
        (3, _) => true,
        (major, _) => major >= 4,
    }
}

/// The libcrypto version that the process runs with, as `OpenSSL_version_num` gives it.
fn runtime_version() -> u32 {
    // safety: `OpenSSL_version_num` has no arguments and reads a constant.
    unsafe { OpenSSL_version_num() as u32 }
}

/// The output, written to the BIO in order. A failed write is ignored, as in C.
struct Out(*mut BIO);

/// A length for the BIO, which takes an `int`.
fn c_len(len: usize) -> c_int {
    c_int::try_from(len).unwrap_or(c_int::MAX)
}

impl Out {
    fn bytes(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        // safety: the BIO is the one that the application passed to SSL_trace, and the bytes live
        // for the call.
        unsafe { BIO_write(self.0, bytes.as_ptr().cast(), c_len(bytes.len())) };
    }

    fn text(&self, text: &str) {
        self.bytes(text.as_bytes());
    }

    /// `BIO_indent(bio, indent, 80)`.
    fn indent(&self, indent: i32) {
        for _ in 0..indent.clamp(0, MAX_INDENT) {
            self.text(" ");
        }
    }

    /// `ssl_print_hex`: the name, the length and the bytes in upper case hex.
    fn hex_line(&self, indent: i32, name: &str, bytes: &[u8]) {
        self.indent(indent);
        self.text(&format!("{name} (len={}): ", bytes.len()));
        let mut hex = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            hex.push_str(&format!("{byte:02X}"));
        }
        self.text(&hex);
        self.text("\n");
    }

    /// `BIO_dump_indent`, which libcrypto writes.
    fn dump(&self, bytes: &[u8], indent: i32) {
        // safety: the bytes live for the call, and the length is the one that is passed.
        unsafe {
            BIO_dump_indent(self.0, bytes.as_ptr().cast(), c_len(bytes.len()), indent);
        }
    }
}

/// Reads `bytes` as a big endian number. The slices given are of the right size, and a slice of
/// any size gives a value without a panic.
fn be(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(0, |value, byte| (value << 8) | usize::from(*byte))
}

/// Takes the first `n` bytes of `m`, or nothing if there are fewer.
fn take<'a>(m: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if m.len() < n {
        return None;
    }
    let (head, tail) = m.split_at(n);
    *m = tail;
    Some(head)
}

/// Writes the text of one trace: the output, the connection state and the library version.
struct Printer {
    out: Out,
    conn: Conn,
    runtime: u32,
}

impl Printer {
    /// `do_ssl_trace_str`: the first name in `table` for `value` that applies to this library.
    fn name(&self, table: &[Row], value: u32) -> &'static str {
        let value = i32::try_from(value).unwrap_or(-1);
        table
            .iter()
            .find(|row| {
                row.num == value
                    && self.runtime >= row.since
                    && (row.until == 0 || self.runtime < row.until)
            })
            .map_or("UNKNOWN", |row| row.name)
    }

    /// Whether OpenSSL 3.5 or later made the trace: it prints "TLS Record", decodes compressed
    /// certificates, the certificate type extensions and EndOfEarlyData. OpenSSL 3.0 does none of
    /// these, and prints the bytes instead.
    fn modern(&self) -> bool {
        self.runtime >= OPENSSL_3_5
    }

    /// The word that OpenSSL prints for a certificate or name that does not parse.
    fn unparsable(&self) -> &'static str {
        if spells_unparsable(self.runtime) {
            "UNPARSABLE"
        } else {
            "UNPARSEABLE"
        }
    }

    /// Whether the trace reads a ServerHello of DTLS 1.3 with the layout of TLS 1.3, as OpenSSL 4.1
    /// does.
    fn dtls13_hello(&self, version: u32) -> bool {
        self.runtime >= OPENSSL_4_1 && version == DTLS1_3
    }

    /// `SSL_CONNECTION_IS_TLS13`. BlazeSSL has no DTLS, so a TLS 1.3 version is enough.
    fn tls13(&self) -> bool {
        self.conn.version == TLS1_3
    }

    /// `SSL_USE_SIGALGS`. Every TLS version that BlazeSSL has uses signature algorithms, and so
    /// does `TLS_ANY` before the version is chosen.
    fn uses_sigalgs(&self) -> bool {
        true
    }

    /// `ssl_trace_list`: one value per `vlen` bytes, each on its own line.
    fn list(&self, indent: i32, msg: &[u8], vlen: usize, table: &[Row]) -> bool {
        if vlen == 0 || !msg.len().is_multiple_of(vlen) {
            return false;
        }
        for chunk in msg.chunks(vlen) {
            let value = if vlen == 2 {
                be(chunk) as u32
            } else {
                u32::from(chunk[0])
            };
            self.out.indent(indent);
            self.out
                .text(&format!("{} ({value})\n", self.name(table, value)));
        }
        true
    }

    /// `ssl_print_version`, with the value read as 2 bytes.
    fn version_line(&self, indent: i32, label: &str, m: &mut &[u8]) -> Option<u32> {
        let head = take(m, 2)?;
        let version = be(head) as u32;
        self.out.indent(indent);
        self.out.text(&format!(
            "{label}=0x{version:x} ({})\n",
            self.name(tables::SSL_VERSION_TBL, version)
        ));
        Some(version)
    }

    /// `ssl_print_random`: the 4 byte time, then the 28 random bytes.
    fn random(&self, indent: i32, m: &mut &[u8]) -> bool {
        let Some(random) = take(m, 32) else {
            return false;
        };
        let time = be(&random[..4]) as u32;
        self.out.indent(indent);
        self.out.text("Random:\n");
        self.out.indent(indent + 2);
        self.out.text(&format!("gmt_unix_time=0x{time:08X}\n"));
        self.out.hex_line(indent + 2, "random_bytes", &random[4..]);
        true
    }

    /// `ssl_print_hexbuf`: a vector with a length of `nlen` bytes.
    fn hexbuf(&self, indent: i32, name: &str, nlen: usize, m: &mut &[u8]) -> bool {
        let Some(head) = m.get(..nlen) else {
            return false;
        };
        let blen = be(head);
        let Some(body) = m.get(nlen..nlen + blen) else {
            return false;
        };
        self.out.hex_line(indent, name, body);
        *m = &m[nlen + blen..];
        true
    }

    /// `ssl_print_signature`: the algorithm, when signature algorithms are used, and the signature.
    fn signature(&self, indent: i32, m: &mut &[u8]) -> bool {
        if m.len() < 2 {
            return false;
        }
        if self.uses_sigalgs() {
            let sigalg = be(&m[..2]) as u32;
            self.out.indent(indent);
            self.out.text(&format!(
                "Signature Algorithm: {} (0x{sigalg:04x})\n",
                self.name(tables::SSL_SIGALG_TBL, sigalg)
            ));
            *m = &m[2..];
        }
        self.hexbuf(indent, "Signature", 2, m)
    }

    /// `ssl_print_extension`: one extension, and its value as the type says.
    fn extension(&self, indent: i32, server: bool, mt: i32, extype: i32, ext: &[u8]) -> bool {
        self.out.indent(indent);
        self.out.text(&format!(
            "extension_type={}({extype}), length={}\n",
            self.name(tables::SSL_EXTS_TBL, extype as u32),
            ext.len()
        ));
        match extype {
            TLSEXT_TYPE_COMPRESS_CERTIFICATE if self.modern() => {
                let Some((&n, rest)) = ext.split_first() else {
                    return false;
                };
                if ext.len() != usize::from(n) + 1 {
                    return false;
                }
                self.list(indent + 2, rest, 2, tables::SSL_COMP_CERT_TBL)
            }
            TLSEXT_TYPE_MAX_FRAGMENT_LENGTH => {
                if ext.is_empty() {
                    return false;
                }
                self.list(indent + 2, ext, 1, tables::SSL_MFL_TBL)
            }
            TLSEXT_TYPE_EC_POINT_FORMATS => {
                let Some((&n, rest)) = ext.split_first() else {
                    return false;
                };
                if ext.len() != usize::from(n) + 1 {
                    return false;
                }
                self.list(indent + 2, rest, 1, tables::SSL_POINT_TBL)
            }
            TLSEXT_TYPE_SUPPORTED_GROUPS => {
                if ext.len() < 2 || ext.len() != be(&ext[..2]) + 2 {
                    return false;
                }
                self.list(indent + 2, &ext[2..], 2, tables::SSL_GROUPS_TBL)
            }
            TLSEXT_TYPE_ALPN => self.alpn(indent, ext),
            TLSEXT_TYPE_SIGNATURE_ALGORITHMS => {
                if ext.len() < 2 {
                    return false;
                }
                let xlen = be(&ext[..2]);
                if ext.len() != xlen + 2 || xlen & 1 != 0 {
                    return false;
                }
                for chunk in ext[2..].chunks(2) {
                    let sigalg = be(chunk) as u32;
                    self.out.indent(indent + 2);
                    self.out.text(&format!(
                        "{} (0x{sigalg:04x})\n",
                        self.name(tables::SSL_SIGALG_TBL, sigalg)
                    ));
                }
                true
            }
            TLSEXT_TYPE_RENEGOTIATE => self.renegotiate(indent, server, ext),
            TLSEXT_TYPE_SESSION_TICKET => {
                if !ext.is_empty() {
                    self.out.hex_line(indent + 4, "ticket", ext);
                }
                true
            }
            TLSEXT_TYPE_KEY_SHARE => self.key_share(indent, server, ext),
            TLSEXT_TYPE_SUPPORTED_VERSIONS => {
                if server {
                    if ext.len() != 2 {
                        return false;
                    }
                    let version = be(ext) as u32;
                    self.out.indent(indent + 4);
                    self.out.text(&format!(
                        "{} ({version})\n",
                        self.name(tables::SSL_VERSION_TBL, version)
                    ));
                    return true;
                }
                let Some((&n, rest)) = ext.split_first() else {
                    return false;
                };
                if ext.len() != usize::from(n) + 1 {
                    return false;
                }
                self.list(indent + 2, rest, 2, tables::SSL_VERSION_TBL)
            }
            TLSEXT_TYPE_PSK_KEX_MODES => {
                let Some((&n, rest)) = ext.split_first() else {
                    return false;
                };
                if ext.len() != usize::from(n) + 1 {
                    return false;
                }
                self.list(indent + 2, rest, 1, tables::SSL_PSK_KEX_MODES_TBL)
            }
            TLSEXT_TYPE_EARLY_DATA => {
                if mt != MT_NEWSESSION_TICKET {
                    return true;
                }
                if ext.len() != 4 {
                    return false;
                }
                let max_early_data = be(ext) as u32;
                self.out.indent(indent + 2);
                self.out.text(&format!("max_early_data={max_early_data}\n"));
                true
            }
            TLSEXT_TYPE_SERVER_CERT_TYPE | TLSEXT_TYPE_CLIENT_CERT_TYPE if self.modern() => {
                if server {
                    if ext.len() != 1 {
                        return false;
                    }
                    return self.list(indent + 2, ext, 1, tables::SSL_CERT_TYPE_TBL);
                }
                let Some((&n, rest)) = ext.split_first() else {
                    return false;
                };
                if ext.len() != usize::from(n) + 1 {
                    return false;
                }
                self.list(indent + 2, rest, 1, tables::SSL_CERT_TYPE_TBL)
            }
            _ => {
                self.out.dump(ext, indent + 2);
                true
            }
        }
    }

    /// The ALPN list: each protocol name, one per line.
    fn alpn(&self, indent: i32, ext: &[u8]) -> bool {
        if ext.len() < 2 {
            return false;
        }
        let mut xlen = be(&ext[..2]);
        if ext.len() != xlen + 2 {
            return false;
        }
        let mut m = &ext[2..];
        while xlen > 0 {
            let Some((&plen, after)) = m.split_first() else {
                return false;
            };
            let plen = usize::from(plen);
            if plen + 1 > xlen || after.len() < plen {
                return false;
            }
            self.out.indent(indent + 2);
            self.out.bytes(&after[..plen]);
            self.out.text("\n");
            m = &after[plen..];
            xlen -= plen + 1;
        }
        true
    }

    /// The renegotiation info: the client's verify data, and the server's when the server sends it.
    fn renegotiate(&self, indent: i32, server: bool, ext: &[u8]) -> bool {
        let Some((&n, rest)) = ext.split_first() else {
            return false;
        };
        let mut xlen = usize::from(n);
        if xlen + 1 != ext.len() {
            return false;
        }
        if xlen == 0 {
            self.out.indent(indent + 4);
            self.out.text("<EMPTY>\n");
            return true;
        }
        if server {
            if xlen & 1 != 0 {
                return false;
            }
            xlen >>= 1;
        }
        self.out
            .hex_line(indent + 4, "client_verify_data", &rest[..xlen]);
        if server {
            self.out
                .hex_line(indent + 4, "server_verify_data", &rest[xlen..2 * xlen]);
        }
        true
    }

    /// The key share. A server's hello retry request has one group, and no key.
    fn key_share(&self, indent: i32, server: bool, ext: &[u8]) -> bool {
        if server && ext.len() == 2 {
            let group = be(ext) as u32;
            self.out.indent(indent + 4);
            self.out.text(&format!(
                "NamedGroup: {} ({group})\n",
                self.name(tables::SSL_GROUPS_TBL, group)
            ));
            return true;
        }
        if ext.len() < 2 {
            return false;
        }
        let (mut e, mut xlen) = if server {
            (ext, ext.len())
        } else {
            let xlen = be(&ext[..2]);
            if ext.len() != xlen + 2 {
                return false;
            }
            (&ext[2..], xlen)
        };
        while xlen > 0 {
            if xlen < 4 {
                return false;
            }
            let group = be(&e[..2]) as u32;
            let share_len = be(&e[2..4]);
            e = &e[4..];
            xlen -= 4;
            if xlen < share_len {
                return false;
            }
            self.out.indent(indent + 4);
            self.out.text(&format!(
                "NamedGroup: {} ({group})\n",
                self.name(tables::SSL_GROUPS_TBL, group)
            ));
            self.out
                .hex_line(indent + 4, "key_exchange: ", &e[..share_len]);
            e = &e[share_len..];
            xlen -= share_len;
        }
        true
    }

    /// `ssl_print_extensions`: the block of extensions with its 2 byte length. A block with no
    /// length, or with length 0, prints "No extensions".
    fn extensions(&self, indent: i32, server: bool, mt: i32, m: &mut &[u8]) -> bool {
        self.out.indent(indent);
        if m.is_empty() {
            self.out.text("No extensions\n");
            return true;
        }
        let Some(head) = take(m, 2) else {
            return false;
        };
        let extslen = be(head);
        if extslen == 0 {
            self.out.text("No extensions\n");
            return true;
        }
        if extslen > m.len() {
            return false;
        }
        self.out.text(&format!("extensions, length = {extslen}\n"));
        let Some(mut block) = take(m, extslen) else {
            return false;
        };
        while !block.is_empty() {
            if block.len() < 4 {
                return false;
            }
            let extype = be(&block[..2]) as i32;
            let extlen = be(&block[2..4]);
            if block.len() < extlen + 4 {
                self.out.text(&format!(
                    "extensions, extype = {extype}, extlen = {extlen}\n"
                ));
                self.out.dump(block, indent + 2);
                return false;
            }
            let ext = &block[4..4 + extlen];
            block = &block[4 + extlen..];
            if !self.extension(indent + 2, server, mt, extype, ext) {
                return false;
            }
        }
        true
    }

    /// `ssl_print_client_hello`.
    fn client_hello(&self, indent: i32, msg: &[u8]) -> bool {
        let mut m = msg;
        if self
            .version_line(indent, "client_version", &mut m)
            .is_none()
        {
            return false;
        }
        if !self.random(indent, &mut m) || !self.hexbuf(indent, "session_id", 1, &mut m) {
            return false;
        }
        let Some(head) = take(&mut m, 2) else {
            return false;
        };
        let mut len = be(head);
        self.out.indent(indent);
        self.out.text(&format!("cipher_suites (len={len})\n"));
        if m.len() < len || len & 1 != 0 {
            return false;
        }
        while len > 0 {
            let suite = be(&m[..2]) as u32;
            self.out.indent(indent + 2);
            self.out.text(&format!(
                "{{0x{:02X}, 0x{:02X}}} {}\n",
                m[0],
                m[1],
                self.name(tables::SSL_CIPHERS_TBL, suite)
            ));
            m = &m[2..];
            len -= 2;
        }
        let Some((&n, rest)) = m.split_first() else {
            return false;
        };
        let mut len = usize::from(n);
        m = rest;
        if m.len() < len {
            return false;
        }
        self.out.indent(indent);
        self.out.text(&format!("compression_methods (len={len})\n"));
        while len > 0 {
            self.out.indent(indent + 2);
            self.out.text(&format!(
                "{} (0x{:02X})\n",
                self.name(tables::SSL_COMP_TBL, u32::from(m[0])),
                m[0]
            ));
            m = &m[1..];
            len -= 1;
        }
        self.extensions(indent, false, MT_CLIENT_HELLO, &mut m)
    }

    /// `dtls_print_hello_vfyrequest`. The message is a handshake message of type 3 in TLS too.
    fn hello_verify_request(&self, indent: i32, msg: &[u8]) -> bool {
        let mut m = msg;
        self.version_line(indent, "server_version", &mut m)
            .is_some()
            && self.hexbuf(indent, "cookie", 1, &mut m)
    }

    /// `ssl_print_server_hello`.
    fn server_hello(&self, indent: i32, msg: &[u8]) -> bool {
        let mut m = msg;
        let Some(vers) = self.version_line(indent, "server_version", &mut m) else {
            return false;
        };
        if !self.random(indent, &mut m) {
            return false;
        }
        let tls13_hello = vers == TLS1_3 || self.dtls13_hello(vers);
        if !tls13_hello && !self.hexbuf(indent, "session_id", 1, &mut m) {
            return false;
        }
        let Some(head) = take(&mut m, 2) else {
            return false;
        };
        let suite = be(head) as u32;
        self.out.indent(indent);
        self.out.text(&format!(
            "cipher_suite {{0x{:02X}, 0x{:02X}}} {}\n",
            head[0],
            head[1],
            self.name(tables::SSL_CIPHERS_TBL, suite)
        ));
        if !tls13_hello {
            let Some(comp) = take(&mut m, 1) else {
                return false;
            };
            self.out.indent(indent);
            self.out.text(&format!(
                "compression_method: {} (0x{:02X})\n",
                self.name(tables::SSL_COMP_TBL, u32::from(comp[0])),
                comp[0]
            ));
        }
        self.extensions(indent, true, MT_SERVER_HELLO, &mut m)
    }

    /// The key exchange line that both key exchange messages start with.
    fn keyex_line(&self, indent: i32) {
        self.out.indent(indent);
        self.out
            .text(&format!("KeyExchangeAlgorithm={}\n", self.conn.kx.name()));
    }

    /// `ssl_print_client_keyex`.
    fn client_keyex(&self, indent: i32, msg: &[u8]) -> bool {
        let mut m = msg;
        self.keyex_line(indent);
        let kx = self.conn.kx;
        if kx.is_psk() && !self.hexbuf(indent + 2, "psk_identity", 2, &mut m) {
            return false;
        }
        if kx.has_ecdh() && !self.hexbuf(indent + 2, "ecdh_Yc", 1, &mut m) {
            return false;
        }
        m.is_empty()
    }

    /// `ssl_print_server_keyex`.
    fn server_keyex(&self, indent: i32, msg: &[u8]) -> bool {
        let mut m = msg;
        self.keyex_line(indent);
        let kx = self.conn.kx;
        if kx.is_psk() && !self.hexbuf(indent + 2, "psk_identity_hint", 2, &mut m) {
            return false;
        }
        if kx.has_ecdh() {
            let Some(&kind) = m.first() else {
                return false;
            };
            self.out.indent(indent + 2);
            match kind {
                1 => self.out.text("explicit_prime\n"),
                2 => self.out.text("explicit_char2\n"),
                3 => {
                    let Some(head) = m.get(..3) else {
                        return false;
                    };
                    let curve = be(&head[1..]) as u32;
                    self.out.text(&format!(
                        "named_curve: {} ({curve})\n",
                        self.name(tables::SSL_GROUPS_TBL, curve)
                    ));
                    m = &m[3..];
                    if !self.hexbuf(indent + 2, "point", 1, &mut m) {
                        return false;
                    }
                }
                other => {
                    self.out
                        .text(&format!("UNKNOWN CURVE PARAMETER TYPE {other}\n"));
                    return false;
                }
            }
        }
        if !kx.is_psk() {
            // C ignores the result here, and so does the caller of the trace.
            let _ = self.signature(indent, &mut m);
        }
        m.is_empty()
    }

    /// `ssl_print_certificate`: one certificate, printed by libcrypto.
    fn certificate(&self, indent: i32, m: &mut &[u8]) -> bool {
        let Some(head) = m.get(..3) else {
            return false;
        };
        let clen = be(head);
        let Some(body) = m.get(3..3 + clen) else {
            return false;
        };
        let rest = &m[3 + clen..];
        self.out.indent(indent);
        self.out.text(&format!("ASN.1Cert, length={clen}"));
        let mut q: *const u8 = body.as_ptr();
        // safety: `body` lives for these calls, and `q` stays inside it, as d2i_X509 leaves it.
        unsafe {
            let mut x = X509_new_ex(ptr::null_mut(), ptr::null());
            if !x.is_null()
                && d2i_X509(&mut x, &mut q, c_long::try_from(clen).unwrap_or(0)).is_null()
            {
                X509_free(x);
                x = ptr::null_mut();
            }
            if x.is_null() {
                self.out
                    .text(&format!("<{} CERTIFICATE>\n", self.unparsable()));
            } else {
                self.out.text("\n------details-----\n");
                X509_print_ex(self.out.0, x, XN_FLAG_ONELINE, 0);
                PEM_write_bio_X509(self.out.0, x);
                self.out.text("------------------\n");
                X509_free(x);
            }
        }
        if q as usize != body.as_ptr() as usize + clen {
            self.out.text("<TRAILING GARBAGE AFTER CERTIFICATE>\n");
        }
        *m = rest;
        true
    }

    /// `ssl_print_certificates`: the list of certificates, with the extensions of each in TLS 1.3.
    fn certificates(&self, indent: i32, server: bool, msg: &[u8]) -> bool {
        let mut m = msg;
        if self.tls13() && !self.hexbuf(indent, "context", 1, &mut m) {
            return false;
        }
        let Some(head) = m.get(..3) else {
            return false;
        };
        let clen = be(head);
        if m.len() != clen + 3 {
            return false;
        }
        m = &m[3..];
        self.out.indent(indent);
        self.out.text(&format!("certificate_list, length={clen}\n"));
        while !m.is_empty() {
            if !self.certificate(indent + 2, &mut m) {
                return false;
            }
            if self.tls13() && !self.extensions(indent + 2, server, MT_CERTIFICATE, &mut m) {
                return false;
            }
        }
        true
    }

    /// `ssl_print_compressed_certificates`. The header and the compressed bytes are printed, and then
    /// the certificates that they hold, after expansion with the algorithm.
    fn compressed_certificates(&self, indent: i32, server: bool, msg: &[u8]) -> bool {
        if msg.len() < 8 {
            return false;
        }
        let alg = be(&msg[..2]) as u32;
        let uclen = be(&msg[2..5]);
        let clen = be(&msg[5..8]);
        if msg.len() != clen + 8 {
            return false;
        }
        let body = &msg[8..];
        self.out.indent(indent);
        self.out.text(&format!(
            "Compression type={} (0x{alg:04x})\n",
            self.name(tables::SSL_COMP_CERT_TBL, alg)
        ));
        self.out.indent(indent);
        self.out.text(&format!("Uncompressed length={uclen}\n"));
        self.out.indent(indent);
        if clen > 0 {
            let ratio = (uclen as f32 / clen as f32) as f64;
            self.out
                .text(&format!("Compressed length={clen}, Ratio={ratio:.6}:1\n"));
        } else {
            self.out
                .text(&format!("Compressed length={clen}, Ratio=unknown\n"));
        }
        self.out.dump(body, indent);
        // As OpenSSL does: an algorithm that we lack, or a length out of range, is a parse error.
        let Ok(alg) = u16::try_from(alg) else {
            return false;
        };
        if alg != 0 && crate::cert_comp::decompressor(alg).is_none() {
            return false;
        }
        if uclen == 0 || uclen > 0xff_ffff {
            return false;
        }
        // OpenSSL expands zlib with its stateful method, which reports an error at the end of the
        // stream, so zlib prints nothing more. An algorithm of 0 is not expanded at all. A failed
        // expansion prints nothing more, and is no error, as in OpenSSL.
        // A message over the connection's limit is not expanded, and prints nothing more.
        if uclen > self.conn.max_cert_list || alg == 0 || alg == crate::cert_comp::ZLIB {
            return true;
        }
        match crate::cert_comp::expand(alg, uclen, body) {
            Some(plain) => self.certificates(indent, server, &plain),
            None => true,
        }
    }

    /// `ssl_print_cert_request`.
    fn cert_request(&self, indent: i32, msg: &[u8]) -> bool {
        let mut m = msg;
        if self.tls13() {
            return self.hexbuf(indent, "request_context", 1, &mut m)
                && self.extensions(indent, true, MT_CERTIFICATE_REQUEST, &mut m);
        }
        let Some((&n, rest)) = m.split_first() else {
            return false;
        };
        let xlen = usize::from(n);
        if rest.len() < xlen {
            return false;
        }
        self.out.indent(indent);
        self.out.text(&format!("certificate_types (len={xlen})\n"));
        if !self.list(indent + 2, &rest[..xlen], 1, tables::SSL_CTYPE_TBL) {
            return false;
        }
        m = &rest[xlen..];
        if self.uses_sigalgs() {
            let Some(head) = m.get(..2) else {
                return false;
            };
            let xlen = be(head);
            if m.len() < xlen + 2 || xlen & 1 != 0 {
                return false;
            }
            let algs = &m[2..2 + xlen];
            m = &m[2 + xlen..];
            self.out.indent(indent);
            self.out
                .text(&format!("signature_algorithms (len={xlen})\n"));
            for chunk in algs.chunks(2) {
                let sigalg = be(chunk) as u32;
                self.out.indent(indent + 2);
                self.out.text(&format!(
                    "{} (0x{sigalg:04x})\n",
                    self.name(tables::SSL_SIGALG_TBL, sigalg)
                ));
            }
        }
        let Some(head) = m.get(..2) else {
            return false;
        };
        let xlen = be(head);
        self.out.indent(indent);
        if m.len() < xlen + 2 {
            return false;
        }
        m = &m[2..];
        self.out
            .text(&format!("certificate_authorities (len={xlen})\n"));
        let mut auth = &m[..xlen];
        m = &m[xlen..];
        while !auth.is_empty() {
            let Some(head) = auth.get(..2) else {
                return false;
            };
            let dlen = be(head);
            if auth.len() < dlen + 2 {
                return false;
            }
            self.out.indent(indent + 2);
            self.out.text(&format!("DistinguishedName (len={dlen}): "));
            let mut p: *const u8 = auth[2..].as_ptr();
            // safety: `p` points into `auth`, which lives for the call, and d2i reads `dlen` bytes.
            unsafe {
                let nm =
                    d2i_X509_NAME(ptr::null_mut(), &mut p, c_long::try_from(dlen).unwrap_or(0));
                if nm.is_null() {
                    self.out.text(&format!("<{} DN>\n", self.unparsable()));
                } else {
                    X509_NAME_print_ex(self.out.0, nm, 0, XN_FLAG_ONELINE);
                    self.out.text("\n");
                    X509_NAME_free(nm);
                }
            }
            auth = &auth[dlen + 2..];
        }
        m.is_empty()
    }

    /// `ssl_print_ticket`.
    fn ticket(&self, indent: i32, msg: &[u8]) -> bool {
        if msg.is_empty() {
            self.out.indent(indent + 2);
            self.out.text("No Ticket\n");
            return true;
        }
        let mut m = msg;
        let Some(life) = take(&mut m, 4) else {
            return false;
        };
        self.out.indent(indent + 2);
        self.out
            .text(&format!("ticket_lifetime_hint={}\n", be(life)));
        if self.tls13() {
            let Some(age) = take(&mut m, 4) else {
                return false;
            };
            self.out.indent(indent + 2);
            self.out.text(&format!("ticket_age_add={}\n", be(age)));
            if !self.hexbuf(indent + 2, "ticket_nonce", 1, &mut m) {
                return false;
            }
        }
        if !self.hexbuf(indent + 2, "ticket", 2, &mut m) {
            return false;
        }
        if self.tls13() && !self.extensions(indent + 2, false, MT_NEWSESSION_TICKET, &mut m) {
            return false;
        }
        m.is_empty()
    }

    /// `ssl_print_handshake`, with `indent` 4 from the record.
    fn handshake(&self, indent: i32, server: bool, msg: &[u8]) -> bool {
        let Some(head) = msg.get(..4) else {
            return false;
        };
        let htype = i32::from(head[0]);
        let hlen = be(&head[1..4]);
        self.out.indent(indent);
        self.out.text(&format!(
            "{}, Length={hlen}\n",
            self.name(tables::SSL_HANDSHAKE_TBL, htype as u32)
        ));
        let mut m = &msg[4..];
        if m.len() < hlen {
            return false;
        }
        match htype {
            MT_CLIENT_HELLO => self.client_hello(indent + 2, m),
            MT_HELLO_VERIFY_REQUEST => self.hello_verify_request(indent + 2, m),
            MT_SERVER_HELLO => self.server_hello(indent + 2, m),
            MT_SERVER_KEY_EXCHANGE => self.server_keyex(indent + 2, m),
            MT_CLIENT_KEY_EXCHANGE => self.client_keyex(indent + 2, m),
            MT_CERTIFICATE => self.certificates(indent + 2, server, m),
            MT_COMPRESSED_CERTIFICATE if self.modern() => {
                self.compressed_certificates(indent + 2, server, m)
            }
            MT_CERTIFICATE_VERIFY => self.signature(indent + 2, &mut m),
            MT_CERTIFICATE_REQUEST => self.cert_request(indent + 2, m),
            MT_FINISHED => {
                self.out.hex_line(indent + 2, "verify_data", m);
                true
            }
            MT_SERVER_DONE => {
                if !m.is_empty() {
                    self.out.hex_line(indent + 2, "unexpected value", m);
                }
                true
            }
            MT_END_OF_EARLY_DATA if self.modern() => {
                if !m.is_empty() {
                    self.out.hex_line(indent + 2, "unexpected value", m);
                }
                true
            }
            MT_NEWSESSION_TICKET => self.ticket(indent + 2, m),
            MT_ENCRYPTED_EXTENSIONS => {
                self.extensions(indent + 2, true, MT_ENCRYPTED_EXTENSIONS, &mut m)
            }
            MT_KEY_UPDATE => {
                if m.len() != 1 {
                    self.out.hex_line(indent + 2, "unexpected value", m);
                    return false;
                }
                self.list(indent + 2, m, 1, tables::SSL_KEY_UPDATE_TBL)
            }
            _ => {
                self.out.indent(indent + 2);
                self.out.text("Unsupported, hex dump follows:\n");
                self.out.dump(m, indent + 4);
                true
            }
        }
    }

    /// The body of `SSL_trace`, for one record or message.
    fn record(&self, write_p: bool, content_type: i32, msg: &[u8]) {
        let dir = if write_p { "Sent" } else { "Received" };
        match content_type {
            RT_HEADER => {
                if msg.len() < RT_HEADER_LENGTH {
                    self.out.text(dir);
                    self.out.hex_line(0, " too short message", msg);
                } else {
                    let hvers = be(&msg[1..3]) as u32;
                    self.out.text(dir);
                    let kind = if self.modern() {
                        " TLS Record"
                    } else {
                        " Record"
                    };
                    self.out.text(&format!(
                        "{kind}\nHeader:\n  Version = {} (0x{hvers:x})\n",
                        self.name(tables::SSL_VERSION_TBL, hvers)
                    ));
                    let length = be(&msg[msg.len() - 2..]);
                    self.out.text(&format!(
                        "  Content Type = {} ({})\n  Length = {length}",
                        self.name(tables::SSL_CONTENT_TBL, u32::from(msg[0])),
                        msg[0]
                    ));
                }
            }
            RT_INNER_CONTENT_TYPE => {
                // C reads the first byte without a length check. An empty message has no byte.
                let typ = msg.first().copied().unwrap_or(0);
                self.out.text(&format!(
                    "  Inner Content Type = {} ({typ})",
                    self.name(tables::SSL_CONTENT_TBL, u32::from(typ))
                ));
            }
            RT_HANDSHAKE => {
                let server = if self.conn.server { write_p } else { !write_p };
                if !self.handshake(4, server, msg) {
                    self.out.text("Message length parse error!\n");
                }
            }
            RT_CHANGE_CIPHER_SPEC => {
                if msg == [1] {
                    self.out.text("    change_cipher_spec (1)\n");
                } else {
                    self.out.hex_line(4, "unknown value", msg);
                }
            }
            RT_ALERT => {
                if msg.len() != 2 {
                    self.out.text("    Illegal Alert Length\n");
                } else {
                    self.out.text(&format!(
                        "    Level={}({}), description={}({})\n",
                        cstr(alert_level_to_long_string(msg[0])),
                        msg[0],
                        cstr(alert_desc_to_long_string(i32::from(msg[1]))),
                        msg[1]
                    ));
                }
            }
            _ => {}
        }
        self.out.text("\n");
    }
}

fn cstr(text: &CStr) -> String {
    text.to_string_lossy().into_owned()
}

/// Prints one record or message to `bio`. `msg` is the content of the message as OpenSSL passes it.
pub(crate) fn trace(
    bio: *mut BIO,
    conn: Conn,
    runtime: u32,
    write_p: bool,
    content_type: i32,
    msg: &[u8],
) {
    let printer = Printer {
        out: Out(bio),
        conn,
        runtime,
    };
    printer.record(write_p, content_type, msg);
}

entry! {
    pub fn _SSL_trace(
        write_p: c_int,
        _version: c_int,
        content_type: c_int,
        buf: *const c_void,
        msglen: usize,
        ssl: *mut SSL,
        arg: *mut c_void,
    ) {
        // OpenSSL does nothing for a NULL `SSL`. A QUIC version is not printed differently here.
        let Some(ssl) = clone_arc(ssl) else {
            return;
        };
        let conn = Conn::of(&ssl.get());
        let bio = arg.cast::<BIO>();
        // OpenSSL would write to a NULL BIO and crash. Nothing is written here.
        if bio.is_null() || msglen > isize::MAX as usize {
            return;
        }
        let msg: &[u8] = if buf.is_null() {
            &[]
        } else {
            // safety: the caller passes `msglen` bytes at `buf`, as SSL_trace takes them.
            unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), msglen) }
        };
        trace(
            bio,
            conn,
            runtime_version(),
            write_p != 0,
            content_type,
            msg,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bio::BIO_METHOD;
    use core::ffi::{c_char, c_long};

    extern "C" {
        fn BIO_new(method: *const BIO_METHOD) -> *mut BIO;
        fn BIO_s_mem() -> *const BIO_METHOD;
        fn BIO_free(bio: *mut BIO) -> c_int;
        fn BIO_ctrl(bio: *mut BIO, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    }

    /// `BIO_CTRL_INFO`, which a memory BIO answers with the length of its data.
    const BIO_CTRL_INFO: c_int = 3;

    /// A memory BIO, and the text that it holds.
    struct Mem(*mut BIO);

    impl Mem {
        fn new() -> Self {
            // safety: the method is the library's memory BIO, and the BIO is freed by `drop`.
            Self(unsafe { BIO_new(BIO_s_mem()) })
        }

        fn text(&self) -> String {
            let mut data: *mut c_char = ptr::null_mut();
            // safety: BIO_CTRL_INFO on a memory BIO sets `data` to its bytes and returns the length.
            let len = unsafe {
                BIO_ctrl(
                    self.0,
                    BIO_CTRL_INFO,
                    0,
                    (&mut data as *mut *mut c_char).cast(),
                )
            };
            if len <= 0 || data.is_null() {
                return String::new();
            }
            // safety: the BIO holds `len` bytes at `data` until it is freed.
            let bytes = unsafe { core::slice::from_raw_parts(data.cast::<u8>(), len as usize) };
            String::from_utf8_lossy(bytes).into_owned()
        }
    }

    impl Drop for Mem {
        fn drop(&mut self) {
            // safety: the BIO was made by `new` and is freed once.
            unsafe { BIO_free(self.0) };
        }
    }

    fn conn(server: bool, version: u32, kx: KeyEx) -> Conn {
        Conn {
            max_cert_list: usize::MAX,
            server,
            version,
            kx,
        }
    }

    /// Prints `msg` as a record of `content_type` and returns the text.
    fn print(conn: Conn, write_p: bool, content_type: i32, msg: &[u8]) -> String {
        let mem = Mem::new();
        trace(mem.0, conn, 0x4000_0000, write_p, content_type, msg);
        mem.text()
    }

    fn handshake(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![typ];
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(body);
        out
    }

    fn extension(typ: u16, data: &[u8]) -> Vec<u8> {
        let mut out = typ.to_be_bytes().to_vec();
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn block(parts: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = parts.concat();
        let mut out = (body.len() as u16).to_be_bytes().to_vec();
        out.extend(body);
        out
    }

    /// A ClientHello with the extensions that the trace decodes, and some that it dumps.
    fn client_hello() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend([0x11; 32]);
        body.push(0);
        body.extend([0, 4, 0x13, 0x01, 0xc0, 0x2b]);
        body.extend([1, 0]);
        body.extend(block(&[
            extension(1, &[1, 4]),
            extension(10, &[0, 4, 0, 0x1d, 0, 0x17]),
            extension(11, &[1, 0]),
            extension(13, &[0, 4, 0x08, 0x04, 0x04, 0x03]),
            extension(16, &[0, 3, 2, b'h', b'2']),
            extension(19, &[1, 0]),
            extension(20, &[1, 2]),
            extension(27, &[2, 0, 1]),
            extension(35, &[]),
            extension(42, &[]),
            extension(43, &[4, 3, 4, 3, 3]),
            extension(45, &[1, 1]),
            extension(51, &[0, 4, 0, 0x1d, 0, 0]),
            extension(0xfe0d, &[1, 2, 3]),
            extension(0xff01, &[0]),
            extension(0x1234, &[9, 9]),
        ]));
        handshake(1, &body)
    }

    /// Messages of every kind, with their content type and direction.
    fn samples() -> Vec<(i32, Vec<u8>)> {
        let mut server_hello = vec![0x03, 0x03];
        server_hello.extend([0x22; 32]);
        server_hello.push(0);
        server_hello.extend([0x13, 0x01, 0]);
        server_hello.extend(block(&[extension(43, &[3, 4])]));
        let mut tls13_hello = vec![0x03, 0x03];
        tls13_hello.extend([0x22; 32]);
        tls13_hello.extend([0x13, 0x02]);
        tls13_hello.extend(block(&[
            extension(43, &[3, 4]),
            extension(51, &[0, 0x1d, 0, 2, 1, 2]),
        ]));
        let mut key_update = handshake(24, &[1]);
        key_update.push(0);
        let certificate = {
            let mut body = vec![0];
            let cert = [0x30, 0x03, 0x02, 0x01, 0x05];
            let len = cert.len() as u32;
            body.extend(&len.to_be_bytes()[1..]);
            body.extend(cert);
            handshake(11, &body)
        };
        let ske = handshake(
            12,
            &[
                3, 0, 0x1d, 65, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                20, 21,
            ],
        );
        let cke = handshake(16, &[0, 3, 1, 2, 3]);
        vec![
            (22, client_hello()),
            (22, handshake(2, &server_hello)),
            (22, handshake(2, &tls13_hello)),
            (
                22,
                handshake(8, &block(&[extension(16, &[0, 3, 2, b'h', b'2'])])),
            ),
            (22, certificate),
            (22, ske),
            (22, cke),
            (22, handshake(15, &[0x08, 0x04, 0, 2, 1, 2])),
            (22, handshake(20, &[7; 32])),
            (
                22,
                handshake(4, &[0, 0, 0x0e, 0x10, 0, 0, 0, 1, 0xab, 0, 4, 0, 0, 0, 0]),
            ),
            (22, key_update),
            (22, handshake(14, &[])),
            (22, handshake(3, &[3, 3, 2, 7, 8])),
            (22, handshake(13, &[0, 0, 4, 0, 2, 0, 0])),
            (21, vec![2, 40]),
            (21, vec![1, 0]),
            (20, vec![1]),
            (0x100, vec![22, 3, 3, 0, 5]),
            (0x101, vec![22]),
            (23, vec![1, 2, 3]),
            (99, vec![1, 2, 3, 4]),
        ]
    }

    fn conns() -> Vec<Conn> {
        let mut out = Vec::new();
        for server in [false, true] {
            for (version, kx) in [
                (TLS1_2, KeyEx::Ecdhe),
                (TLS1_3, KeyEx::Unknown),
                (TLS1_2, KeyEx::EcdhePsk),
                (TLS1_2, KeyEx::Psk),
                (TLS_ANY, KeyEx::Unknown),
            ] {
                out.push(conn(server, version, kx));
            }
        }
        out
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a memory BIO of libcrypto")]
    fn every_sample_prints_without_a_panic_at_every_length() {
        for (content_type, msg) in samples() {
            for conn in conns() {
                for write_p in [false, true] {
                    for end in 0..=msg.len() {
                        print(conn, write_p, content_type, &msg[..end]);
                    }
                }
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a memory BIO of libcrypto")]
    fn mutated_messages_print_without_a_panic() {
        // A fixed generator, so that a failure repeats.
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let samples = samples();
        let conns = conns();
        for _ in 0..4000 {
            let index = (next() as usize) % samples.len();
            let (content_type, mut msg) = samples[index].clone();
            for _ in 0..1 + next() % 6 {
                if msg.is_empty() {
                    break;
                }
                let at = (next() as usize) % msg.len();
                msg[at] = next() as u8;
            }
            if next() % 3 == 0 {
                let cut = (next() as usize) % (msg.len() + 1);
                msg.truncate(cut);
            }
            let conn = conns[(next() as usize) % conns.len()];
            print(conn, next() % 2 == 0, content_type, &msg);
        }
    }

    #[test]
    fn a_null_bio_is_not_written() {
        trace(
            ptr::null_mut(),
            conn(false, TLS1_3, KeyEx::Unknown),
            0x4000_0000,
            true,
            22,
            &[1, 0, 0, 0],
        );
    }

    #[test]
    fn names_follow_the_library_version() {
        let printer = |runtime| Printer {
            out: Out(ptr::null_mut()),
            conn: conn(false, TLS1_3, KeyEx::Unknown),
            runtime,
        };
        // SSL 3.0 is in the 3.0 tree only, so it is named before 4.0 and not after.
        assert_eq!(
            printer(0x3000_0000).name(tables::SSL_VERSION_TBL, 0x0300),
            "SSL 3.0"
        );
        assert_eq!(
            printer(0x4000_0000).name(tables::SSL_VERSION_TBL, 0x0300),
            "UNKNOWN"
        );
        // The name of an identifier changed in 4.0, so each version has its own.
        assert_eq!(
            printer(0x3000_0000).name(tables::SSL_VERSION_TBL, 0x0304),
            "TLS 1.3"
        );
    }

    #[test]
    fn the_unparsable_spelling_follows_the_release() {
        // 0xMNN00PP0: 3.0.19 is 0x30000130.
        for (version, spelled) in [
            (0x3000_0130, true),
            (0x3000_0120, false),
            (0x3000_0000, false),
            (0x3010_0000, false),
            (0x3020_0000, false),
            (0x3030_0060, true),
            (0x3030_0050, false),
            (0x3040_0040, true),
            (0x3040_0030, false),
            (0x3050_0050, true),
            (0x3050_0040, false),
            (0x3050_0000, false),
            (0x3050_00A0, true),
            (0x3060_0010, true),
            (0x3060_0000, false),
            (0x4000_0000, true),
            (0x4010_0000, true),
        ] {
            assert_eq!(spells_unparsable(version), spelled, "{version:#x}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a memory BIO of libcrypto")]
    fn a_short_list_prints_nothing() {
        let mem = Mem::new();
        let printer = Printer {
            out: Out(mem.0),
            conn: conn(false, TLS1_3, KeyEx::Unknown),
            runtime: 0x4000_0000,
        };
        assert!(!printer.list(4, &[0, 1, 2], 2, tables::SSL_VERSION_TBL));
        assert_eq!(mem.text(), "");
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs a memory BIO of libcrypto")]
    fn the_time_of_a_random_is_big_endian() {
        let mut bytes = vec![0x12, 0x34, 0x56, 0x78];
        bytes.extend([0; 28]);
        let text = print(
            conn(false, TLS1_2, KeyEx::Ecdhe),
            true,
            22,
            &handshake(2, &{
                let mut body = vec![0x03, 0x03];
                body.extend(&bytes);
                body
            }),
        );
        assert!(text.contains("gmt_unix_time=0x12345678"), "{text}");
    }
}
