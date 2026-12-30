//! The PEM and text forms of an `SSL_SESSION`: `PEM_*_SSL_SESSION`, `SSL_SESSION_print` and
//! `SSL_SESSION_print_keylog`.
//!
//! The PEM body is what `i2d_SSL_SESSION` writes, which is not OpenSSL's DER. It reads back here,
//! but another library cannot read it.

use core::ffi::{c_char, c_int, c_long, c_uchar, c_ulong, c_void};
use core::ptr;
use std::ffi::CStr;

use libc::FILE;
use openssl_sys::{ERR_new, ERR_set_error, OPENSSL_free};

use super::sessions::{decode_session, encode_session};
use super::*;
use crate::bio::BIO;
use crate::session;
use crate::SslSession;

/// `PEM_STRING_SSL_SESSION`, which labels the PEM block.
const PEM_NAME: &CStr = c"SSL SESSION PARAMETERS";
const BIO_NOCLOSE: c_int = 0;
const TLS1_3: c_int = 0x0304;

extern "C" {
    fn PEM_bytes_read_bio(
        pdata: *mut *mut c_uchar,
        plen: *mut c_long,
        pnm: *mut *mut c_char,
        name: *const c_char,
        bp: *mut BIO,
        cb: *mut c_void,
        u: *mut c_void,
    ) -> c_int;
    fn PEM_write_bio(
        bp: *mut BIO,
        name: *const c_char,
        hdr: *const c_char,
        data: *const c_uchar,
        len: c_long,
    ) -> c_int;
    fn BIO_new_fp(stream: *mut FILE, close_flag: c_int) -> *mut BIO;
    fn BIO_free(bio: *mut BIO) -> c_int;
    fn BIO_write(bio: *mut BIO, data: *const c_void, len: c_int) -> c_int;
    fn BIO_dump_indent(bio: *mut BIO, data: *const c_char, len: c_int, indent: c_int) -> c_int;
    fn X509_verify_cert_error_string(code: c_long) -> *const c_char;
}

/// Read a PEM block into `*x` if it is set, as `PEM_ASN1_read_bio` does.
fn read_pem(
    bp: *mut BIO,
    x: *mut *mut SSL_SESSION,
    cb: *mut c_void,
    u: *mut c_void,
) -> *mut SSL_SESSION {
    let mut data: *mut c_uchar = ptr::null_mut();
    let mut len: c_long = 0;
    let read = unsafe {
        PEM_bytes_read_bio(
            &mut data,
            &mut len,
            ptr::null_mut(),
            PEM_NAME.as_ptr(),
            bp,
            cb,
            u,
        )
    };
    if read != C_INT_SUCCESS || data.is_null() {
        return ptr::null_mut();
    }
    let Ok(size) = usize::try_from(len) else {
        unsafe { OPENSSL_free(data.cast()) };
        return ptr::null_mut();
    };
    let mut pos = data.cast_const();
    let sess = decode_session(x, &mut pos, len);
    // The block holds the session's secrets.
    session::wipe(unsafe { core::slice::from_raw_parts_mut(data, size) });
    unsafe { OPENSSL_free(data.cast()) };
    sess
}

fn write_pem(bp: *mut BIO, sess: &Arc<Shared<SslSession>>) -> c_int {
    let Some(mut encoded) = encode_session(sess) else {
        unsafe {
            ERR_new();
            ERR_set_error(
                error::LIB_PEM,
                error::from_lib(error::LIB_ASN1),
                ptr::null(),
            );
        }
        return 0;
    };
    let Ok(len) = c_long::try_from(encoded.len()) else {
        session::wipe(&mut encoded);
        return 0;
    };
    let written =
        unsafe { PEM_write_bio(bp, PEM_NAME.as_ptr(), c"".as_ptr(), encoded.as_ptr(), len) };
    session::wipe(&mut encoded);
    (written > 0) as c_int
}

/// Run `use_bio` on a `BIO` over `fp`, which is left open.
fn with_file<T>(fp: *mut FILE, use_bio: impl FnOnce(*mut BIO) -> T) -> Option<T> {
    let bio = unsafe { BIO_new_fp(fp, BIO_NOCLOSE) };
    if bio.is_null() {
        return None;
    }
    let result = use_bio(bio);
    unsafe { BIO_free(bio) };
    Some(result)
}

entry! {
    pub fn _PEM_read_bio_SSL_SESSION(
        bp: *mut BIO,
        x: *mut *mut SSL_SESSION,
        cb: *mut c_void,
        u: *mut c_void,
    ) -> *mut SSL_SESSION {
        if bp.is_null() {
            return Error::null_pointer().raise().into();
        }
        read_pem(bp, x, cb, u)
    }
}

entry! {
    pub fn _PEM_read_SSL_SESSION(
        fp: *mut FILE,
        x: *mut *mut SSL_SESSION,
        cb: *mut c_void,
        u: *mut c_void,
    ) -> *mut SSL_SESSION {
        if fp.is_null() {
            return Error::null_pointer().raise().into();
        }
        with_file(fp, |bio| read_pem(bio, x, cb, u)).unwrap_or_else(ptr::null_mut)
    }
}

entry! {
    pub fn _PEM_write_bio_SSL_SESSION(bp: *mut BIO, x: *const SSL_SESSION) -> c_int {
        let sess = try_clone_arc!(x);
        if bp.is_null() {
            return Error::null_pointer().raise().into();
        }
        write_pem(bp, &sess)
    }
}

entry! {
    pub fn _PEM_write_SSL_SESSION(fp: *mut FILE, x: *const SSL_SESSION) -> c_int {
        let sess = try_clone_arc!(x);
        if fp.is_null() {
            return Error::null_pointer().raise().into();
        }
        with_file(fp, |bio| write_pem(bio, &sess)).unwrap_or(0)
    }
}

/// `ssl_protocol_to_string`, which OpenSSL 3.5 and 4.0 share.
fn protocol_name(version: c_int) -> &'static str {
    match version {
        0x0304 => "TLSv1.3",
        0x0303 => "TLSv1.2",
        0x0302 => "TLSv1.1",
        0x0301 => "TLSv1",
        0x0300 => "SSLv3",
        0x0100 => "DTLSv0.9",
        0xfeff => "DTLSv1",
        0xfefd => "DTLSv1.2",
        _ => "unknown",
    }
}

/// What `SSL_SESSION_print` shows, copied out so that nothing is borrowed while the BIO runs.
struct Printed {
    version: c_int,
    protocol: &'static str,
    cipher: String,
    id: Vec<u8>,
    context: Vec<u8>,
    master: Option<Vec<u8>>,
    lifetime_hint: c_ulong,
    ticket: Vec<u8>,
    start: u64,
    timeout: u64,
    verify_result: c_long,
    extended_master_secret: bool,
    max_early_data: u32,
}

fn describe(sess: &SslSession) -> Printed {
    let cipher = match unsafe { sess.extra.cipher.as_ref() } {
        Some(cipher) => cipher.openssl_name.to_string_lossy().into_owned(),
        // OpenSSL shows the cipher's id, which such a session does not have.
        None => "0000".to_owned(),
    };
    Printed {
        version: sess.extra.version,
        protocol: protocol_name(sess.extra.version),
        cipher,
        id: sess.get_id().to_vec(),
        context: sess.context.clone(),
        master: sess.master_key(),
        lifetime_hint: sess.extra.ticket_lifetime_hint,
        ticket: sess.extra.ticket.clone(),
        start: sess.creation_time.0,
        timeout: sess.time_out,
        verify_result: sess.extra.verify_result,
        extended_master_secret: sess.extended_master_secret(),
        max_early_data: sess.extra.max_early_data,
    }
}

/// Writes to a BIO, and reports whether every write succeeded.
struct Text(*mut BIO);

impl Text {
    fn bytes(&self, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return true;
        }
        match c_int::try_from(bytes.len()) {
            Ok(len) => (unsafe { BIO_write(self.0, bytes.as_ptr().cast(), len) }) > 0,
            Err(_) => false,
        }
    }

    fn put(&self, text: &str) -> bool {
        self.bytes(text.as_bytes())
    }

    fn hex(&self, bytes: &[u8]) -> bool {
        let text: String = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
        self.put(&text)
    }

    fn dump(&self, bytes: &[u8], indent: c_int) -> bool {
        match c_int::try_from(bytes.len()) {
            Ok(len) => (unsafe { BIO_dump_indent(self.0, bytes.as_ptr().cast(), len, indent) }) > 0,
            Err(_) => false,
        }
    }
}

fn verify_message(code: c_long) -> String {
    let message = unsafe { CStr::from_ptr(X509_verify_cert_error_string(code)) };
    message.to_string_lossy().into_owned()
}

/// `SSL_SESSION_print`, line for line.
fn print(bp: *mut BIO, s: &Printed) -> bool {
    let text = Text(bp);
    let tls13 = s.version == TLS1_3;
    text.put("SSL-Session:\n")
        && text.put(&format!("    Protocol  : {}\n", s.protocol))
        && text.put(&format!("    Cipher    : {}", s.cipher))
        && text.put("\n    Session-ID: ")
        && text.hex(&s.id)
        && text.put("\n    Session-ID-ctx: ")
        && text.hex(&s.context)
        && text.put(match tls13 {
            true => "\n    Resumption PSK: ",
            false => "\n    Master-Key: ",
        })
        && text.hex(s.master.as_deref().unwrap_or_default())
        // Sessions here never have a PSK identity or SRP user name.
        && text.put("\n    PSK identity: None")
        && text.put("\n    PSK identity hint: None")
        && text.put("\n    SRP username: None")
        && (s.lifetime_hint == 0
            || text.put(&format!(
                "\n    TLS session ticket lifetime hint: {} (seconds)",
                s.lifetime_hint
            )))
        && (s.ticket.is_empty()
            || (text.put("\n    TLS session ticket:\n") && text.dump(&s.ticket, 4)))
        && (s.start == 0 || text.put(&format!("\n    Start Time: {}", s.start)))
        && (s.timeout == 0 || text.put(&format!("\n    Timeout   : {} (sec)", s.timeout)))
        && text.put("\n")
        && text.put(&format!(
            "    Verify return code: {} ({})\n",
            s.verify_result,
            verify_message(s.verify_result)
        ))
        && text.put(&format!(
            "    Extended master secret: {}\n",
            match s.extended_master_secret {
                true => "yes",
                false => "no",
            }
        ))
        && (!tls13 || text.put(&format!("    Max Early Data: {}\n", s.max_early_data)))
}

fn print_session(bp: *mut BIO, x: *const SSL_SESSION) -> c_int {
    let Some(sess) = clone_arc(x) else {
        return 0;
    };
    let printed = describe(&sess.get());
    print(bp, &printed) as c_int
}

entry! {
    pub fn _SSL_SESSION_print(bp: *mut BIO, x: *const SSL_SESSION) -> c_int {
        if !x.is_null() && bp.is_null() {
            return Error::null_pointer().raise().into();
        }
        print_session(bp, x)
    }
}

entry! {
    pub fn _SSL_SESSION_print_fp(fp: *mut FILE, x: *const SSL_SESSION) -> c_int {
        if fp.is_null() {
            return Error::null_pointer().raise().into();
        }
        with_file(fp, |bio| print_session(bio, x)).unwrap_or(0)
    }
}

entry! {
    pub fn _SSL_SESSION_print_keylog(bp: *mut BIO, x: *const SSL_SESSION) -> c_int {
        let Some(sess) = clone_arc(x) else {
            return 0;
        };
        if bp.is_null() {
            return Error::null_pointer().raise().into();
        }
        let (id, master) = {
            let sess = sess.get();
            (sess.get_id().to_vec(), sess.master_key())
        };
        let Some(mut master) = master.filter(|_| !id.is_empty()) else {
            return 0;
        };
        // The master key is only written because the application asked for the keylog line.
        let text = Text(bp);
        let written = text.put("RSA Session-ID:")
            && text.hex(&id)
            && text.put(" Master-Key:")
            && text.hex(&master)
            && text.put("\n");
        session::wipe(&mut master);
        written as c_int
    }
}
