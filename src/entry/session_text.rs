//! The PEM and text forms of an `SSL_SESSION`: `PEM_*_SSL_SESSION`, `SSL_SESSION_print` and
//! `SSL_SESSION_print_keylog`.
//!
//! The PEM body is what `i2d_SSL_SESSION` writes, which is not OpenSSL's DER. It reads back here,
//! but another library cannot read it.

use core::ffi::{c_int, c_long, c_ulong, c_void};
use core::ptr;
use std::ffi::CStr;

use libc::FILE;

use super::sessions::{decode_session, encode_session};
use super::*;
use crate::libcrypto::bio_ref::{BioRef, OwnedBio};
use crate::libcrypto::pem::{self, PemBlock};
use crate::libcrypto::types::BIO;
use crate::libcrypto::{err, x509_text};
use crate::session;
use crate::SslSession;

/// `PEM_STRING_SSL_SESSION`, which labels the PEM block.
const PEM_NAME: &CStr = c"SSL SESSION PARAMETERS";
const TLS1_3: c_int = 0x0304;

/// Read a PEM block into `*x` if it is set, as `PEM_ASN1_read_bio` does.
fn read_pem(
    bp: BioRef,
    x: *mut *mut SSL_SESSION,
    cb: *mut c_void,
    u: *mut c_void,
) -> *mut SSL_SESSION {
    // SAFETY: `cb` and `u` are the application's, and they go on as `PEM_ASN1_read_bio` passes them.
    let Some(mut block) = (unsafe { PemBlock::read(bp, PEM_NAME, cb, u) }) else {
        return ptr::null_mut();
    };
    let mut pos = block.as_ptr();
    let sess = decode_session(x, &mut pos, block.length());
    // The block holds the session's secrets.
    session::wipe(block.bytes_mut());
    sess
}

fn write_pem(bp: BioRef, sess: &Arc<Shared<SslSession>>) -> c_int {
    let Some(mut encoded) = encode_session(sess) else {
        err::push(error::LIB_PEM, error::from_lib(error::LIB_ASN1), None);
        return 0;
    };
    let written = pem::write(bp, PEM_NAME, &encoded);
    session::wipe(&mut encoded);
    written as c_int
}

/// Run `use_bio` on a `BIO` over `fp`, which is left open.
///
/// # Safety
/// `fp` is a file that stays open during the call.
unsafe fn with_file<T>(fp: *mut FILE, use_bio: impl FnOnce(BioRef) -> T) -> Option<T> {
    // SAFETY: the file stays open, and the BIO does not close it.
    let bio = unsafe { OwnedBio::new_file(fp) }?;
    Some(use_bio(bio.borrow()))
}

entry! {
    pub fn _PEM_read_bio_SSL_SESSION(
        bp: *mut BIO,
        x: *mut *mut SSL_SESSION,
        cb: *mut c_void,
        u: *mut c_void,
    ) -> *mut SSL_SESSION {
        // SAFETY: `bp` is null or a valid BIO, as the caller passes it.
        let Some(bio) = (unsafe { BioRef::from_nullable(bp) }) else {
            return Error::null_pointer().raise().into();
        };
        read_pem(bio, x, cb, u)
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
        // SAFETY: `fp` is not null, and the caller keeps it open for the call.
        unsafe { with_file(fp, |bio| read_pem(bio, x, cb, u)) }.unwrap_or_else(ptr::null_mut)
    }
}

entry! {
    pub fn _PEM_write_bio_SSL_SESSION(bp: *mut BIO, x: *const SSL_SESSION) -> c_int {
        let sess = try_clone_arc!(x);
        // SAFETY: `bp` is null or a valid BIO, as the caller passes it.
        let Some(bio) = (unsafe { BioRef::from_nullable(bp) }) else {
            return Error::null_pointer().raise().into();
        };
        write_pem(bio, &sess)
    }
}

entry! {
    pub fn _PEM_write_SSL_SESSION(fp: *mut FILE, x: *const SSL_SESSION) -> c_int {
        let sess = try_clone_arc!(x);
        if fp.is_null() {
            return Error::null_pointer().raise().into();
        }
        // SAFETY: `fp` is not null, and the caller keeps it open for the call.
        unsafe { with_file(fp, |bio| write_pem(bio, &sess)) }.unwrap_or(0)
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
struct Text(BioRef);

impl Text {
    fn bytes(&self, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return true;
        }
        match c_int::try_from(bytes.len()) {
            Ok(_) => self.0.write(bytes) > 0,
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
            Ok(_) => self.0.dump_indent(bytes, indent) > 0,
            Err(_) => false,
        }
    }
}

fn verify_message(code: c_long) -> String {
    x509_text::verify_error(code).to_string_lossy().into_owned()
}

/// `SSL_SESSION_print`, line for line.
fn print(bp: BioRef, s: &Printed) -> bool {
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

fn print_session(bp: BioRef, x: *const SSL_SESSION) -> c_int {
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
        // SAFETY: `bp` is null or a valid BIO, as the caller passes it.
        match unsafe { BioRef::from_nullable(bp) } {
            Some(bio) => print_session(bio, x),
            // Without a BIO, there is nothing to print. An `x` that is not null has a BIO here.
            None => 0,
        }
    }
}

entry! {
    pub fn _SSL_SESSION_print_fp(fp: *mut FILE, x: *const SSL_SESSION) -> c_int {
        if fp.is_null() {
            return Error::null_pointer().raise().into();
        }
        // SAFETY: `fp` is not null, and the caller keeps it open for the call.
        unsafe { with_file(fp, |bio| print_session(bio, x)) }.unwrap_or(0)
    }
}

entry! {
    pub fn _SSL_SESSION_print_keylog(bp: *mut BIO, x: *const SSL_SESSION) -> c_int {
        let Some(sess) = clone_arc(x) else {
            return 0;
        };
        // SAFETY: `bp` is null or a valid BIO, as the caller passes it.
        let Some(bio) = (unsafe { BioRef::from_nullable(bp) }) else {
            return Error::null_pointer().raise().into();
        };
        let (id, master) = {
            let sess = sess.get();
            (sess.get_id().to_vec(), sess.master_key())
        };
        let Some(mut master) = master.filter(|_| !id.is_empty()) else {
            return 0;
        };
        // The master key is only written because the application asked for the keylog line.
        let text = Text(bio);
        let written = text.put("RSA Session-ID:")
            && text.hex(&id)
            && text.put(" Master-Key:")
            && text.hex(&master)
            && text.put("\n");
        session::wipe(&mut master);
        written as c_int
    }
}
