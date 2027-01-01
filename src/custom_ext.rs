//! The custom extension of type 18 (signed certificate timestamps) for a server, which
//! `SSL_CTX_add_server_custom_ext` and `SSL_CTX_add_custom_ext` register, as nginx-ct and
//! mod_ssl_ct do. Only that type is accepted. See `docs/manual/compatibility.md`.
//!
//! OpenSSL calls the add callback when the ClientHello had the extension, in the ServerHello of
//! TLS 1.2 and in the Certificate message of TLS 1.3 for each certificate. The callbacks run while
//! the connection is busy, so no borrow of the `SSL` is held.

use core::ffi::{c_int, c_uchar, c_uint, c_void};
use core::ptr;

use rustls::pki_types::CertificateDer;
use rustls::server::ServerSctSource;
use rustls::AlertDescription;

use crate::callbacks::{Refusal, SslCallbackContext};
use crate::entry::SSL;
use crate::error::{self, Error};
use crate::libcrypto::types::X509;
use crate::libcrypto::x509::OwnedX509;
use crate::SslContext;

/// The extension type of signed certificate timestamps.
pub const SCT_EXTENSION: c_uint = 0x0012;

// The `SSL_EXT_*` context flags of OpenSSL's `ssl.h`.
pub const SSL_EXT_TLS_ONLY: c_uint = 0x0001;
pub const SSL_EXT_TLS_IMPLEMENTATION_ONLY: c_uint = 0x0004;
pub const SSL_EXT_TLS1_2_AND_BELOW_ONLY: c_uint = 0x0010;
pub const SSL_EXT_TLS1_3_ONLY: c_uint = 0x0020;
pub const SSL_EXT_IGNORE_ON_RESUMPTION: c_uint = 0x0040;
pub const SSL_EXT_CLIENT_HELLO: c_uint = 0x0080;
pub const SSL_EXT_TLS1_2_SERVER_HELLO: c_uint = 0x0100;
pub const SSL_EXT_TLS1_3_CERTIFICATE: c_uint = 0x1000;

/// The flags that the registrations of this library accept. A flag outside them would send the
/// extension in a message that BlazeSSL does not build, so such a registration is refused.
const ACCEPTED_FLAGS: c_uint = SSL_EXT_TLS_ONLY
    | SSL_EXT_TLS_IMPLEMENTATION_ONLY
    | SSL_EXT_TLS1_2_AND_BELOW_ONLY
    | SSL_EXT_TLS1_3_ONLY
    | SSL_EXT_IGNORE_ON_RESUMPTION
    | SSL_EXT_CLIENT_HELLO
    | SSL_EXT_TLS1_2_SERVER_HELLO
    | SSL_EXT_TLS1_3_CERTIFICATE;

/// The context of `SSL_CTX_add_server_custom_ext`, as OpenSSL gives it.
pub const OLD_API_CONTEXT: c_uint = SSL_EXT_TLS1_2_AND_BELOW_ONLY
    | SSL_EXT_CLIENT_HELLO
    | SSL_EXT_TLS1_2_SERVER_HELLO
    | SSL_EXT_IGNORE_ON_RESUMPTION;

/// The alert that a callback leaves when it does not set one. OpenSSL leaves it unset, so this
/// is `SSL_AD_INTERNAL_ERROR`.
const DEFAULT_ALERT: c_int = 80;

/// `custom_ext_add_cb` of `SSL_CTX_add_server_custom_ext`.
pub type OldAdd = unsafe extern "C" fn(
    *mut SSL,
    c_uint,
    *mut *const c_uchar,
    *mut usize,
    *mut c_int,
    *mut c_void,
) -> c_int;
/// `custom_ext_free_cb` of `SSL_CTX_add_server_custom_ext`.
pub type OldFree = unsafe extern "C" fn(*mut SSL, c_uint, *const c_uchar, *mut c_void);
/// `SSL_custom_ext_add_cb_ex` of `SSL_CTX_add_custom_ext`.
pub type ExAdd = unsafe extern "C" fn(
    *mut SSL,
    c_uint,
    c_uint,
    *mut *const c_uchar,
    *mut usize,
    *mut X509,
    usize,
    *mut c_int,
    *mut c_void,
) -> c_int;
/// `SSL_custom_ext_free_cb_ex` of `SSL_CTX_add_custom_ext`.
pub type ExFree = unsafe extern "C" fn(*mut SSL, c_uint, c_uint, *const c_uchar, *mut c_void);

/// `custom_ext_parse_cb` of `SSL_CTX_add_server_custom_ext`.
pub type OldParse =
    unsafe extern "C" fn(*mut SSL, c_uint, *const c_uchar, usize, *mut c_int, *mut c_void) -> c_int;
/// `SSL_custom_ext_parse_cb_ex` of `SSL_CTX_add_custom_ext`.
pub type ExParse = unsafe extern "C" fn(
    *mut SSL,
    c_uint,
    c_uint,
    *const c_uchar,
    usize,
    *mut X509,
    usize,
    *mut c_int,
    *mut c_void,
) -> c_int;

/// Which add callback a registration has, and so which arguments it takes.
#[derive(Clone, Copy, Debug)]
pub enum Add {
    Old(OldAdd),
    Ex(ExAdd),
    /// The old API's wrapper for a NULL callback. It answers 1 with no data, so the extension is sent
    /// empty, as OpenSSL's `custom_ext_add_old_cb_wrap` does.
    Empty,
}

/// Which free callback a registration has.
#[derive(Clone, Copy, Debug)]
pub enum Free {
    Old(OldFree),
    Ex(ExFree),
}

/// Which parse callback a registration has.
#[derive(Clone, Copy, Debug)]
pub enum Parse {
    Old(OldParse),
    Ex(ExParse),
}

/// One registration of extension type 18 on a context.
#[derive(Clone, Copy, Debug)]
pub struct Registration {
    /// Whether it came from `SSL_CTX_add_custom_ext`, which OpenSSL also applies to clients.
    pub both: bool,
    pub context: c_uint,
    pub add: Option<Add>,
    pub free: Option<Free>,
    pub arg: *mut c_void,
    pub parse: Option<Parse>,
    pub parse_arg: *mut c_void,
}

// SAFETY: the pointers belong to the application, which OpenSSL also uses from any thread.
unsafe impl Send for Registration {}
unsafe impl Sync for Registration {}

/// Adds `reg` to `ctx`, with the checks of `add_custom_ext_intern`. Returns 1 or 0, as OpenSSL
/// does. A refused type or option also queues `SSL_R_NOT_SUPPORTED`.
pub fn register(ctx: &mut SslContext, ext_type: c_uint, reg: Registration) -> c_int {
    if reg.add.is_none() && reg.free.is_some() {
        return 0;
    }
    // A client's ClientHello would carry the extension, and then the CT callback must not be used.
    if ext_type == SCT_EXTENSION && reg.context & SSL_EXT_CLIENT_HELLO != 0 && ctx.ct_cb.is_some() {
        return 0;
    }
    if ext_type != SCT_EXTENSION {
        Error::not_supported("SSL_CTX_add_custom_ext for this extension type").raise();
        return 0;
    }
    if reg.context & !ACCEPTED_FLAGS != 0 {
        Error::not_supported("context of extension 18").raise();
        return 0;
    }
    if !ctx.custom_exts.is_empty() {
        // Only one registration of this type is possible, as OpenSSL refuses a duplicate.
        return 0;
    }
    ctx.custom_exts.push(reg);
    1
}

/// The registrations of a context, as the server reads them while it makes a connection.
#[derive(Debug)]
pub struct Source {
    regs: Vec<Registration>,
}

impl Source {
    pub fn new(regs: Vec<Registration>) -> Self {
        Self { regs }
    }
}

impl ServerSctSource for Source {
    fn tls12_server_hello(&self, resumed: bool) -> Result<Option<Vec<u8>>, AlertDescription> {
        for reg in &self.regs {
            if reg.context & SSL_EXT_CLIENT_HELLO == 0
                || reg.context & SSL_EXT_TLS1_2_SERVER_HELLO == 0
                || reg.context & SSL_EXT_TLS1_3_ONLY != 0
                || (resumed && reg.context & SSL_EXT_IGNORE_ON_RESUMPTION != 0)
            {
                continue;
            }
            if let Some(bytes) = call_add(reg, SSL_EXT_TLS1_2_SERVER_HELLO, ptr::null_mut(), 0)? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    fn tls13_certificate(
        &self,
        cert: &CertificateDer<'_>,
        index: usize,
    ) -> Result<Option<Vec<u8>>, AlertDescription> {
        let parsed = OwnedX509::parse_der(cert.as_ref());
        let x509 = parsed.as_ref().map_or(ptr::null_mut(), |x| x.borrow_ref());
        for reg in &self.regs {
            if reg.context & SSL_EXT_CLIENT_HELLO == 0
                || reg.context & SSL_EXT_TLS1_3_CERTIFICATE == 0
                || reg.context & SSL_EXT_TLS1_2_AND_BELOW_ONLY != 0
            {
                continue;
            }
            if let Some(bytes) = call_add(reg, SSL_EXT_TLS1_3_CERTIFICATE, x509, index)? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }
}

/// Shows the extension of the ClientHello, which is `data`, to the parse callbacks, as
/// `custom_ext_parse` does. The application must hold no borrow of the `SSL`.
pub fn parse(regs: &[Registration], tls13: bool, data: &[u8]) -> Result<(), Refusal> {
    for reg in regs {
        let relevant = reg.context & SSL_EXT_CLIENT_HELLO != 0
            && match tls13 {
                true => reg.context & SSL_EXT_TLS1_2_AND_BELOW_ONLY == 0,
                false => reg.context & SSL_EXT_TLS1_3_ONLY == 0,
            };
        let Some(callback) = reg.parse.filter(|_| relevant) else {
            continue;
        };
        let ssl = SslCallbackContext::ssl_ptr();
        let mut al: c_int = DEFAULT_ALERT;
        // SAFETY: the callback is the application's, with the arguments that OpenSSL gives it. `data`
        // lives until it returns.
        let ret = unsafe {
            match callback {
                Parse::Old(cb) => cb(
                    ssl,
                    SCT_EXTENSION,
                    data.as_ptr(),
                    data.len(),
                    &mut al,
                    reg.parse_arg,
                ),
                Parse::Ex(cb) => cb(
                    ssl,
                    SCT_EXTENSION,
                    SSL_EXT_CLIENT_HELLO,
                    data.as_ptr(),
                    data.len(),
                    ptr::null_mut(),
                    0,
                    &mut al,
                    reg.parse_arg,
                ),
            }
        };
        if ret <= 0 {
            return Err(Refusal::Fatal(
                Error::ssl(error::BAD_EXTENSION),
                AlertDescription::from(al as u8),
            ));
        }
    }
    Ok(())
}

/// Calls the add callback of `reg`, as `custom_ext_add` does. `Ok(None)` when the callback does not
/// send the extension, and `Err` with its alert when it fails.
fn call_add(
    reg: &Registration,
    context: c_uint,
    x509: *mut X509,
    index: usize,
) -> Result<Option<Vec<u8>>, AlertDescription> {
    let Some(add) = reg.add else {
        return Ok(None);
    };
    let ssl = SslCallbackContext::ssl_ptr();
    let mut out: *const c_uchar = ptr::null();
    let mut outlen: usize = 0;
    let mut al: c_int = DEFAULT_ALERT;
    // SAFETY: the callback is the application's, with the arguments that OpenSSL gives it. Its
    // output is read only while the callback has not freed it.
    let ret = unsafe {
        match add {
            Add::Empty => 1,
            Add::Old(cb) => cb(ssl, SCT_EXTENSION, &mut out, &mut outlen, &mut al, reg.arg),
            Add::Ex(cb) => cb(
                ssl,
                SCT_EXTENSION,
                context,
                &mut out,
                &mut outlen,
                x509,
                index,
                &mut al,
                reg.arg,
            ),
        }
    };
    if ret < 0 {
        // SSLfatal(al, SSL_R_CALLBACK_FAILED): the reason is queued, and the alert goes out.
        Error::ssl(error::CALLBACK_FAILED).raise();
        return Err(AlertDescription::from(al as u8));
    }
    if ret == 0 {
        return Ok(None);
    }
    // As OpenSSL's WPACKET: a length above 16 bits fails, and so does bytes with no pointer. Then the
    // free callback still runs, as in `custom_ext_add`, and the handshake fails with an internal error.
    let fits = outlen <= usize::from(u16::MAX) && (outlen == 0 || !out.is_null());
    // SAFETY: the callback said it made `outlen` bytes at `out`, as OpenSSL reads them, when they fit.
    let bytes = unsafe {
        if !fits {
            None
        } else if outlen == 0 {
            Some(Vec::new())
        } else {
            Some(core::slice::from_raw_parts(out, outlen).to_vec())
        }
    };
    // SAFETY: as above. The free callback is called once, after the bytes are copied.
    unsafe {
        match reg.free {
            Some(Free::Old(cb)) => cb(ssl, SCT_EXTENSION, out, reg.arg),
            Some(Free::Ex(cb)) => cb(ssl, SCT_EXTENSION, context, out, reg.arg),
            None => {}
        }
    }
    match bytes {
        Some(bytes) => Ok(Some(bytes)),
        None => {
            Error::ssl(error::INTERNAL_ERROR).raise();
            Err(AlertDescription::InternalError)
        }
    }
}
