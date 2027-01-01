//! `BIO_f_ssl`: a filter that encrypts what goes through it, using an `SSL`.
//!
//! This follows OpenSSL's `ssl/bio_ssl.c`, except that nothing renegotiates.

use core::ffi::CStr;

use crate::constants::{
    SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE, SSL_ERROR_WANT_X509_LOOKUP, SSL_ERROR_ZERO_RETURN,
};
use crate::libcrypto::bio_ref::{self, BioRef, OwnedBio};
use crate::libcrypto::types::{bio_method_st, BIO_info_cb, BIO, BIO_METHOD};

use super::dup::_SSL_dup;
use super::*;
use crate::entry::small::_SSL_clear;

const BIO_TYPE_SSL: c_int = 0x0200 | 7;
const CLOSE: c_long = 1;

const FLAG_READ: c_int = 1;
const FLAG_WRITE: c_int = 2;
const FLAG_SPECIAL: c_int = 4;
const FLAG_RETRY: c_int = 8;
const FLAG_IN_EOF: c_int = 0x800;

const RETRY_X509_LOOKUP: c_int = 1;

static SSL_BIO_METHOD: bio_method_st = bio_method_st {
    type_: BIO_TYPE_SSL,
    name: c"ssl".as_ptr(),
    bwrite: Some(write),
    bwrite_old: None,
    bread: Some(read),
    bread_old: None,
    bputs: Some(puts),
    bgets: None,
    ctrl: Some(ctrl),
    create: Some(create),
    destroy: Some(destroy),
    callback_ctrl: Some(callback_ctrl),
    bsendmmsg: None,
    brecvmmsg: None,
};

/// What the data pointer of the `BIO` points to.
struct Data {
    ssl: *mut SSL,
    /// Only for the application to read back.
    renegotiate_bytes: c_long,
    renegotiate_timeout: c_long,
}

/// The `SSL` of a `BIO` with our method, or null.
fn ssl_of(bio: BioRef) -> *mut SSL {
    // SAFETY: `create` sets the data, and `destroy` clears it.
    unsafe {
        bio.data()
            .cast::<Data>()
            .as_ref()
            .map_or(ptr::null_mut(), |data| data.ssl)
    }
}

fn clear_retry(bio: BioRef) {
    bio.clear_flags(FLAG_READ | FLAG_WRITE | FLAG_SPECIAL | FLAG_RETRY);
    bio.set_retry_reason(0);
}

/// Tell the user of the `BIO` whether to try again, after an operation returned `ret`.
fn set_retry(bio: BioRef, ssl: *mut SSL, ret: c_int) {
    let flags = match _SSL_get_error(ssl, ret) {
        SSL_ERROR_WANT_READ => FLAG_READ,
        SSL_ERROR_WANT_WRITE => FLAG_WRITE,
        SSL_ERROR_WANT_X509_LOOKUP => {
            bio.set_retry_reason(RETRY_X509_LOOKUP);
            FLAG_SPECIAL
        }
        SSL_ERROR_ZERO_RETURN => {
            bio.set_flags(FLAG_IN_EOF);
            return;
        }
        _ => return,
    };
    bio.set_flags(flags | FLAG_RETRY);
}

unsafe extern "C" fn create(bio: *mut BIO) -> c_int {
    // SAFETY: libcrypto passes the BIO that it is creating.
    let bio = unsafe { BioRef::new(bio) };
    let data = Box::new(Data {
        ssl: ptr::null_mut(),
        renegotiate_bytes: 0,
        renegotiate_timeout: 0,
    });
    bio.set_init(false);
    bio.set_data(Box::into_raw(data).cast());
    bio.clear_flags(!0);
    C_INT_SUCCESS
}

unsafe extern "C" fn destroy(bio: *mut BIO) -> c_int {
    if bio.is_null() {
        return 0;
    }
    // SAFETY: libcrypto passes a BIO that has our method, and it is not null.
    let bio = unsafe { BioRef::new(bio) };
    unsafe {
        let ssl = ssl_of(bio);
        if bio.shutdown() != 0 {
            if !ssl.is_null() && _SSL_in_init(ssl) == 0 {
                _SSL_shutdown(ssl);
            }
            if bio.is_init() {
                _SSL_free(ssl);
            }
            bio.clear_flags(!0);
            bio.set_init(false);
        }
        let data = bio.data().cast::<Data>();
        bio.set_data(ptr::null_mut());
        if !data.is_null() {
            drop(Box::from_raw(data));
        }
    }
    C_INT_SUCCESS
}

unsafe extern "C" fn read(bio: *mut BIO, buf: *mut c_char, len: usize, got: *mut usize) -> c_int {
    if buf.is_null() {
        return 0;
    }
    // SAFETY: libcrypto passes the BIO that it reads from.
    let bio = unsafe { BioRef::new(bio) };
    let ssl = ssl_of(bio);
    clear_retry(bio);
    bio.clear_flags(FLAG_IN_EOF);
    let ret = _SSL_read(ssl, buf.cast(), c_int::try_from(len).unwrap_or(c_int::MAX));
    set_retry(bio, ssl, ret);
    count(ret, got)
}

unsafe extern "C" fn write(
    bio: *mut BIO,
    buf: *const c_char,
    len: usize,
    written: *mut usize,
) -> c_int {
    if buf.is_null() {
        return 0;
    }
    // SAFETY: libcrypto passes the BIO that it writes to.
    let bio = unsafe { BioRef::new(bio) };
    let ssl = ssl_of(bio);
    clear_retry(bio);
    let ret = _SSL_write(ssl, buf.cast(), c_int::try_from(len).unwrap_or(c_int::MAX));
    set_retry(bio, ssl, ret);
    count(ret, written)
}

/// Return a number of bytes, or a failure, the way `BIO` methods do.
fn count(ret: c_int, done: *mut usize) -> c_int {
    if ret <= 0 {
        return ret;
    }
    unsafe { *done = ret as usize };
    1
}

unsafe extern "C" fn puts(bio: *mut BIO, text: *const c_char) -> c_int {
    // SAFETY: libcrypto passes the BIO, and a string that ends with a zero.
    let bio = unsafe { BioRef::new(bio) };
    let bytes = unsafe { CStr::from_ptr(text) }.to_bytes();
    match c_int::try_from(bytes.len()) {
        Ok(_) => bio.write(bytes),
        Err(_) => -1,
    }
}

unsafe extern "C" fn ctrl(bio: *mut BIO, cmd: c_int, num: c_long, arg: *mut c_void) -> c_long {
    const RESET: c_int = 1;
    const EOF: c_int = 2;
    const INFO: c_int = 3;
    const PUSH: c_int = 6;
    const POP: c_int = 7;
    const GET_CLOSE: c_int = 8;
    const SET_CLOSE: c_int = 9;
    const PENDING: c_int = 10;
    const FLUSH: c_int = 11;
    const DUP: c_int = 12;
    const WPENDING: c_int = 13;
    const SET_CALLBACK: c_int = 14;
    const DO_STATE_MACHINE: c_int = 101;
    const SET_SSL: c_int = 109;
    const GET_SSL: c_int = 110;
    const SSL_MODE: c_int = 119;
    const SET_RENEGOTIATE_BYTES: c_int = 125;
    const GET_NUM_RENEGOTIATES: c_int = 126;
    const SET_RENEGOTIATE_TIMEOUT: c_int = 127;

    // SAFETY: libcrypto calls this with its BIO, which has our method.
    let bio = unsafe { BioRef::new(bio) };
    let ssl = ssl_of(bio);
    if ssl.is_null() && cmd != SET_SSL {
        return 0;
    }
    // SAFETY: libcrypto calls this with a `BIO` that has our method, and arguments that go with
    // `cmd`. No borrow of the `SSL` is held here.
    unsafe {
        let next = bio.next();
        match cmd {
            RESET => {
                _SSL_shutdown(ssl);
                if _SSL_clear(ssl) == 0 {
                    return 0;
                }
                let below = match next {
                    None => BioRef::from_nullable(_SSL_get_rbio(ssl)),
                    below => below,
                };
                match below {
                    None => 1,
                    Some(below) => below.ctrl(cmd, num, arg),
                }
            }
            INFO | SET_CALLBACK | GET_NUM_RENEGOTIATES => 0,
            SSL_MODE => {
                match num {
                    0 => _SSL_set_accept_state(ssl),
                    _ => _SSL_set_connect_state(ssl),
                }
                1
            }
            SET_RENEGOTIATE_TIMEOUT | SET_RENEGOTIATE_BYTES => {
                let data = &mut *bio.data().cast::<Data>();
                match cmd {
                    SET_RENEGOTIATE_TIMEOUT => {
                        let num = if num < 60 { 5 } else { num };
                        mem::replace(&mut data.renegotiate_timeout, num)
                    }
                    _ if num >= 512 => mem::replace(&mut data.renegotiate_bytes, num),
                    _ => data.renegotiate_bytes,
                }
            }
            SET_SSL => {
                if !ssl.is_null() {
                    destroy(bio.as_ptr());
                    create(bio.as_ptr());
                }
                bio.set_shutdown(num as c_int);
                let ssl = arg.cast::<SSL>();
                (*bio.data().cast::<Data>()).ssl = ssl;
                if let Some(below) = BioRef::from_nullable(_SSL_get_rbio(ssl)) {
                    if !below.up_ref() {
                        return 0;
                    }
                    if let Some(next) = next {
                        below.push(next);
                    }
                    bio.set_next(below);
                }
                bio.set_init(true);
                1
            }
            GET_SSL => {
                if arg.is_null() {
                    return 0;
                }
                *arg.cast::<*mut SSL>() = ssl;
                1
            }
            GET_CLOSE => bio.shutdown().into(),
            SET_CLOSE => {
                bio.set_shutdown(num as c_int);
                1
            }
            PENDING => match _SSL_pending(ssl) {
                0 => bio_ref::ctrl_opt(
                    BioRef::from_nullable(_SSL_get_rbio(ssl)),
                    cmd,
                    0,
                    ptr::null_mut(),
                ),
                pending => pending.into(),
            },
            WPENDING => bio_ref::ctrl_opt(BioRef::from_nullable(_SSL_get_wbio(ssl)), cmd, num, arg),
            FLUSH => {
                clear_retry(bio);
                let ret =
                    bio_ref::ctrl_opt(BioRef::from_nullable(_SSL_get_wbio(ssl)), cmd, num, arg);
                bio.copy_next_retry();
                ret
            }
            PUSH => {
                if let Some(next) = next {
                    if next.as_ptr() != _SSL_get_rbio(ssl) {
                        if !next.up_ref() {
                            return 0;
                        }
                        _SSL_set_bio(ssl, next.as_ptr(), next.as_ptr());
                    }
                }
                1
            }
            POP => {
                if bio.as_ptr().cast() == arg {
                    _SSL_set_bio(ssl, ptr::null_mut(), ptr::null_mut());
                }
                1
            }
            DO_STATE_MACHINE => {
                clear_retry(bio);
                let ret = _SSL_do_handshake(ssl);
                set_retry(bio, ssl, ret);
                ret.into()
            }
            DUP => {
                // As in `bio_ssl.c`: the new `BIO` gets a copy of this `SSL`, and the counters.
                let target = BioRef::from_nullable(arg.cast())
                    .map_or(ptr::null_mut(), |target| target.data().cast::<Data>());
                if ssl.is_null() || target.is_null() {
                    return 0;
                }
                let copy = _SSL_dup(ssl);
                if copy.is_null() {
                    return 0;
                }
                let source = bio.data().cast::<Data>();
                let (bytes, timeout) = ((*source).renegotiate_bytes, (*source).renegotiate_timeout);
                let old = mem::replace(&mut (*target).ssl, copy);
                _SSL_free(old);
                (*target).renegotiate_bytes = bytes;
                (*target).renegotiate_timeout = timeout;
                1
            }
            EOF if bio.test_flags(FLAG_IN_EOF) => 1,
            _ => bio_ref::ctrl_opt(BioRef::from_nullable(_SSL_get_rbio(ssl)), cmd, num, arg),
        }
    }
}

unsafe extern "C" fn callback_ctrl(bio: *mut BIO, cmd: c_int, callback: BIO_info_cb) -> c_long {
    const SET_CALLBACK: c_int = 14;
    // SAFETY: libcrypto calls this with its BIO.
    let bio = unsafe { BioRef::new(bio) };
    let ssl = ssl_of(bio);
    match cmd {
        SET_CALLBACK if !ssl.is_null() => unsafe {
            // SAFETY: the read BIO is null or valid, and `callback` is as libcrypto passed it.
            bio_ref::callback_ctrl_opt(BioRef::from_nullable(_SSL_get_rbio(ssl)), cmd, callback)
        },
        _ => 0,
    }
}

entry! {
    pub fn _BIO_f_ssl() -> *const BIO_METHOD {
        &SSL_BIO_METHOD
    }
}

entry! {
    pub fn _BIO_new_ssl(ctx: *mut SSL_CTX, client: c_int) -> *mut BIO {
        const SET_SSL: c_int = 109;
        // SAFETY: the method is static, so it stays valid as long as the BIO does.
        let Some(bio) = (unsafe { OwnedBio::new(&SSL_BIO_METHOD) }) else {
            return ptr::null_mut();
        };
        let ssl = _SSL_new(ctx);
        if ssl.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: `ssl` is new, and the BIO has our method.
        unsafe {
            match client {
                0 => _SSL_set_accept_state(ssl),
                _ => _SSL_set_connect_state(ssl),
            }
            bio.borrow().ctrl(SET_SSL, CLOSE, ssl.cast());
        }
        bio.into_raw()
    }
}

entry! {
    pub fn _BIO_new_ssl_connect(ctx: *mut SSL_CTX) -> *mut BIO {
        // SAFETY: the method is libcrypto's, and it stays valid.
        let Some(connect) = (unsafe { OwnedBio::new(bio_ref::connect_method()) }) else {
            return ptr::null_mut();
        };
        // SAFETY: `_BIO_new_ssl` gives one reference, which is not used elsewhere.
        let Some(ssl) = (unsafe { OwnedBio::from_owned(_BIO_new_ssl(ctx, 1)) }) else {
            return ptr::null_mut();
        };
        // The chain takes the reference to `connect`.
        ssl.borrow().push(connect.release());
        ssl.into_raw()
    }
}

entry! {
    pub fn _BIO_new_buffer_ssl_connect(ctx: *mut SSL_CTX) -> *mut BIO {
        // SAFETY: the method is libcrypto's, and it stays valid.
        let Some(buffer) = (unsafe { OwnedBio::new(bio_ref::buffer_method()) }) else {
            return ptr::null_mut();
        };
        // SAFETY: `_BIO_new_ssl_connect` gives one reference, which is not used elsewhere.
        let Some(ssl) = (unsafe { OwnedBio::from_owned(_BIO_new_ssl_connect(ctx)) }) else {
            return ptr::null_mut();
        };
        // The chain takes the reference to `ssl`.
        buffer.borrow().push(ssl.release());
        buffer.into_raw()
    }
}

entry! {
    pub fn _BIO_ssl_copy_session_id(to: *mut BIO, from: *mut BIO) -> c_int {
        // SAFETY: `to` and `from` are null or valid BIOs, as the caller passes them.
        let (to, from) = unsafe {
            (
                bio_ref::find_type(BioRef::from_nullable(to), BIO_TYPE_SSL),
                bio_ref::find_type(BioRef::from_nullable(from), BIO_TYPE_SSL),
            )
        };
        let (Some(to), Some(from)) = (to, from) else {
            return 0;
        };
        let (to, from) = (ssl_of(to), ssl_of(from));
        if to.is_null() || from.is_null() {
            return 0;
        }
        _SSL_copy_session_id(to, from)
    }
}

entry! {
    pub fn _BIO_ssl_shutdown(bio: *mut BIO) {
        // SAFETY: `bio` is null or a valid BIO, as the caller passes it.
        let mut bio = unsafe { BioRef::from_nullable(bio) };
        while let Some(current) = bio {
            if current.method_type() == BIO_TYPE_SSL {
                let ssl = ssl_of(current);
                if !ssl.is_null() {
                    _SSL_shutdown(ssl);
                }
            }
            bio = current.next();
        }
    }
}
