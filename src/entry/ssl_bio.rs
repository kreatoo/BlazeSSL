//! `BIO_f_ssl`: a filter that encrypts what goes through it, using an `SSL`.
//!
//! This follows OpenSSL's `ssl/bio_ssl.c`, except that nothing renegotiates.

use core::ffi::CStr;

use openssl_sys::{
    SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE, SSL_ERROR_WANT_X509_LOOKUP, SSL_ERROR_ZERO_RETURN,
};

use super::dup::_SSL_dup;
use super::*;
use crate::bio::{bio_method_st, BIO_info_cb, BIO, BIO_METHOD};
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
fn ssl_of(bio: *mut BIO) -> *mut SSL {
    // SAFETY: `create` sets the data, and `destroy` clears it.
    unsafe {
        BIO_get_data(bio)
            .cast::<Data>()
            .as_ref()
            .map_or(ptr::null_mut(), |data| data.ssl)
    }
}

fn clear_retry(bio: *mut BIO) {
    unsafe {
        BIO_clear_flags(bio, FLAG_READ | FLAG_WRITE | FLAG_SPECIAL | FLAG_RETRY);
        BIO_set_retry_reason(bio, 0);
    }
}

/// Tell the user of the `BIO` whether to try again, after an operation returned `ret`.
fn set_retry(bio: *mut BIO, ssl: *mut SSL, ret: c_int) {
    let flags = match _SSL_get_error(ssl, ret) {
        SSL_ERROR_WANT_READ => FLAG_READ,
        SSL_ERROR_WANT_WRITE => FLAG_WRITE,
        SSL_ERROR_WANT_X509_LOOKUP => {
            unsafe { BIO_set_retry_reason(bio, RETRY_X509_LOOKUP) };
            FLAG_SPECIAL
        }
        SSL_ERROR_ZERO_RETURN => {
            unsafe { BIO_set_flags(bio, FLAG_IN_EOF) };
            return;
        }
        _ => return,
    };
    unsafe { BIO_set_flags(bio, flags | FLAG_RETRY) };
}

unsafe extern "C" fn create(bio: *mut BIO) -> c_int {
    let data = Box::new(Data {
        ssl: ptr::null_mut(),
        renegotiate_bytes: 0,
        renegotiate_timeout: 0,
    });
    unsafe {
        BIO_set_init(bio, 0);
        BIO_set_data(bio, Box::into_raw(data).cast());
        BIO_clear_flags(bio, !0);
    }
    C_INT_SUCCESS
}

unsafe extern "C" fn destroy(bio: *mut BIO) -> c_int {
    if bio.is_null() {
        return 0;
    }
    unsafe {
        let ssl = ssl_of(bio);
        if BIO_get_shutdown(bio) != 0 {
            if !ssl.is_null() && _SSL_in_init(ssl) == 0 {
                _SSL_shutdown(ssl);
            }
            if BIO_get_init(bio) != 0 {
                _SSL_free(ssl);
            }
            BIO_clear_flags(bio, !0);
            BIO_set_init(bio, 0);
        }
        let data = BIO_get_data(bio).cast::<Data>();
        BIO_set_data(bio, ptr::null_mut());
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
    let ssl = ssl_of(bio);
    clear_retry(bio);
    unsafe { BIO_clear_flags(bio, FLAG_IN_EOF) };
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
    unsafe {
        match c_int::try_from(CStr::from_ptr(text).count_bytes()) {
            Ok(len) => BIO_write(bio, text.cast(), len),
            Err(_) => -1,
        }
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

    let ssl = ssl_of(bio);
    if ssl.is_null() && cmd != SET_SSL {
        return 0;
    }
    // SAFETY: libcrypto calls this with a `BIO` that has our method, and arguments that go with
    // `cmd`. No borrow of the `SSL` is held here.
    unsafe {
        let next = BIO_next(bio);
        match cmd {
            RESET => {
                _SSL_shutdown(ssl);
                if _SSL_clear(ssl) == 0 {
                    return 0;
                }
                let below = match next.is_null() {
                    true => _SSL_get_rbio(ssl),
                    false => next,
                };
                match below.is_null() {
                    true => 1,
                    false => BIO_ctrl(below, cmd, num, arg),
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
                let data = &mut *BIO_get_data(bio).cast::<Data>();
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
                    destroy(bio);
                    create(bio);
                }
                BIO_set_shutdown(bio, num as c_int);
                let ssl = arg.cast::<SSL>();
                (*BIO_get_data(bio).cast::<Data>()).ssl = ssl;
                let below = _SSL_get_rbio(ssl);
                if !below.is_null() {
                    if BIO_up_ref(below) == 0 {
                        return 0;
                    }
                    if !next.is_null() {
                        BIO_push(below, next);
                    }
                    BIO_set_next(bio, below);
                }
                BIO_set_init(bio, 1);
                1
            }
            GET_SSL => {
                if arg.is_null() {
                    return 0;
                }
                *arg.cast::<*mut SSL>() = ssl;
                1
            }
            GET_CLOSE => BIO_get_shutdown(bio).into(),
            SET_CLOSE => {
                BIO_set_shutdown(bio, num as c_int);
                1
            }
            PENDING => match _SSL_pending(ssl) {
                0 => BIO_ctrl(_SSL_get_rbio(ssl), cmd, 0, ptr::null_mut()),
                pending => pending.into(),
            },
            WPENDING => BIO_ctrl(_SSL_get_wbio(ssl), cmd, num, arg),
            FLUSH => {
                clear_retry(bio);
                let ret = BIO_ctrl(_SSL_get_wbio(ssl), cmd, num, arg);
                BIO_copy_next_retry(bio);
                ret
            }
            PUSH => {
                if !next.is_null() && next != _SSL_get_rbio(ssl) {
                    if BIO_up_ref(next) == 0 {
                        return 0;
                    }
                    _SSL_set_bio(ssl, next, next);
                }
                1
            }
            POP => {
                if bio.cast() == arg {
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
                let target = BIO_get_data(arg.cast::<BIO>()).cast::<Data>();
                if ssl.is_null() || target.is_null() {
                    return 0;
                }
                let copy = _SSL_dup(ssl);
                if copy.is_null() {
                    return 0;
                }
                let source = BIO_get_data(bio).cast::<Data>();
                let (bytes, timeout) = ((*source).renegotiate_bytes, (*source).renegotiate_timeout);
                let old = mem::replace(&mut (*target).ssl, copy);
                _SSL_free(old);
                (*target).renegotiate_bytes = bytes;
                (*target).renegotiate_timeout = timeout;
                1
            }
            EOF if BIO_test_flags(bio, FLAG_IN_EOF) != 0 => 1,
            _ => BIO_ctrl(_SSL_get_rbio(ssl), cmd, num, arg),
        }
    }
}

unsafe extern "C" fn callback_ctrl(bio: *mut BIO, cmd: c_int, callback: BIO_info_cb) -> c_long {
    const SET_CALLBACK: c_int = 14;
    let ssl = ssl_of(bio);
    match cmd {
        SET_CALLBACK if !ssl.is_null() => unsafe {
            BIO_callback_ctrl(_SSL_get_rbio(ssl), cmd, callback)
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
        unsafe {
            let bio = BIO_new(&SSL_BIO_METHOD);
            if bio.is_null() {
                return ptr::null_mut();
            }
            let ssl = _SSL_new(ctx);
            if ssl.is_null() {
                BIO_free(bio);
                return ptr::null_mut();
            }
            match client {
                0 => _SSL_set_accept_state(ssl),
                _ => _SSL_set_connect_state(ssl),
            }
            BIO_ctrl(bio, SET_SSL, CLOSE, ssl.cast());
            bio
        }
    }
}

entry! {
    pub fn _BIO_new_ssl_connect(ctx: *mut SSL_CTX) -> *mut BIO {
        unsafe {
            let connect = BIO_new(BIO_s_connect());
            if connect.is_null() {
                return ptr::null_mut();
            }
            let ssl = _BIO_new_ssl(ctx, 1);
            if ssl.is_null() {
                BIO_free(connect);
                return ptr::null_mut();
            }
            BIO_push(ssl, connect)
        }
    }
}

entry! {
    pub fn _BIO_new_buffer_ssl_connect(ctx: *mut SSL_CTX) -> *mut BIO {
        unsafe {
            let buffer = BIO_new(BIO_f_buffer());
            if buffer.is_null() {
                return ptr::null_mut();
            }
            let ssl = _BIO_new_ssl_connect(ctx);
            if ssl.is_null() {
                BIO_free(buffer);
                return ptr::null_mut();
            }
            BIO_push(buffer, ssl)
        }
    }
}

entry! {
    pub fn _BIO_ssl_copy_session_id(to: *mut BIO, from: *mut BIO) -> c_int {
        let (to, from) = unsafe {
            (
                BIO_find_type(to, BIO_TYPE_SSL),
                BIO_find_type(from, BIO_TYPE_SSL),
            )
        };
        if to.is_null() || from.is_null() {
            return 0;
        }
        let (to, from) = (ssl_of(to), ssl_of(from));
        if to.is_null() || from.is_null() {
            return 0;
        }
        _SSL_copy_session_id(to, from)
    }
}

entry! {
    pub fn _BIO_ssl_shutdown(bio: *mut BIO) {
        let mut bio = bio;
        while !bio.is_null() {
            if unsafe { BIO_method_type(bio) } == BIO_TYPE_SSL {
                let ssl = ssl_of(bio);
                if !ssl.is_null() {
                    _SSL_shutdown(ssl);
                }
            }
            bio = unsafe { BIO_next(bio) };
        }
    }
}

extern "C" {
    fn BIO_new(method: *const BIO_METHOD) -> *mut BIO;
    fn BIO_free(bio: *mut BIO) -> c_int;
    fn BIO_up_ref(bio: *mut BIO) -> c_int;
    fn BIO_push(bio: *mut BIO, next: *mut BIO) -> *mut BIO;
    fn BIO_next(bio: *mut BIO) -> *mut BIO;
    fn BIO_set_next(bio: *mut BIO, next: *mut BIO);
    fn BIO_find_type(bio: *mut BIO, kind: c_int) -> *mut BIO;
    fn BIO_method_type(bio: *const BIO) -> c_int;
    fn BIO_get_data(bio: *mut BIO) -> *mut c_void;
    fn BIO_set_data(bio: *mut BIO, data: *mut c_void);
    fn BIO_get_init(bio: *mut BIO) -> c_int;
    fn BIO_set_init(bio: *mut BIO, init: c_int);
    fn BIO_get_shutdown(bio: *mut BIO) -> c_int;
    fn BIO_set_shutdown(bio: *mut BIO, shut: c_int);
    fn BIO_set_flags(bio: *mut BIO, flags: c_int);
    fn BIO_clear_flags(bio: *mut BIO, flags: c_int);
    fn BIO_test_flags(bio: *const BIO, flags: c_int) -> c_int;
    fn BIO_set_retry_reason(bio: *mut BIO, reason: c_int);
    fn BIO_copy_next_retry(bio: *mut BIO);
    fn BIO_write(bio: *mut BIO, data: *const c_void, len: c_int) -> c_int;
    fn BIO_ctrl(bio: *mut BIO, cmd: c_int, num: c_long, arg: *mut c_void) -> c_long;
    fn BIO_callback_ctrl(bio: *mut BIO, cmd: c_int, callback: BIO_info_cb) -> c_long;
    fn BIO_s_connect() -> *const BIO_METHOD;
    fn BIO_f_buffer() -> *const BIO_METHOD;
}
