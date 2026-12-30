//! The pre-shared key functions of OpenSSL. The keys are used for TLS 1.3 only, by `crate::psk`.
//!
//! A connection that ends up with TLS 1.2 does not use them. The identity and hint getters return
//! NULL, as OpenSSL does for TLS 1.3, which never sends an identity or a hint.

use core::ffi::{c_char, c_int, c_uchar, c_uint};
use core::ptr;
use std::ffi::CString;

use openssl_sys::EVP_MD;

use super::*;
use crate::error::{self, Error};
use crate::ffi::{clone_arc, cstr_from_ptr};
use crate::psk::PSK_MAX_IDENTITY_LEN;
use crate::session;

/// The longest master key, `TLS13_MAX_RESUMPTION_PSK_LENGTH` in OpenSSL.
const MAX_MASTER_KEY_LENGTH: usize = 512;

pub type SSL_psk_client_cb_func = Option<
    unsafe extern "C" fn(
        ssl: *mut SSL,
        hint: *const c_char,
        identity: *mut c_char,
        max_identity_len: c_uint,
        psk: *mut c_uchar,
        max_psk_len: c_uint,
    ) -> c_uint,
>;

pub type SSL_psk_server_cb_func = Option<
    unsafe extern "C" fn(
        ssl: *mut SSL,
        identity: *const c_char,
        psk: *mut c_uchar,
        max_psk_len: c_uint,
    ) -> c_uint,
>;

pub type SSL_psk_find_session_cb_func = Option<
    unsafe extern "C" fn(
        ssl: *mut SSL,
        identity: *const c_uchar,
        identity_len: usize,
        sess: *mut *mut SSL_SESSION,
    ) -> c_int,
>;

pub type SSL_psk_use_session_cb_func = Option<
    unsafe extern "C" fn(
        ssl: *mut SSL,
        md: *const EVP_MD,
        id: *mut *const c_uchar,
        idlen: *mut usize,
        sess: *mut *mut SSL_SESSION,
    ) -> c_int,
>;

entry! {
    pub fn _SSL_CTX_set_psk_client_callback(ctx: *mut SSL_CTX, callback: SSL_psk_client_cb_func) {
        let ctx = try_clone_arc!(ctx);
        ctx.get_mut().psk_client.client = callback;
    }
}

entry! {
    pub fn _SSL_set_psk_client_callback(ssl: *mut SSL, callback: SSL_psk_client_cb_func) {
        let ssl = try_clone_arc!(ssl);
        ssl.get_mut().psk_client.client = callback;
    }
}

entry! {
    pub fn _SSL_CTX_set_psk_server_callback(ctx: *mut SSL_CTX, callback: SSL_psk_server_cb_func) {
        let ctx = try_clone_arc!(ctx);
        ctx.get_mut().psk_server.server = callback;
    }
}

entry! {
    pub fn _SSL_set_psk_server_callback(ssl: *mut SSL, callback: SSL_psk_server_cb_func) {
        let ssl = try_clone_arc!(ssl);
        ssl.get_mut().psk_server.server = callback;
    }
}

entry! {
    pub fn _SSL_CTX_set_psk_use_session_callback(
        ctx: *mut SSL_CTX,
        callback: SSL_psk_use_session_cb_func,
    ) {
        let ctx = try_clone_arc!(ctx);
        ctx.get_mut().psk_client.use_session = callback;
    }
}

entry! {
    pub fn _SSL_set_psk_use_session_callback(ssl: *mut SSL, callback: SSL_psk_use_session_cb_func) {
        let ssl = try_clone_arc!(ssl);
        ssl.get_mut().psk_client.use_session = callback;
    }
}

entry! {
    pub fn _SSL_CTX_set_psk_find_session_callback(
        ctx: *mut SSL_CTX,
        callback: SSL_psk_find_session_cb_func,
    ) {
        let ctx = try_clone_arc!(ctx);
        ctx.get_mut().psk_server.find_session = callback;
    }
}

entry! {
    pub fn _SSL_set_psk_find_session_callback(
        ssl: *mut SSL,
        callback: SSL_psk_find_session_cb_func,
    ) {
        let ssl = try_clone_arc!(ssl);
        ssl.get_mut().psk_server.find_session = callback;
    }
}

/// The identity hint that `SSL_use_psk_identity_hint` keeps: none for NULL, and an error if it is
/// longer than an identity may be.
fn identity_hint(hint: *const c_char) -> Result<Option<CString>, Error> {
    let Some(hint) = cstr_from_ptr(hint) else {
        return Ok(None);
    };
    if hint.to_bytes().len() > PSK_MAX_IDENTITY_LEN {
        return Err(Error::ssl(error::DATA_LENGTH_TOO_LONG));
    }
    Ok(Some(hint.to_owned()))
}

entry! {
    pub fn _SSL_CTX_use_psk_identity_hint(ctx: *mut SSL_CTX, hint: *const c_char) -> c_int {
        let ctx = try_clone_arc!(ctx, 0);
        match identity_hint(hint) {
            Ok(hint) => {
                ctx.get_mut().psk_hint = hint;
                C_INT_SUCCESS
            }
            Err(error) => error.raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_use_psk_identity_hint(ssl: *mut SSL, hint: *const c_char) -> c_int {
        // OpenSSL returns 0 for NULL without an error.
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        match identity_hint(hint) {
            Ok(hint) => {
                ssl.get_mut().psk_hint = hint;
                C_INT_SUCCESS
            }
            Err(error) => error.raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_get_psk_identity_hint(_ssl: *const SSL) -> *const c_char {
        ptr::null()
    }
}

entry! {
    pub fn _SSL_get_psk_identity(_ssl: *const SSL) -> *const c_char {
        ptr::null()
    }
}

entry! {
    pub fn _SSL_SESSION_set1_master_key(
        sess: *mut SSL_SESSION,
        key: *const c_uchar,
        len: usize,
    ) -> c_int {
        let sess = try_clone_arc!(sess, 0);
        if len > MAX_MASTER_KEY_LENGTH {
            return 0;
        }
        let key = match len {
            0 => Vec::new(),
            _ => try_slice!(key, len, 0).to_vec(),
        };
        let mut sess = sess.get_mut();
        if let Some(mut old) = sess.extra.application_master_key.replace(key) {
            session::wipe(&mut old);
        }
        C_INT_SUCCESS
    }
}
