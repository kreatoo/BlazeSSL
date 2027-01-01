//! The RFC 7250 functions: certificate type lists, the negotiated types, and the raw public key of the
//! peer. OpenSSL's behaviour is in `ssl/ssl_lib.c`. See `src/rpk.rs` for the libcrypto side.

use super::*;
use crate::libcrypto::store_ctx::checks_raw_keys;
use crate::rpk;

/// The error for a function of raw public keys on a libcrypto that has none of them.
fn unsupported() -> c_int {
    Error::not_supported("raw public keys need OpenSSL 3.2 or later")
        .raise()
        .into()
}

/// The list that a `set1` call stores. `Some(None)` clears it, as a NULL list with length 0 does.
/// `None` refuses the list.
fn list_arg(val: *const u8, len: usize) -> Option<Option<Vec<u8>>> {
    if val.is_null() {
        return (len == 0).then_some(None);
    }
    if len == 0 {
        return None;
    }
    // SAFETY: the caller passes `len` readable bytes at `val`, as OpenSSL reads them.
    let bytes = unsafe { core::slice::from_raw_parts(val, len) };
    rpk::valid_list(bytes).then(|| Some(bytes.to_vec()))
}

/// The `get0` output for a list: the pointer and the length, or NULL and 0.
fn list_out(list: Option<&Vec<u8>>, out: *mut *mut u8, out_len: *mut usize) -> c_int {
    if out.is_null() || out_len.is_null() {
        return 0;
    }
    let (ptr, len) = match list {
        Some(list) => (list.as_ptr().cast_mut(), list.len()),
        None => (ptr::null_mut(), 0),
    };
    // SAFETY: the caller gave writable pointers, which were checked for NULL.
    unsafe {
        *out = ptr;
        *out_len = len;
    }
    1
}

entry! {
    pub fn _SSL_CTX_set1_client_cert_type(ctx: *mut SSL_CTX, val: *const u8, len: usize) -> c_int {
        if !checks_raw_keys() {
            return unsupported();
        }
        let Some(list) = list_arg(val, len) else {
            return 0;
        };
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        ctx.get_mut().client_cert_types = list;
        1
    }
}

entry! {
    pub fn _SSL_CTX_set1_server_cert_type(ctx: *mut SSL_CTX, val: *const u8, len: usize) -> c_int {
        if !checks_raw_keys() {
            return unsupported();
        }
        let Some(list) = list_arg(val, len) else {
            return 0;
        };
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        ctx.get_mut().server_cert_types = list;
        1
    }
}

entry! {
    pub fn _SSL_set1_client_cert_type(ssl: *mut SSL, val: *const u8, len: usize) -> c_int {
        if !checks_raw_keys() {
            return unsupported();
        }
        let Some(list) = list_arg(val, len) else {
            return 0;
        };
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        ssl.get_mut().client_cert_types = list;
        1
    }
}

entry! {
    pub fn _SSL_set1_server_cert_type(ssl: *mut SSL, val: *const u8, len: usize) -> c_int {
        if !checks_raw_keys() {
            return unsupported();
        }
        let Some(list) = list_arg(val, len) else {
            return 0;
        };
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        ssl.get_mut().server_cert_types = list;
        1
    }
}

entry! {
    pub fn _SSL_CTX_get0_client_cert_type(
        ctx: *const SSL_CTX,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        let guard = ctx.get();
        list_out(guard.client_cert_types.as_ref(), out, out_len)
    }
}

entry! {
    pub fn _SSL_CTX_get0_server_cert_type(
        ctx: *const SSL_CTX,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        let guard = ctx.get();
        list_out(guard.server_cert_types.as_ref(), out, out_len)
    }
}

entry! {
    pub fn _SSL_get0_client_cert_type(
        ssl: *const SSL,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let guard = ssl.get();
        list_out(guard.client_cert_types.as_ref(), out, out_len)
    }
}

entry! {
    pub fn _SSL_get0_server_cert_type(
        ssl: *const SSL,
        out: *mut *mut u8,
        out_len: *mut usize,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let guard = ssl.get();
        list_out(guard.server_cert_types.as_ref(), out, out_len)
    }
}

entry! {
    pub fn _SSL_get_negotiated_client_cert_type(ssl: *const SSL) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let guard = ssl.get();
        guard.negotiated_cert_type(false).into()
    }
}

entry! {
    pub fn _SSL_get_negotiated_server_cert_type(ssl: *const SSL) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let guard = ssl.get();
        guard.negotiated_cert_type(true).into()
    }
}

entry! {
    /// A resumed connection sends no certificate, so it has no peer raw key. A connection with raw keys
    /// configured never resumes: the client offers no session and the server stores none (see
    /// `Ssl::raw_keys_configured`). So this getter is null after resumption.
    pub fn _SSL_get0_peer_rpk(ssl: *const SSL) -> *mut EVP_PKEY {
        let Some(ssl) = clone_arc(ssl) else {
            return ptr::null_mut();
        };
        let guard = ssl.get();
        guard.verify_state.peer_rpk_pointer()
    }
}

entry! {
    pub fn _SSL_SESSION_get0_peer_rpk(sess: *const SSL_SESSION) -> *mut EVP_PKEY {
        let Some(sess) = clone_arc(sess) else {
            return ptr::null_mut();
        };
        let guard = sess.get();
        guard.extra.peer_rpk_pointer()
    }
}

entry! {
    pub fn _SSL_add_expected_rpk(ssl: *mut SSL, rpk_key: *mut EVP_PKEY) -> c_int {
        if !checks_raw_keys() {
            return unsupported();
        }
        // OpenSSL gives 0 without an error for a NULL key, and when DANE is not enabled.
        if rpk_key.is_null() {
            return 0;
        }
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        // SAFETY: `rpk_key` is not null (checked above), and the caller keeps its reference.
        let spki = unsafe { EvpPkey::new_incref(rpk_key) }.subject_public_key_info();
        if spki.is_empty() {
            return 0;
        }
        let state = ssl.get().dane.ptr();
        // SAFETY: the DANE state lives as long as the `SSL`, which `ssl` keeps, and no borrow is open.
        if unsafe { (*state).dctx.is_null() } {
            return 0;
        }
        // The key is a DANE-EE record of the whole SubjectPublicKeyInfo: usage 3, selector 1, match 0.
        let added =
            unsafe { crate::libcrypto::dane::tlsa_add(state, 3, 1, 0, spki.as_ptr(), spki.len()) };
        c_int::from(added > 0)
    }
}
