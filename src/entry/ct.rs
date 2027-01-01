//! Certificate Transparency entry points: the validation callbacks, the SCTs of a connection and the
//! log list. The checks are in `src/ct.rs`, and the registrations of extension 18 in `custom_ext.rs`.

use super::*;
use crate::ct;

/// `SSL_R_CUSTOM_EXT_HANDLER_ALREADY_INSTALLED`: a client extension 18 is registered.
const R_CUSTOM_EXT_HANDLER_ALREADY_INSTALLED: c_int = 206;

entry! {
    pub fn _SSL_set_ct_validation_callback(
        ssl: *mut SSL,
        cb: ct::ValidationCb,
        arg: *mut c_void,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl, 0);
        let mut inner = ssl.get_mut();
        if cb.is_some() && inner.ctx.get().custom_exts.iter().any(|reg| reg.both) {
            Error::ssl(R_CUSTOM_EXT_HANDLER_ALREADY_INSTALLED).raise();
            return 0;
        }
        // As OpenSSL does, so that a client asks for the stapled response that carries SCTs.
        if cb.is_some() {
            inner.status_type = crate::TLSEXT_STATUSTYPE_OCSP;
        }
        inner.ct_cb = cb;
        inner.ct_arg = arg;
        1
    }
}

entry! {
    pub fn _SSL_CTX_set_ct_validation_callback(
        ctx: *mut SSL_CTX,
        cb: ct::ValidationCb,
        arg: *mut c_void,
    ) -> c_int {
        let ctx = try_clone_arc!(ctx, 0);
        let mut inner = ctx.get_mut();
        if cb.is_some() && inner.custom_exts.iter().any(|reg| reg.both) {
            Error::ssl(R_CUSTOM_EXT_HANDLER_ALREADY_INSTALLED).raise();
            return 0;
        }
        inner.ct_cb = cb;
        inner.ct_arg = arg;
        1
    }
}

entry! {
    pub fn _SSL_ct_is_enabled(ssl: *const SSL) -> c_int {
        i32::from(try_clone_arc!(ssl, 0).get().ct_cb.is_some())
    }
}

entry! {
    pub fn _SSL_CTX_ct_is_enabled(ctx: *const SSL_CTX) -> c_int {
        i32::from(try_clone_arc!(ctx, 0).get().ct_cb.is_some())
    }
}

entry! {
    pub fn _SSL_enable_ct(ssl: *mut SSL, validation_mode: c_int) -> c_int {
        match ct::callback_for_mode(validation_mode) {
            Ok(cb) => _SSL_set_ct_validation_callback(ssl, Some(cb), ptr::null_mut()),
            Err(err) => {
                err.raise();
                0
            }
        }
    }
}

entry! {
    pub fn _SSL_CTX_enable_ct(ctx: *mut SSL_CTX, validation_mode: c_int) -> c_int {
        match ct::callback_for_mode(validation_mode) {
            Ok(cb) => _SSL_CTX_set_ct_validation_callback(ctx, Some(cb), ptr::null_mut()),
            Err(err) => {
                err.raise();
                0
            }
        }
    }
}

entry! {
    pub fn _SSL_get0_peer_scts(ssl: *mut SSL) -> *const c_void {
        let ssl = try_clone_arc!(ssl, ptr::null());
        let (state, ocsp, peer) = {
            let mut inner = ssl.get_mut();
            let peer = inner
                .get_peer_cert()
                .map_or(ptr::null_mut(), |cert| cert.borrow_ref());
            (inner.ct.clone(), inner.ocsp_resp.to_vec(), peer)
        };
        state.peer_scts(&ocsp, peer)
    }
}

entry! {
    pub fn _SSL_CTX_set_default_ctlog_list_file(ctx: *mut SSL_CTX) -> c_int {
        try_clone_arc!(ctx, 0).get().ctlog.load_default_file()
    }
}

entry! {
    pub fn _SSL_CTX_set_ctlog_list_file(ctx: *mut SSL_CTX, path: *const c_char) -> c_int {
        if path.is_null() {
            Error::null_pointer().raise();
            return 0;
        }
        // SAFETY: the caller passes a string that lives for the call.
        let path = unsafe { core::ffi::CStr::from_ptr(path) };
        try_clone_arc!(ctx, 0).get().ctlog.load_file(path)
    }
}

entry! {
    pub fn _SSL_CTX_set0_ctlog_store(ctx: *mut SSL_CTX, logs: *mut c_void) {
        // The store is taken even when there is no context, so that it is freed.
        // SAFETY: the C caller gives `logs` to us, and the store frees it when dropped.
        let store = unsafe { ct::CtlogStore::from_raw(logs) };
        if let Some(ctx) = clone_arc(ctx) {
            ctx.get_mut().ctlog = Arc::new(store);
        }
    }
}

entry! {
    pub fn _SSL_CTX_get0_ctlog_store(ctx: *const SSL_CTX) -> *const c_void {
        try_clone_arc!(ctx, ptr::null()).get().ctlog.ptr()
    }
}
