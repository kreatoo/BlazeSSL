//! The setters of the resumption callbacks, and `SSL_SESSION` ticket application data.
//!
//! The callbacks are called by `src/resumption.rs` and `src/ticket.rs`.

use super::*;
use crate::resumption::{GenerateSessionIdCb, NotResumableCb};
use crate::ticket::{TicketDecCb, TicketGenCb};

entry! {
    pub fn _SSL_CTX_set_not_resumable_session_callback(ctx: *mut SSL_CTX, cb: NotResumableCb) {
        if let Some(ctx) = clone_arc(ctx) {
            ctx.get_mut().not_resumable_cb = cb;
        }
    }
}

entry! {
    pub fn _SSL_set_not_resumable_session_callback(ssl: *mut SSL, cb: NotResumableCb) {
        if let Some(ssl) = clone_arc(ssl) {
            ssl.get_mut().not_resumable_cb = cb;
        }
    }
}

entry! {
    pub fn _SSL_CTX_set_generate_session_id(ctx: *mut SSL_CTX, cb: GenerateSessionIdCb) -> c_int {
        // OpenSSL dereferences a NULL context, so there is no result to match.
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        ctx.get_mut().generate_session_id_cb = cb;
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_set_generate_session_id(ssl: *mut SSL, cb: GenerateSessionIdCb) -> c_int {
        // OpenSSL gives 0 for a NULL `SSL`, and 1 otherwise.
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        ssl.get_mut().generate_session_id_cb = cb;
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_CTX_set_session_ticket_cb(
        ctx: *mut SSL_CTX,
        gen_cb: TicketGenCb,
        dec_cb: TicketDecCb,
        arg: *mut c_void,
    ) -> c_int {
        let ctx = try_clone_arc!(ctx, 0);
        let state = ctx.get().ticket_state.clone();
        if let Ok(mut state) = state.lock() {
            state.gen_cb = gen_cb;
            state.dec_cb = dec_cb;
            state.cb_arg = arg as usize;
        }
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_set1_ticket_appdata(
        sess: *mut SSL_SESSION,
        data: *const c_void,
        len: usize,
    ) -> c_int {
        let sess = try_clone_arc!(sess, 0);
        // OpenSSL keeps no data for a NULL pointer or an empty value.
        let appdata = match data.is_null() || len == 0 {
            true => None,
            false => Some(unsafe { std::slice::from_raw_parts(data as *const u8, len) }.to_vec()),
        };
        sess.get_mut().extra.ticket_appdata = appdata;
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_get0_ticket_appdata(
        sess: *const SSL_SESSION,
        data: *mut *mut c_void,
        len: *mut usize,
    ) -> c_int {
        let sess = try_clone_arc!(sess);
        let (pointer, size) = match &sess.get().extra.ticket_appdata {
            Some(appdata) => (appdata.as_ptr() as *mut c_void, appdata.len()),
            None => (ptr::null_mut(), 0),
        };
        // Both outputs may be NULL, as OpenSSL checks nothing about them.
        if !data.is_null() {
            unsafe { *data = pointer };
        }
        if !len.is_null() {
            unsafe { *len = size };
        }
        C_INT_SUCCESS
    }
}
