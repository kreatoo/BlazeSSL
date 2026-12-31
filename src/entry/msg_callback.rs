//! The message callback, set on an `SSL_CTX` or an `SSL`. The events are in `src/msg_callback.rs`,
//! and the connection gives them to it.

use super::*;

entry! {
    pub fn _SSL_CTX_set_msg_callback(ctx: *mut SSL_CTX, cb: SSL_CTX_msg_cb_func) {
        let ctx = try_clone_arc!(ctx);
        ctx.get_mut().msg_callback = cb;
    }
}

entry! {
    pub fn _SSL_set_msg_callback(ssl: *mut SSL, cb: SSL_CTX_msg_cb_func) {
        let ssl = try_clone_arc!(ssl);
        ssl.get_mut().msg_callback = cb;
    }
}
