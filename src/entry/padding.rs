//! Record padding for TLS 1.3, which OpenSSL does with block sizes, and with the application's
//! padding callback. The callback is called by rustls while it makes a record. The connection is
//! busy then, as it is for the other callbacks, and the `SSL` is not borrowed. See `msg_callback.rs`.

use super::*;
use crate::not_thread_safe::{NotThreadSafe, Shared};
use crate::{Ssl, SslContext};

/// `SSL3_RT_MAX_PLAIN_LENGTH`, the largest block size that OpenSSL accepts.
const MAX_BLOCK_SIZE: usize = 16384;

/// The block size that OpenSSL keeps for `size`, or `None` if it refuses the size. 0 and 1 both
/// mean no padding.
fn block_size(size: usize) -> Option<usize> {
    match size {
        1 => Some(0),
        0..=MAX_BLOCK_SIZE => Some(size),
        _ => None,
    }
}

/// Whether a block size or a callback needs record padding that the engine cannot write. A size
/// of 0 or 1 means no padding, so it is always accepted. The refusal is raised here, as "not
/// supported", and the caller returns its failure value.
fn padding_refused(app_block_size: usize, hs_block_size: usize) -> bool {
    let refused = !crate::engine::record_padding() && (app_block_size > 1 || hs_block_size > 1);
    if refused {
        Error::not_supported("record padding: the crypto engine cannot write it").raise();
    }
    refused
}

/// Keep the application's block size, then the handshake's, as OpenSSL does. So a refused
/// handshake size leaves the application's one changed.
fn store_block_sizes(
    app_block_size: usize,
    hs_block_size: usize,
    block: &mut usize,
    handshake: &mut usize,
) -> c_int {
    match block_size(app_block_size) {
        Some(size) => *block = size,
        None => return 0,
    }
    match block_size(hs_block_size) {
        Some(size) => {
            *handshake = size;
            C_INT_SUCCESS
        }
        None => 0,
    }
}

entry! {
    pub fn _SSL_CTX_set_block_padding_ex(
        ctx: *mut SSL_CTX,
        app_block_size: usize,
        hs_block_size: usize,
    ) -> c_int {
        // OpenSSL 3.5 and later dereference a NULL context, so there is no result to match.
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        set_ctx_block_padding(&ctx, app_block_size, hs_block_size)
    }
}

/// `SSL_CTX_set_block_padding_ex` on a context. Returns 1 on success, and 0 when the sizes are refused.
pub(crate) fn set_ctx_block_padding(
    ctx: &Shared<SslContext>,
    app_block_size: usize,
    hs_block_size: usize,
) -> c_int {
    if padding_refused(app_block_size, hs_block_size) {
        return 0;
    }
    let mut guard = ctx.get_mut();
    let fields = &mut *guard;
    store_block_sizes(
        app_block_size,
        hs_block_size,
        &mut fields.block_padding,
        &mut fields.handshake_padding,
    )
}

entry! {
    pub fn _SSL_CTX_set_block_padding(ctx: *mut SSL_CTX, block_size: usize) -> c_int {
        _SSL_CTX_set_block_padding_ex(ctx, block_size, block_size)
    }
}

entry! {
    pub fn _SSL_set_block_padding_ex(
        ssl: *mut SSL,
        app_block_size: usize,
        hs_block_size: usize,
    ) -> c_int {
        // OpenSSL gives 0 without an error for a NULL `SSL`.
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        set_ssl_block_padding(&ssl, app_block_size, hs_block_size)
    }
}

/// `SSL_set_block_padding_ex` on an SSL. Returns 1 on success, and 0 when the sizes are refused.
pub(crate) fn set_ssl_block_padding(
    ssl: &NotThreadSafe<Ssl>,
    app_block_size: usize,
    hs_block_size: usize,
) -> c_int {
    // QUIC pads whole packets itself, so record padding is refused there, as in OpenSSL.
    if ssl.get().quic.is_some() && (app_block_size > 1 || hs_block_size > 1) {
        return 0;
    }
    if padding_refused(app_block_size, hs_block_size) {
        return 0;
    }
    let mut guard = ssl.get_mut();
    let fields = &mut *guard;
    store_block_sizes(
        app_block_size,
        hs_block_size,
        &mut fields.block_padding,
        &mut fields.handshake_padding,
    )
}

entry! {
    pub fn _SSL_set_block_padding(ssl: *mut SSL, block_size: usize) -> c_int {
        _SSL_set_block_padding_ex(ssl, block_size, block_size)
    }
}

entry! {
    pub fn _SSL_CTX_set_record_padding_callback(
        ctx: *mut SSL_CTX,
        cb: SSL_CTX_record_padding_cb_func,
    ) {
        let ctx = try_clone_arc!(ctx);
        if cb.is_some() && !crate::engine::record_padding() {
            Error::not_supported("record padding: the crypto engine cannot write it").raise();
            return;
        }
        ctx.get_mut().record_padding_cb = cb;
    }
}

entry! {
    pub fn _SSL_set_record_padding_callback(
        ssl: *mut SSL,
        cb: SSL_CTX_record_padding_cb_func,
    ) -> c_int {
        // OpenSSL refuses a NULL object and a QUIC object, which has no connection of its own.
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        if ssl.get().quic.is_some() {
            return 0;
        }
        if cb.is_some() && !crate::engine::record_padding() {
            Error::not_supported("record padding: the crypto engine cannot write it").raise();
            return 0;
        }
        ssl.get_mut().record_padding_cb = cb;
        1
    }
}

entry! {
    pub fn _SSL_CTX_set_record_padding_callback_arg(ctx: *mut SSL_CTX, arg: *mut c_void) {
        if let Some(ctx) = clone_arc(ctx) {
            ctx.get_mut().record_padding_arg = arg;
        }
    }
}

entry! {
    pub fn _SSL_CTX_get_record_padding_callback_arg(ctx: *const SSL_CTX) -> *mut c_void {
        try_clone_arc!(ctx).get().record_padding_arg
    }
}

entry! {
    pub fn _SSL_set_record_padding_callback_arg(ssl: *mut SSL, arg: *mut c_void) {
        if let Some(ssl) = clone_arc(ssl) {
            ssl.get_mut().record_padding_arg = arg;
        }
    }
}

entry! {
    pub fn _SSL_get_record_padding_callback_arg(ssl: *const SSL) -> *mut c_void {
        // OpenSSL gives NULL without an error for a NULL `SSL`.
        match clone_arc(ssl) {
            Some(ssl) => {
                let arg = ssl.get().record_padding_arg;
                arg
            }
            None => ptr::null_mut(),
        }
    }
}
