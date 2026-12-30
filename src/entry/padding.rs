//! Record padding for TLS 1.3, which OpenSSL does with block sizes.
//!
//! The padding callbacks are not supported. The record is made by rustls while the connection is
//! borrowed, and the application cannot be called from there. Block padding needs nothing from the
//! application.

use super::*;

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
        let mut guard = ctx.get_mut();
        let fields = &mut *guard;
        store_block_sizes(
            app_block_size,
            hs_block_size,
            &mut fields.block_padding,
            &mut fields.handshake_padding,
        )
    }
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
        // QUIC pads whole packets itself, so record padding is refused there, as in OpenSSL.
        if ssl.get().quic.is_some() && (app_block_size > 1 || hs_block_size > 1) {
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
}

entry! {
    pub fn _SSL_set_block_padding(ssl: *mut SSL, block_size: usize) -> c_int {
        _SSL_set_block_padding_ex(ssl, block_size, block_size)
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
