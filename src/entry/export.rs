//! What leaves a connection for other protocols and for debugging: keying material, and the key log.

use super::*;

/// `SSL_CTX_keylog_cb_func`
pub type SSL_CTX_keylog_cb_func =
    Option<unsafe extern "C" fn(ssl: *const SSL, line: *const c_char)>;

impl From<Error> for SSL_CTX_keylog_cb_func {
    fn from(_: Error) -> Self {
        None
    }
}

entry! {
    pub fn _SSL_CTX_set_keylog_callback(ctx: *mut SSL_CTX, callback: SSL_CTX_keylog_cb_func) {
        try_clone_arc!(ctx).get_mut().keylog_callback = callback;
    }
}

entry! {
    pub fn _SSL_CTX_get_keylog_callback(ctx: *const SSL_CTX) -> SSL_CTX_keylog_cb_func {
        try_clone_arc!(ctx).get().keylog_callback
    }
}

entry! {
    pub fn _SSL_export_keying_material(
        ssl: *mut SSL,
        out: *mut c_uchar,
        out_len: usize,
        label: *const c_char,
        label_len: usize,
        context: *const c_uchar,
        context_len: usize,
        use_context: c_int,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl, -1);
        let out = match out_len {
            0 => &mut [],
            _ => try_mut_slice!(out, out_len, -1),
        };
        let label = match label_len {
            0 => &[],
            _ => try_slice!(label as *const u8, label_len, -1),
        };
        let context = match (use_context, context_len) {
            (0, _) => None,
            (_, 0) => Some(&[][..]),
            _ => Some(try_slice!(context, context_len, -1)),
        };
        let mut ssl = ssl.get_mut();
        match ssl.export_keying_material(out, label, context) {
            None => -1,
            Some(Ok(())) => 1,
            Some(Err(err)) => {
                err.raise();
                0
            }
        }
    }
}
