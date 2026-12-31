//! Early data (0-RTT): the entry points of `SSL_read_early_data`, `SSL_write_early_data` and the
//! settings of early data. The rules are in `early_data.rs`, and the steps in `connection.rs`.

use core::ffi::{c_int, c_void};

use super::*;
use crate::early_data::{self, Allow, AllowFn, EarlyStep};

entry! {
    pub fn _SSL_read_early_data(
        ssl: *mut SSL,
        buf: *mut c_void,
        num: usize,
        readbytes: *mut usize,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            Error::ssl(error::SHOULD_NOT_HAVE_BEEN_CALLED).raise();
            return early_data::READ_ERROR;
        };
        let buffer = match num {
            0 => &mut [],
            _ => try_mut_slice!(buf as *mut u8, num, early_data::READ_ERROR),
        };
        match ssl.read_early(buffer) {
            Ok(EarlyStep::Data(len)) => {
                if !readbytes.is_null() {
                    unsafe { *readbytes = len };
                }
                early_data::READ_SUCCESS
            }
            Ok(EarlyStep::Finish) => {
                if !readbytes.is_null() {
                    unsafe { *readbytes = 0 };
                }
                early_data::READ_FINISH
            }
            Err(_) => early_data::READ_ERROR,
        }
    }
}

entry! {
    pub fn _SSL_write_early_data(
        ssl: *mut SSL,
        buf: *const c_void,
        num: usize,
        written: *mut usize,
    ) -> c_int {
        // OpenSSL returns 0 without an error for a NULL `SSL`.
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let data = match num {
            0 => &[],
            _ => try_slice!(buf as *const u8, num, 0),
        };
        match ssl.write_early(data) {
            Ok(()) => {
                if !written.is_null() {
                    unsafe { *written = num };
                }
                1
            }
            Err(_) => 0,
        }
    }
}

entry! {
    pub fn _SSL_get_max_early_data(ssl: *const SSL) -> u32 {
        clone_arc(ssl).map_or(0, |ssl| ssl.get().max_early_data)
    }
}

entry! {
    pub fn _SSL_set_recv_max_early_data(ssl: *mut SSL, max: u32) -> c_int {
        match clone_arc(ssl) {
            Some(ssl) => {
                ssl.get_mut().recv_max_early_data = max;
                1
            }
            None => 0,
        }
    }
}

entry! {
    pub fn _SSL_get_recv_max_early_data(ssl: *const SSL) -> u32 {
        clone_arc(ssl).map_or(0, |ssl| ssl.get().recv_max_early_data)
    }
}

entry! {
    pub fn _SSL_CTX_set_recv_max_early_data(ctx: *mut SSL_CTX, max: u32) -> c_int {
        let ctx = try_clone_arc!(ctx);
        ctx.get_mut().recv_max_early_data = max;
        1
    }
}

entry! {
    pub fn _SSL_CTX_get_recv_max_early_data(ctx: *const SSL_CTX) -> u32 {
        clone_arc(ctx).map_or(0, |ctx| ctx.get().recv_max_early_data)
    }
}

entry! {
    pub fn _SSL_CTX_set_allow_early_data_cb(ctx: *mut SSL_CTX, cb: AllowFn, arg: *mut c_void) {
        if let Some(ctx) = clone_arc(ctx) {
            ctx.get_mut().allow_early_data = Allow { cb, arg };
        }
    }
}

entry! {
    pub fn _SSL_set_allow_early_data_cb(ssl: *mut SSL, cb: AllowFn, arg: *mut c_void) {
        if let Some(ssl) = clone_arc(ssl) {
            ssl.get_mut().allow_early_data = Allow { cb, arg };
        }
    }
}
