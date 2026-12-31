//! `SSL_CTX_add_server_custom_ext` and `SSL_CTX_add_custom_ext`. Only extension type 18 is accepted,
//! and the registration is kept for the server's connections. See `src/custom_ext.rs`.

use super::*;
use crate::custom_ext::{
    self, Add, ExAdd, ExFree, ExParse, Free, OldAdd, OldFree, OldParse, Parse, Registration,
};
use core::ffi::{c_int, c_uint, c_void};

entry! {
    pub fn _SSL_CTX_add_server_custom_ext(
        ctx: *mut SSL_CTX,
        ext_type: c_uint,
        add_cb: Option<OldAdd>,
        free_cb: Option<OldFree>,
        add_arg: *mut c_void,
        parse_cb: Option<OldParse>,
        parse_arg: *mut c_void,
    ) -> c_int {
        let ctx = try_clone_arc!(ctx, 0);
        let reg = Registration {
            both: false,
            context: custom_ext::OLD_API_CONTEXT,
            add: Some(add_cb.map_or(Add::Empty, Add::Old)),
            free: free_cb.map(Free::Old),
            arg: add_arg,
            parse: parse_cb.map(Parse::Old),
            parse_arg,
        };
        let mut inner = ctx.get_mut();
        custom_ext::register(&mut inner, ext_type, reg)
    }
}

entry! {
    pub fn _SSL_CTX_add_custom_ext(
        ctx: *mut SSL_CTX,
        ext_type: c_uint,
        context: c_uint,
        add_cb: Option<ExAdd>,
        free_cb: Option<ExFree>,
        add_arg: *mut c_void,
        parse_cb: Option<ExParse>,
        parse_arg: *mut c_void,
    ) -> c_int {
        let ctx = try_clone_arc!(ctx, 0);
        let reg = Registration {
            both: true,
            context,
            add: add_cb.map(Add::Ex),
            free: free_cb.map(Free::Ex),
            arg: add_arg,
            parse: parse_cb.map(Parse::Ex),
            parse_arg,
        };
        let mut inner = ctx.get_mut();
        custom_ext::register(&mut inner, ext_type, reg)
    }
}
