//! Functions that exist so that programs load, but that are not implemented yet.
//!
//! `build.rs` generates one for each name in `abi/openssl-*.num` that has no `entry!`. What each
//! one does is described in `abi/failure-values.txt`.

use core::ffi::c_void;
use core::ptr;

use crate::entry::{SSL, SSL_CTX};
use crate::error::Error;
use crate::ffi::clone_arc;

include!(concat!(env!("OUT_DIR"), "/unimplemented.rs"));

/// Report that `name` does nothing.
///
/// Functions that only look something up put no error on the queue. OpenSSL's do not either, so
/// callers take the result for "there is none" and go on. With OpenSSL 3, an error left behind
/// would then make `SSL_get_error` report that the next operation on the connection failed.
pub fn unsupported(name: &'static str) {
    const LOOKUPS: &[&str] = &["_get", "_is_", "_has_", "_waiting_for_"];
    if LOOKUPS.iter().any(|part| name.contains(part)) {
        log::warn!("{name} is not supported");
    } else {
        let _ = Error::not_supported(name).raise();
    }
}

/// Zero an output argument, because callers may read it even though the call failed.
///
/// # Safety
///
/// `output` must be null or point to at least `size` writable bytes.
unsafe fn clear_output(output: *mut c_void, size: usize) {
    if !output.is_null() {
        unsafe { ptr::write_bytes(output.cast::<u8>(), 0, size) };
    }
}

/// Stop `ctx`, and every `SSL` made from it later, from connecting while `name` is in use.
fn refuse_ctx(ctx: *mut c_void, name: &'static str, in_use: bool) {
    if let Some(ctx) = clone_arc(ctx.cast::<SSL_CTX>()) {
        ctx.get_mut().refused_settings.set(name, in_use);
    }
    if in_use {
        unsupported(name);
    }
}

/// Stop `ssl` from connecting while `name` is in use.
fn refuse_ssl(ssl: *mut c_void, name: &'static str, in_use: bool) {
    if let Some(ssl) = clone_arc(ssl.cast::<SSL>()) {
        ssl.get_mut().refused_settings.set(name, in_use);
    }
    if in_use {
        unsupported(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{_SSL_CTX_free, _SSL_CTX_new, _SSL_free, _SSL_new, _TLS_method};

    fn callback() -> *mut c_void {
        ptr::NonNull::dangling().as_ptr()
    }

    fn refuses(ssl: *mut SSL) -> bool {
        clone_arc(ssl)
            .unwrap()
            .get()
            .refused_settings
            .check()
            .is_err()
    }

    #[test]
    #[cfg(not(miri))]
    fn only_lookups_leave_no_error() {
        use openssl_sys::{ERR_clear_error, ERR_get_error};
        unsafe { ERR_clear_error() };
        unsupported("SSL_get0_something");
        unsupported("SSL_ct_is_enabled");
        assert_eq!(unsafe { ERR_get_error() }, 0);
        unsupported("SSL_do_something");
        assert_ne!(unsafe { ERR_get_error() }, 0);
    }

    #[test]
    fn outputs_are_cleared() {
        let mut ticket = callback();
        let mut len = usize::MAX;
        _SSL_get0_client_cert_type(
            ptr::null_mut(),
            ptr::addr_of_mut!(ticket).cast(),
            ptr::addr_of_mut!(len).cast(),
        );
        assert!(ticket.is_null());
        assert_eq!(len, 0);
    }

    #[test]
    fn four_byte_outputs_do_not_write_further() {
        let mut fields = [u32::MAX; 2];
        _SSL_get_async_status(ptr::null_mut(), fields.as_mut_ptr().cast());
        assert_eq!(fields, [0, u32::MAX]);
    }

    #[test]
    fn null_outputs_are_ignored() {
        _SSL_get0_client_cert_type(ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
    }

    #[test]
    fn a_setting_on_the_context_stops_later_connections() {
        let ctx = _SSL_CTX_new(_TLS_method());
        let before = _SSL_new(ctx);
        _SSL_CTX_set_security_callback(ctx.cast(), callback());
        let after = _SSL_new(ctx);
        assert!(!refuses(before));
        assert!(refuses(after));
        _SSL_free(before);
        _SSL_free(after);
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn removing_the_setting_allows_connections_again() {
        let ctx = _SSL_CTX_new(_TLS_method());
        let ssl = _SSL_new(ctx);
        _SSL_set_security_callback(ssl.cast(), callback());
        assert!(refuses(ssl));
        _SSL_set_security_callback(ssl.cast(), ptr::null_mut());
        assert!(!refuses(ssl));
        _SSL_free(ssl);
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn settings_on_a_null_object_are_ignored() {
        _SSL_CTX_set_security_callback(ptr::null_mut(), callback());
        _SSL_set_security_callback(ptr::null_mut(), callback());
    }
}
