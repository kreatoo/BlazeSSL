//! Settings and state that OpenSSL reports or accepts, where the answer here is the same.
//!
//! Where a function would have to report something this library does not track, it is left out
//! and `unimplemented.rs` answers instead.

use crate::libcrypto;
use std::sync::atomic::{AtomicPtr, Ordering};

use super::*;

/// `SSL_CONF_FLAG_CMDLINE` and `SSL_CONF_FLAG_FILE` from `ssl.h`.
const SSL_CONF_FLAG_CMDLINE: u32 = 0x1;
const SSL_CONF_FLAG_FILE: u32 = 0x2;

/// `SSL_R_NULL_SSL_METHOD_PASSED`, which OpenSSL raises for a method that is NULL.
const SSL_R_NULL_SSL_METHOD_PASSED: c_int = 196;

// OpenSSL's `COMP_get_name`, from libcrypto, which owns the `COMP_METHOD`s.
impl From<Error> for SSL_CTX_info_callback_func {
    fn from(_: Error) -> Self {
        None
    }
}

entry! {
    pub fn _SSL_CTX_get_info_callback(ctx: *mut SSL_CTX) -> SSL_CTX_info_callback_func {
        match clone_arc(ctx) {
            Some(ctx) => {
                let callback = ctx.get().info_callback.cb;
                callback
            }
            None => {
                Error::null_pointer().raise();
                None
            }
        }
    }
}

entry! {
    pub fn _SSL_get_info_callback(ssl: *const SSL) -> SSL_CTX_info_callback_func {
        // OpenSSL gives NULL without an error for a NULL `SSL`.
        match clone_arc(ssl) {
            Some(ssl) => {
                let callback = ssl.get().info_callback.cb;
                callback
            }
            None => None,
        }
    }
}

entry! {
    pub fn _SSL_get_read_ahead(ssl: *const SSL) -> c_int {
        // OpenSSL gives 0 without an error for a NULL `SSL`.
        match clone_arc(ssl) {
            Some(ssl) => {
                let read_ahead = ssl.get().read_ahead;
                read_ahead as c_int
            }
            None => 0,
        }
    }
}

entry! {
    pub fn _SSL_set_read_ahead(ssl: *mut SSL, yes: c_int) {
        if let Some(ssl) = clone_arc(ssl) {
            ssl.get_mut().read_ahead = c_long::from(yes);
        }
    }
}

// The record layer state. Ours is not split into records that are being read, so this is the
// state between records, which is where the connection is whenever nothing is half read.

entry! {
    pub fn _SSL_rstate_string(ssl: *const SSL) -> *const c_char {
        match clone_arc(ssl) {
            Some(_) => c"RH".as_ptr(),
            None => ptr::null(),
        }
    }
}

entry! {
    pub fn _SSL_rstate_string_long(ssl: *const SSL) -> *const c_char {
        match clone_arc(ssl) {
            Some(_) => c"read header".as_ptr(),
            None => ptr::null(),
        }
    }
}

entry! {
    /// OpenSSL does nothing here either.
    pub fn _SSL_set_debug(_ssl: *mut SSL, _debug: c_int) {}
}

// rustls sizes its read buffers as it needs them, and no caller can read back the size set here.

entry! {
    pub fn _SSL_CTX_set_default_read_buffer_len(_ctx: *mut SSL_CTX, _len: usize) {}
}

entry! {
    pub fn _SSL_set_default_read_buffer_len(_ssl: *mut SSL, _len: usize) {}
}

entry! {
    pub fn _SSL_add_ssl_module() {}
}

// Buffers are made as they are needed, so there is nothing to allocate, and that cannot fail.

entry! {
    pub fn _SSL_alloc_buffers(ssl: *mut SSL) -> c_int {
        match clone_arc(ssl) {
            Some(_) => C_INT_SUCCESS,
            None => 0,
        }
    }
}

// As in OpenSSL, buffers that still hold data for the application are kept.

entry! {
    pub fn _SSL_free_buffers(ssl: *mut SSL) -> c_int {
        match clone_arc(ssl) {
            Some(ssl) if !ssl.has_pending() => C_INT_SUCCESS,
            _ => 0,
        }
    }
}

// There is no compression: rustls does not offer it, and TLS 1.2 compression is never negotiated.
// OpenSSL lists zlib here in the builds we compare with, which this cannot match. The list the
// application sets is only given back, as in OpenSSL: no connection uses it.

/// The list from `SSL_COMP_set0_compression_methods`. Like OpenSSL's, it is kept until exit.
static COMP_METHODS: AtomicPtr<stack_st_void> = AtomicPtr::new(ptr::null_mut());

entry! {
    pub fn _SSL_COMP_get_compression_methods() -> *mut stack_st_void {
        COMP_METHODS.load(Ordering::Acquire)
    }
}

entry! {
    pub fn _SSL_COMP_set0_compression_methods(meths: *mut stack_st_void) -> *mut stack_st_void {
        COMP_METHODS.swap(meths, Ordering::AcqRel)
    }
}

entry! {
    pub fn _SSL_COMP_add_compression_method(_id: c_int, cm: *mut c_void) -> c_int {
        // OpenSSL does nothing and returns 1 without an error for a NULL method.
        if !cm.is_null() {
            Error::not_supported("SSL_COMP_add_compression_method").raise();
        }
        1
    }
}

entry! {
    pub fn _SSL_COMP_get_name(comp: *const c_void) -> *const c_char {
        match comp.is_null() {
            true => ptr::null(),
            false => unsafe { libcrypto::compression_name(comp) },
        }
    }
}

// Only compression methods that we made could be passed here, and we make none.

entry! {
    pub fn _SSL_COMP_get0_name(_comp: *const c_void) -> *const c_char {
        ptr::null()
    }
}

entry! {
    pub fn _SSL_COMP_get_id(_comp: *const c_void) -> c_int {
        -1
    }
}

entry! {
    pub fn _SSL_get_current_expansion(_ssl: *const SSL) -> *const c_void {
        ptr::null()
    }
}

entry! {
    pub fn _SSL_CONF_cmd_argv(
        cctx: *mut SSL_CONF_CTX,
        pargc: *mut c_int,
        pargv: *mut *mut *mut c_char,
    ) -> c_int {
        let argc = unsafe { pargc.as_ref() }.copied();
        if argc.is_some_and(|n| n <= 0) {
            return 0;
        }
        let argv: *mut *mut c_char = *try_output!(pargv);
        if argv.is_null() {
            return 0;
        }
        let Some(arg) = cstr_from_ptr(unsafe { *argv }) else {
            return 0;
        };
        let arg = arg.to_string_lossy();
        // The value is looked at even when it is not used, as OpenSSL does.
        let argn = match argc.is_none_or(|n| n > 1) {
            true => cstr_from_ptr(unsafe { *argv.add(1) }).map(|s| s.to_string_lossy()),
            false => None,
        };

        let mut cctx = try_ref_from_ptr!(cctx).get_mut();
        cctx.clear_flags(SSL_CONF_FLAG_FILE);
        cctx.set_flags(SSL_CONF_FLAG_CMDLINE);
        let rv = cctx.cmd(&arg, argn.as_deref());
        match rv {
            n if n > 0 => {
                unsafe {
                    *pargv = (*pargv).add(n as usize);
                    if let Some(argc) = pargc.as_mut() {
                        *argc -= n;
                    }
                }
                n
            }
            -2 => 0,
            0 => -1,
            n => n,
        }
    }
}

/// Whether the algorithms of this library meet a property query. They are not from a provider, and count as
/// those of OpenSSL's default provider, which are not FIPS ones. A query for anything else is not met.
fn is_met(query: &str) -> bool {
    query.split(',').map(str::trim).all(|clause| {
        // An empty query, a preference, and the removal of a default ask for nothing.
        if clause.is_empty() || clause.starts_with(['?', '-']) {
            return true;
        }
        let (name, value, wanted) = match (clause.split_once("!="), clause.split_once('=')) {
            (Some((name, value)), _) => (name, value, false),
            (None, Some((name, value))) => (name, value, true),
            (None, None) => (clause, "yes", true),
        };
        let value = value.trim().trim_matches(['"', '\'']);
        let ours = match name.trim().to_ascii_lowercase().as_str() {
            "fips" => "no",
            "provider" => "default",
            _ => return false,
        };
        value.eq_ignore_ascii_case(ours) == wanted
    })
}

entry! {
    pub fn _SSL_CTX_new_ex(
        _libctx: *mut c_void,
        propq: *const c_char,
        meth: *const SSL_METHOD,
    ) -> *mut SSL_CTX {
        // The library context is not used: our algorithms do not come from providers.
        if meth.is_null() {
            Error::ssl(SSL_R_NULL_SSL_METHOD_PASSED).raise();
            return ptr::null_mut();
        }
        if cstr_from_ptr(propq).is_some_and(|query| !is_met(&query.to_string_lossy())) {
            Error::not_supported("SSL_CTX_new_ex with a property query").raise();
            return ptr::null_mut();
        }
        _SSL_CTX_new(meth)
    }
}

entry! {
    pub fn _SSL_CTX_set_ssl_version(ctx: *mut SSL_CTX, meth: *const SSL_METHOD) -> c_int {
        let ctx = try_clone_arc!(ctx, 0);
        let Some(meth) = (unsafe { meth.as_ref() }) else {
            Error::ssl(SSL_R_NULL_SSL_METHOD_PASSED).raise();
            return 0;
        };
        ctx.get_mut().method = meth;
        // As in OpenSSL, the cipher lists go back to their defaults.
        ctx.get_mut().ciphers = crate::cipher_list::CipherConfig::default_config();
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_set_ssl_method(ssl: *mut SSL, meth: *const SSL_METHOD) -> c_int {
        // OpenSSL gives 0 without an error for either NULL argument.
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let Some(meth) = (unsafe { meth.as_ref() }) else {
            return 0;
        };
        // As in OpenSSL, this does not change whether it is a client or a server.
        ssl.get_mut().method = meth;
        C_INT_SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::is_met;

    #[test]
    fn property_queries() {
        for query in [
            "",
            "fips!=yes",
            "fips=no",
            "-fips",
            "?fips=yes",
            "provider=default",
            "provider = default, fips != yes",
        ] {
            assert!(is_met(query), "{query}");
        }
        for query in [
            "fips",
            "fips=yes",
            "fips!=no",
            "provider=fips",
            "provider!=default",
            "my.property=1",
            "fips=no,provider=other",
        ] {
            assert!(!is_met(query), "{query}");
        }
    }
}
