//! DANE, RFC 6698 and RFC 7671: the TLSA records of an `SSL`, and the settings of an `SSL_CTX`.
//!
//! The logic is in `dane.rs`. Each entry point checks its arguments, as OpenSSL's `ssl/ssl_lib.c` does,
//! and calls it. The functions that turn DANE on refuse a libcrypto outside the releases that
//! `dane::KNOWN_LIBCRYPTO_VERSIONS` names.

use core::ffi::c_ulong;
use std::ffi::CStr;

use openssl_sys::{X509_VERIFY_PARAM_set1_host, EVP_MD, EVP_PKEY, X509, X509_V_OK};

use super::*;
use crate::dane::{self, DaneCtxSt, SslDaneSt};
use crate::error::Error;
use crate::SslContext;

/// Whether the libcrypto that is loaded is one that DANE works with, or else the error.
fn check_libcrypto() -> Result<(), Error> {
    // SAFETY: no arguments.
    let version = unsafe { openssl_sys::OpenSSL_version_num() };
    match dane::layout_is_known(version) {
        true => Ok(()),
        false => Err(dane::unsupported_libcrypto()),
    }
}

/// The DANE settings of a context, as a pointer that stays valid while the context lives.
fn ctx_dane(ctx: &SslContext) -> *mut DaneCtxSt {
    ctx.dane.ptr()
}

entry! {
    pub fn _SSL_CTX_dane_enable(ctx: *mut SSL_CTX) -> c_int {
        if let Err(err) = check_libcrypto() {
            return err.raise().into();
        }
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        // SAFETY: the context's settings live as long as the context, which `ctx` keeps.
        let dctx = ctx_dane(&ctx.get());
        unsafe { dane::enable_context(dctx) }
    }
}

entry! {
    pub fn _SSL_CTX_dane_set_flags(ctx: *mut SSL_CTX, flags: c_ulong) -> c_ulong {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        let orig = ctx.get().dane.change_flags(flags, true);
        orig
    }
}

entry! {
    pub fn _SSL_CTX_dane_clear_flags(ctx: *mut SSL_CTX, flags: c_ulong) -> c_ulong {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        let orig = ctx.get().dane.change_flags(flags, false);
        orig
    }
}

entry! {
    pub fn _SSL_CTX_dane_mtype_set(
        ctx: *mut SSL_CTX,
        md: *const EVP_MD,
        mtype: u8,
        ord: u8,
    ) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        let dctx = ctx_dane(&ctx.get());
        // SAFETY: as for `_SSL_CTX_dane_enable`.
        unsafe { dane::set_mtype(dctx, md, mtype, ord) }
    }
}

entry! {
    pub fn _SSL_dane_enable(ssl: *mut SSL, basedomain: *const c_char) -> c_int {
        if let Err(err) = check_libcrypto() {
            return err.raise().into();
        }
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let owner = ssl.get().ctx.clone();
        let dctx = {
            let ctx = owner.get();
            if ctx.dane.max_matching_type() == 0 {
                Error::ssl(dane::CONTEXT_NOT_ENABLED).raise();
                return 0;
            }
            ctx.dane.ptr()
        };
        if ssl.get().dane.is_started() {
            Error::ssl(dane::ALREADY_ENABLED).raise();
            return 0;
        }
        // The name for SNI, which is only set when there is none. An empty name is refused, while a
        // NULL name is allowed and disables the host name checks, as in OpenSSL.
        let name = match basedomain.is_null() {
            true => None,
            false => Some(unsafe { CStr::from_ptr(basedomain) }),
        };
        if ssl.get().sni_server_name.is_none() {
            if let Some(name) = name {
                let host = name.to_str().unwrap_or("");
                if !ssl.get_mut().set_sni_hostname(host) {
                    Error::ssl(dane::ERROR_SETTING_BASE_DOMAIN).raise();
                    return -1;
                }
            }
        }
        // The primary name to check, as RFC 6125 has it.
        let param = ssl.get().verify_param.pointer();
        // SAFETY: `param` is the connection's, and `basedomain` is NULL or a string.
        if unsafe { X509_VERIFY_PARAM_set1_host(param, basedomain, 0) } != 1 {
            Error::ssl(dane::ERROR_SETTING_BASE_DOMAIN).raise();
            return -1;
        }
        let mut guard = ssl.get_mut();
        match guard.dane.start(owner, dctx) {
            true => 1,
            false => 0,
        }
    }
}

entry! {
    pub fn _SSL_dane_set_flags(ssl: *mut SSL, flags: c_ulong) -> c_ulong {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let orig = ssl.get().dane.change_flags(flags, true);
        orig
    }
}

entry! {
    pub fn _SSL_dane_clear_flags(ssl: *mut SSL, flags: c_ulong) -> c_ulong {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let orig = ssl.get().dane.change_flags(flags, false);
        orig
    }
}

entry! {
    pub fn _SSL_get0_dane(ssl: *mut SSL) -> *mut SslDaneSt {
        let Some(ssl) = clone_arc(ssl) else {
            return ptr::null_mut();
        };
        let state = ssl.get().dane.ptr();
        state
    }
}

entry! {
    pub fn _SSL_dane_tlsa_add(
        ssl: *mut SSL,
        usage: u8,
        selector: u8,
        mtype: u8,
        data: *const u8,
        dlen: usize,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let state = ssl.get().dane.ptr();
        // SAFETY: the state lives as long as the `SSL`, and no borrow of it is open.
        unsafe { dane::tlsa_add(state, usage, selector, mtype, data, dlen) }
    }
}

entry! {
    pub fn _SSL_get0_dane_authority(
        ssl: *mut SSL,
        mcert: *mut *mut X509,
        mspki: *mut *mut EVP_PKEY,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return -1;
        };
        let (state, result) = {
            let inner = ssl.get();
            (inner.dane.ptr(), inner.verify_state.result())
        };
        // SAFETY: the state lives as long as the `SSL`, which `ssl` keeps.
        unsafe {
            if !dane::enabled(state) || result != X509_V_OK as i64 {
                return -1;
            }
            if !(*state).mtlsa.is_null() {
                if !mcert.is_null() {
                    *mcert = (*state).mcert;
                }
                if !mspki.is_null() {
                    *mspki = match (*state).mcert.is_null() {
                        true => (*(*state).mtlsa).spki,
                        false => ptr::null_mut(),
                    };
                }
            }
            (*state).mdpth
        }
    }
}

entry! {
    pub fn _SSL_get0_dane_tlsa(
        ssl: *mut SSL,
        usage: *mut u8,
        selector: *mut u8,
        mtype: *mut u8,
        data: *mut *const u8,
        dlen: *mut usize,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return -1;
        };
        let (state, result) = {
            let inner = ssl.get();
            (inner.dane.ptr(), inner.verify_state.result())
        };
        // SAFETY: as for `_SSL_get0_dane_authority`.
        unsafe {
            if !dane::enabled(state) || result != X509_V_OK as i64 {
                return -1;
            }
            let record = (*state).mtlsa;
            if !record.is_null() {
                if !usage.is_null() {
                    *usage = (*record).usage;
                }
                if !selector.is_null() {
                    *selector = (*record).selector;
                }
                if !mtype.is_null() {
                    *mtype = (*record).mtype;
                }
                if !data.is_null() {
                    *data = (*record).data;
                }
                if !dlen.is_null() {
                    *dlen = (*record).dlen;
                }
            }
            (*state).mdpth
        }
    }
}
