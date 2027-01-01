//! Encrypted Client Hello (ECH). The store functions (`OSSL_ECHSTORE_*`) are complete. The client
//! functions set up the offer, and report its status. The server side is refused: a server must
//! never answer as if it had ECH, so a store given to a server is an error, and nothing is kept.
//! The data and the protocol are in `ech/store.rs` and `ech/client.rs`.

use core::ffi::{c_char, c_int, c_uchar, c_void};
use std::ffi::{CStr, CString};

use openssl_sys::{CRYPTO_malloc, EVP_PKEY};

use super::*;
use crate::bio::BIO;
use crate::ech::client;
use crate::ech::store::{self, Store, Suite};
use crate::error::{from_lib, Error, ERR_R_INTERNAL_ERROR, PASSED_INVALID_ARGUMENT};
use crate::ConnMode;
use libc::time_t;

/// `OSSL_ECHSTORE`, the store. Its pointers belong to the application, as OpenSSL's do.
pub type OSSL_ECHSTORE = Store;

/// `ERR_R_OSSL_STORE_LIB`, which OpenSSL raises when retry configurations are not usable yet.
const OSSL_STORE_LIB: c_int = from_lib(44);

/// The C string of a `const char *`, or `None` for NULL.
fn c_text<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // Safety: the caller passes a NUL-terminated string, which lives for the call.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

/// A copy of `bytes` in memory from `CRYPTO_malloc`, which the application frees with `OPENSSL_free`.
fn c_copy(bytes: &[u8]) -> *mut c_void {
    // Safety: the allocation is `bytes.len() + 1` long, and is filled before it is returned.
    unsafe {
        let out = CRYPTO_malloc(bytes.len() + 1, c"ech.rs".as_ptr(), 0).cast::<u8>();
        if out.is_null() {
            return out.cast();
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        *out.add(bytes.len()) = 0;
        out.cast()
    }
}

/// The store of an application's pointer, which is NULL or a live store.
fn store_ref<'a>(es: *const OSSL_ECHSTORE) -> Option<&'a Store> {
    // Safety: the application passes a store from `OSSL_ECHSTORE_new` or a function that gives one.
    unsafe { es.as_ref() }
}

fn store_mut<'a>(es: *mut OSSL_ECHSTORE) -> Option<&'a mut Store> {
    // Safety: as for `store_ref`, and no other reference to the store is in use during the call.
    unsafe { es.as_mut() }
}

/// Copy the bytes of a BIO, the application's input.
fn bio_bytes(bio: *mut BIO) -> Vec<u8> {
    store::read_bio(bio)
}

/// A new reference to `pkey`, or `None` for NULL.
fn key_of(pkey: *mut EVP_PKEY) -> Option<store::Key> {
    store::Key::new_incref(pkey)
}

// --- the store ---

entry! {
    pub fn _OSSL_ECHSTORE_new(libctx: *mut c_void, propq: *const c_char) -> *mut OSSL_ECHSTORE {
        let propq = c_text(propq).and_then(|q| CString::new(q).ok());
        Box::into_raw(Box::new(Store::new(libctx, propq)))
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_free(es: *mut OSSL_ECHSTORE) {
        if !es.is_null() {
            // Safety: the application gives back a store that `OSSL_ECHSTORE_new` made, once.
            drop(unsafe { Box::from_raw(es) });
        }
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_new_config(
        es: *mut OSSL_ECHSTORE,
        echversion: u16,
        max_name_length: u8,
        public_name: *const c_char,
        suite: Suite,
    ) -> c_int {
        let Some(es) = store_mut(es) else {
            Error::null_pointer().raise();
            return 0;
        };
        let name = c_text(public_name).unwrap_or("");
        c_int::from(es.new_config(echversion, max_name_length, name.as_bytes(), suite))
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_write_pem(es: *mut OSSL_ECHSTORE, index: c_int, out: *mut BIO) -> c_int {
        let Some(es) = store_ref(es) else {
            Error::ssl(PASSED_INVALID_ARGUMENT).raise();
            return 0;
        };
        if out.is_null() {
            Error::null_pointer().raise();
            return 0;
        }
        c_int::from(es.pem_for(index, out))
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_read_echconfiglist(es: *mut OSSL_ECHSTORE, input: *mut BIO) -> c_int {
        let (Some(es), false) = (store_mut(es), input.is_null()) else {
            Error::null_pointer().raise();
            return 0;
        };
        let data = bio_bytes(input);
        if data.is_empty() {
            Error::ssl(ERR_R_INTERNAL_ERROR).raise();
            return 0;
        }
        if !es.read_list(&data, None, false) {
            Error::ssl(ERR_R_INTERNAL_ERROR).raise();
            return 0;
        }
        1
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_get1_info(
        es: *mut OSSL_ECHSTORE,
        index: c_int,
        loaded_secs: *mut time_t,
        public_name: *mut *mut c_char,
        echconfig: *mut *mut c_char,
        has_private: *mut c_int,
        for_retry: *mut c_int,
    ) -> c_int {
        if loaded_secs.is_null()
            || public_name.is_null()
            || echconfig.is_null()
            || has_private.is_null()
            || for_retry.is_null()
        {
            Error::null_pointer().raise();
            return 0;
        }
        let Some(es) = store_ref(es) else {
            Error::null_pointer().raise();
            return 0;
        };
        let entry = match usize::try_from(index).ok().and_then(|i| es.entries.get(i)) {
            Some(entry) if !es.entries.is_empty() => entry,
            _ => {
                Error::ssl(PASSED_INVALID_ARGUMENT).raise();
                return 0;
            }
        };
        // Safety: the output pointers are the application's, and are written once each.
        unsafe {
            *loaded_secs = store::now_secs() - entry.loaded;
            *public_name = ptr::null_mut();
            *echconfig = ptr::null_mut();
            *public_name = c_copy(&entry.public_name).cast();
            *echconfig = c_copy(Store::info_text(entry).as_bytes()).cast();
            *has_private = c_int::from(entry.key.is_some());
            *for_retry = c_int::from(entry.for_retry);
        }
        1
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_downselect(es: *mut OSSL_ECHSTORE, index: c_int) -> c_int {
        let Some(es) = store_mut(es) else {
            Error::null_pointer().raise();
            return 0;
        };
        c_int::from(es.downselect(index))
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_set1_key_and_read_pem(
        es: *mut OSSL_ECHSTORE,
        priv_key: *mut EVP_PKEY,
        input: *mut BIO,
        for_retry: c_int,
    ) -> c_int {
        let (Some(es), false) = (store_mut(es), input.is_null()) else {
            Error::null_pointer().raise();
            return 0;
        };
        let key = key_of(priv_key);
        c_int::from(es.read_pem_with_key(input, key.as_ref(), for_retry != 0))
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_read_pem(
        es: *mut OSSL_ECHSTORE,
        input: *mut BIO,
        for_retry: c_int,
    ) -> c_int {
        let (Some(es), false) = (store_mut(es), input.is_null()) else {
            Error::null_pointer().raise();
            return 0;
        };
        c_int::from(es.read_pem(input, for_retry != 0))
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_num_entries(es: *const OSSL_ECHSTORE, numentries: *mut c_int) -> c_int {
        let (Some(es), false) = (store_ref(es), numentries.is_null()) else {
            Error::null_pointer().raise();
            return 0;
        };
        // Safety: the application's output pointer.
        unsafe { *numentries = c_int::try_from(es.entries.len()).unwrap_or(c_int::MAX) };
        1
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_num_keys(es: *mut OSSL_ECHSTORE, numkeys: *mut c_int) -> c_int {
        let (Some(es), false) = (store_ref(es), numkeys.is_null()) else {
            Error::null_pointer().raise();
            return 0;
        };
        // Safety: the application's output pointer.
        unsafe { *numkeys = c_int::try_from(es.num_keys()).unwrap_or(c_int::MAX) };
        1
    }
}

entry! {
    pub fn _OSSL_ECHSTORE_flush_keys(es: *mut OSSL_ECHSTORE, age: time_t) -> c_int {
        let Some(es) = store_mut(es) else {
            Error::null_pointer().raise();
            return 0;
        };
        c_int::from(es.flush_keys(age))
    }
}

// --- the SSL and SSL_CTX objects ---

/// Refuse a store on a server, with an error on the queue.
fn refuse_server() {
    Error::not_supported("ECH on a server: this library has only the client side").raise();
}

/// Refuse a client setting that BlazeSSL cannot do, with an error on the queue.
fn refuse(what: &str) {
    Error::not_supported(what).raise();
}

entry! {
    pub fn _SSL_CTX_set1_echstore(ctx: *mut SSL_CTX, es: *mut OSSL_ECHSTORE) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        if es.is_null() {
            ctx.get_mut().ech.store = None;
            return 1;
        }
        if ctx.get().method.mode() == ConnMode::Server {
            refuse_server();
            return 0;
        }
        let Some(es) = store_ref(es) else {
            return 0;
        };
        ctx.get_mut().ech.store = Some(es.clone());
        1
    }
}

entry! {
    pub fn _SSL_set1_echstore(ssl: *mut SSL, es: *mut OSSL_ECHSTORE) -> c_int {
        // OpenSSL gives 0 without an error for a NULL `SSL`.
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        if es.is_null() {
            ssl.get_mut().ech.store = None;
            return 1;
        }
        if ssl.get().method.mode() == ConnMode::Server {
            refuse_server();
            return 0;
        }
        let Some(es) = store_ref(es) else {
            return 0;
        };
        ssl.get_mut().ech.store = Some(es.clone());
        1
    }
}

entry! {
    pub fn _SSL_CTX_get1_echstore(ctx: *const SSL_CTX) -> *mut OSSL_ECHSTORE {
        let Some(ctx) = clone_arc(ctx) else {
            Error::null_pointer().raise();
            return ptr::null_mut();
        };
        let copy = ctx.get().ech.store.clone();
        copy.map_or(ptr::null_mut(), |s| Box::into_raw(Box::new(s)))
    }
}

entry! {
    pub fn _SSL_get1_echstore(ssl: *const SSL) -> *mut OSSL_ECHSTORE {
        let Some(ssl) = clone_arc(ssl) else {
            Error::null_pointer().raise();
            return ptr::null_mut();
        };
        let copy = ssl.get().ech.store.clone();
        copy.map_or(ptr::null_mut(), |s| Box::into_raw(Box::new(s)))
    }
}

entry! {
    pub fn _SSL_set1_ech_config_list(ssl: *mut SSL, ecl: *const c_uchar, ecl_len: usize) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            Error::null_pointer().raise();
            return 0;
        };
        if ecl.is_null() {
            ssl.get_mut().ech.store = None;
            return 1;
        }
        if ecl_len == 0 || ecl_len > c_int::MAX as usize {
            Error::ssl(PASSED_INVALID_ARGUMENT).raise();
            return 0;
        }
        if ssl.get().method.mode() == ConnMode::Server {
            refuse_server();
            return 0;
        }
        // Safety: the application's list, of `ecl_len` bytes.
        let input = unsafe { std::slice::from_raw_parts(ecl, ecl_len) };
        let mut store = Store::new(ptr::null_mut(), None);
        if !store.read_list(input, None, false) {
            Error::ssl(ERR_R_INTERNAL_ERROR).raise();
            return 0;
        }
        ssl.get_mut().ech.store = Some(store);
        1
    }
}

/// The outer name that an application gives: None for NULL or an empty name. A request for no outer
/// name is refused: rustls verifies a rejected offer against a DNS name, and has no unnamed check.
fn outer_name_arg(outer: *const c_char, no_outer: c_int) -> Result<Option<String>, ()> {
    if no_outer != 0 {
        refuse("ECH: no outer server name");
        return Err(());
    }
    Ok(c_text(outer).filter(|n| !n.is_empty()).map(str::to_string))
}

/// The protocol names of an ALPN list in wire format, which `SSL_set_alpn_protos` also takes. A
/// malformed list is an error.
fn alpn_list(protos: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut rest = protos;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len);
        if len == 0 || len > tail.len() {
            return None;
        }
        out.push(tail[..len].to_vec());
        rest = &tail[len..];
    }
    (!out.is_empty()).then_some(out)
}

entry! {
    pub fn _SSL_ech_set1_server_names(
        ssl: *mut SSL,
        inner_name: *const c_char,
        outer_name: *const c_char,
        no_outer: c_int,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let Ok(outer) = outer_name_arg(outer_name, no_outer) else {
            return 0;
        };
        let mut guard = ssl.get_mut();
        match c_text(inner_name) {
            None => guard.clear_sni_hostname(),
            Some(name) => {
                if !guard.set_sni_hostname(name) {
                    Error::ssl(PASSED_INVALID_ARGUMENT).raise();
                    return 0;
                }
            }
        }
        guard.ech.outer_name = outer;
        1
    }
}

entry! {
    pub fn _SSL_ech_set1_outer_server_name(
        ssl: *mut SSL,
        outer_name: *const c_char,
        no_outer: c_int,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        match outer_name_arg(outer_name, no_outer) {
            Ok(outer) => {
                ssl.get_mut().ech.outer_name = outer;
                1
            }
            Err(()) => 0,
        }
    }
}

entry! {
    pub fn _SSL_ech_set1_outer_alpn_protos(
        ssl: *mut SSL,
        protos: *const c_uchar,
        protos_len: usize,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        if protos.is_null() {
            ssl.get_mut().ech.outer_alpn = None;
            return 1;
        }
        if protos_len == 0 {
            Error::null_pointer().raise();
            return 0;
        }
        // Safety: the application's list, of `protos_len` bytes.
        let list = unsafe { std::slice::from_raw_parts(protos, protos_len) };
        let Some(parsed) = alpn_list(list) else {
            Error::ssl(PASSED_INVALID_ARGUMENT).raise();
            return 0;
        };
        ssl.get_mut().ech.outer_alpn = Some(parsed);
        1
    }
}

entry! {
    pub fn _SSL_CTX_ech_set1_outer_alpn_protos(
        ctx: *mut SSL_CTX,
        protos: *const c_uchar,
        protos_len: usize,
    ) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            Error::null_pointer().raise();
            return 0;
        };
        if protos.is_null() {
            ctx.get_mut().ech.outer_alpn = None;
            return 1;
        }
        if protos_len == 0 {
            Error::ssl(PASSED_INVALID_ARGUMENT).raise();
            return 0;
        }
        // Safety: the application's list, of `protos_len` bytes.
        let list = unsafe { std::slice::from_raw_parts(protos, protos_len) };
        let Some(parsed) = alpn_list(list) else {
            Error::ssl(PASSED_INVALID_ARGUMENT).raise();
            return 0;
        };
        ctx.get_mut().ech.outer_alpn = Some(parsed);
        1
    }
}

entry! {
    pub fn _SSL_ech_set1_grease_suite(ssl: *mut SSL, suite: *const c_char) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let Some(text) = c_text(suite) else {
            Error::ssl(PASSED_INVALID_ARGUMENT).raise();
            return 0;
        };
        let Some(parsed) = store::str2suite(text) else {
            Error::ssl(PASSED_INVALID_ARGUMENT).raise();
            return 0;
        };
        ssl.get_mut().ech.grease_suite = Some(parsed);
        1
    }
}

entry! {
    pub fn _SSL_ech_set_callback(ssl: *mut SSL, f: Option<client::Callback>) {
        if let Some(ssl) = clone_arc(ssl) {
            ssl.get_mut().ech.callback = f;
        }
    }
}

entry! {
    pub fn _SSL_CTX_ech_set_callback(ctx: *mut SSL_CTX, f: Option<client::Callback>) {
        let Some(ctx) = clone_arc(ctx) else {
            Error::null_pointer().raise();
            return;
        };
        ctx.get_mut().ech.callback = f;
    }
}

entry! {
    pub fn _SSL_ech_get1_status(
        ssl: *mut SSL,
        inner_sni: *mut *mut c_char,
        outer_sni: *mut *mut c_char,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            Error::null_pointer().raise();
            return client::STATUS_FAILED;
        };
        if inner_sni.is_null() || outer_sni.is_null() {
            Error::ssl(ERR_R_INTERNAL_ERROR).raise();
            return client::STATUS_FAILED;
        }
        // Safety: the application's output pointers.
        unsafe {
            *outer_sni = ptr::null_mut();
            *inner_sni = ptr::null_mut();
        }
        let guard = ssl.get();
        let can_grease = client::engine_suite(client::DEFAULT_GREASE).is_some();
        let verify_ok = guard.verify_state.result() == 0;
        let report = guard.ech.report(guard.raw_options, verify_ok, can_grease);
        drop(guard);
        // Safety: as above.
        unsafe {
            if let Some(name) = &report.inner {
                *inner_sni = c_copy(name.as_bytes()).cast();
            }
            if let Some(name) = &report.outer {
                *outer_sni = c_copy(name.as_bytes()).cast();
            }
        }
        if report.queued_error {
            Error::ssl(ERR_R_INTERNAL_ERROR).raise();
        }
        report.code
    }
}

entry! {
    pub fn _SSL_ech_get1_retry_config(
        ssl: *mut SSL,
        ec: *mut *mut c_uchar,
        eclen: *mut usize,
    ) -> c_int {
        if ec.is_null() || eclen.is_null() {
            Error::ssl(PASSED_INVALID_ARGUMENT).raise();
            return 0;
        }
        let Some(ssl) = clone_arc(ssl) else {
            Error::ssl(PASSED_INVALID_ARGUMENT).raise();
            return 0;
        };
        let verify_ok = ssl.get().verify_state.result() == 0;
        let retry = ssl.get().ech.retry_configs(verify_ok);
        match retry {
            Ok(None) => {
                // Safety: the application's output pointers.
                unsafe {
                    *ec = ptr::null_mut();
                    *eclen = 0;
                }
                1
            }
            Ok(Some(bytes)) => {
                let copy = c_copy(&bytes).cast::<c_uchar>();
                if copy.is_null() {
                    return 0;
                }
                // Safety: as above.
                unsafe {
                    *ec = copy;
                    *eclen = bytes.len();
                }
                1
            }
            Err(()) => {
                Error::ssl(OSSL_STORE_LIB).raise();
                0
            }
        }
    }
}
