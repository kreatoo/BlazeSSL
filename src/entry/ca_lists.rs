//! The lists of CA names that a server sends in a CertificateRequest, and
//! that a client remembers from one.
//!
//! The functions here follow OpenSSL's `ssl/ssl_cert.c`.  A list is a
//! `STACK_OF(X509_NAME)`, owned by the `SSL_CTX` or `SSL` when passed to a
//! `set0` function, or returned to the caller who then owns it (as
//! `SSL_load_client_CA_file` and `SSL_dup_CA_list` do).

use core::ffi::{c_char, c_int, c_long, c_void};
use core::{mem, ptr};
use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use openssl_sys::{
    stack_st_X509_NAME, ERR_new, ERR_set_error, OPENSSL_sk_num, OPENSSL_sk_push, OPENSSL_sk_value,
    X509_free, OPENSSL_STACK, X509,
};

use super::*;
use crate::bio::{BIO, BIO_METHOD};
use crate::not_thread_safe::NotThreadSafe;
use crate::x509::{x509_name_der, OwnedX509Name, OwnedX509NameStack, X509_NAME};
use crate::Ssl;

/// `SSL_OP_DISABLE_TLSEXT_CA_NAMES`
const SSL_OP_DISABLE_TLSEXT_CA_NAMES: u64 = 1 << 9;

/// Error reason codes and library numbers from `err.h.in` and `sslerr.h`.
const ERR_LIB_SYS: c_int = 2;
const ERR_LIB_X509: c_int = 11;
const ERR_LIB_CRYPTO: c_int = 15;
pub(super) const ERR_LIB_SSL: c_int = 20;
const ERR_LIB_BIO: c_int = 32;
const ERR_RFLAG_FATAL: c_int = 1 << 18;
const ERR_RFLAG_COMMON: c_int = 2 << 18;
pub(super) const ERR_R_PASSED_NULL_PARAMETER: c_int = 258 | ERR_RFLAG_FATAL | ERR_RFLAG_COMMON;
const ERR_R_CRYPTO_LIB: c_int = ERR_LIB_CRYPTO | ERR_RFLAG_COMMON;
const ERR_R_X509_LIB: c_int = ERR_LIB_X509 | ERR_RFLAG_COMMON;
const ERR_R_SYS_LIB: c_int = ERR_LIB_SYS | ERR_RFLAG_COMMON;
const ERR_R_BIO_LIB: c_int = ERR_LIB_BIO | ERR_RFLAG_COMMON;
const SSL_R_PATH_TOO_LONG: c_int = 270;

/// `BIO_C_SET_FILENAME`, `BIO_CLOSE | BIO_FP_READ` from `bio.h`.
const BIO_C_SET_FILENAME: c_int = 108;
const BIO_SET_FILENAME_READ: c_long = 0x01 | 0x02;

/// `OSSL_STORE_INFO_NAME` and `OSSL_STORE_INFO_CERT` from `store.h`.
const OSSL_STORE_INFO_NAME: c_int = 1;
const OSSL_STORE_INFO_CERT: c_int = 5;

pub(super) fn raise(lib: c_int, reason: c_int) {
    unsafe {
        ERR_new();
        ERR_set_error(lib, reason, ptr::null());
    }
}

/// The two errors `SSL_add_dir_cert_subjects_to_stack` raises when the
/// directory cannot be read: `ERR_raise_data(ERR_LIB_SYS, errno, ...)` and
/// `ERR_raise(ERR_LIB_SSL, ERR_R_SYS_LIB)`.
fn raise_sys_dir_error(errno: c_int, dir: *const c_char) {
    unsafe {
        ERR_new();
        ERR_set_error(
            ERR_LIB_SYS,
            errno,
            c"calling OPENSSL_dir_read(%s)".as_ptr(),
            dir,
        );
    }
    raise(ERR_LIB_SSL, ERR_R_SYS_LIB);
}

fn replace_list(
    field: &mut Option<OwnedX509NameStack>,
    name_list: *mut stack_st_X509_NAME,
) -> Option<OwnedX509NameStack> {
    let new = match name_list.is_null() {
        true => None,
        false => Some(OwnedX509NameStack::new(name_list)),
    };
    mem::replace(field, new)
}

/// The list that a server sends, following `get_ca_names` in
/// `ssl/statem/statem_lib.c`: a non-empty client CA list wins; an empty or
/// absent one falls back to the generic CA list.
fn server_ca_list<'a>(ssl: &'a Ssl, ctx: &'a crate::SslContext) -> Option<&'a OwnedX509NameStack> {
    let client = ssl
        .client_ca_names
        .as_ref()
        .or(ctx.client_ca_names.as_ref());
    if let Some(list) = client {
        if list.len() > 0 {
            return Some(list);
        }
    }
    ssl.ca_names.as_ref().or(ctx.ca_names.as_ref())
}

/// The names a server sends in a CertificateRequest, as rustls wants them.
pub(crate) fn root_hint_subjects(ssl: &Ssl) -> Vec<rustls::DistinguishedName> {
    if ssl.raw_options & SSL_OP_DISABLE_TLSEXT_CA_NAMES != 0 {
        return Vec::new();
    }
    let ctx = ssl.ctx.get();
    server_ca_list(ssl, &ctx)
        .map(|list| {
            list.ders()
                .into_iter()
                .map(rustls::DistinguishedName::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Build a stack of names from the DER encodings in a CertificateRequest.
pub(crate) fn names_from_der(subjects: &[&[u8]]) -> Option<OwnedX509NameStack> {
    let mut stack = OwnedX509NameStack::empty_with_name_cmp();
    if stack.pointer().is_null() {
        return None;
    }
    for subject in subjects {
        let name = OwnedX509Name::parse_der(subject)?;
        if !stack.push(name) {
            return None;
        }
    }
    Some(stack)
}

/// Remember the names a client received in a CertificateRequest.
pub(crate) fn remember_peer_ca_names(ssl: &NotThreadSafe<Ssl>, subjects: &[&[u8]]) {
    let parsed = names_from_der(subjects);
    let old = {
        let mut inner = ssl.get_mut();
        mem::replace(&mut inner.peer_ca_names, parsed)
    };
    drop(old);
}

/// In TLS 1.3, a server that sends no certificate_authorities extension leaves
/// `peer_ca_names` NULL.  rustls calls the client certificate resolver with an
/// empty list in both that case and a TLS 1.2 CertificateRequest with an empty
/// CA list, so correct the TLS 1.3 case once the version is known.
pub(crate) fn clear_empty_peer_ca_names(ssl: &NotThreadSafe<Ssl>) {
    let old = {
        let mut inner = ssl.get_mut();
        match inner.peer_ca_names.as_ref() {
            Some(list) if list.len() == 0 => inner.peer_ca_names.take(),
            _ => None,
        }
    };
    drop(old);
}

/// `SSL_load_client_CA_file_ex`.
fn load_client_ca_file(
    file: *const c_char,
    libctx: *mut c_void,
    propq: *const c_char,
) -> *mut stack_st_X509_NAME {
    if file.is_null() {
        raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return ptr::null_mut();
    }
    let cert = unsafe { X509_new_ex(libctx, propq) };
    if cert.is_null() {
        raise(ERR_LIB_SSL, ERR_R_X509_LIB);
        return ptr::null_mut();
    }
    let list = OwnedX509NameStack::empty();
    if list.pointer().is_null() {
        raise(ERR_LIB_SSL, ERR_R_CRYPTO_LIB);
        unsafe { X509_free(cert) };
        return ptr::null_mut();
    }
    // Without a certificate in the file, the error from reading it stays on the queue.
    if !read_subjects(list.pointer(), file, cert, &mut HashSet::new()) || list.len() == 0 {
        return ptr::null_mut();
    }
    unsafe { openssl_sys::ERR_clear_error() };
    list.into_raw()
}

/// A copy of the subject of a certificate, and its encoding to find duplicates with.
fn subject(cert: *const X509) -> Option<(OwnedX509Name, Vec<u8>)> {
    let name = OwnedX509Name::from_subject(cert)?;
    let der = name.der_bytes()?;
    Some((name, der))
}

/// Add a name to a stack that belongs to the application.
fn push(stack: *mut stack_st_X509_NAME, name: OwnedX509Name) -> bool {
    let raw = name.into_raw();
    if unsafe { OPENSSL_sk_push(stack as *mut OPENSSL_STACK, raw as *const c_void) } <= 0 {
        drop(OwnedX509Name::new(raw));
        return false;
    }
    true
}

/// Add the subjects of the certificates in a PEM file to `stack`, except those in `seen`.
///
/// `cert` is null, or a certificate to read into, which this frees.
fn read_subjects(
    stack: *mut stack_st_X509_NAME,
    file: *const c_char,
    mut cert: *mut X509,
    seen: &mut HashSet<Vec<u8>>,
) -> bool {
    let bio = unsafe { BIO_new(BIO_s_file()) };
    if bio.is_null() {
        raise(ERR_LIB_SSL, ERR_R_BIO_LIB);
        unsafe { X509_free(cert) };
        return false;
    }
    let mut ok = unsafe {
        BIO_ctrl(
            bio,
            BIO_C_SET_FILENAME,
            BIO_SET_FILENAME_READ,
            file as *mut c_void,
        )
    } > 0;
    while ok && !unsafe { PEM_read_bio_X509(bio, &mut cert, None, ptr::null_mut()) }.is_null() {
        ok = match subject(cert) {
            Some((_, der)) if seen.contains(&der) => true,
            Some((name, der)) => {
                seen.insert(der);
                push(stack, name)
            }
            None => false,
        };
    }
    unsafe {
        BIO_free(bio);
        X509_free(cert);
    }
    ok
}

/// The DER encodings of the names already in `stack`, for duplicate checks.
fn stack_ders(stack: *const stack_st_X509_NAME) -> HashSet<Vec<u8>> {
    let mut seen = HashSet::new();
    let len = match unsafe { OPENSSL_sk_num(stack as *const OPENSSL_STACK) } {
        -1 => 0,
        x => x as usize,
    };
    for index in 0..len {
        let name = unsafe {
            OPENSSL_sk_value(stack as *const OPENSSL_STACK, index as c_int) as *const X509_NAME
        };
        if let Some(der) = x509_name_der(name) {
            seen.insert(der);
        }
    }
    seen
}

/// `SSL_add_file_cert_subjects_to_stack`, with the names that `stack` has already in `seen`.
fn add_file_subjects(
    stack: *mut stack_st_X509_NAME,
    file: *const c_char,
    seen: &mut HashSet<Vec<u8>>,
) -> bool {
    let ok = read_subjects(stack, file, ptr::null_mut(), seen);
    if ok {
        unsafe { openssl_sys::ERR_clear_error() };
    }
    ok
}

/// `SSL_add_store_cert_subjects_to_stack`'s recursive worker.
fn add_uris_recursive(stack: *mut stack_st_X509_NAME, uri: *const c_char, depth: c_int) -> bool {
    let mut ok = true;
    let ctx = unsafe {
        OSSL_STORE_open(
            uri,
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
        )
    };
    if ctx.is_null() {
        return false;
    }
    let mut info: *mut c_void = ptr::null_mut();
    let mut failed = false;
    while unsafe { OSSL_STORE_eof(ctx) } == 0 && unsafe { OSSL_STORE_error(ctx) } == 0 {
        info = unsafe { OSSL_STORE_load(ctx) };
        if info.is_null() {
            continue;
        }
        let info_type = unsafe { OSSL_STORE_INFO_get_type(info) };
        if info_type == OSSL_STORE_INFO_NAME {
            if depth > 0 {
                let name = unsafe { OSSL_STORE_INFO_get0_NAME(info) };
                ok = add_uris_recursive(stack, name, depth - 1);
            }
        } else if info_type == OSSL_STORE_INFO_CERT {
            let cert = unsafe { OSSL_STORE_INFO_get0_CERT(info) };
            if cert.is_null() {
                failed = true;
                break;
            }
            let Some((name, der)) = subject(cert) else {
                failed = true;
                break;
            };
            if !stack_ders(stack).contains(&der) && !push(stack, name) {
                failed = true;
                break;
            }
        }
        unsafe { OSSL_STORE_INFO_free(info) };
        info = ptr::null_mut();
    }
    if failed {
        ok = false;
        unsafe { OSSL_STORE_INFO_free(info) };
    } else {
        unsafe { openssl_sys::ERR_clear_error() };
    }
    unsafe { OSSL_STORE_close(ctx) };
    ok
}

fn add_ca_name(field: &mut Option<OwnedX509NameStack>, x: *const X509) -> bool {
    if x.is_null() {
        return false;
    }
    let stack = field.get_or_insert_with(OwnedX509NameStack::empty);
    match OwnedX509Name::from_subject(x) {
        Some(name) => stack.push(name),
        None => false,
    }
}

// --- the exported functions ---

entry! {
    pub fn _SSL_CTX_set_client_CA_list(ctx: *mut SSL_CTX, name_list: *mut stack_st_X509_NAME) {
        let ctx = try_clone_arc!(ctx);
        let old = {
            let mut inner = ctx.get_mut();
            replace_list(&mut inner.client_ca_names, name_list)
        };
        drop(old);
    }
}

entry! {
    pub fn _SSL_set_client_CA_list(ssl: *mut SSL, name_list: *mut stack_st_X509_NAME) {
        let ssl = try_clone_arc!(ssl);
        let old = {
            let mut inner = ssl.get_mut();
            replace_list(&mut inner.client_ca_names, name_list)
        };
        drop(old);
    }
}

entry! {
    pub fn _SSL_CTX_get_client_CA_list(ctx: *const SSL_CTX) -> *mut stack_st_X509_NAME {
        let ctx = try_clone_arc!(ctx);
        let inner = ctx.get();
        match inner.client_ca_names.as_ref() {
            Some(list) => list.pointer(),
            None => ptr::null_mut(),
        }
    }
}

entry! {
    pub fn _SSL_get_client_CA_list(ssl: *const SSL) -> *mut stack_st_X509_NAME {
        let ssl = try_clone_arc!(ssl);
        let inner = ssl.get();
        if !inner.is_server_like() {
            return match inner.peer_ca_names.as_ref() {
                Some(list) => list.pointer(),
                None => ptr::null_mut(),
            };
        }
        let ctx = inner.ctx.get();
        match inner
            .client_ca_names
            .as_ref()
            .or(ctx.client_ca_names.as_ref())
        {
            Some(list) => list.pointer(),
            None => ptr::null_mut(),
        }
    }
}

entry! {
    pub fn _SSL_CTX_add_client_CA(ctx: *mut SSL_CTX, x: *mut X509) -> c_int {
        let ctx = try_clone_arc!(ctx);
        let added = add_ca_name(&mut ctx.get_mut().client_ca_names, x as *const X509);
        added as c_int
    }
}

entry! {
    pub fn _SSL_add_client_CA(ssl: *mut SSL, x: *mut X509) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let added = add_ca_name(&mut ssl.get_mut().client_ca_names, x as *const X509);
        added as c_int
    }
}

entry! {
    pub fn _SSL_load_client_CA_file(file: *const c_char) -> *mut stack_st_X509_NAME {
        load_client_ca_file(file, ptr::null_mut(), ptr::null())
    }
}

entry! {
    pub fn _SSL_load_client_CA_file_ex(
        file: *const c_char,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut stack_st_X509_NAME {
        load_client_ca_file(file, libctx, propq)
    }
}

entry! {
    pub fn _SSL_dup_CA_list(sk: *const stack_st_X509_NAME) -> *mut stack_st_X509_NAME {
        match OwnedX509NameStack::new_dup(sk) {
            Some(list) => list.into_raw(),
            None => ptr::null_mut(),
        }
    }
}

entry! {
    pub fn _SSL_add_file_cert_subjects_to_stack(
        stack: *mut stack_st_X509_NAME,
        file: *const c_char,
    ) -> c_int {
        if file.is_null() {
            raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
            return 0;
        }
        let mut seen = stack_ders(stack);
        add_file_subjects(stack, file, &mut seen) as c_int
    }
}

entry! {
    pub fn _SSL_add_dir_cert_subjects_to_stack(
        stack: *mut stack_st_X509_NAME,
        dir: *const c_char,
    ) -> c_int {
        if dir.is_null() {
            raise_sys_dir_error(libc::EINVAL, dir);
            return 0;
        }
        let dir_cstr = unsafe { CStr::from_ptr(dir) };
        let dir_bytes = dir_cstr.to_bytes();
        let mut seen = stack_ders(stack);
        let iter = match std::fs::read_dir(OsStr::from_bytes(dir_bytes)) {
            Ok(iter) => iter,
            Err(err) => {
                let errno = err.raw_os_error().unwrap_or(libc::EINVAL);
                raise_sys_dir_error(errno, dir);
                return 0;
            }
        };
        for entry in iter {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    let errno = err.raw_os_error().unwrap_or(libc::EIO);
                    raise_sys_dir_error(errno, dir);
                    return 0;
                }
            };
            let filename = entry.file_name().into_vec();
            let path_len = dir_bytes.len() + 1 + filename.len();
            if path_len >= 1024 {
                raise(ERR_LIB_SSL, SSL_R_PATH_TOO_LONG);
                return 0;
            }
            let mut path = Vec::with_capacity(path_len);
            path.extend_from_slice(dir_bytes);
            path.push(b'/');
            path.extend_from_slice(&filename);
            if let Ok(metadata) = std::fs::metadata(OsStr::from_bytes(&path)) {
                if metadata.is_dir() {
                    continue;
                }
            }
            let Ok(path) = CString::new(path) else {
                raise(ERR_LIB_SSL, SSL_R_PATH_TOO_LONG);
                return 0;
            };
            if !add_file_subjects(stack, path.as_ptr(), &mut seen) {
                return 0;
            }
        }
        1
    }
}

entry! {
    pub fn _SSL_add_store_cert_subjects_to_stack(
        stack: *mut stack_st_X509_NAME,
        store: *const c_char,
    ) -> c_int {
        add_uris_recursive(stack, store, 1) as c_int
    }
}

entry! {
    pub fn _SSL_CTX_set0_CA_list(ctx: *mut SSL_CTX, name_list: *mut stack_st_X509_NAME) {
        let ctx = try_clone_arc!(ctx);
        let old = {
            let mut inner = ctx.get_mut();
            replace_list(&mut inner.ca_names, name_list)
        };
        drop(old);
    }
}

entry! {
    pub fn _SSL_set0_CA_list(ssl: *mut SSL, name_list: *mut stack_st_X509_NAME) {
        let ssl = try_clone_arc!(ssl);
        let old = {
            let mut inner = ssl.get_mut();
            replace_list(&mut inner.ca_names, name_list)
        };
        drop(old);
    }
}

entry! {
    pub fn _SSL_CTX_get0_CA_list(ctx: *const SSL_CTX) -> *const stack_st_X509_NAME {
        let ctx = try_clone_arc!(ctx);
        let inner = ctx.get();
        match inner.ca_names.as_ref() {
            Some(list) => list.pointer() as *const stack_st_X509_NAME,
            None => ptr::null(),
        }
    }
}

entry! {
    pub fn _SSL_get0_CA_list(ssl: *const SSL) -> *const stack_st_X509_NAME {
        let ssl = try_clone_arc!(ssl);
        let inner = ssl.get();
        let ctx = inner.ctx.get();
        match inner.ca_names.as_ref().or(ctx.ca_names.as_ref()) {
            Some(list) => list.pointer() as *const stack_st_X509_NAME,
            None => ptr::null(),
        }
    }
}

entry! {
    pub fn _SSL_CTX_add1_to_CA_list(ctx: *mut SSL_CTX, x: *const X509) -> c_int {
        let ctx = try_clone_arc!(ctx);
        let added = add_ca_name(&mut ctx.get_mut().ca_names, x);
        added as c_int
    }
}

entry! {
    pub fn _SSL_add1_to_CA_list(ssl: *mut SSL, x: *const X509) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let added = add_ca_name(&mut ssl.get_mut().ca_names, x);
        added as c_int
    }
}

entry! {
    pub fn _SSL_get0_peer_CA_list(ssl: *const SSL) -> *const stack_st_X509_NAME {
        let ssl = try_clone_arc!(ssl);
        let inner = ssl.get();
        match inner.peer_ca_names.as_ref() {
            Some(list) => list.pointer() as *const stack_st_X509_NAME,
            None => ptr::null(),
        }
    }
}

extern "C" {
    fn BIO_s_file() -> *const BIO_METHOD;
    fn BIO_new(meth: *const BIO_METHOD) -> *mut BIO;
    fn BIO_free(b: *mut BIO) -> c_int;
    fn BIO_ctrl(b: *mut BIO, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn X509_new_ex(libctx: *mut c_void, propq: *const c_char) -> *mut X509;
    fn PEM_read_bio_X509(
        bp: *mut BIO,
        x: *mut *mut X509,
        cb: Option<
            unsafe extern "C" fn(
                buf: *mut c_char,
                size: c_int,
                rwflag: c_int,
                userdata: *mut c_void,
            ) -> c_int,
        >,
        u: *mut c_void,
    ) -> *mut X509;
    fn OSSL_STORE_open(
        uri: *const c_char,
        ui_method: *const c_void,
        ui_data: *mut c_void,
        post_process: *const c_void,
        post_process_data: *mut c_void,
    ) -> *mut c_void;
    fn OSSL_STORE_load(ctx: *mut c_void) -> *mut c_void;
    fn OSSL_STORE_eof(ctx: *mut c_void) -> c_int;
    fn OSSL_STORE_error(ctx: *mut c_void) -> c_int;
    fn OSSL_STORE_close(ctx: *mut c_void) -> c_int;
    fn OSSL_STORE_INFO_get_type(info: *const c_void) -> c_int;
    fn OSSL_STORE_INFO_get0_NAME(info: *const c_void) -> *const c_char;
    fn OSSL_STORE_INFO_get0_CERT(info: *const c_void) -> *mut X509;
    fn OSSL_STORE_INFO_free(info: *mut c_void);
}
