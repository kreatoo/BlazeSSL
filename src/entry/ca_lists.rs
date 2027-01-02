//! The lists of CA names that a server sends in a CertificateRequest, and
//! that a client remembers from one.
//!
//! The functions here follow OpenSSL's `ssl/ssl_cert.c`.  A list is a
//! `STACK_OF(X509_NAME)`, owned by the `SSL_CTX` or `SSL` when passed to a
//! `set0` function, or returned to the caller who then owns it (as
//! `SSL_load_client_CA_file` and `SSL_dup_CA_list` do).

use core::ffi::{c_char, c_int, c_void};
use core::{mem, ptr};
use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use super::*;
use crate::libcrypto::err;
use crate::libcrypto::stack as names;
use crate::libcrypto::store::{new_cert, raise_dir_read, CertFile, InfoKind, OpenError, UriStore};
use crate::libcrypto::types::{stack_st_X509_NAME, X509, X509_NAME};
use crate::libcrypto::x509::{x509_name_der, OwnedX509, OwnedX509Name, OwnedX509NameStack};
use crate::not_thread_safe::NotThreadSafe;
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

pub(super) fn raise(lib: c_int, reason: c_int) {
    err::push(lib, reason, None);
}

/// The two errors `SSL_add_dir_cert_subjects_to_stack` raises when the
/// directory cannot be read: `ERR_raise_data(ERR_LIB_SYS, errno, ...)` and
/// `ERR_raise(ERR_LIB_SSL, ERR_R_SYS_LIB)`.
///
/// # Safety
/// `dir` is null, or a string, as `raise_dir_read` takes it.
unsafe fn raise_sys_dir_error(errno: c_int, dir: *const c_char) {
    // SAFETY: `dir` is null or a string, as the caller promises.
    unsafe { raise_dir_read(ERR_LIB_SYS, errno, dir) };
    raise(ERR_LIB_SSL, ERR_R_SYS_LIB);
}

/// Puts `name_list` in place of `field`, and returns the old list.
///
/// # Safety
/// `name_list` is null, or a stack of names that the caller gives to us.
unsafe fn replace_list(
    field: &mut Option<OwnedX509NameStack>,
    name_list: *mut stack_st_X509_NAME,
) -> Option<OwnedX509NameStack> {
    let new = match name_list.is_null() {
        true => None,
        // SAFETY: `name_list` is not null here, and the caller gives it to us.
        false => Some(unsafe { OwnedX509NameStack::new(name_list) }),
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
    // A request of TLS 1.3 without names has no extension for them, and OpenSSL has no list then. One of
    // TLS 1.2 has an empty list.
    let has_list = !subjects.is_empty() || !ssl.get().certreq_is_tls13;
    let parsed = match has_list {
        true => names_from_der(subjects),
        false => None,
    };
    let old = {
        let mut inner = ssl.get_mut();
        mem::replace(&mut inner.peer_ca_names, parsed)
    };
    drop(old);
}

/// `SSL_load_client_CA_file_ex`.
///
/// # Safety
/// `file` is null, or a string. `libctx` and `propq` are as `X509_new_ex` takes them.
unsafe fn load_client_ca_file(
    file: *const c_char,
    libctx: *mut c_void,
    propq: *const c_char,
) -> *mut stack_st_X509_NAME {
    if file.is_null() {
        raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
        return ptr::null_mut();
    }
    // SAFETY: the library context and the query are the caller's, as `X509_new_ex` takes them.
    let Some(cert) = (unsafe { new_cert(libctx, propq) }) else {
        raise(ERR_LIB_SSL, ERR_R_X509_LIB);
        return ptr::null_mut();
    };
    let list = OwnedX509NameStack::empty();
    if list.pointer().is_null() {
        raise(ERR_LIB_SSL, ERR_R_CRYPTO_LIB);
        return ptr::null_mut();
    }
    // SAFETY: `file` is not null, and is a string, as the caller promises.
    let file = unsafe { CStr::from_ptr(file) };
    // SAFETY: `list` is new, and nothing else uses it.
    let read =
        unsafe { read_subjects(list.pointer(), file, Some(cert), &mut HashSet::new(), false) };
    // Without a certificate in the file, the error from reading it stays on the queue.
    if !read || list.len() == 0 {
        return ptr::null_mut();
    }
    err::clear();
    list.into_raw()
}

/// A copy of the subject of a certificate, and its encoding to find duplicates with.
///
/// # Safety
/// `cert` is a valid certificate.
unsafe fn subject(cert: *const X509) -> Option<(OwnedX509Name, Vec<u8>)> {
    let name = OwnedX509Name::from_subject(cert)?;
    let der = name.der_bytes()?;
    Some((name, der))
}

/// Add a name to a stack that belongs to the application. On failure, the name is freed.
///
/// # Safety
/// `stack` is a valid stack of names that the application owns, and nothing else uses it during the
/// call.
unsafe fn push(stack: *mut stack_st_X509_NAME, name: OwnedX509Name) -> bool {
    let raw = name.into_raw();
    // SAFETY: the stack is valid, and `raw` is a name that the stack takes over on success.
    if unsafe { names::push(stack, raw.cast_const().cast()) } {
        return true;
    }
    drop(OwnedX509Name::new(raw));
    false
}

/// OpenSSL looks for a name in the application's list before it adds one. Before OpenSSL 3.5, that sorts
/// the list, so the order that the application sees depends on it.
///
/// # Safety
/// `stack` is null, or a valid stack of names that the application owns.
unsafe fn sort_as_lookup(stack: *mut stack_st_X509_NAME) {
    #[cfg(ossl_abi = "3")]
    if crate::libcrypto::version() < 0x3050_0000 {
        // SAFETY: as the caller promises.
        unsafe { crate::libcrypto::x509::sort_names(stack) };
    }
    #[cfg(not(ossl_abi = "3"))]
    let _ = stack;
}

/// Add the subjects of the certificates in a PEM file to `stack`, except those in `seen`.
///
/// `cert` is None, or a certificate to read into. It is freed here. `sorts` is whether each lookup sorts the
/// stack, see `sort_as_lookup`.
///
/// # Safety
/// `stack` is a valid stack of names that the application owns.
unsafe fn read_subjects(
    stack: *mut stack_st_X509_NAME,
    file: &CStr,
    cert: Option<OwnedX509>,
    seen: &mut HashSet<Vec<u8>>,
    sorts: bool,
) -> bool {
    let mut certs = match CertFile::open(file, cert) {
        Ok(certs) => certs,
        Err(OpenError::NoBio) => {
            raise(ERR_LIB_SSL, ERR_R_BIO_LIB);
            return false;
        }
        Err(OpenError::File) => return false,
    };
    let mut ok = true;
    while ok {
        let Some(cert) = certs.next_cert() else {
            break;
        };
        if sorts {
            // SAFETY: `stack` is valid, as the caller promises.
            unsafe { sort_as_lookup(stack) };
        }
        // SAFETY: the certificate is read from the file, and lives until the reader is dropped.
        ok = match unsafe { subject(cert) } {
            Some((_, der)) if seen.contains(&der) => true,
            Some((name, der)) => {
                seen.insert(der);
                // SAFETY: `stack` is valid, as the caller promises.
                unsafe { push(stack, name) }
            }
            None => false,
        };
    }
    ok
}

/// The DER encodings of the names already in `stack`, for duplicate checks.
///
/// # Safety
/// `stack` is null, or a valid stack of names.
unsafe fn stack_ders(stack: *const stack_st_X509_NAME) -> HashSet<Vec<u8>> {
    let mut seen = HashSet::new();
    // SAFETY: `stack` is null or valid, as the caller promises.
    let count = unsafe { names::len(stack) };
    for index in 0..count {
        // SAFETY: `stack` is valid, and `index` is below its count.
        let name = unsafe { names::get(stack, index) }
            .cast_const()
            .cast::<X509_NAME>();
        if let Some(der) = x509_name_der(name) {
            seen.insert(der);
        }
    }
    seen
}

/// `SSL_add_file_cert_subjects_to_stack`, with the names that `stack` has already in `seen`.
///
/// # Safety
/// As for `read_subjects`.
unsafe fn add_file_subjects(
    stack: *mut stack_st_X509_NAME,
    file: &CStr,
    seen: &mut HashSet<Vec<u8>>,
) -> bool {
    // SAFETY: as for `read_subjects`.
    let ok = unsafe { read_subjects(stack, file, None, seen, true) };
    if ok {
        err::clear();
    }
    ok
}

/// `SSL_add_store_cert_subjects_to_stack`'s recursive worker.
///
/// # Safety
/// `stack` is a valid stack of names that the application owns. `uri` is null, or a string.
unsafe fn add_uris_recursive(
    stack: *mut stack_st_X509_NAME,
    uri: *const c_char,
    depth: c_int,
) -> bool {
    let mut ok = true;
    // SAFETY: `uri` is null or a string, as the caller promises.
    let Some(mut store) = (unsafe { UriStore::open(uri) }) else {
        return false;
    };
    let mut failed = false;
    while let Some(info) = store.next_info() {
        match info.kind() {
            InfoKind::Name if depth > 0 => {
                // The name belongs to `info`, which lives until the call returns.
                // SAFETY: as above, and `stack` is valid.
                ok = unsafe { add_uris_recursive(stack, info.name(), depth - 1) };
            }
            InfoKind::Cert => {
                let cert = info.cert();
                if cert.is_null() {
                    failed = true;
                    break;
                }
                // SAFETY: `cert` is a certificate that `info` owns, and it is live here.
                let Some((name, der)) = (unsafe { subject(cert) }) else {
                    failed = true;
                    break;
                };
                // SAFETY: `stack` is valid, as the caller promises.
                unsafe { sort_as_lookup(stack) };
                // SAFETY: as above.
                let known = unsafe { stack_ders(stack) }.contains(&der);
                if !known {
                    // SAFETY: as above.
                    let pushed = unsafe { push(stack, name) };
                    if !pushed {
                        failed = true;
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    if failed {
        ok = false;
    } else {
        err::clear();
    }
    drop(store);
    ok
}

/// Adds `x`'s subject to the list in `field`, making the list if it is not there yet.
///
/// # Safety
/// `x` is null, or a certificate.
unsafe fn add_ca_name(field: &mut Option<OwnedX509NameStack>, x: *const X509) -> bool {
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
            // SAFETY: the C caller gives `name_list` to us, as this entry point takes it.
            unsafe { replace_list(&mut inner.client_ca_names, name_list) }
        };
        drop(old);
    }
}

entry! {
    pub fn _SSL_set_client_CA_list(ssl: *mut SSL, name_list: *mut stack_st_X509_NAME) {
        let ssl = try_clone_arc!(ssl);
        let old = {
            let mut inner = ssl.get_mut();
            // SAFETY: the C caller gives `name_list` to us, as this entry point takes it.
            unsafe { replace_list(&mut inner.client_ca_names, name_list) }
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
        // SAFETY: `x` is null or a certificate, as the caller gives it.
        let added = unsafe { add_ca_name(&mut ctx.get_mut().client_ca_names, x) };
        added as c_int
    }
}

entry! {
    pub fn _SSL_add_client_CA(ssl: *mut SSL, x: *mut X509) -> c_int {
        let ssl = try_clone_arc!(ssl);
        // SAFETY: `x` is null or a certificate, as the caller gives it.
        let added = unsafe { add_ca_name(&mut ssl.get_mut().client_ca_names, x) };
        added as c_int
    }
}

entry! {
    pub fn _SSL_load_client_CA_file(file: *const c_char) -> *mut stack_st_X509_NAME {
        // SAFETY: `file` is null or a string, as the caller gives it.
        unsafe { load_client_ca_file(file, ptr::null_mut(), ptr::null()) }
    }
}

entry! {
    pub fn _SSL_load_client_CA_file_ex(
        file: *const c_char,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut stack_st_X509_NAME {
        // SAFETY: `file` is null or a string, and `libctx` and `propq` are as the caller gives them.
        unsafe { load_client_ca_file(file, libctx, propq) }
    }
}

entry! {
    pub fn _SSL_dup_CA_list(sk: *const stack_st_X509_NAME) -> *mut stack_st_X509_NAME {
        // SAFETY: `sk` is null, or a stack that the C caller keeps valid for the call.
        match unsafe { OwnedX509NameStack::new_dup(sk) } {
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
        // SAFETY: `file` is a string, as the caller gives it.
        let file = unsafe { CStr::from_ptr(file) };
        // SAFETY: `stack` is the application's stack, or null.
        let mut seen = unsafe { stack_ders(stack) };
        // SAFETY: `stack` is the application's stack, and `file` is a string.
        let added = unsafe { add_file_subjects(stack, file, &mut seen) };
        added as c_int
    }
}

entry! {
    pub fn _SSL_add_dir_cert_subjects_to_stack(
        stack: *mut stack_st_X509_NAME,
        dir: *const c_char,
    ) -> c_int {
        if dir.is_null() {
            // SAFETY: `dir` is null, which `raise_sys_dir_error` accepts.
            unsafe { raise_sys_dir_error(libc::EINVAL, dir) };
            return 0;
        }
        // SAFETY: `dir` is not null, and is a string, as the caller gives it.
        let dir_cstr = unsafe { CStr::from_ptr(dir) };
        let dir_bytes = dir_cstr.to_bytes();
        // SAFETY: `stack` is the application's stack, or null.
        let mut seen = unsafe { stack_ders(stack) };
        let iter = match std::fs::read_dir(OsStr::from_bytes(dir_bytes)) {
            Ok(iter) => iter,
            Err(err) => {
                let errno = err.raw_os_error().unwrap_or(libc::EINVAL);
                // SAFETY: `dir` is a string, which was just read.
                unsafe { raise_sys_dir_error(errno, dir) };
                return 0;
            }
        };
        for entry in iter {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    let errno = err.raw_os_error().unwrap_or(libc::EIO);
                    // SAFETY: `dir` is a string, which was just read.
                    unsafe { raise_sys_dir_error(errno, dir) };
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
            // SAFETY: `stack` is the application's stack, and `path` is a string.
            let added = unsafe { add_file_subjects(stack, &path, &mut seen) };
            if !added {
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
        // SAFETY: `stack` is the application's stack, and `store` is a string, as the caller gives them.
        let added = unsafe { add_uris_recursive(stack, store, 1) };
        added as c_int
    }
}

entry! {
    pub fn _SSL_CTX_set0_CA_list(ctx: *mut SSL_CTX, name_list: *mut stack_st_X509_NAME) {
        let ctx = try_clone_arc!(ctx);
        let old = {
            let mut inner = ctx.get_mut();
            // SAFETY: the C caller gives `name_list` to us, as this entry point takes it.
            unsafe { replace_list(&mut inner.ca_names, name_list) }
        };
        drop(old);
    }
}

entry! {
    pub fn _SSL_set0_CA_list(ssl: *mut SSL, name_list: *mut stack_st_X509_NAME) {
        let ssl = try_clone_arc!(ssl);
        let old = {
            let mut inner = ssl.get_mut();
            // SAFETY: the C caller gives `name_list` to us, as this entry point takes it.
            unsafe { replace_list(&mut inner.ca_names, name_list) }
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
        // SAFETY: `x` is null or a certificate, as the caller gives it.
        let added = unsafe { add_ca_name(&mut ctx.get_mut().ca_names, x) };
        added as c_int
    }
}

entry! {
    pub fn _SSL_add1_to_CA_list(ssl: *mut SSL, x: *const X509) -> c_int {
        let ssl = try_clone_arc!(ssl);
        // SAFETY: `x` is null or a certificate, as the caller gives it.
        let added = unsafe { add_ca_name(&mut ssl.get_mut().ca_names, x) };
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
