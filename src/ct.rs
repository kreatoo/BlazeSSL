//! Certificate Transparency (RFC 6962) on the client, as OpenSSL's `ssl/ssl_lib.c` does it.
//!
//! libcrypto parses and checks the signed certificate timestamps (SCTs). This module keeps what the
//! server sent, makes the SCT list in the order that OpenSSL does, and calls the validation callback
//! in the order of `ssl_validate_ct`. It holds no borrow of the `SSL` while the callback runs.

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr;
use std::sync::{Arc, Mutex, MutexGuard};

use openssl_sys::X509;

use crate::error::{self, Error, ERR_RFLAG_COMMON};

/// `ssl_ct_validation_cb`: the policy context, the SCT list and the application's argument.
pub type Callback = unsafe extern "C" fn(*const c_void, *const c_void, *mut c_void) -> c_int;

/// The callback of an `SSL` or `SSL_CTX`, or none.
pub type ValidationCb = Option<Callback>;

/// `SSL_CT_VALIDATION_PERMISSIVE` and `SSL_CT_VALIDATION_STRICT`.
pub const SSL_CT_VALIDATION_PERMISSIVE: c_int = 0;
pub const SSL_CT_VALIDATION_STRICT: c_int = 1;

/// `SSL_R_SCT_VERIFICATION_FAILED`, `SSL_R_NO_VALID_SCTS` and `SSL_R_INVALID_CT_VALIDATION_TYPE`.
const R_SCT_VERIFICATION_FAILED: c_int = 208;
const R_NO_VALID_SCTS: c_int = 216;
const R_INVALID_CT_VALIDATION_TYPE: c_int = 212;
/// `ERR_R_MALLOC_FAILURE` (`256 | ERR_R_FATAL`): what OpenSSL 3.0 raises when the evaluation context fails.
const R_MALLOC_FAILURE: c_int = (0x1 << 18) | ERR_RFLAG_COMMON | 256;
/// `ERR_R_CT_LIB`: what OpenSSL 3.5 and later raise for the same failure.
const R_CT_LIB: c_int = ERR_RFLAG_COMMON | 50;
/// `X509_V_ERR_NO_VALID_SCTS`, which the connection reports after a failed check.
pub const X509_V_ERR_NO_VALID_SCTS: i64 = 71;

const NID_CT_PRECERT_SCTS: c_int = 951;
const NID_CT_CERT_SCTS: c_int = 954;
const SCT_SOURCE_TLS_EXTENSION: c_int = 1;
const SCT_SOURCE_X509V3_EXTENSION: c_int = 2;
const SCT_SOURCE_OCSP_STAPLED_RESPONSE: c_int = 3;
const SCT_VALIDATION_STATUS_VALID: c_int = 2;

extern "C" {
    fn CT_POLICY_EVAL_CTX_new_ex(libctx: *mut c_void, propq: *const c_char) -> *mut c_void;
    fn CT_POLICY_EVAL_CTX_free(ctx: *mut c_void);
    fn CT_POLICY_EVAL_CTX_set1_cert(ctx: *mut c_void, cert: *mut X509) -> c_int;
    fn CT_POLICY_EVAL_CTX_set1_issuer(ctx: *mut c_void, issuer: *mut X509) -> c_int;
    fn CT_POLICY_EVAL_CTX_set_shared_CTLOG_STORE(ctx: *mut c_void, store: *mut c_void);
    fn CT_POLICY_EVAL_CTX_set_time(ctx: *mut c_void, time_in_ms: u64);
    fn CTLOG_STORE_new_ex(libctx: *mut c_void, propq: *const c_char) -> *mut c_void;
    fn CTLOG_STORE_free(store: *mut c_void);
    fn CTLOG_STORE_load_file(store: *mut c_void, file: *const c_char) -> c_int;
    fn CTLOG_STORE_load_default_file(store: *mut c_void) -> c_int;
    fn SCT_LIST_free(list: *mut c_void);
    fn SCT_LIST_validate(scts: *const c_void, ctx: *mut c_void) -> c_int;
    fn SCT_free(sct: *mut c_void);
    fn SCT_set_source(sct: *mut c_void, source: c_int) -> c_int;
    fn SCT_get_validation_status(sct: *const c_void) -> c_int;
    fn o2i_SCT_LIST(a: *mut c_void, pp: *mut *const u8, len: usize) -> *mut c_void;
    fn X509_get_ext_d2i(
        x: *const X509,
        nid: c_int,
        crit: *mut c_int,
        idx: *mut c_int,
    ) -> *mut c_void;
    fn d2i_OCSP_RESPONSE(a: *mut *mut c_void, pp: *mut *const u8, len: c_long) -> *mut c_void;
    fn OCSP_RESPONSE_free(rsp: *mut c_void);
    fn OCSP_response_get1_basic(rsp: *mut c_void) -> *mut c_void;
    fn OCSP_BASICRESP_free(basic: *mut c_void);
    fn OCSP_resp_count(basic: *mut c_void) -> c_int;
    fn OCSP_resp_get0(basic: *mut c_void, idx: c_int) -> *mut c_void;
    fn OCSP_SINGLERESP_get1_ext_d2i(
        single: *mut c_void,
        nid: c_int,
        crit: *mut c_int,
        idx: *mut c_int,
    ) -> *mut c_void;
    fn OPENSSL_sk_new_null() -> *mut c_void;
    fn OPENSSL_sk_num(sk: *const c_void) -> c_int;
    fn OPENSSL_sk_value(sk: *const c_void, idx: c_int) -> *mut c_void;
    fn OPENSSL_sk_push(sk: *mut c_void, data: *mut c_void) -> c_int;
    fn OPENSSL_sk_pop(sk: *mut c_void) -> *mut c_void;
}

/// A `CTLOG_STORE`, the logs that an `SSL_CTX` trusts. It is freed when it is dropped.
#[derive(Debug)]
pub struct CtlogStore(*mut c_void);

// SAFETY: the store is only read by libcrypto, and a context's store is used by one thread at a time.
unsafe impl Send for CtlogStore {}
unsafe impl Sync for CtlogStore {}

impl Default for CtlogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CtlogStore {
    /// An empty store, or a null pointer if libcrypto cannot make one.
    pub fn new() -> Self {
        // SAFETY: no arguments but the default library context.
        Self(unsafe { CTLOG_STORE_new_ex(ptr::null_mut(), ptr::null()) })
    }

    /// Takes ownership of `store`, which `SSL_CTX_set0_ctlog_store` gives.
    pub fn from_raw(store: *mut c_void) -> Self {
        Self(store)
    }

    pub fn ptr(&self) -> *mut c_void {
        self.0
    }

    /// `CTLOG_STORE_load_file`. Returns 1 on success.
    pub fn load_file(&self, path: *const c_char) -> c_int {
        // SAFETY: the store is ours, and the caller passes a NUL-terminated path.
        unsafe { CTLOG_STORE_load_file(self.0, path) }
    }

    /// `CTLOG_STORE_load_default_file`. Returns 1 on success.
    pub fn load_default_file(&self) -> c_int {
        // SAFETY: the store is ours.
        unsafe { CTLOG_STORE_load_default_file(self.0) }
    }
}

impl Drop for CtlogStore {
    fn drop(&mut self) {
        // SAFETY: the store was made by libcrypto, and is freed once, here.
        unsafe { CTLOG_STORE_free(self.0) }
    }
}

/// A `STACK_OF(SCT)` that the connection owns. Its SCTs are freed with it.
struct SctList(*mut c_void);

// SAFETY: the list is only touched under the lock of `CtState`, and libcrypto does not keep
// thread-local state for it.
unsafe impl Send for SctList {}

impl SctList {
    fn new() -> Option<Self> {
        // SAFETY: no arguments.
        let raw = unsafe { OPENSSL_sk_new_null() };
        (!raw.is_null()).then_some(Self(raw))
    }
}

impl Drop for SctList {
    fn drop(&mut self) {
        // SAFETY: the list was made by libcrypto, and this is its only owner.
        unsafe { SCT_LIST_free(self.0) }
    }
}

/// `ct_move_scts`: moves the SCTs of `src` to `dst`, each with its source. `dst` is made first if
/// it is not there, even when `src` is null, as OpenSSL makes it. `src` is not freed here.
fn move_scts(dst: &mut Option<SctList>, src: *mut c_void, origin: c_int) -> Result<(), ()> {
    if dst.is_none() {
        *dst = Some(SctList::new().ok_or(())?);
    }
    let Some(target) = dst.as_ref() else {
        return Err(());
    };
    loop {
        // SAFETY: `src` is a list from libcrypto or null, which `OPENSSL_sk_pop` accepts.
        let sct = unsafe { OPENSSL_sk_pop(src) };
        if sct.is_null() {
            return Ok(());
        }
        // SAFETY: `sct` was popped from `src`, so this owns it until it is pushed.
        unsafe {
            if SCT_set_source(sct, origin) != 1 {
                SCT_free(sct);
                return Err(());
            }
            if OPENSSL_sk_push(target.0, sct) <= 0 {
                SCT_free(sct);
                return Err(());
            }
        }
    }
}

/// The SCTs of one connection: the TLS extension's bytes, and the parsed list.
#[derive(Default)]
pub struct CtState {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// The `signed_certificate_timestamp` extension of the last ServerHello or Certificate entry.
    tls_ext: Option<Vec<u8>>,
    /// The parsed SCTs. Kept after the first parse, as OpenSSL keeps `s->scts`.
    scts: Option<SctList>,
    /// Set after a parse that worked, which `SSL_get0_peer_scts` does once.
    parsed: bool,
}

fn lock(state: &CtState) -> MutexGuard<'_, Inner> {
    state.inner.lock().unwrap_or_else(|err| err.into_inner())
}

impl core::fmt::Debug for CtState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CtState")
    }
}

impl rustls::client::SctReceiver for CtState {
    fn received(&self, extension: &[u8]) {
        lock(self).tls_ext = Some(extension.to_vec());
    }
}

impl CtState {
    /// `SSL_get0_peer_scts`: the SCTs from the TLS extension, the stapled OCSP response and the
    /// certificate's extension, parsed the first time. `ocsp` is empty for none, and `peer` may be
    /// null. Returns null when the list cannot be made, and then it is parsed again next time.
    pub fn peer_scts(&self, ocsp: &[u8], peer: *mut X509) -> *const c_void {
        let mut inner = lock(self);
        if !inner.parsed {
            // SAFETY: the pointers are as the functions document, and the lists are freed by `Drop`.
            if unsafe { extract(&mut inner, ocsp, peer) }.is_err() {
                return ptr::null();
            }
            inner.parsed = true;
        }
        inner
            .scts
            .as_ref()
            .map_or(ptr::null(), |list| list.0 as *const c_void)
    }
}

/// `ssl_get0_peer_scts` steps: `ct_extract_tls_extension_scts`, `ct_extract_ocsp_response_scts`
/// and `ct_extract_x509v3_extension_scts`, in that order.
///
/// # Safety
/// `peer` must be null or a certificate that lives for the call.
unsafe fn extract(inner: &mut Inner, ocsp: &[u8], peer: *mut X509) -> Result<(), ()> {
    // A broken list parses to nothing, as OpenSSL's `o2i_SCT_LIST` gives NULL and counts no SCTs.
    if let Some(ext) = inner.tls_ext.clone().filter(|ext| !ext.is_empty()) {
        let mut p = ext.as_ptr();
        let list = o2i_SCT_LIST(ptr::null_mut(), &mut p, ext.len());
        let moved = move_scts(&mut inner.scts, list, SCT_SOURCE_TLS_EXTENSION);
        SCT_LIST_free(list);
        moved?;
    }

    if !ocsp.is_empty() {
        let mut p = ocsp.as_ptr();
        let rsp = d2i_OCSP_RESPONSE(ptr::null_mut(), &mut p, ocsp.len() as c_long);
        if !rsp.is_null() {
            let basic = OCSP_response_get1_basic(rsp);
            let mut result = Ok(());
            if !basic.is_null() {
                for idx in 0..OCSP_resp_count(basic) {
                    let single = OCSP_resp_get0(basic, idx);
                    if single.is_null() {
                        continue;
                    }
                    let scts = OCSP_SINGLERESP_get1_ext_d2i(
                        single,
                        NID_CT_CERT_SCTS,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    );
                    let moved = move_scts(&mut inner.scts, scts, SCT_SOURCE_OCSP_STAPLED_RESPONSE);
                    SCT_LIST_free(scts);
                    if moved.is_err() {
                        result = Err(());
                        break;
                    }
                }
                OCSP_BASICRESP_free(basic);
            }
            OCSP_RESPONSE_free(rsp);
            result?;
        }
    }

    if !peer.is_null() {
        let scts = X509_get_ext_d2i(peer, NID_CT_PRECERT_SCTS, ptr::null_mut(), ptr::null_mut());
        let moved = move_scts(&mut inner.scts, scts, SCT_SOURCE_X509V3_EXTENSION);
        SCT_LIST_free(scts);
        moved?;
    }
    Ok(())
}

/// The issuer of the leaf in a verified chain, which is its second certificate. `None` when there is
/// no such certificate, and then `ssl_validate_ct` checks nothing.
///
/// # Safety
/// `chain` must be null or a certificate stack from libcrypto that lives for the call.
pub unsafe fn issuer_in(chain: *const c_void) -> Option<*mut X509> {
    if chain.is_null() || OPENSSL_sk_num(chain) <= 1 {
        return None;
    }
    let issuer = OPENSSL_sk_value(chain, 1) as *mut X509;
    (!issuer.is_null()).then_some(issuer)
}

/// What `ssl_validate_ct` needs: the callback, its argument, the context's logs and the time. It is
/// made at the check, and the `Arc` keeps the logs alive while the check runs, even if the application
/// sets other logs from the callback.
#[derive(Clone)]
pub struct Policy {
    pub callback: Callback,
    pub arg: *mut c_void,
    /// The `CTLOG_STORE` of the `SSL_CTX`.
    pub store: Arc<CtlogStore>,
    /// The time of the session, in milliseconds, as OpenSSL uses it.
    pub time_ms: u64,
    pub state: Arc<CtState>,
}

// SAFETY: the pointers belong to the application, which OpenSSL also uses from any thread.
unsafe impl Send for Policy {}
unsafe impl Sync for Policy {}

/// Whether a DANE record authenticated the chain as DANE-TA(2) or DANE-EE(3). Then CT does not apply.
///
/// # Safety
/// `dane` must be a valid DANE state of the connection, or null.
pub unsafe fn dane_authenticates(dane: *const crate::dane::SslDaneSt) -> bool {
    if dane.is_null() || !crate::dane::enabled(dane) {
        return false;
    }
    let record = (*dane).mtlsa;
    !record.is_null()
        && matches!(
            (*record).usage,
            crate::dane::USAGE_DANE_TA | crate::dane::USAGE_DANE_EE
        )
}

/// `ssl_validate_ct` after the chain was checked. `leaf` is the peer's certificate, `issuer` the
/// certificate after it in the verified chain. `Err` fails the handshake, with the errors that
/// OpenSSL queues for it. The caller sets the verify result.
///
/// # Safety
/// `leaf` and `issuer` must be valid certificates for the call.
pub unsafe fn validate(
    policy: &Policy,
    ocsp: &[u8],
    leaf: *mut X509,
    issuer: *mut X509,
) -> Result<(), ()> {
    if policy.store.ptr().is_null() {
        // OpenSSL dereferences the store here, so there is no result to match. Fail without a callback.
        Error::null_pointer().raise();
        return Err(());
    }
    // The library context and property query are null: `SSL_CTX_new_ex` keeps neither, see `entry/info.rs`.
    let ctx = CT_POLICY_EVAL_CTX_new_ex(ptr::null_mut(), ptr::null());
    if ctx.is_null() {
        // As OpenSSL's version: 3.0 raises the malloc failure, and 3.5 and later raise `ERR_R_CT_LIB`.
        let reason = if openssl_sys::OpenSSL_version_num() >= 0x3050_0000 {
            R_CT_LIB
        } else {
            R_MALLOC_FAILURE
        };
        Error::ssl(reason).raise();
        return Err(());
    }
    CT_POLICY_EVAL_CTX_set1_cert(ctx, leaf);
    CT_POLICY_EVAL_CTX_set1_issuer(ctx, issuer);
    CT_POLICY_EVAL_CTX_set_shared_CTLOG_STORE(ctx, policy.store.ptr());
    CT_POLICY_EVAL_CTX_set_time(ctx, policy.time_ms);

    let scts = policy.state.peer_scts(ocsp, leaf);
    let result = if SCT_LIST_validate(scts, ctx) < 0 {
        // OpenSSL's `SSLfatal`: the reason is queued, and the handshake fails.
        Error::ssl(R_SCT_VERIFICATION_FAILED).raise();
        Err(())
    } else {
        // The lock is not held here. The callback may call `SSL_get0_peer_scts` again.
        let ret = (policy.callback)(ctx, scts, policy.arg);
        if ret > 0 {
            Ok(())
        } else {
            // `SSL_R_CALLBACK_FAILED`, which OpenSSL queues whatever the verify mode is.
            Error::ssl(error::CALLBACK_FAILED).raise();
            Err(())
        }
    };
    CT_POLICY_EVAL_CTX_free(ctx);
    result
}

/// `ct_permissive`: accepts every list. It only gathers information.
///
/// # Safety
/// The arguments are the ones that `validate` passes.
pub unsafe extern "C" fn permissive(
    _ctx: *const c_void,
    _scts: *const c_void,
    _arg: *mut c_void,
) -> c_int {
    1
}

/// `ct_strict`: needs one valid SCT. Queues `SSL_R_NO_VALID_SCTS` otherwise.
///
/// # Safety
/// `scts` must be null or a list from libcrypto that lives for the call.
pub unsafe extern "C" fn strict(
    _ctx: *const c_void,
    scts: *const c_void,
    _arg: *mut c_void,
) -> c_int {
    let count = if scts.is_null() {
        0
    } else {
        OPENSSL_sk_num(scts)
    };
    for idx in 0..count {
        let sct = OPENSSL_sk_value(scts, idx);
        if !sct.is_null() && SCT_get_validation_status(sct) == SCT_VALIDATION_STATUS_VALID {
            return 1;
        }
    }
    Error::ssl(R_NO_VALID_SCTS).raise();
    0
}

/// The callback that `SSL_enable_ct` sets for `mode`, or `None` for a mode that is not one.
pub fn callback_for_mode(mode: c_int) -> Result<Callback, Error> {
    match mode {
        SSL_CT_VALIDATION_PERMISSIVE => Ok(permissive),
        SSL_CT_VALIDATION_STRICT => Ok(strict),
        _ => Err(Error::ssl(R_INVALID_CT_VALIDATION_TYPE)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_map_to_their_callbacks() {
        assert!(callback_for_mode(SSL_CT_VALIDATION_PERMISSIVE).is_ok());
        assert!(callback_for_mode(SSL_CT_VALIDATION_STRICT).is_ok());
        assert!(callback_for_mode(2).is_err());
        assert!(callback_for_mode(-1).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn empty_extension_has_no_scts() {
        let state = CtState::default();
        rustls::client::SctReceiver::received(&state, &[]);
        assert!(state.peer_scts(&[], ptr::null_mut()).is_null());
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn broken_extension_counts_no_scts() {
        let state = CtState::default();
        rustls::client::SctReceiver::received(&state, &[0x00, 0x05, 0x01]);
        // A list that does not parse gives an empty list, not an error, as OpenSSL does.
        let list = state.peer_scts(&[], ptr::null_mut());
        if !list.is_null() {
            // SAFETY: the list lives in `state`, which is still here.
            assert_eq!(unsafe { OPENSSL_sk_num(list) }, 0);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn garbage_ocsp_gives_no_scts() {
        let state = CtState::default();
        let list = state.peer_scts(&[1, 2, 3], ptr::null_mut());
        if !list.is_null() {
            // SAFETY: the list lives in `state`, which is still here.
            assert_eq!(unsafe { OPENSSL_sk_num(list) }, 0);
        }
    }
}
