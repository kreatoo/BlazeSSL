//! Certificate Transparency (RFC 6962) on the client, as OpenSSL's `ssl/ssl_lib.c` does it.
//!
//! libcrypto parses and checks the signed certificate timestamps (SCTs), see [`crate::libcrypto::ct`].
//! This module keeps what the server sent, makes the SCT list in the order that OpenSSL does, and calls
//! the validation callback in the order of `ssl_validate_ct`. It holds no borrow of the `SSL` while the
//! callback runs.

use core::ffi::{c_int, c_void};
use core::ptr;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::error::{self, Error, ERR_RFLAG_COMMON};
use crate::libcrypto::ct::{
    any_valid, cert_scts, move_ocsp_scts, move_scts, parse_tls_scts, scts_validate, PolicyCtx,
    SctList, SCT_SOURCE_TLS_EXTENSION, SCT_SOURCE_X509V3_EXTENSION,
};
use crate::libcrypto::types::{SslDaneSt, X509};

pub use crate::libcrypto::ct::CtlogStore;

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
        inner.scts.as_ref().map_or(ptr::null(), SctList::as_ptr)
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
        let list = parse_tls_scts(&ext);
        let moved = move_scts(&mut inner.scts, &list, SCT_SOURCE_TLS_EXTENSION);
        drop(list);
        moved?;
    }

    if !ocsp.is_empty() {
        move_ocsp_scts(&mut inner.scts, ocsp)?;
    }

    if !peer.is_null() {
        // SAFETY: `peer` is a certificate that lives for the call, as the caller promises.
        let list = unsafe { cert_scts(peer) };
        let moved = move_scts(&mut inner.scts, &list, SCT_SOURCE_X509V3_EXTENSION);
        drop(list);
        moved?;
    }
    Ok(())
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
pub unsafe fn dane_authenticates(dane: *const SslDaneSt) -> bool {
    if dane.is_null() || !crate::libcrypto::dane::enabled(dane) {
        return false;
    }
    let record = (*dane).mtlsa;
    !record.is_null()
        && matches!(
            (*record).usage,
            crate::libcrypto::dane::USAGE_DANE_TA | crate::libcrypto::dane::USAGE_DANE_EE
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
    // SAFETY: `leaf` and `issuer` are valid for the call, and the store is not null.
    let Some(ctx) = (unsafe { PolicyCtx::new(leaf, issuer, &policy.store, policy.time_ms) }) else {
        // As OpenSSL's version: 3.0 raises the malloc failure, and 3.5 and later raise `ERR_R_CT_LIB`.
        let reason = if crate::libcrypto::version() >= 0x3050_0000 {
            R_CT_LIB
        } else {
            R_MALLOC_FAILURE
        };
        Error::ssl(reason).raise();
        return Err(());
    };

    let scts = policy.state.peer_scts(ocsp, leaf);
    // SAFETY: `scts` is a list of the state, which lives for the call, and `ctx` is ours.
    if unsafe { scts_validate(scts, &ctx) } < 0 {
        // OpenSSL's `SSLfatal`: the reason is queued, and the handshake fails.
        Error::ssl(R_SCT_VERIFICATION_FAILED).raise();
        Err(())
    } else {
        // The lock is not held here. The callback may call `SSL_get0_peer_scts` again.
        let ret = (policy.callback)(ctx.as_ptr(), scts, policy.arg);
        if ret > 0 {
            Ok(())
        } else {
            // `SSL_R_CALLBACK_FAILED`, which OpenSSL queues whatever the verify mode is.
            Error::ssl(error::CALLBACK_FAILED).raise();
            Err(())
        }
    }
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
    // SAFETY: `scts` is null or a list that lives for the call, as the caller promises.
    if unsafe { any_valid(scts) } {
        return 1;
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
    use crate::libcrypto::stack;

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
            assert_eq!(unsafe { stack::len(list) }, 0);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn garbage_ocsp_gives_no_scts() {
        let state = CtState::default();
        let list = state.peer_scts(&[1, 2, 3], ptr::null_mut());
        if !list.is_null() {
            // SAFETY: the list lives in `state`, which is still here.
            assert_eq!(unsafe { stack::len(list) }, 0);
        }
    }
}
