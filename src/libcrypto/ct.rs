//! Certificate Transparency and OCSP, as libcrypto parses and checks them.
//!
//! [`CtlogStore`] holds the logs of a context. [`SctList`] owns a list of SCTs. [`PolicyCtx`] is the
//! context of one check. The functions here parse the SCTs of a connection and move them between lists.
//! They do not queue errors for libssl and they do not choose them: the caller does.

use core::ffi::{c_int, c_long, c_void, CStr};
use core::ptr;

use super::stack;
use super::sys::{self, X509};

/// `NID_ct_precert_scts`: the SCTs in a certificate's extension.
const NID_CT_PRECERT_SCTS: c_int = 951;
/// `NID_ct_cert_scts`: the SCTs in a stapled OCSP response.
pub const NID_CT_CERT_SCTS: c_int = 954;
/// `SCT_SOURCE_TLS_EXTENSION`, `SCT_SOURCE_X509V3_EXTENSION` and `SCT_SOURCE_OCSP_STAPLED_RESPONSE`.
pub const SCT_SOURCE_TLS_EXTENSION: c_int = 1;
pub const SCT_SOURCE_X509V3_EXTENSION: c_int = 2;
pub const SCT_SOURCE_OCSP_STAPLED_RESPONSE: c_int = 3;
/// `SCT_VALIDATION_STATUS_VALID`: the SCT was checked and is good.
pub const SCT_VALIDATION_STATUS_VALID: c_int = 2;

/// A `CTLOG_STORE`, the logs that a context trusts. It is freed when it is dropped.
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
        Self(unsafe { sys::CTLOG_STORE_new_ex(ptr::null_mut(), ptr::null()) })
    }

    /// Takes ownership of `store`, which `SSL_CTX_set0_ctlog_store` gives.
    ///
    /// # Safety
    /// `store` is null, or a `CTLOG_STORE` that nothing else frees. It is freed once, when this is
    /// dropped.
    pub unsafe fn from_raw(store: *mut c_void) -> Self {
        Self(store)
    }

    pub fn ptr(&self) -> *mut c_void {
        self.0
    }

    /// `CTLOG_STORE_load_file`. Returns 1 on success.
    pub fn load_file(&self, path: &CStr) -> c_int {
        // SAFETY: the store is ours, and the path lives for the call.
        unsafe { sys::CTLOG_STORE_load_file(self.0, path.as_ptr()) }
    }

    /// `CTLOG_STORE_load_default_file`. Returns 1 on success.
    pub fn load_default_file(&self) -> c_int {
        // SAFETY: the store is ours.
        unsafe { sys::CTLOG_STORE_load_default_file(self.0) }
    }
}

impl Drop for CtlogStore {
    fn drop(&mut self) {
        // SAFETY: the store was made by libcrypto, and is freed once, here.
        unsafe { sys::CTLOG_STORE_free(self.0) }
    }
}

/// A `STACK_OF(SCT)` that we own. Its SCTs are freed with it. The pointer may be null, as libcrypto
/// gives null for a list it cannot read.
pub struct SctList(*mut c_void);

// SAFETY: the list is only touched under the lock of the connection's SCT state, and libcrypto does not
// keep thread-local state for it.
unsafe impl Send for SctList {}

impl SctList {
    /// An empty list, or `None` if there is no memory.
    fn new() -> Option<Self> {
        let raw: *mut c_void = stack::new();
        (!raw.is_null()).then_some(Self(raw))
    }

    /// Takes ownership of a list that libcrypto gave us.
    fn adopt(raw: *mut c_void) -> Self {
        Self(raw)
    }

    /// The list for the callbacks and for reading. The list stays ours.
    pub fn as_ptr(&self) -> *const c_void {
        self.0
    }
}

impl Drop for SctList {
    fn drop(&mut self) {
        // SAFETY: the list was made by libcrypto, and this is its only owner. Freeing null does nothing.
        unsafe { sys::SCT_LIST_free(self.0) }
    }
}

/// Moves the SCTs of `src` to `dst`, and sets the source of each. `dst` is made first if it is not
/// there, even when `src` is empty. The SCTs are popped from `src`, and `src` is still freed by its owner.
/// An SCT that fails is freed, and the move stops with `Err`.
pub fn move_scts(dst: &mut Option<SctList>, src: &SctList, origin: c_int) -> Result<(), ()> {
    if dst.is_none() {
        *dst = Some(SctList::new().ok_or(())?);
    }
    let Some(target) = dst.as_ref() else {
        return Err(());
    };
    loop {
        // SAFETY: `src` is a list from libcrypto or null, which `OPENSSL_sk_pop` accepts.
        let sct = unsafe { sys::OPENSSL_sk_pop(src.0) };
        if sct.is_null() {
            return Ok(());
        }
        // SAFETY: `sct` was popped from `src`, so this owns it until it is pushed or freed.
        unsafe {
            if sys::SCT_set_source(sct, origin) != 1 {
                sys::SCT_free(sct);
                return Err(());
            }
            if sys::OPENSSL_sk_push(target.0.cast(), sct) <= 0 {
                sys::SCT_free(sct);
                return Err(());
            }
        }
    }
}

/// The SCTs of a TLS extension. `ext` is the extension's bytes. The list may be empty, when the bytes do
/// not parse.
pub fn parse_tls_scts(ext: &[u8]) -> SctList {
    let mut p = ext.as_ptr();
    // SAFETY: libcrypto reads at most `ext.len()` bytes from `p`, which is in `ext`. It gives a new list or null.
    SctList::adopt(unsafe { sys::o2i_SCT_LIST(ptr::null_mut(), &mut p, ext.len()) })
}

/// The SCTs in the extension of a certificate.
///
/// # Safety
/// `cert` is a valid certificate for the call.
pub unsafe fn cert_scts(cert: *mut X509) -> SctList {
    SctList::adopt(sys::X509_get_ext_d2i(
        cert,
        NID_CT_PRECERT_SCTS,
        ptr::null_mut(),
        ptr::null_mut(),
    ))
}

/// Moves the SCTs of the stapled OCSP response `der` to `dst`. A response that does not parse has none.
/// The response and its parts are freed before this returns, also on error.
pub fn move_ocsp_scts(dst: &mut Option<SctList>, der: &[u8]) -> Result<(), ()> {
    let mut p = der.as_ptr();
    // SAFETY: libcrypto reads at most `der.len()` bytes from `p`, which is in `der`.
    let Some(rsp) = Response::adopt(unsafe {
        sys::d2i_OCSP_RESPONSE(ptr::null_mut(), &mut p, der.len() as c_long)
    }) else {
        return Ok(());
    };
    // SAFETY: `rsp` is a response from libcrypto.
    let Some(basic) = Basic::adopt(unsafe { sys::OCSP_response_get1_basic(rsp.0) }) else {
        return Ok(());
    };
    let mut result = Ok(());
    // SAFETY: `basic` is a basic response from libcrypto.
    let count = unsafe { sys::OCSP_resp_count(basic.0) };
    for idx in 0..count {
        // SAFETY: `idx` is below the count of `basic`.
        let single = unsafe { sys::OCSP_resp_get0(basic.0, idx) };
        if single.is_null() {
            continue;
        }
        // SAFETY: `single` is a response of `basic`, which lives for the call.
        let scts = SctList::adopt(unsafe {
            sys::OCSP_SINGLERESP_get1_ext_d2i(
                single,
                NID_CT_CERT_SCTS,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        });
        if move_scts(dst, &scts, SCT_SOURCE_OCSP_STAPLED_RESPONSE).is_err() {
            result = Err(());
            break;
        }
    }
    result
}

/// An `OCSP_RESPONSE`, freed when it is dropped.
struct Response(*mut c_void);

impl Response {
    fn adopt(raw: *mut c_void) -> Option<Self> {
        (!raw.is_null()).then_some(Self(raw))
    }
}

impl Drop for Response {
    fn drop(&mut self) {
        // SAFETY: the response is ours, and is freed once, here.
        unsafe { sys::OCSP_RESPONSE_free(self.0) }
    }
}

/// An `OCSP_BASICRESP`, freed when it is dropped.
struct Basic(*mut c_void);

impl Basic {
    fn adopt(raw: *mut c_void) -> Option<Self> {
        (!raw.is_null()).then_some(Self(raw))
    }
}

impl Drop for Basic {
    fn drop(&mut self) {
        // SAFETY: the basic response is ours, and is freed once, here.
        unsafe { sys::OCSP_BASICRESP_free(self.0) }
    }
}

/// A `CT_POLICY_EVAL_CTX`: the certificate, its issuer, the logs and the time of one check. It is
/// freed when it is dropped.
pub struct PolicyCtx(*mut c_void);

impl PolicyCtx {
    /// A new context with the settings of one check. `None` if libcrypto cannot make one.
    ///
    /// # Safety
    /// `leaf` and `issuer` are valid certificates for the call. The setters take their own references.
    pub unsafe fn new(
        leaf: *mut X509,
        issuer: *mut X509,
        store: &CtlogStore,
        time_ms: u64,
    ) -> Option<Self> {
        // The library context and property query are null: the default library context.
        // SAFETY: no arguments but the default library context.
        let ctx = unsafe { sys::CT_POLICY_EVAL_CTX_new_ex(ptr::null_mut(), ptr::null()) };
        if ctx.is_null() {
            return None;
        }
        // SAFETY: `ctx` is ours. The results of the setters are not checked, as in OpenSSL.
        unsafe {
            sys::CT_POLICY_EVAL_CTX_set1_cert(ctx, leaf);
            sys::CT_POLICY_EVAL_CTX_set1_issuer(ctx, issuer);
            sys::CT_POLICY_EVAL_CTX_set_shared_CTLOG_STORE(ctx, store.ptr());
            sys::CT_POLICY_EVAL_CTX_set_time(ctx, time_ms);
        }
        Some(Self(ctx))
    }

    /// The context for a callback. It stays ours.
    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for PolicyCtx {
    fn drop(&mut self) {
        // SAFETY: the context is ours, and is freed once, here.
        unsafe { sys::CT_POLICY_EVAL_CTX_free(self.0) }
    }
}

/// `SCT_LIST_validate`: checks the SCTs of `scts` in `ctx`. A result below zero means that the list is
/// rejected.
///
/// # Safety
/// `scts` is null or a list from libcrypto that lives for the call.
pub unsafe fn scts_validate(scts: *const c_void, ctx: &PolicyCtx) -> c_int {
    // SAFETY: `scts` is a list as the caller promises, and `ctx` is ours.
    unsafe { sys::SCT_LIST_validate(scts, ctx.0) }
}

/// Whether a list has one SCT that is valid. A null list has none.
///
/// # Safety
/// `scts` is null or a list from libcrypto that lives for the call.
pub unsafe fn any_valid(scts: *const c_void) -> bool {
    let count = if scts.is_null() {
        0
    } else {
        // SAFETY: `scts` is a valid list.
        unsafe { stack::len(scts) }
    };
    for idx in 0..count {
        // SAFETY: `idx` is below the count of the list.
        let sct = unsafe { stack::get(scts, idx) };
        // A null element is skipped, so the status is read only for an SCT.
        if !sct.is_null()
            // SAFETY: `sct` is an SCT of the list, as the check above shows it is not null.
            && unsafe { sys::SCT_get_validation_status(sct) } == SCT_VALIDATION_STATUS_VALID
        {
            return true;
        }
    }
    false
}
