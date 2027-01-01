//! Certificate Transparency and OCSP.

use core::ffi::{c_char, c_int, c_long, c_void};

use openssl_sys::X509;

extern "C" {
    pub fn CT_POLICY_EVAL_CTX_free(ctx: *mut c_void);
    pub fn CT_POLICY_EVAL_CTX_new_ex(libctx: *mut c_void, propq: *const c_char) -> *mut c_void;
    pub fn CT_POLICY_EVAL_CTX_set1_cert(ctx: *mut c_void, cert: *mut X509) -> c_int;
    pub fn CT_POLICY_EVAL_CTX_set1_issuer(ctx: *mut c_void, issuer: *mut X509) -> c_int;
    pub fn CT_POLICY_EVAL_CTX_set_shared_CTLOG_STORE(ctx: *mut c_void, store: *mut c_void);
    pub fn CT_POLICY_EVAL_CTX_set_time(ctx: *mut c_void, time_in_ms: u64);
    pub fn CTLOG_STORE_free(store: *mut c_void);
    pub fn CTLOG_STORE_load_default_file(store: *mut c_void) -> c_int;
    pub fn CTLOG_STORE_load_file(store: *mut c_void, file: *const c_char) -> c_int;
    pub fn CTLOG_STORE_new_ex(libctx: *mut c_void, propq: *const c_char) -> *mut c_void;
    pub fn d2i_OCSP_RESPONSE(a: *mut *mut c_void, pp: *mut *const u8, len: c_long) -> *mut c_void;
    pub fn o2i_SCT_LIST(a: *mut c_void, pp: *mut *const u8, len: usize) -> *mut c_void;
    pub fn OCSP_BASICRESP_free(basic: *mut c_void);
    pub fn OCSP_resp_count(basic: *mut c_void) -> c_int;
    pub fn OCSP_resp_get0(basic: *mut c_void, idx: c_int) -> *mut c_void;
    pub fn OCSP_RESPONSE_free(rsp: *mut c_void);
    pub fn OCSP_response_get1_basic(rsp: *mut c_void) -> *mut c_void;
    pub fn OCSP_SINGLERESP_get1_ext_d2i(
        single: *mut c_void,
        nid: c_int,
        crit: *mut c_int,
        idx: *mut c_int,
    ) -> *mut c_void;
    pub fn SCT_free(sct: *mut c_void);
    pub fn SCT_get_validation_status(sct: *const c_void) -> c_int;
    pub fn SCT_LIST_free(list: *mut c_void);
    pub fn SCT_LIST_validate(scts: *const c_void, ctx: *mut c_void) -> c_int;
    pub fn SCT_set_source(sct: *mut c_void, source: c_int) -> c_int;
}
