//! Certificates, names, stores and their checks.

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};

use openssl_sys::{stack_st_X509, EVP_PKEY, X509, X509_STORE, X509_STORE_CTX, X509_VERIFY_PARAM};

use super::bio::BIO;
use super::dane::SslDaneSt;

/// An X.509 distinguished name, owned by the stack or wrapper below.
pub enum X509_NAME {}

pub enum X509Lookup {}
pub enum X509LookupMethod {}

/// `X509_STORE_CTX_verify_cb`: looks at each step of the check of a chain.
pub type X509_STORE_CTX_verify_cb =
    Option<unsafe extern "C" fn(ok: c_int, ctx: *mut X509_STORE_CTX) -> c_int>;

extern "C" {
    pub fn a2i_IPADDRESS(address: *const c_char) -> *mut c_void;
    pub fn ASN1_OCTET_STRING_free(string: *mut c_void);
    pub fn d2i_X509_bio(bio: *mut BIO, out: *mut *mut X509) -> *mut X509;
    pub fn d2i_X509_NAME(
        a: *mut *mut X509_NAME,
        pp: *mut *const u8,
        length: c_long,
    ) -> *mut X509_NAME;
    pub fn i2d_X509_NAME(a: *const X509_NAME, out: *mut *mut c_uchar) -> c_int;
    pub fn i2d_X509_PUBKEY(key: *const c_void, out: *mut *mut c_uchar) -> c_int;
    pub fn X509_check_private_key(cert: *const X509, key: *const EVP_PKEY) -> c_int;
    pub fn X509_get0_pubkey(cert: *const X509) -> *mut EVP_PKEY;
    pub fn X509_get_ext_d2i(
        x: *const X509,
        nid: c_int,
        crit: *mut c_int,
        idx: *mut c_int,
    ) -> *mut c_void;
    pub fn X509_get_extension_flags(x: *const X509) -> u32;
    pub fn X509_get_signature_info(
        x: *const X509,
        mdnid: *mut c_int,
        pknid: *mut c_int,
        secbits: *mut c_int,
        flags: *mut u32,
    ) -> c_int;
    pub fn X509_get_subject_name(a: *const X509) -> *const X509_NAME;
    pub fn X509_get_X509_PUBKEY(x: *const X509) -> *const c_void;
    pub fn X509_LOOKUP_ctrl(
        lookup: *mut X509Lookup,
        command: c_int,
        argc: *const c_char,
        argl: c_long,
        ret: *mut *mut c_char,
    ) -> c_int;
    pub fn X509_LOOKUP_file() -> *mut X509LookupMethod;
    pub fn X509_LOOKUP_hash_dir() -> *mut X509LookupMethod;
    pub fn X509_LOOKUP_store() -> *mut X509LookupMethod;
    pub fn X509_NAME_cmp(a: *const X509_NAME, b: *const X509_NAME) -> c_int;
    pub fn X509_NAME_dup(a: *const X509_NAME) -> *mut X509_NAME;
    pub fn X509_NAME_free(a: *mut X509_NAME);
    pub fn X509_NAME_print_ex(
        out: *mut BIO,
        nm: *const X509_NAME,
        indent: c_int,
        flags: c_ulong,
    ) -> c_int;
    pub fn X509_new_ex(libctx: *mut c_void, propq: *const c_char) -> *mut X509;
    pub fn X509_print_ex(bp: *mut BIO, x: *mut X509, nmflag: c_ulong, cflag: c_ulong) -> c_int;
    pub fn X509_STORE_add_lookup(
        xs: *mut X509_STORE,
        method: *mut X509LookupMethod,
    ) -> *mut X509Lookup;
    pub fn X509_STORE_CTX_get0_param(ctx: *mut X509_STORE_CTX) -> *mut X509_VERIFY_PARAM;
    pub fn X509_STORE_CTX_get1_chain(ctx: *mut X509_STORE_CTX) -> *mut stack_st_X509;
    pub fn X509_STORE_CTX_init(
        ctx: *mut X509_STORE_CTX,
        store: *mut X509_STORE,
        leaf: *mut X509,
        chain: *mut stack_st_X509,
    ) -> c_int;
    pub fn X509_STORE_CTX_set0_dane(ctx: *mut X509_STORE_CTX, dane: *mut SslDaneSt);
    pub fn X509_STORE_CTX_set_default(ctx: *mut X509_STORE_CTX, name: *const c_char) -> c_int;
    pub fn X509_STORE_CTX_set_ex_data(
        ctx: *mut X509_STORE_CTX,
        index: c_int,
        data: *mut c_void,
    ) -> c_int;
    pub fn X509_STORE_CTX_set_verify_cb(
        ctx: *mut X509_STORE_CTX,
        callback: X509_STORE_CTX_verify_cb,
    );
    pub fn X509_STORE_load_file(xs: *mut X509_STORE, file: *const c_char) -> c_int;
    pub fn X509_STORE_load_path(xs: *mut X509_STORE, path: *const c_char) -> c_int;
    pub fn X509_STORE_load_store(xs: *mut X509_STORE, uri: *const c_char) -> c_int;
    pub fn X509_STORE_set_default_paths(xs: *mut X509_STORE) -> c_int;
    pub fn X509_STORE_up_ref(xs: *mut X509_STORE) -> c_int;
    pub fn X509_up_ref(x: *mut X509) -> c_int;
    pub fn X509_verify_cert_error_string(code: c_long) -> *const c_char;
    pub fn X509_VERIFY_PARAM_add1_host(
        param: *mut X509_VERIFY_PARAM,
        name: *const c_char,
        len: usize,
    ) -> c_int;
    #[cfg(ossl_abi = "4")]
    pub fn X509_VERIFY_PARAM_add1_ip_asc(param: *mut X509_VERIFY_PARAM, ip: *const c_char)
        -> c_int;
    pub fn X509_VERIFY_PARAM_free(param: *mut X509_VERIFY_PARAM);
    pub fn X509_VERIFY_PARAM_get0_email(param: *mut X509_VERIFY_PARAM) -> *mut c_char;
    pub fn X509_VERIFY_PARAM_get0_host(param: *mut X509_VERIFY_PARAM, index: c_int) -> *mut c_char;
    pub fn X509_VERIFY_PARAM_get0_peername(param: *const X509_VERIFY_PARAM) -> *const c_char;
    pub fn X509_VERIFY_PARAM_get1_ip_asc(param: *mut X509_VERIFY_PARAM) -> *mut c_char;
    pub fn X509_VERIFY_PARAM_get_depth(param: *const X509_VERIFY_PARAM) -> c_int;
    pub fn X509_VERIFY_PARAM_get_hostflags(param: *const X509_VERIFY_PARAM) -> c_uint;
    pub fn X509_VERIFY_PARAM_inherit(
        to: *mut X509_VERIFY_PARAM,
        from: *const X509_VERIFY_PARAM,
    ) -> c_int;
    pub fn X509_VERIFY_PARAM_move_peername(
        to: *mut X509_VERIFY_PARAM,
        from: *mut X509_VERIFY_PARAM,
    );
    pub fn X509_VERIFY_PARAM_new() -> *mut X509_VERIFY_PARAM;
    pub fn X509_VERIFY_PARAM_set1(
        to: *mut X509_VERIFY_PARAM,
        from: *const X509_VERIFY_PARAM,
    ) -> c_int;
    pub fn X509_VERIFY_PARAM_set1_ip(
        param: *mut X509_VERIFY_PARAM,
        ip: *const c_uchar,
        len: usize,
    ) -> c_int;
    pub fn X509_VERIFY_PARAM_set1_ip_asc(param: *mut X509_VERIFY_PARAM, ip: *const c_char)
        -> c_int;
    pub fn X509_VERIFY_PARAM_set_auth_level(param: *mut X509_VERIFY_PARAM, level: c_int);
    pub fn X509_VERIFY_PARAM_set_depth(param: *mut X509_VERIFY_PARAM, depth: c_int);
    pub fn X509_VERIFY_PARAM_set_hostflags(param: *mut X509_VERIFY_PARAM, flags: c_uint);
    pub fn X509_VERIFY_PARAM_set_purpose(param: *mut X509_VERIFY_PARAM, purpose: c_int) -> c_int;
    pub fn X509_VERIFY_PARAM_set_trust(param: *mut X509_VERIFY_PARAM, trust: c_int) -> c_int;
}
