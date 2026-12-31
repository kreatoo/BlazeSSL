//! The exported functions of libssl.
//!
//! Each function in this module, and in the submodules of `entry/`, is an entry point. The C code calls
//! it with the name of the OpenSSL function. In this source, the name starts with `_`. The build script
//! renames it to the name without `_`, and gives it the symbol version of OpenSSL. See the crate
//! documentation.
//!
//! The entry points use the `entry!` macro. The `entry_stub!` macro is for the names that are not
//! written. An entry point should only change its arguments into Rust values. Then it calls code in
//! another module and returns the result. The submodules group the functions by topic.
//!
//! [`SSL`] and [`SSL_CTX`] are the Rust types of the C objects `SSL` and `SSL_CTX`.

use core::{mem, ptr};
use std::os::raw::{c_char, c_int, c_long, c_uchar, c_uint, c_void};
use std::sync::Arc;
use std::sync::OnceLock;

use libc::time_t;
use openssl_sys::{
    stack_st_SSL_CIPHER, stack_st_X509, stack_st_void, NID_undef, OPENSSL_malloc,
    TLSEXT_NAMETYPE_host_name, EVP_PKEY, OPENSSL_NPN_NEGOTIATED, OPENSSL_NPN_NO_OVERLAP,
    SSL_ERROR_SSL, X509, X509_STORE, X509_STORE_CTX, X509_VERIFY_PARAM,
};
use rustls::pki_types::CertificateDer;

use crate::bio::{Bio, BIO};
use crate::constants::{named_group_to_nid, named_group_to_tls_name, sig_scheme_to_type_nid};
use crate::error::{self, ffi_panic_boundary, Error, MysteriouslyOppositeReturnValue};
use crate::evp_pkey::EvpPkey;
use crate::ex_data::ExData;
use crate::ffi::{
    clone_arc, cstr_from_ptr, donated_arc, free_box, string_from_cstring, to_arc_mut_ptr,
    to_boxed_mut_ptr, try_clone_arc, try_cstr, try_from, try_mut_slice, try_output,
    try_ref_from_ptr, try_slice, try_str, Castable, OwnershipArc, OwnershipBox, OwnershipRef,
};
use crate::not_thread_safe::{NotThreadSafe, Shared};
use crate::verifier::{ssl_ex_data_index, ChainCallback};
use crate::x509::{OwnedX509, OwnedX509Stack, OwnedX509Store};
use crate::{conf, quic, ContextRef, HandshakeState};

/// Makes an entry function definition.
///
/// The macro wraps the body in `ffi_panic_boundary`. The function is `#[no_mangle]` and `extern "C"`.
/// The macro copies the doc comments above the invocation to the function.
///
/// See also `build.rs`:
///
/// - the name should start with `_` to support the linker-renaming and symbol
///   versioning happening there,
/// - the name should appear in the list of all entry points there.
macro_rules! entry {
    ($(#[$doc:meta])* pub fn $name:ident($($aname:ident: $aty:ty),*$(,)?) $body:block) => {
        $(#[$doc])*
        #[no_mangle]
        pub extern "C" fn $name($($aname: $aty),*) {
            ffi_panic_boundary! {
                one_time_init();

                #[cfg(debug_assertions)]
                log::trace!("-> {}{:?}", &stringify!($name)[1..], &($($aname,)*));
                $body
                #[cfg(debug_assertions)]
                log::trace!("<- {}", &stringify!($name)[1..]);
            }
        }
    };
    ($(#[$doc:meta])* pub fn $name:ident($($aname:ident: $aty:ty),*$(,)?) -> $ret:ty $body:block) => {
        $(#[$doc])*
        #[no_mangle]
        pub extern "C" fn $name($($aname: $aty),*) -> $ret {
            ffi_panic_boundary! {
                one_time_init();

                #[cfg(debug_assertions)]
                log::trace!("-> {}{:?}", &stringify!($name)[1..], &($($aname,)*));
                let r = $body;
                #[cfg(debug_assertions)]
                log::trace!("<- {} [{:?}]", &stringify!($name)[1..], r);
                r
            }
        }
    };
}

fn one_time_init() {
    static CELL: OnceLock<()> = OnceLock::new();

    CELL.get_or_init(|| {
        const VERSION: &str = env!("CARGO_PKG_VERSION");

        // logging is off unless `RUST_LOG` environment variable is set.
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("off")).init();

        #[cfg(not(miri))]
        error::load_strings();

        log::trace!("Initialized rustls-libssl {VERSION}");
    });
}

pub struct OpenSslInitSettings;
type OPENSSL_INIT_SETTINGS = OpenSslInitSettings;

entry! {
    pub fn _OPENSSL_init_ssl(_opts: u64, _settings: *const OPENSSL_INIT_SETTINGS) -> c_int {
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _ERR_load_SSL_strings() -> c_int {
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_alert_desc_string_long(value: c_int) -> *const c_char {
        crate::constants::alert_desc_to_long_string(value).as_ptr() as *const c_char
    }
}

entry! {
    pub fn _SSL_alert_desc_string(value: c_int) -> *const c_char {
        crate::constants::alert_desc_to_short_string(value).as_ptr() as *const c_char
    }
}

entry! {
    pub fn _SSL_alert_type_string(value: c_int) -> *const c_char {
        crate::constants::alert_level_to_short_string(u8::try_from(value).unwrap_or_default())
            .as_ptr() as *const c_char
    }
}

entry! {
    pub fn _SSL_alert_type_string_long(value: c_int) -> *const c_char {
        crate::constants::alert_level_to_long_string(u8::try_from(value).unwrap_or_default())
            .as_ptr() as *const c_char
    }
}

type SSL_METHOD = crate::SslMethod;

entry! {
    pub fn _TLS_method() -> *const SSL_METHOD {
        &crate::TLS_METHOD
    }
}

entry! {
    pub fn _TLS_server_method() -> *const SSL_METHOD {
        &crate::TLS_SERVER_METHOD
    }
}

entry! {
    pub fn _TLS_client_method() -> *const SSL_METHOD {
        &crate::TLS_CLIENT_METHOD
    }
}

entry! {
    pub fn _TLSv1_2_method() -> *const SSL_METHOD {
        &crate::TLS1_2_METHOD
    }
}

entry! {
    pub fn _TLSv1_2_server_method() -> *const SSL_METHOD {
        &crate::TLS1_2_SERVER_METHOD
    }
}

entry! {
    pub fn _TLSv1_2_client_method() -> *const SSL_METHOD {
        &crate::TLS1_2_CLIENT_METHOD
    }
}

entry! {
    pub fn _SSL_CTX_get_ssl_method(ctx: *const SSL_CTX) -> *const SSL_METHOD {
        let method: *const SSL_METHOD = try_clone_arc!(ctx).get().method;
        method
    }
}

entry! {
    pub fn _SSL_get_ssl_method(ssl: *const SSL) -> *const SSL_METHOD {
        let method: *const SSL_METHOD = try_clone_arc!(ssl).get().method;
        method
    }
}

impl Castable for SSL_METHOD {
    type Ownership = OwnershipRef;
    type RustType = Self;
}

pub type SSL_CTX = crate::SslContext;

entry! {
    pub fn _SSL_CTX_new(meth: *const SSL_METHOD) -> *mut SSL_CTX {
        let method = try_ref_from_ptr!(meth);
        let out: *mut SSL_CTX = to_arc_mut_ptr(Shared::new(crate::SslContext::new(method)));
        let Some(ex_data) = ExData::new_ssl_ctx(out) else {
            _SSL_CTX_free(out);
            return Error::bad_data("ex_data construction failed")
                .raise()
                .into();
        };

        // safety: we just made this object, the pointer must be valid
        clone_arc(out)
            .unwrap()
            .get_mut()
            .complete_construction(out, ex_data);
        out
    }
}

entry! {
    pub fn _SSL_CTX_up_ref(ctx: *mut SSL_CTX) -> c_int {
        let ctx = try_clone_arc!(ctx);
        mem::forget(ctx.clone());
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_CTX_free(ctx: *mut SSL_CTX) {
        if let Some(ctx) = donated_arc(ctx) {
            drop(ContextRef(ctx));
        }
    }
}

entry! {
    pub fn _SSL_CTX_set_ex_data(ctx: *mut SSL_CTX, idx: c_int, data: *mut c_void) -> c_int {
        match try_clone_arc!(ctx).get_mut().set_ex_data(idx, data) {
            Err(e) => e.raise().into(),
            Ok(()) => C_INT_SUCCESS,
        }
    }
}

entry! {
    pub fn _SSL_CTX_get_ex_data(ctx: *const SSL_CTX, idx: c_int) -> *mut c_void {
        try_clone_arc!(ctx).get().get_ex_data(idx)
    }
}

entry! {
    pub fn _SSL_CTX_get_options(ctx: *const SSL_CTX) -> u64 {
        try_clone_arc!(ctx).get().get_options()
    }
}

entry! {
    pub fn _SSL_CTX_clear_options(ctx: *mut SSL_CTX, op: u64) -> u64 {
        try_clone_arc!(ctx).get_mut().clear_options(op)
    }
}

entry! {
    pub fn _SSL_CTX_set_options(ctx: *mut SSL_CTX, op: u64) -> u64 {
        try_clone_arc!(ctx).get_mut().set_options(op)
    }
}

entry! {
    pub fn _SSL_CTX_set_num_tickets(ctx: *mut SSL_CTX, num_tickets: usize) -> c_int {
        try_clone_arc!(ctx).get_mut().set_num_tickets(num_tickets);
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_CTX_get_num_tickets(ctx: *const SSL_CTX) -> usize {
        try_clone_arc!(ctx).get().get_num_tickets()
    }
}

entry! {
    pub fn _SSL_CTX_set_verify(ctx: *mut SSL_CTX, mode: c_int, callback: SSL_verify_cb) {
        let ctx = try_clone_arc!(ctx);
        ctx.get_mut().set_verify(crate::VerifyMode::from(mode));
        ctx.get_mut().set_verify_callback(callback);
    }
}

entry! {
    pub fn _SSL_CTX_get_verify_callback(ctx: *const SSL_CTX) -> SSL_verify_cb {
        try_clone_arc!(ctx).get().get_verify_callback()
    }
}

entry! {
    pub fn _SSL_CTX_get_verify_mode(ctx: *const SSL_CTX) -> c_int {
        try_clone_arc!(ctx).get().get_verify_mode().into()
    }
}

entry! {
    pub fn _SSL_CTX_set_verify_depth(ctx: *mut SSL_CTX, depth: c_int) {
        try_clone_arc!(ctx).get().verify_param.set_depth(depth)
    }
}

entry! {
    pub fn _SSL_CTX_get_verify_depth(ctx: *mut SSL_CTX) -> c_int {
        try_clone_arc!(ctx).get().verify_param.depth()
    }
}

pub type SSL_verify_cb =
    Option<unsafe extern "C" fn(preverify_ok: c_int, x509_ctx: *mut X509_STORE_CTX) -> c_int>;

pub type SSL_CTX_cert_verify_cb_func =
    Option<unsafe extern "C" fn(x509_ctx: *mut X509_STORE_CTX, arg: *mut c_void) -> c_int>;

entry! {
    pub fn _SSL_CTX_set_cert_verify_callback(
        ctx: *mut SSL_CTX,
        cb: SSL_CTX_cert_verify_cb_func,
        context: *mut c_void,
    ) {
        try_clone_arc!(ctx).get_mut().chain_callback = ChainCallback { cb, context };
    }
}

entry! {
    pub fn _SSL_get_ex_data_X509_STORE_CTX_idx() -> c_int {
        ssl_ex_data_index()
    }
}

entry! {
    pub fn _SSL_CTX_get0_param(ctx: *mut SSL_CTX) -> *mut X509_VERIFY_PARAM {
        try_clone_arc!(ctx).get().verify_param.pointer()
    }
}

entry! {
    pub fn _SSL_CTX_set1_param(ctx: *mut SSL_CTX, param: *mut X509_VERIFY_PARAM) -> c_int {
        try_clone_arc!(ctx).get().verify_param.copy_from(param) as c_int
    }
}

entry! {
    pub fn _SSL_CTX_set_purpose(ctx: *mut SSL_CTX, purpose: c_int) -> c_int {
        try_clone_arc!(ctx).get().verify_param.set_purpose(purpose) as c_int
    }
}

entry! {
    pub fn _SSL_CTX_set_trust(ctx: *mut SSL_CTX, trust: c_int) -> c_int {
        try_clone_arc!(ctx).get().verify_param.set_trust(trust) as c_int
    }
}

entry! {
    pub fn _SSL_CTX_get_cert_store(ctx: *const SSL_CTX) -> *mut X509_STORE {
        try_clone_arc!(ctx).get().get_x509_store()
    }
}

entry! {
    pub fn _SSL_CTX_set_cert_store(ctx: *mut SSL_CTX, store: *mut X509_STORE) {
        try_clone_arc!(ctx).get_mut().set_x509_store(store);
    }
}

entry! {
    pub fn _SSL_CTX_set1_cert_store(ctx: *mut SSL_CTX, store: *mut X509_STORE) {
        let ctx = try_clone_arc!(ctx);
        if store.is_null() {
            ctx.get_mut().set_x509_store(store);
        } else {
            ctx.get_mut().cert_store = OwnedX509Store::new_incref(store);
        }
    }
}

entry! {
    pub fn _SSL_CTX_set_default_verify_paths(ctx: *mut SSL_CTX) -> c_int {
        try_clone_arc!(ctx).get().cert_store.use_default_paths() as c_int
    }
}

entry! {
    pub fn _SSL_CTX_set_default_verify_dir(ctx: *mut SSL_CTX) -> c_int {
        try_clone_arc!(ctx).get().cert_store.use_default_dir() as c_int
    }
}

entry! {
    pub fn _SSL_CTX_set_default_verify_file(ctx: *mut SSL_CTX) -> c_int {
        try_clone_arc!(ctx).get().cert_store.use_default_file() as c_int
    }
}

entry! {
    pub fn _SSL_CTX_set_default_verify_store(ctx: *mut SSL_CTX) -> c_int {
        try_clone_arc!(ctx).get().cert_store.use_default_store() as c_int
    }
}

entry! {
    pub fn _SSL_CTX_load_verify_file(ctx: *mut SSL_CTX, ca_file: *const c_char) -> c_int {
        let ca_file = try_cstr!(ca_file);
        try_clone_arc!(ctx).get().cert_store.load_file(ca_file) as c_int
    }
}

entry! {
    pub fn _SSL_CTX_load_verify_dir(ctx: *mut SSL_CTX, ca_dir: *const c_char) -> c_int {
        let ca_dir = try_cstr!(ca_dir);
        try_clone_arc!(ctx).get().cert_store.load_path(ca_dir) as c_int
    }
}

entry! {
    pub fn _SSL_CTX_load_verify_store(ctx: *mut SSL_CTX, ca_store: *const c_char) -> c_int {
        let ca_store = try_cstr!(ca_store);
        try_clone_arc!(ctx).get().cert_store.load_store(ca_store) as c_int
    }
}

entry! {
    pub fn _SSL_CTX_load_verify_locations(
        ctx: *mut SSL_CTX,
        ca_file: *const c_char,
        ca_path: *const c_char,
    ) -> c_int {
        if ca_file.is_null() && ca_path.is_null() {
            return 0;
        }

        if !ca_file.is_null() && _SSL_CTX_load_verify_file(ctx, ca_file) == 0 {
            return 0;
        }

        if !ca_path.is_null() && _SSL_CTX_load_verify_dir(ctx, ca_path) == 0 {
            return 0;
        }

        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_CTX_set_alpn_protos(
        ctx: *mut SSL_CTX,
        protos: *const c_uchar,
        protos_len: c_uint,
    ) -> MysteriouslyOppositeReturnValue {
        let ctx = try_clone_arc!(ctx);
        let slice = try_slice!(protos, c_uint_into_usize(protos_len));

        let Some(alpn) = crate::parse_alpn(slice) else {
            // nb. openssl doesn't add anything to the error stack
            // in this case.
            return Error::bad_data("invalid alpn protocols").raise().into();
        };

        ctx.get_mut().set_alpn_offer(alpn, slice);
        MysteriouslyOppositeReturnValue::Success
    }
}

/// Give out a list that belongs to an object, or null if it is empty.
fn write_list(list: &[u8], data: *mut *const c_uchar, len: *mut c_uint) {
    let start = match list.is_empty() {
        true => ptr::null(),
        false => list.as_ptr(),
    };
    // SAFETY: the caller gives null or a place for each.
    unsafe {
        if !data.is_null() {
            *data = start;
        }
        if !len.is_null() {
            *len = list.len() as c_uint;
        }
    }
}

entry! {
    pub fn _SSL_CTX_get0_alpn_protos(
        ctx: *mut SSL_CTX,
        protos: *mut *const c_uchar,
        protos_len: *mut c_uint,
    ) {
        write_list(&[], protos, protos_len);
        write_list(&try_clone_arc!(ctx).get().alpn_wire, protos, protos_len);
    }
}

entry! {
    pub fn _SSL_get0_alpn_protos(
        ssl: *mut SSL,
        protos: *mut *const c_uchar,
        protos_len: *mut c_uint,
    ) {
        write_list(&[], protos, protos_len);
        write_list(&try_clone_arc!(ssl).get().alpn_wire, protos, protos_len);
    }
}

entry! {
    pub fn _SSL_CTX_is_server(ctx: *const SSL_CTX) -> c_int {
        !try_clone_arc!(ctx).get().method.server_versions.is_empty() as c_int
    }
}

entry! {
    pub fn _SSL_CTX_is_quic(_ctx: *const SSL_CTX) -> c_int {
        0
    }
}

entry! {
    pub fn _SSL_CTX_use_certificate(ctx: *mut SSL_CTX, x: *mut X509) -> c_int {
        let raw = ctx;
        let ctx = try_clone_arc!(ctx);

        if x.is_null() {
            return Error::null_pointer().raise().into();
        }

        let x509 = OwnedX509::new_incref(x);
        let ee = CertificateDer::from(x509.der_bytes());
        if let Err(err) = security::check_certs(
            security::LoadTarget::Ctx(raw.cast_const()),
            &[&x509.der_bytes()],
        ) {
            return err.raise().into();
        }

        let result = ctx.get_mut().stage_certificate_end_entity(ee);
        match result {
            Ok(()) => C_INT_SUCCESS,
            Err(e) => e.raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_CTX_use_PrivateKey(ctx: *mut SSL_CTX, pkey: *mut EVP_PKEY) -> c_int {
        let ctx = try_clone_arc!(ctx);

        if pkey.is_null() {
            return Error::null_pointer().raise().into();
        }

        let pkey = EvpPkey::new_incref(pkey);

        let result = ctx.get_mut().commit_private_key(pkey);
        match result {
            Err(e) => e.raise().into(),
            Ok(()) => C_INT_SUCCESS,
        }
    }
}

entry! {
    pub fn _SSL_CTX_get0_certificate(ctx: *const SSL_CTX) -> *mut X509 {
        try_clone_arc!(ctx).get().get_certificate()
    }
}

entry! {
    pub fn _SSL_CTX_get0_privatekey(ctx: *const SSL_CTX) -> *mut EVP_PKEY {
        try_clone_arc!(ctx).get().get_privatekey()
    }
}

entry! {
    pub fn _SSL_CTX_check_private_key(ctx: *const SSL_CTX) -> c_int {
        if ctx.is_null() {
            return Error::ssl(error::NO_CERTIFICATE_ASSIGNED).raise().into();
        }
        match try_clone_arc!(ctx).get().check_private_key() {
            Ok(()) => C_INT_SUCCESS,
            Err(e) => e.raise().into(),
        }
    }
}

pub type SSL_CTX_alpn_select_cb_func = Option<
    unsafe extern "C" fn(
        ssl: *mut SSL,
        out: *mut *const c_uchar,
        outlen: *mut c_uchar,
        in_: *const c_uchar,
        inlen: c_uint,
        arg: *mut c_void,
    ) -> c_int,
>;

entry! {
    pub fn _SSL_CTX_set_alpn_select_cb(
        ctx: *mut SSL_CTX,
        cb: SSL_CTX_alpn_select_cb_func,
        arg: *mut c_void,
    ) {
        let ctx = try_clone_arc!(ctx);
        ctx.get_mut().set_alpn_select_cb(cb, arg);
    }
}

pub type SSL_CTX_cert_cb_func =
    Option<unsafe extern "C" fn(ssl: *mut SSL, arg: *mut c_void) -> c_int>;

entry! {
    pub fn _SSL_CTX_set_cert_cb(ctx: *mut SSL_CTX, cb: SSL_CTX_cert_cb_func, arg: *mut c_void) {
        let ctx = try_clone_arc!(ctx);
        ctx.get_mut().set_cert_cb(cb, arg);
    }
}

// nb. calls into SSL_CTX_callback_ctrl cast away the real function pointer type,
// and then cast back to the real type based on `cmd`.
pub type SSL_CTX_any_func = Option<unsafe extern "C" fn()>;

pub type SSL_CTX_servername_callback_func =
    Option<unsafe extern "C" fn(ssl: *mut SSL, ad: *mut c_int, arg: *mut c_void) -> c_int>;

entry! {
    pub fn _SSL_CTX_set_info_callback(ctx: *mut SSL_CTX, cb: SSL_CTX_info_callback_func) {
        try_clone_arc!(ctx).get_mut().set_info_callback(cb);
    }
}

pub type SSL_CTX_info_callback_func =
    Option<unsafe extern "C" fn(ssl: *mut SSL, type_: c_int, val: c_int)>;

pub type SSL_CTX_record_padding_cb_func = Option<
    unsafe extern "C" fn(ssl: *mut SSL, type_: c_int, len: usize, arg: *mut c_void) -> usize,
>;

pub type SSL_CTX_msg_cb_func = Option<
    unsafe extern "C" fn(
        write_p: c_int,
        version: c_int,
        content_type: c_int,
        buf: *const c_void,
        len: usize,
        ssl: *mut SSL,
        arg: *mut c_void,
    ),
>;

entry! {
    pub fn _SSL_CTX_get_max_early_data(ctx: *const SSL_CTX) -> u32 {
        try_clone_arc!(ctx).get().get_max_early_data()
    }
}

entry! {
    pub fn _SSL_CTX_set_max_early_data(ctx: *mut SSL_CTX, max_early_data: u32) -> c_int {
        try_clone_arc!(ctx)
            .get_mut()
            .set_max_early_data(max_early_data);
        C_INT_SUCCESS
    }
}

pub type SSL_CTX_new_session_cb =
    Option<unsafe extern "C" fn(_ssl: *mut SSL, _sess: *mut SSL_SESSION) -> c_int>;

pub type SSL_CTX_sess_get_cb = Option<
    unsafe extern "C" fn(
        ssl: *mut SSL,
        data: *const c_uchar,
        len: c_int,
        copy: *mut c_int,
    ) -> *mut SSL_SESSION,
>;

pub type SSL_CTX_sess_remove_cb =
    Option<unsafe extern "C" fn(ctx: *mut SSL_CTX, sess: *mut SSL_SESSION)>;

entry! {
    pub fn _SSL_CTX_add_server_custom_ext(
        ctx: *mut SSL_CTX,
        ext_type: c_uint,
        _add_cb: custom_ext_add_cb,
        _free_cb: custom_ext_free_cb,
        _add_arg: *mut c_void,
        _parse_cb: custom_ext_parse_cb,
        _parse_arg: *mut c_void,
    ) -> c_int {
        let _null_check = try_ref_from_ptr!(ctx);

        match ext_type {
            // Previously rustls had support for this extension, but removed it as
            // the SCT-via-TLS-extension method was never widely deployed. Instead,
            // SCTs are delivered via an X.509v3 extension.
            //
            // If rustls retained that support, here is a sketch of how we could
            // proceed here:
            //
            // - store the callbacks and arguments, in a SCT-specific location,
            //   inside the ctx's `sign::CertifiedKeySet`,
            // - when making a new `ServerConfig`, call `add_cb` to extract the
            //   SCT extension body,
            // - decode the SCT extension body, and store the SCTs in our selected
            //   `CertifiedKey::sct_list`,
            // - call `free_cb`.
            //
            // Instead, we say this call is successful, never call the callbacks,
            // and do not attach their data to an extension.
            EXTENSION_TYPE_SCT => C_INT_SUCCESS,
            other => {
                log::warn!("SSL_CTX_add_server_custom_ext for 0x{other:x?} failed");
                0
            }
        }
    }
}

const EXTENSION_TYPE_SCT: u32 = 0x0012;

pub type custom_ext_add_cb = Option<
    unsafe extern "C" fn(
        s: *mut SSL,
        ext_type: c_uint,
        out: *mut *const c_uchar,
        outlen: *mut usize,
        al: *mut c_int,
        add_arg: *mut c_void,
    ) -> c_int,
>;

pub type custom_ext_free_cb = Option<
    unsafe extern "C" fn(s: *mut SSL, ext_type: c_uint, out: *const c_uchar, add_arg: *mut c_void),
>;

pub type custom_ext_parse_cb = Option<
    unsafe extern "C" fn(
        s: *mut SSL,
        ext_type: c_uint,
        in_: *const c_uchar,
        inlen: usize,
        al: *mut c_int,
        parse_arg: *mut c_void,
    ) -> c_int,
>;

entry! {
    pub fn _SSL_CTX_set_client_hello_cb(
        ctx: *mut SSL_CTX,
        cb: SSL_client_hello_cb_func,
        arg: *mut c_void,
    ) {
        try_clone_arc!(ctx)
            .get_mut()
            .set_client_hello_callback(cb, arg);
    }
}

pub type SSL_client_hello_cb_func =
    Option<unsafe extern "C" fn(_ssl: *mut SSL, _al: *mut c_int, _arg: *mut c_void) -> c_int>;

entry! {
    pub fn _SSL_CTX_set_security_level(ctx: *mut SSL_CTX, level: c_int) {
        try_clone_arc!(ctx).get_mut().set_security_level(level)
    }
}

entry! {
    pub fn _SSL_CTX_get_security_level(ctx: *const SSL_CTX) -> c_int {
        try_clone_arc!(ctx).get().security_level
    }
}

impl Castable for SSL_CTX {
    type Ownership = OwnershipArc;
    type RustType = Shared<Self>;
}

pub type SSL = crate::Ssl;

entry! {
    pub fn _SSL_new(ctx: *mut SSL_CTX) -> *mut SSL {
        let ctx = try_clone_arc!(ctx);

        // The security callback is copied from the context, as OpenSSL copies it into the SSL.
        let (sec_cb, sec_ex) = {
            let ctx = ctx.get();
            (ctx.sec_cb, ctx.sec_ex)
        };
        let out = to_arc_mut_ptr(NotThreadSafe::new(crate::Ssl::new(ContextRef(ctx))));
        if let Some(new) = clone_arc(out as *const SSL) {
            let mut new = new.get_mut();
            new.sec_cb = sec_cb;
            new.sec_ex = sec_ex;
        }
        let Some(ex_data) = ExData::new_ssl(out) else {
            _SSL_free(out);
            return ptr::null_mut();
        };

        // safety: we just made this object, the pointer must be valid.
        clone_arc(out)
            .unwrap()
            .get_mut()
            .complete_construction(out, ex_data);
        out
    }
}

entry! {
    pub fn _SSL_up_ref(ssl: *mut SSL) -> c_int {
        let ssl = try_clone_arc!(ssl);
        mem::forget(ssl.clone());
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_free(ssl: *mut SSL) {
        let Some(ssl) = donated_arc(ssl) else {
            return;
        };
        if Arc::strong_count(&ssl) == 1 {
            // This calls the application, which may still use the object.
            let ex_data = mem::take(&mut ssl.get_mut().ex_data);
            drop(ex_data);
            crate::client_session::clear_bad_session(&ssl);
        }
    }
}

entry! {
    pub fn _SSL_get_SSL_CTX(ssl: *const SSL) -> *mut SSL_CTX {
        Arc::as_ptr(&try_clone_arc!(ssl).get().ctx.0) as *mut SSL_CTX
    }
}

entry! {
    pub fn _SSL_set_ex_data(ssl: *mut SSL, idx: c_int, data: *mut c_void) -> c_int {
        match try_clone_arc!(ssl).get_mut().set_ex_data(idx, data) {
            Err(e) => e.raise().into(),
            Ok(()) => C_INT_SUCCESS,
        }
    }
}

entry! {
    pub fn _SSL_get_ex_data(ssl: *const SSL, idx: c_int) -> *mut c_void {
        try_clone_arc!(ssl).get().get_ex_data(idx)
    }
}

entry! {
    pub fn _SSL_get_options(ssl: *const SSL) -> u64 {
        try_clone_arc!(ssl).get().get_options()
    }
}

entry! {
    pub fn _SSL_clear_options(ssl: *mut SSL, op: u64) -> u64 {
        try_clone_arc!(ssl).get_mut().clear_options(op)
    }
}

entry! {
    pub fn _SSL_set_options(ssl: *mut SSL, op: u64) -> u64 {
        try_clone_arc!(ssl).get_mut().set_options(op)
    }
}

entry! {
    pub fn _SSL_set_num_tickets(ssl: *mut SSL, num_tickets: usize) -> c_int {
        try_clone_arc!(ssl).get_mut().set_num_tickets(num_tickets);
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_get_num_tickets(ssl: *const SSL) -> usize {
        try_clone_arc!(ssl).get().get_num_tickets()
    }
}

entry! {
    pub fn _SSL_set_max_early_data(ssl: *mut SSL, max_early_data: u32) -> c_int {
        try_clone_arc!(ssl)
            .get_mut()
            .set_max_early_data(max_early_data);
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_get_early_data_status(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).get_mut().get_early_data_status().into()
    }
}

entry! {
    pub fn _SSL_set_info_callback(ssl: *mut SSL, cb: SSL_CTX_info_callback_func) {
        try_clone_arc!(ssl).get_mut().set_info_callback(cb);
    }
}

entry! {
    pub fn _SSL_set_alpn_protos(
        ssl: *mut SSL,
        protos: *const c_uchar,
        protos_len: c_uint,
    ) -> MysteriouslyOppositeReturnValue {
        let ssl = try_clone_arc!(ssl);
        let slice = try_slice!(protos, c_uint_into_usize(protos_len));

        let Some(alpn) = crate::parse_alpn(slice) else {
            // nb. openssl doesn't add anything to the error stack
            // in this case.
            return Error::bad_data("invalid alpn protocols").raise().into();
        };

        ssl.get_mut().set_alpn_offer(alpn, slice);
        MysteriouslyOppositeReturnValue::Success
    }
}

entry! {
    pub fn _SSL_set_security_level(ssl: *mut SSL, level: c_int) {
        try_clone_arc!(ssl).get_mut().set_security_level(level)
    }
}

entry! {
    pub fn _SSL_get_security_level(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).get().security_level
    }
}

entry! {
    pub fn _SSL_set_connect_state(ssl: *mut SSL) {
        try_clone_arc!(ssl).get_mut().set_client_mode()
    }
}

entry! {
    pub fn _SSL_set_accept_state(ssl: *mut SSL) {
        try_clone_arc!(ssl).get_mut().set_server_mode()
    }
}

entry! {
    pub fn _SSL_is_server(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).get().is_server() as c_int
    }
}

// We only have plain TLS connections over a byte stream: no DTLS, no QUIC, no listeners.

entry! {
    pub fn _SSL_is_tls(ssl: *const SSL) -> c_int {
        !ssl.is_null() as c_int
    }
}

entry! {
    pub fn _SSL_is_dtls(_ssl: *const SSL) -> c_int {
        0
    }
}

entry! {
    pub fn _SSL_is_quic(_ssl: *const SSL) -> c_int {
        0
    }
}

entry! {
    pub fn _SSL_is_connection(ssl: *mut SSL) -> c_int {
        !ssl.is_null() as c_int
    }
}

entry! {
    pub fn _SSL_get_stream_type(_ssl: *mut SSL) -> c_int {
        const SSL_STREAM_TYPE_BIDI: c_int = 3;
        SSL_STREAM_TYPE_BIDI
    }
}

entry! {
    pub fn _SSL_set_fd(ssl: *mut SSL, fd: c_int) -> c_int {
        let bio = Bio::new_fd_no_close(fd);
        try_clone_arc!(ssl).set_bio(bio);
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_set_bio(ssl: *mut SSL, rbio: *mut BIO, wbio: *mut BIO) {
        try_clone_arc!(ssl).set_bio_pair(Some(rbio), Some(wbio));
    }
}

entry! {
    pub fn _SSL_set0_rbio(ssl: *mut SSL, rbio: *mut BIO) {
        let ssl = try_clone_arc!(ssl);
        if rbio.is_null() {
            return;
        }
        ssl.set_bio_pair(Some(rbio), None);
    }
}

entry! {
    pub fn _SSL_set0_wbio(ssl: *mut SSL, wbio: *mut BIO) {
        let ssl = try_clone_arc!(ssl);
        if wbio.is_null() {
            return;
        }
        ssl.set_bio_pair(None, Some(wbio));
    }
}

entry! {
    pub fn _SSL_get_rbio(ssl: *const SSL) -> *mut BIO {
        try_clone_arc!(ssl).get().get_rbio()
    }
}

entry! {
    pub fn _SSL_get_wbio(ssl: *const SSL) -> *mut BIO {
        try_clone_arc!(ssl).get().get_wbio()
    }
}

entry! {
    pub fn _SSL_connect(ssl: *mut SSL) -> c_int {
        match try_clone_arc!(ssl, -1).connect() {
            Ok(()) => C_INT_SUCCESS,
            Err(ret) => ret,
        }
    }
}

entry! {
    pub fn _SSL_accept(ssl: *mut SSL) -> c_int {
        match try_clone_arc!(ssl, -1).accept() {
            Ok(()) => C_INT_SUCCESS,
            Err(ret) => ret,
        }
    }
}

entry! {
    pub fn _SSL_do_handshake(ssl: *mut SSL) -> c_int {
        match try_clone_arc!(ssl, -1).handshake() {
            Ok(()) => C_INT_SUCCESS,
            Err(ret) => ret,
        }
    }
}

entry! {
    pub fn _SSL_write(ssl: *mut SSL, buf: *const c_void, num: c_int) -> c_int {
        let ssl = try_clone_arc!(ssl, -1);
        let Ok(num) = usize::try_from(num) else {
            return ssl.bad_length();
        };
        let data = match num {
            0 => &[],
            _ => try_slice!(buf as *const u8, num, -1),
        };
        ssl.write(data).map_or_else(|ret| ret, |len| len as c_int)
    }
}

entry! {
    pub fn _SSL_write_ex(
        ssl: *mut SSL,
        buf: *const c_void,
        num: usize,
        written: *mut usize,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let written = try_output!(written);
        let data = match num {
            0 => &[],
            _ => try_slice!(buf as *const u8, num, 0),
        };
        ex_result(ssl.write(data), written)
    }
}

entry! {
    pub fn _SSL_read(ssl: *mut SSL, buf: *mut c_void, num: c_int) -> c_int {
        let ssl = try_clone_arc!(ssl, -1);
        let Ok(num) = usize::try_from(num) else {
            return ssl.bad_length();
        };
        let buffer = match num {
            0 => &mut [],
            _ => try_mut_slice!(buf as *mut u8, num, -1),
        };
        ssl.read(buffer).map_or_else(|ret| ret, |len| len as c_int)
    }
}

entry! {
    pub fn _SSL_read_ex(
        ssl: *mut SSL,
        buf: *mut c_void,
        num: usize,
        readbytes: *mut usize,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let readbytes = try_output!(readbytes);
        let buffer = match num {
            0 => &mut [],
            _ => try_mut_slice!(buf as *mut u8, num, 0),
        };
        ex_result(ssl.read(buffer), readbytes)
    }
}

entry! {
    pub fn _SSL_peek(ssl: *mut SSL, buf: *mut c_void, num: c_int) -> c_int {
        let ssl = try_clone_arc!(ssl, -1);
        let Ok(num) = usize::try_from(num) else {
            return ssl.bad_length();
        };
        let buffer = match num {
            0 => &mut [],
            _ => try_mut_slice!(buf as *mut u8, num, -1),
        };
        ssl.peek(buffer).map_or_else(|ret| ret, |len| len as c_int)
    }
}

entry! {
    pub fn _SSL_peek_ex(
        ssl: *mut SSL,
        buf: *mut c_void,
        num: usize,
        readbytes: *mut usize,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let readbytes = try_output!(readbytes);
        let buffer = match num {
            0 => &mut [],
            _ => try_mut_slice!(buf as *mut u8, num, 0),
        };
        ex_result(ssl.peek(buffer), readbytes)
    }
}

/// The result of functions such as `SSL_read_ex`, which return the length separately.
fn ex_result(result: Result<usize, c_int>, len: &mut usize) -> c_int {
    match result {
        Ok(done) => {
            *len = done;
            C_INT_SUCCESS
        }
        Err(_) => 0,
    }
}

entry! {
    pub fn _SSL_want(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl, SSL_NOTHING).get().status.want as c_int
    }
}

const SSL_NOTHING: c_int = 1;

entry! {
    pub fn _SSL_shutdown(ssl: *mut SSL) -> c_int {
        match try_clone_arc!(ssl, -1).try_shutdown() {
            Ok(both_sides) => both_sides as c_int,
            Err(ret) => ret,
        }
    }
}

entry! {
    pub fn _SSL_get_shutdown(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).get().get_shutdown()
    }
}

entry! {
    pub fn _SSL_set_shutdown(ssl: *mut SSL, flags: c_int) {
        try_clone_arc!(ssl).get_mut().set_shutdown(flags)
    }
}

entry! {
    pub fn _SSL_pending(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).pending_plaintext() as c_int
    }
}

entry! {
    pub fn _SSL_has_pending(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).has_pending() as c_int
    }
}

entry! {
    pub fn _SSL_get_error(ssl: *const SSL, ret_code: c_int) -> c_int {
        try_clone_arc!(ssl, SSL_ERROR_SSL).last_error(ret_code)
    }
}

entry! {
    pub fn _SSL_get0_alpn_selected(ssl: *const SSL, data: *mut *const c_uchar, len: *mut c_uint) {
        if data.is_null() || len.is_null() {
            return;
        }

        match try_clone_arc!(ssl).get().get_agreed_alpn() {
            Some(slice) => unsafe {
                // nb. alpn protocols are limited to 255 octets
                ptr::write(len, slice.len() as u32);
                ptr::write(data, slice.as_ptr());
            },
            None => unsafe {
                ptr::write(len, 0);
                ptr::write(data, ptr::null());
            },
        }
    }
}

entry! {
    pub fn _SSL_get_peer_cert_chain(ssl: *const SSL) -> *mut stack_st_X509 {
        try_clone_arc!(ssl)
            .get_mut()
            .get_peer_cert_chain()
            .map(|x509| x509.pointer())
            .unwrap_or_else(ptr::null_mut)
    }
}

entry! {
    pub fn _SSL_get_peer_signature_type_nid(ssl: *const SSL, psigtype_nid: *mut c_int) -> c_int {
        if psigtype_nid.is_null() {
            return 0;
        }

        let sigalg_nid = try_clone_arc!(ssl)
            .get()
            .verify_state
            .sig_scheme()
            .and_then(sig_scheme_to_type_nid);

        match sigalg_nid {
            Some(nid) => {
                unsafe { ptr::write(psigtype_nid, nid) };
                C_INT_SUCCESS
            }
            None => 0,
        }
    }
}

entry! {
    pub fn _SSL_get0_verified_chain(ssl: *const SSL) -> *mut stack_st_X509 {
        try_clone_arc!(ssl).get().verify_state.chain()
    }
}

entry! {
    pub fn _SSL_get0_peer_certificate(ssl: *const SSL) -> *mut X509 {
        try_clone_arc!(ssl)
            .get_mut()
            .get_peer_cert()
            .map(|x509| x509.borrow_ref())
            .unwrap_or_else(ptr::null_mut)
    }
}

entry! {
    pub fn _SSL_get1_peer_certificate(ssl: *const SSL) -> *mut X509 {
        try_clone_arc!(ssl)
            .get_mut()
            .get_peer_cert()
            .map(|x509| x509.up_ref())
            .unwrap_or_else(ptr::null_mut)
    }
}

entry! {
    pub fn _SSL_get_version(ssl: *const SSL) -> *const c_char {
        try_clone_arc!(ssl)
            .get()
            .get_negotiated_cipher_suite_id()
            .and_then(crate::SslCipher::find_by_id)
            .map(|cipher| cipher.version.as_ptr())
            .unwrap_or_else(ptr::null)
    }
}

entry! {
    pub fn _SSL_group_to_name(ssl: *const SSL, id: c_int) -> *const c_char {
        try_clone_arc!(ssl)
            .get()
            .get_groups()
            .iter()
            .find_map(|group| match named_group_to_nid(group.name()) {
                Some(nid) if nid == id => {
                    named_group_to_tls_name(group.name()).map(|info| info.as_ptr())
                }
                _ => None,
            })
            .unwrap_or_else(ptr::null)
    }
}

entry! {
    pub fn _SSL_get0_group_name(ssl: *mut SSL) -> *const c_char {
        try_clone_arc!(ssl)
            .get()
            .get_negotiated_key_exchange_group()
            .and_then(|group| named_group_to_tls_name(group.name()))
            .map(|name| name.as_ptr())
            .unwrap_or_else(ptr::null)
    }
}

entry! {
    pub fn _SSL_version(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl)
            .get()
            .conn()
            .and_then(|conn| {
                conn.protocol_version()
                    .map(|proto| u16::from(proto) as c_int)
            })
            .unwrap_or_default()
    }
}

entry! {
    pub fn _SSL_get_verify_result(ssl: *const SSL) -> c_long {
        try_clone_arc!(ssl).get().verify_state.result()
    }
}

entry! {
    pub fn _SSL_set_verify_result(ssl: *mut SSL, v: c_long) {
        try_clone_arc!(ssl).get().verify_state.set_result(v)
    }
}

entry! {
    pub fn _SSL_get_certificate(ssl: *const SSL) -> *mut X509 {
        try_clone_arc!(ssl).get().get_certificate()
    }
}

entry! {
    pub fn _SSL_get_privatekey(ssl: *const SSL) -> *mut EVP_PKEY {
        try_clone_arc!(ssl).get().get_privatekey()
    }
}

entry! {
    // nb. 0 is a reasonable OSSL_HANDSHAKE_STATE, it is OSSL_HANDSHAKE_STATE_TLS_ST_BEFORE
    pub fn _SSL_get_state(ssl: *const SSL) -> c_uint {
        try_clone_arc!(ssl).handshake_state().into()
    }
}

entry! {
    pub fn _SSL_in_init(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).in_init() as c_int
    }
}

entry! {
    pub fn _SSL_in_before(ssl: *const SSL) -> c_int {
        (try_clone_arc!(ssl).handshake_state() == HandshakeState::Before) as c_int
    }
}

entry! {
    pub fn _SSL_get0_next_proto_negotiated(
        _ssl: *const SSL,
        data: *mut *const c_uchar,
        len: *mut c_uint,
    ) {
        // NPN came before ALPN, and rustls does not have it, so it never negotiates anything.
        *try_output!(data) = ptr::null();
        *try_output!(len) = 0;
    }
}

entry! {
    pub fn _SSL_is_init_finished(ssl: *const SSL) -> c_int {
        let ssl = try_clone_arc!(ssl);
        (ssl.handshake_state() == HandshakeState::Finished && !ssl.in_init()) as c_int
    }
}

entry! {
    pub fn _SSL_set_SSL_CTX(ssl: *mut SSL, ctx_ptr: *mut SSL_CTX) -> *mut SSL_CTX {
        let ctx = try_clone_arc!(ctx_ptr);
        try_clone_arc!(ssl).get_mut().set_ctx(ContextRef(ctx));
        ctx_ptr
    }
}

entry! {
    pub fn _SSL_use_certificate(ssl: *mut SSL, x: *mut X509) -> c_int {
        let raw = ssl;
        let ssl = try_clone_arc!(ssl);

        if x.is_null() {
            return Error::null_pointer().raise().into();
        }

        let x509 = OwnedX509::new_incref(x);
        let ee = CertificateDer::from(x509.der_bytes());
        if let Err(err) = security::check_certs(
            security::LoadTarget::Ssl(raw.cast_const()),
            &[&x509.der_bytes()],
        ) {
            return err.raise().into();
        }

        let result = ssl.get_mut().stage_certificate_end_entity(ee);
        match result {
            Ok(()) => C_INT_SUCCESS,
            Err(e) => e.raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_use_PrivateKey(ssl: *mut SSL, pkey: *mut EVP_PKEY) -> c_int {
        let ssl = try_clone_arc!(ssl);

        if pkey.is_null() {
            return Error::null_pointer().raise().into();
        }

        let pkey = EvpPkey::new_incref(pkey);

        let result = ssl.get_mut().commit_private_key(pkey);
        match result {
            Err(e) => e.raise().into(),
            Ok(()) => C_INT_SUCCESS,
        }
    }
}

entry! {
    pub fn _SSL_check_private_key(ssl: *const SSL) -> c_int {
        match try_clone_arc!(ssl).get().check_private_key() {
            Ok(()) => C_INT_SUCCESS,
            Err(e) => e.raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_get_servername(ssl: *const SSL, ty: c_int) -> *const c_char {
        if ty != TLSEXT_NAMETYPE_host_name {
            return ptr::null();
        }

        try_clone_arc!(ssl).get_mut().server_name_pointer()
    }
}

entry! {
    pub fn _SSL_get_servername_type(ssl: *const SSL) -> c_int {
        if _SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name).is_null() {
            -1
        } else {
            TLSEXT_NAMETYPE_host_name
        }
    }
}

entry! {
    pub fn _SSL_set_verify(ssl: *mut SSL, mode: c_int, callback: SSL_verify_cb) {
        let ssl = try_clone_arc!(ssl);
        ssl.get_mut().set_verify(crate::VerifyMode::from(mode));
        // Unlike `SSL_CTX_set_verify`, NULL keeps the current callback.
        if callback.is_some() {
            ssl.get_mut().set_verify_callback(callback);
        }
    }
}

entry! {
    pub fn _SSL_get_verify_callback(ssl: *const SSL) -> SSL_verify_cb {
        try_clone_arc!(ssl).get().get_verify_callback()
    }
}

entry! {
    pub fn _SSL_get0_param(ssl: *mut SSL) -> *mut X509_VERIFY_PARAM {
        try_clone_arc!(ssl).get().verify_param.pointer()
    }
}

entry! {
    pub fn _SSL_set1_param(ssl: *mut SSL, param: *mut X509_VERIFY_PARAM) -> c_int {
        try_clone_arc!(ssl).get().verify_param.copy_from(param) as c_int
    }
}

entry! {
    pub fn _SSL_set_purpose(ssl: *mut SSL, purpose: c_int) -> c_int {
        try_clone_arc!(ssl).get().verify_param.set_purpose(purpose) as c_int
    }
}

entry! {
    pub fn _SSL_set_trust(ssl: *mut SSL, trust: c_int) -> c_int {
        try_clone_arc!(ssl).get().verify_param.set_trust(trust) as c_int
    }
}

entry! {
    pub fn _SSL_set_hostflags(ssl: *mut SSL, flags: c_uint) {
        try_clone_arc!(ssl).get().verify_param.set_host_flags(flags)
    }
}

entry! {
    pub fn _SSL_get0_peername(ssl: *mut SSL) -> *const c_char {
        try_clone_arc!(ssl).get().verify_param.peer_name()
    }
}

entry! {
    pub fn _SSL_get_verify_mode(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).get().get_verify_mode().into()
    }
}

entry! {
    pub fn _SSL_set_verify_depth(ssl: *mut SSL, depth: c_int) {
        try_clone_arc!(ssl).get().verify_param.set_depth(depth)
    }
}

entry! {
    pub fn _SSL_get_verify_depth(ssl: *mut SSL) -> c_int {
        try_clone_arc!(ssl).get().verify_param.depth()
    }
}

entry! {
    pub fn _SSL_get_current_compression(_ssl: *const SSL) -> *const c_void {
        ptr::null()
    }
}

entry! {
    pub fn _SSL_renegotiate_pending(_ssl: *mut SSL) -> c_int {
        // rustls does not implement renegotiation, so it is never pending.
        0
    }
}

impl Castable for SSL {
    type Ownership = OwnershipArc;
    type RustType = NotThreadSafe<Self>;
}

type SSL_CIPHER = crate::SslCipher;

impl Castable for SSL_CIPHER {
    type Ownership = OwnershipRef;
    type RustType = Self;
}

entry! {
    pub fn _SSL_select_next_proto(
        out: *mut *mut c_uchar,
        out_len: *mut c_uchar,
        server: *const c_uchar,
        server_len: c_uint,
        client: *const c_uchar,
        client_len: c_uint,
    ) -> c_int {
        let server = try_slice!(server, c_uint_into_usize(server_len));
        let client = try_slice!(client, c_uint_into_usize(client_len));

        if out.is_null() || out_len.is_null() {
            return 0;
        }

        // ensure `out` and `out_len` are written even on error.
        unsafe {
            ptr::write(out, ptr::null_mut());
            ptr::write(out_len, 0);
        }

        // ensure `client` is fully validated irrespective of `server` value
        for offer in crate::iter_alpn(client) {
            if offer.is_none() {
                return OPENSSL_NPN_NO_OVERLAP;
            }
        }

        for supported in crate::iter_alpn(server) {
            match supported {
                None => {
                    return OPENSSL_NPN_NO_OVERLAP;
                }

                Some(supported)
                    if crate::iter_alpn(client).any(|offer| offer == Some(supported)) =>
                {
                    unsafe {
                        // safety:
                        // 1) the openssl API is const-incorrect, we must slice the const from `supported`
                        // 2) supported.len() must fit inside c_uchar; it was decoded from that
                        ptr::write(out, supported.as_ptr() as *mut c_uchar);
                        ptr::write(out_len, supported.len() as c_uchar);
                        return OPENSSL_NPN_NEGOTIATED;
                    }
                }

                Some(_) => {
                    continue;
                }
            }
        }

        // fallback: "If no match is found, the first item in client, client_len is returned"
        if let Some(Some(fallback)) = crate::iter_alpn(client).next() {
            unsafe {
                ptr::write(out, fallback.as_ptr() as *mut c_uchar);
                ptr::write(out_len, fallback.len() as c_uchar);
            }
        }
        OPENSSL_NPN_NO_OVERLAP
    }
}

pub type SSL_SESSION = crate::SslSession;

impl Castable for SSL_SESSION {
    type Ownership = OwnershipArc;
    type RustType = Shared<Self>;
}

entry! {
    pub fn _SSL_CONF_CTX_new() -> *mut SSL_CONF_CTX {
        to_boxed_mut_ptr(NotThreadSafe::new(conf::SslConfigCtx::new()))
    }
}

entry! {
    pub fn _SSL_CONF_CTX_free(cctx: *mut SSL_CONF_CTX) {
        free_box(cctx);
    }
}

entry! {
    pub fn _SSL_CONF_CTX_finish(cctx: *mut SSL_CONF_CTX) -> c_int {
        match try_ref_from_ptr!(cctx).get_mut().finish() {
            true => C_INT_SUCCESS,
            false => 0,
        }
    }
}

entry! {
    pub fn _SSL_CONF_CTX_set_flags(cctx: *mut SSL_CONF_CTX, flags: c_uint) -> c_uint {
        try_ref_from_ptr!(cctx).get_mut().set_flags(flags).into()
    }
}

entry! {
    pub fn _SSL_CONF_CTX_clear_flags(cctx: *mut SSL_CONF_CTX, flags: c_uint) -> c_uint {
        try_ref_from_ptr!(cctx).get_mut().clear_flags(flags).into()
    }
}

entry! {
    pub fn _SSL_CONF_CTX_set1_prefix(cctx: *mut SSL_CONF_CTX, prefix: *mut c_char) -> c_int {
        try_ref_from_ptr!(cctx)
            .get_mut()
            .set_prefix(try_str!(prefix));
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_CONF_cmd(cctx: *mut SSL_CONF_CTX, cmd: *mut c_char, value: *mut c_char) -> c_int {
        // Note: we use string_from_cstring here instead of try_str! because some commands
        //       may allow NULL as a value.
        let value = string_from_cstring(value);
        try_ref_from_ptr!(cctx)
            .get_mut()
            .cmd(try_str!(cmd), value.as_deref())
    }
}

entry! {
    pub fn _SSL_CONF_cmd_value_type(cctx: *mut SSL_CONF_CTX, cmd: *mut c_char) -> c_int {
        try_ref_from_ptr!(cctx)
            .get()
            .cmd_value_type(try_str!(cmd))
            .into()
    }
}

entry! {
    pub fn _SSL_CONF_CTX_set_ssl(cctx: *mut SSL_CONF_CTX, ssl: *mut SSL) {
        let mut cctx = try_ref_from_ptr!(cctx).get_mut();
        match ssl.is_null() {
            true => cctx.validation_only(),
            false => cctx.apply_to_ssl(try_clone_arc!(ssl)),
        }
    }
}

entry! {
    pub fn _SSL_CONF_CTX_set_ssl_ctx(cctx: *mut SSL_CONF_CTX, ctx: *mut SSL_CTX) {
        let mut cctx = try_ref_from_ptr!(cctx).get_mut();
        match ctx.is_null() {
            true => cctx.validation_only(),
            false => cctx.apply_to_ctx(try_clone_arc!(ctx)),
        }
    }
}

pub type SSL_CONF_CTX = conf::SslConfigCtx;

impl Castable for SSL_CONF_CTX {
    type Ownership = OwnershipBox; // SSL_CONF_CTX does not do reference counting.
    type RustType = NotThreadSafe<Self>;
}

/// Normal OpenSSL return value convention success indicator.
///
/// Compare [`crate::error::MysteriouslyOppositeReturnValue`].
const C_INT_SUCCESS: c_int = 1;

const SSL_MAX_SID_CTX_LENGTH: usize = 32;

// --- unimplemented stubs below here ---

macro_rules! entry_stub {
    // The caller cannot know that this failed, so it must not find an error later either.
    (pub fn $name:ident($($aname:ident: $aty:ty),*$(,)?);) => {
        #[no_mangle]
        pub extern "C" fn $name($($aname: $aty),*) {
            ffi_panic_boundary! {
                one_time_init();
                #[cfg(debug_assertions)]
                log::trace!("!! {}{:?}", &stringify!($name)[1..], &($($aname,)*));
                log::warn!("{} is not supported", &stringify!($name)[1..])
            }
        }
    };
    (pub fn $name:ident($($aname:ident: $aty:ty),*$(,)?) -> $ret:ty;) => {
        #[no_mangle]
        pub extern "C" fn $name($($aname: $aty),*) -> $ret {
            ffi_panic_boundary! {
                one_time_init();
                #[cfg(debug_assertions)]
                log::trace!("!! {}{:?}", &stringify!($name)[1..], &($($aname,)*));
                crate::unimplemented::unsupported(&stringify!($name)[1..]);
                Error::not_supported(stringify!($name)).into()
            }
        }
    };
}

// These need the macros above.
pub(crate) mod ca_lists;
mod cert_comp;
pub mod ciphers;
mod client_hello;
mod config_file;
mod ctrl;
mod dane;
mod dup;
mod export;
mod extensions;
mod files;
mod finished;
mod handshake_values;
mod info;
mod max_fragment;
mod msg_callback;
mod names;
mod padding;
mod psk;
mod resumption;
pub(crate) mod security;
mod sendfile;
mod session_text;
mod sessions;
mod sigalgs;
mod small;
mod ssl_bio;
mod trace;
mod trace_tables;

pub use export::*;
pub use psk::*;
pub use sessions::*;

// things we support and should be able to implement to
// some extent:

entry! {
    pub fn _SSL_CTX_set_client_cert_cb(ctx: *mut SSL_CTX, cb: SSL_client_cert_cb_func) {
        try_clone_arc!(ctx).get_mut().client_cert_callback = cb;
    }
}

entry! {
    pub fn _SSL_CTX_get_client_cert_cb(ctx: *mut SSL_CTX) -> SSL_client_cert_cb_func {
        try_clone_arc!(ctx).get().client_cert_callback
    }
}

impl From<Error> for SSL_client_cert_cb_func {
    fn from(_: Error) -> Self {
        None
    }
}

pub type SSL_client_cert_cb_func = Option<
    unsafe extern "C" fn(_ssl: *mut SSL, _x509: *mut *mut X509, _pkey: *mut *mut EVP_PKEY) -> c_int,
>;

// no NPN (obsolete precursor to ALPN)

entry_stub! {
    pub fn _SSL_CTX_set_next_proto_select_cb(
        _ctx: *mut SSL_CTX,
        _cb: SSL_CTX_npn_select_cb_func,
        _arg: *mut c_void,
    );
}

pub type SSL_CTX_npn_select_cb_func = Option<
    unsafe extern "C" fn(
        s: *mut SSL,
        out: *mut *mut c_uchar,
        outlen: *mut c_uchar,
        in_: *const c_uchar,
        inlen: c_uint,
        arg: *mut c_void,
    ) -> c_int,
>;

entry_stub! {
    pub fn _SSL_CTX_set_next_protos_advertised_cb(
        _ctx: *mut SSL_CTX,
        _cb: SSL_CTX_npn_advertised_cb_func,
        _arg: *mut c_void,
    );
}

pub type SSL_CTX_npn_advertised_cb_func = Option<
    unsafe extern "C" fn(
        ssl: *mut SSL,
        out: *mut *const c_uchar,
        outlen: *mut c_uint,
        arg: *mut c_void,
    ) -> c_int,
>;

pub type pem_password_cb = Option<
    unsafe extern "C" fn(
        buf: *mut c_char,
        size: c_int,
        rwflag: c_int,
        userdata: *mut c_void,
    ) -> c_int,
>;

// no SRP

entry_stub! {
    pub fn _SSL_CTX_set_srp_password(_ctx: *mut SSL_CTX, _password: *mut c_char) -> c_int;
}

entry_stub! {
    pub fn _SSL_CTX_set_srp_username(_ctx: *mut SSL_CTX, _name: *mut c_char) -> c_int;
}

entry_stub! {
    pub fn _SSL_CTX_set_srp_username_callback(
        _ctx: *mut SSL_CTX,
        _cb: SSL_srp_username_cb_func,
    ) -> c_int;
}

pub type SSL_srp_username_cb_func =
    Option<unsafe extern "C" fn(_ssl: *mut SSL, _ad: *mut c_int, _arg: *mut c_void) -> c_int>;

entry_stub! {
    pub fn _SSL_CTX_set_srp_cb_arg(_ctx: *mut SSL_CTX, _arg: *mut c_void) -> c_int;
}

entry_stub! {
    pub fn _SSL_get_srp_username(_ssl: *mut SSL) -> *mut c_char;
}

entry_stub! {
    pub fn _SSL_get_srp_userinfo(_ssl: *mut SSL) -> *mut c_char;
}

// no post-handshake auth

entry_stub! {
    pub fn _SSL_CTX_set_post_handshake_auth(_ctx: *mut SSL_CTX, _val: c_int);
}

entry_stub! {
    pub fn _SSL_set_post_handshake_auth(_s: *mut SSL, _val: c_int);
}

entry_stub! {
    pub fn _SSL_verify_client_post_handshake(_ssl: *mut SSL) -> c_int;
}

// no renegotiation: rustls cannot do it. OpenSSL's refusals are the same here, and any other
// request is refused as not supported.

entry! {
    pub fn _SSL_renegotiate(ssl: *mut SSL) -> c_int {
        refuse_renegotiation(ssl, "SSL_renegotiate")
    }
}

entry! {
    pub fn _SSL_renegotiate_abbreviated(ssl: *mut SSL) -> c_int {
        refuse_renegotiation(ssl, "SSL_renegotiate_abbreviated")
    }
}

/// `SSL_R_NO_RENEGOTIATION` and `SSL_OP_NO_RENEGOTIATION`, from `sslerr.h` and `ssl.h`.
const SSL_R_NO_RENEGOTIATION: c_int = 339;
const SSL_OP_NO_RENEGOTIATION: u64 = 1 << 30;

/// `can_renegotiate` in OpenSSL, with its reasons. A request that passes those checks is refused,
/// because it cannot be done. A NULL `SSL` gives 0 without an error, as in OpenSSL 4.
fn refuse_renegotiation(ssl: *mut SSL, what: &str) -> c_int {
    let Some(ssl) = clone_arc(ssl) else {
        return 0;
    };
    let (tls13, no_renegotiation) = {
        let ssl = ssl.get();
        let version = ssl.conn().and_then(|conn| conn.protocol_version());
        let tls13 = version.map(u16::from) == Some(0x0304);
        (tls13, ssl.get_options() & SSL_OP_NO_RENEGOTIATION != 0)
    };
    if tls13 {
        Error::ssl(error::WRONG_SSL_VERSION).raise();
    } else if no_renegotiation {
        Error::ssl(SSL_R_NO_RENEGOTIATION).raise();
    } else {
        Error::not_supported(what).raise();
    }
    0
}

// No kTLS/sendfile support

// No custom extension support
// (used by nginx to implement quic)

entry_stub! {
    pub fn _SSL_CTX_has_client_custom_ext(_ctx: *const SSL_CTX, _ext_type: c_uint) -> c_int;
}

entry! {
    pub fn _SSL_CTX_add_custom_ext(
        ctx: *mut SSL_CTX,
        ext_type: c_uint,
        _context: c_uint,
        _add_cb: SSL_custom_ext_add_cb_ex,
        _free_cb: SSL_custom_ext_free_cb_ex,
        _add_arg: *mut c_void,
        _parse_cb: SSL_custom_ext_parse_cb_ex,
        _parse_arg: *mut c_void,
    ) -> c_int {
        let _null_check = try_ref_from_ptr!(ctx);

        match ext_type {
            // haproxy 3.5 always registers this one, as earlier versions do with
            // `SSL_CTX_add_server_custom_ext`, which explains why we accept and ignore it.
            EXTENSION_TYPE_SCT => C_INT_SUCCESS,
            _ => Error::not_supported("SSL_CTX_add_custom_ext")
                .raise()
                .into(),
        }
    }
}

type SSL_custom_ext_add_cb_ex = Option<
    unsafe extern "C" fn(
        s: *mut SSL,
        ext_type: c_uint,
        context: c_uint,
        out: *mut *const c_uchar,
        outlen: *mut usize,
        x: *mut X509,
        chainidx: usize,
        al: *mut c_int,
        add_arg: *mut c_void,
    ) -> c_int,
>;

type SSL_custom_ext_parse_cb_ex = Option<
    unsafe extern "C" fn(
        s: *mut SSL,
        ext_type: c_uint,
        context: c_uint,
        in_: *const c_uchar,
        inlen: usize,
        x: *mut X509,
        chainidx: usize,
        al: *mut c_int,
        parse_arg: *mut c_void,
    ) -> c_int,
>;

type SSL_custom_ext_free_cb_ex = Option<
    unsafe extern "C" fn(
        s: *mut SSL,
        ext_type: c_uint,
        context: c_uint,
        out: *const c_uchar,
        add_arg: *mut c_void,
    ),
>;

// OpenSSL 3.5's API for third-party QUIC stacks (used by nginx, haproxy and ngtcp2)

entry! {
    pub fn _SSL_set_quic_tls_cbs(
        ssl: *mut SSL,
        qtdis: *const quic::Dispatch,
        arg: *mut c_void,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl);
        if qtdis.is_null() {
            return Error::null_pointer().raise().into();
        }
        // SAFETY: the application gives us a table as OpenSSL documents it.
        match unsafe { quic::Callbacks::from_dispatch(qtdis, arg) } {
            Some(callbacks) => match ssl.use_for_quic(callbacks) {
                Ok(()) => C_INT_SUCCESS,
                Err(err) => err.raise().into(),
            },
            None => Error::ssl(error::MISSING_QUIC_TLS_FUNCTIONS).raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_set_quic_tls_transport_params(
        ssl: *mut SSL,
        params: *const c_uchar,
        params_len: usize,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let params = match params_len {
            0 => &[][..],
            _ => try_slice!(params, params_len),
        };
        let mut ssl = ssl.get_mut();
        match &mut ssl.quic {
            Some(quic) => quic.set_params(params) as c_int,
            None => Error::ssl(error::SHOULD_NOT_HAVE_BEEN_CALLED)
                .raise()
                .into(),
        }
    }
}

entry! {
    pub fn _SSL_set_quic_tls_early_data_enabled(ssl: *mut SSL, enabled: c_int) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let ssl = ssl.get();
        if ssl.quic.is_none() {
            return Error::ssl(error::SHOULD_NOT_HAVE_BEEN_CALLED)
                .raise()
                .into();
        }
        // A server may allow early data, but it never accepts any. For a client, this fails like
        // in OpenSSL when the session does not allow it, which none of ours do.
        (matches!(ssl.conn, crate::ConnState::Nothing) && (enabled == 0 || ssl.is_server()))
            as c_int
    }
}

// No low level protocol details.

// No TLS 1.2 protocol compression.

// No `SSL_MODE_ASYNC`

entry_stub! {
    pub fn _SSL_waiting_for_async(_ssl: *mut SSL) -> c_int;
}

// This can be filled in when client SSL_SESSIONs are supported, via
// `Tls13ClientSessionValue::max_early_data_size()`.

// ---------------------

fn c_uint_into_usize(v: c_uint) -> usize {
    const {
        assert!(size_of::<c_uint>() <= size_of::<usize>());
    }
    v as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_SSL_CTX_new_null() {
        assert!(_SSL_CTX_new(ptr::null()).is_null());
    }

    #[test]
    fn test_SSL_SESSION_get_time_ex_null() {
        assert_eq!(_SSL_SESSION_get_time_ex(ptr::null()), 0);
    }

    #[test]
    fn test_SSL_SESSION_set_time_ex_null() {
        assert_eq!(_SSL_SESSION_set_time_ex(ptr::null_mut(), 1), 0);
    }

    #[test]
    fn test_SSL_new_null() {
        assert!(_SSL_new(ptr::null_mut()).is_null());
    }

    #[test]
    fn test_SSL_up_ref_null() {
        assert_eq!(_SSL_up_ref(ptr::null_mut()), 0);
    }

    #[test]
    fn test_SSL_free() {
        let ctx = _SSL_CTX_new(_TLS_method());
        assert!(!ctx.is_null());
        let ssl = _SSL_new(ctx);
        assert!(!ssl.is_null());
        _SSL_free(ssl);
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn test_SSL_free_after_up_ref() {
        let ctx = _SSL_CTX_new(_TLS_method());
        assert!(!ctx.is_null());
        let ssl = _SSL_new(ctx);
        assert!(!ssl.is_null());
        assert_eq!(_SSL_up_ref(ssl), 1);
        _SSL_free(ssl); // ref 2
        _SSL_free(ssl); // ref 1
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn test_SSL_CTX_set_alpn_protos_works() {
        let ctx = _SSL_CTX_new(_TLS_method());
        assert_eq!(
            _SSL_CTX_set_alpn_protos(ctx, b"\x05hello" as *const u8, 6) as i32,
            0i32
        );
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn test_SSL_CTX_set_alpn_protos_null_ctx() {
        assert_eq!(
            _SSL_CTX_set_alpn_protos(ptr::null_mut(), b"\x05hello" as *const u8, 6) as i32,
            1i32
        );
    }

    #[test]
    fn test_SSL_CTX_set_alpn_protos_null_proto() {
        let ctx = _SSL_CTX_new(_TLS_method());
        assert_eq!(_SSL_CTX_set_alpn_protos(ctx, ptr::null(), 6) as i32, 1i32);
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn test_SSL_CTX_set_alpn_protos_invalid_proto() {
        let ctx = _SSL_CTX_new(_TLS_method());
        assert_eq!(
            _SSL_CTX_set_alpn_protos(ctx, b"\x05hell" as *const u8, 5) as i32,
            1i32
        );
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn test_SSL_set_alpn_protos_works() {
        let ctx = _SSL_CTX_new(_TLS_method());
        let ssl = _SSL_new(ctx);
        assert_eq!(
            _SSL_set_alpn_protos(ssl, b"\x05hello" as *const u8, 6) as i32,
            0i32
        );
        _SSL_free(ssl);
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn test_SSL_set_alpn_protos_null_ssl() {
        assert_eq!(
            _SSL_set_alpn_protos(ptr::null_mut(), b"\x05hello" as *const u8, 6) as i32,
            1i32
        );
    }

    #[test]
    fn test_SSL_set_alpn_protos_null_proto() {
        let ctx = _SSL_CTX_new(_TLS_method());
        let ssl = _SSL_new(ctx);
        assert_eq!(_SSL_set_alpn_protos(ssl, ptr::null(), 6) as i32, 1i32);
        _SSL_free(ssl);
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn test_SSL_set_alpn_protos_invalid_proto() {
        let ctx = _SSL_CTX_new(_TLS_method());
        let ssl = _SSL_new(ctx);
        assert_eq!(
            _SSL_set_alpn_protos(ssl, b"\x05hell" as *const u8, 5) as i32,
            1i32
        );
        _SSL_free(ssl);
        _SSL_CTX_free(ctx);
    }

    #[test]
    fn test_SSL_select_next_proto_match() {
        let mut output = ptr::null_mut();
        let mut output_len = 0u8;
        let client = b"\x05hello\x05world";
        let server = b"\x05uhoh!\x05world";
        assert_eq!(
            _SSL_select_next_proto(
                &mut output as *mut *mut u8,
                &mut output_len as *mut u8,
                server.as_ptr(),
                server.len() as c_uint,
                client.as_ptr(),
                client.len() as c_uint
            ),
            1i32
        );
        assert_eq!(b"world", &server[7..]);
        assert_eq!(output as *const u8, server[7..].as_ptr());
        assert_eq!(output_len, 5);
    }

    #[test]
    fn test_SSL_select_next_proto_no_overlap() {
        let mut output = ptr::null_mut();
        let mut output_len = 0u8;
        let client = b"\x05hello\x05world";
        let server = b"\x05uhoh!\x05what!";
        assert_eq!(
            _SSL_select_next_proto(
                &mut output as *mut *mut u8,
                &mut output_len as *mut u8,
                server.as_ptr(),
                server.len() as c_uint,
                client.as_ptr(),
                client.len() as c_uint
            ),
            2i32
        );
        assert_eq!(b"hello", &client[1..6]);
        assert_eq!(output as *const u8, client[1..].as_ptr());
        assert_eq!(output_len, 5);
    }

    #[test]
    fn test_SSL_select_next_proto_illegal_client() {
        let mut output = ptr::null_mut();
        let mut output_len = 0u8;
        let client = b"\x09hello";
        let server = b"\x05uhoh!\x05world";
        assert_eq!(
            _SSL_select_next_proto(
                &mut output as *mut *mut u8,
                &mut output_len as *mut u8,
                server.as_ptr(),
                server.len() as c_uint,
                client.as_ptr(),
                client.len() as c_uint
            ),
            2i32
        );
        assert_eq!(output as *const u8, ptr::null_mut());
    }

    #[test]
    fn test_SSL_select_next_proto_null() {
        let mut output = ptr::null_mut();
        let mut output_len = 0u8;
        let client = b"\x05hello\x05world";
        let server = b"\x05uhoh!\x05world";

        assert_eq!(
            _SSL_select_next_proto(
                ptr::null_mut(),
                &mut output_len as *mut u8,
                server.as_ptr(),
                server.len() as c_uint,
                client.as_ptr(),
                client.len() as c_uint
            ),
            0
        );

        assert_eq!(
            _SSL_select_next_proto(
                &mut output as *mut *mut u8,
                ptr::null_mut(),
                server.as_ptr(),
                server.len() as c_uint,
                client.as_ptr(),
                client.len() as c_uint
            ),
            0
        );

        assert_eq!(
            _SSL_select_next_proto(
                &mut output as *mut *mut u8,
                &mut output_len as *mut u8,
                ptr::null(),
                server.len() as c_uint,
                client.as_ptr(),
                client.len() as c_uint
            ),
            0
        );

        assert_eq!(
            _SSL_select_next_proto(
                &mut output as *mut *mut u8,
                &mut output_len as *mut u8,
                server.as_ptr(),
                server.len() as c_uint,
                ptr::null(),
                client.len() as c_uint
            ),
            0
        );
    }

    #[test]
    fn test_SSL_SESSION_long_context_is_refused() {
        for (len, accepted) in [(32, true), (33, false)] {
            let time = crate::cache::TimeBase(123);
            let sess = crate::SslSession::new(vec![1; 32], vec![2; 32], vec![3; len], time, 300);
            assert_eq!(
                crate::SslSession::decode(&sess.encode()).is_some(),
                accepted
            );
        }
    }

    #[test]
    fn test_SSL_SESSION_roundtrip() {
        let sess = crate::SslSession::new(
            vec![1; 32],
            vec![2; 32],
            vec![3; 32],
            crate::cache::TimeBase(123),
            300,
        );
        let sess_ptr = to_arc_mut_ptr(Shared::new(sess));

        let mut buffer = [0u8; 1024];
        let mut ptr = buffer.as_mut_ptr();
        let len = _i2d_SSL_SESSION(sess_ptr, &mut ptr);

        println!("encoding: {:?}", &buffer[..len as usize]);

        let mut ptr = buffer.as_ptr();
        let new_sess = _d2i_SSL_SESSION(ptr::null_mut(), &mut ptr, buffer.len() as c_long);
        assert!(!new_sess.is_null());
        assert_eq!(len as usize, (ptr as usize) - (buffer.as_ptr() as usize));

        _SSL_SESSION_free(new_sess);
        _SSL_SESSION_free(sess_ptr);
    }
}
