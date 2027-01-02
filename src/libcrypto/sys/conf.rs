//! Configuration files, and the `ssl_conf` module that libssl reads its sets from.

use core::ffi::{c_char, c_int, c_long, c_void};

/// A `CONF_VALUE`. In a section, the value of an entry is the name of another section.
#[repr(C)]
pub struct ConfValue {
    pub section: *mut c_char,
    pub name: *mut c_char,
    pub value: *mut c_char,
}

extern "C" {
    pub fn CONF_get1_default_config_file() -> *mut c_char;
    pub fn NCONF_free(conf: *mut c_void);
    pub fn NCONF_get_section(conf: *const c_void, section: *const c_char) -> *mut c_void;
    pub fn NCONF_get_string(
        conf: *const c_void,
        group: *const c_char,
        name: *const c_char,
    ) -> *const c_char;
    pub fn NCONF_load(conf: *mut c_void, file: *const c_char, eline: *mut c_long) -> c_int;
    pub fn NCONF_new_ex(libctx: *mut c_void, meth: *const c_void) -> *mut c_void;

    /// The command at `idx` of a set, as `conf_ssl_get` gives the set. The strings are libcrypto's.
    pub fn conf_ssl_get_cmd(
        cmd: *const c_void,
        idx: usize,
        cmdstr: *mut *mut c_char,
        arg: *mut *mut c_char,
    );
    pub fn OPENSSL_init_crypto(opts: u64, settings: *const c_void) -> c_int;
}

// The `ssl_conf` sets, from `internal/sslconf.h`. OpenSSL 3.x takes no module. OpenSSL 4.x takes the
// `CONF_IMODULE` that holds them.

#[cfg(ossl_abi = "3")]
extern "C" {
    pub fn conf_ssl_name_find(name: *const c_char, idx: *mut usize) -> c_int;
    pub fn conf_ssl_get(idx: usize, name: *mut *const c_char, cnt: *mut usize) -> *const c_void;
}

#[cfg(ossl_abi = "4")]
extern "C" {
    pub fn OSSL_LIB_CTX_get0_global_default() -> *mut c_void;
    pub fn OSSL_LIB_CTX_get_conf_diagnostics(ctx: *mut c_void) -> c_int;
    pub fn OSSL_LIB_CTX_get_data(ctx: *mut c_void, index: c_int) -> *mut c_void;
    pub fn conf_ssl_name_find(module: *mut c_void, name: *const c_char, idx: *mut usize) -> c_int;
    pub fn conf_ssl_get(
        module: *mut c_void,
        idx: usize,
        name: *mut *const c_char,
        cnt: *mut usize,
    ) -> *const c_void;
}
