//! `SSL_config` and `SSL_CTX_config`: apply a named set of commands from the `ssl_conf` module of
//! openssl.cnf, as `ssl/ssl_mcnf.c` does.
//!
//! libcrypto keeps the sets it loaded in its own state. That is not public, and its lookup takes a
//! module pointer in OpenSSL 4. So the file is read again with `NCONF`, from `OPENSSL_CONF` or the
//! default file, which is where libcrypto loads them from.

use std::ffi::{CStr, CString};

use openssl_sys::{OPENSSL_free, OPENSSL_sk_num, OPENSSL_sk_value, OPENSSL_STACK};

use super::ca_lists::{raise, ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER};
use super::*;
use crate::conf::SslConfigCtx;
use crate::{Ssl, SslContext, SslMethod};

/// `SSL_CONF_FLAG_*` from `ssl.h`.
const SSL_CONF_FLAG_FILE: u32 = 0x2;
const SSL_CONF_FLAG_CLIENT: u32 = 0x4;
const SSL_CONF_FLAG_SERVER: u32 = 0x8;
const SSL_CONF_FLAG_CERTIFICATE: u32 = 0x20;
const SSL_CONF_FLAG_REQUIRE_PRIVATE: u32 = 0x40;

/// `SSL_R_INVALID_CONFIGURATION_NAME` from `sslerr.h`.
const SSL_R_INVALID_CONFIGURATION_NAME: c_int = 113;

/// A `CONF_VALUE`. In a section, the value of an entry is the name of another section.
#[repr(C)]
struct ConfValue {
    _section: *mut c_char,
    name: *mut c_char,
    value: *mut c_char,
}

unsafe extern "C" {
    fn NCONF_new_ex(libctx: *mut c_void, meth: *const c_void) -> *mut c_void;
    fn NCONF_load(conf: *mut c_void, file: *const c_char, eline: *mut c_long) -> c_int;
    fn NCONF_free(conf: *mut c_void);
    fn NCONF_get_string(
        conf: *const c_void,
        group: *const c_char,
        name: *const c_char,
    ) -> *const c_char;
    fn NCONF_get_section(conf: *const c_void, section: *const c_char) -> *mut c_void;
    fn CONF_get1_default_config_file() -> *mut c_char;
}

/// Names and values, in the order of the file.
type Commands = Vec<(String, String)>;

/// A loaded `CONF`, freed when it is dropped.
struct OwnedConf(*mut c_void);

impl Drop for OwnedConf {
    fn drop(&mut self) {
        unsafe { NCONF_free(self.0) };
    }
}

/// The file that libcrypto loads by default. It ignores `OPENSSL_CONF` in a setuid program.
fn config_file() -> Option<CString> {
    let file = unsafe { CONF_get1_default_config_file() };
    if file.is_null() {
        return None;
    }
    let path = unsafe { CStr::from_ptr(file) }.to_owned();
    unsafe { OPENSSL_free(file.cast()) };
    Some(path)
}

fn load_config() -> Option<OwnedConf> {
    let path = config_file()?;
    let conf = OwnedConf(unsafe { NCONF_new_ex(ptr::null_mut(), ptr::null()) });
    if conf.0.is_null() {
        return None;
    }
    let mut line: c_long = 0;
    let loaded = unsafe { NCONF_load(conf.0, path.as_ptr(), &mut line) };
    (loaded > 0).then_some(conf)
}

/// The string at `ptr`, or None if it is NULL.
fn string_at(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: libcrypto gives a NUL-terminated string, which lives as long as the configuration.
    Some(
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// The entries of a section, as (name, value). None if the section is missing or empty.
fn section(conf: &OwnedConf, name: &CStr) -> Option<Commands> {
    // SAFETY: `conf` is loaded, and `name` is a string.
    let stack = unsafe { NCONF_get_section(conf.0, name.as_ptr()) }.cast_const();
    let count = unsafe { OPENSSL_sk_num(stack.cast()) };
    let mut entries = Vec::new();
    for index in 0..count {
        // SAFETY: `index` is below the number of entries in the stack.
        let entry = unsafe { OPENSSL_sk_value(stack.cast::<OPENSSL_STACK>(), index) };
        let entry = unsafe { (entry as *const ConfValue).as_ref() }?;
        entries.push((string_at(entry.name)?, string_at(entry.value)?));
    }
    (!entries.is_empty()).then_some(entries)
}

/// The sets of commands in the `ssl_conf` module, as `ssl_module_init` loads them. A module that
/// fails to load gives none, as libcrypto then has none either.
fn ssl_sets(conf: &OwnedConf) -> Option<Vec<(String, Commands)>> {
    // SAFETY: NULL is the default section, and the name is a constant.
    let modules = unsafe { NCONF_get_string(conf.0, ptr::null(), c"openssl_conf".as_ptr()) };
    let modules = CString::new(string_at(modules)?).ok()?;
    let ssl_section = section(conf, &modules)?
        .into_iter()
        .find(|(name, _)| name == "ssl_conf")?
        .1;
    let ssl_section = CString::new(ssl_section).ok()?;
    section(conf, &ssl_section)?
        .into_iter()
        .map(|(set, commands_section)| {
            let commands_section = CString::new(commands_section).ok()?;
            Some((set, section(conf, &commands_section)?))
        })
        .collect()
}

/// The commands of the set called `name`. The first set with that name is used.
fn commands_named(name: &str) -> Option<Commands> {
    let conf = load_config()?;
    ssl_sets(&conf)?
        .into_iter()
        .find(|(set, _)| set == name)
        .map(|(_, commands)| commands)
}

/// What the commands are applied to.
enum Target {
    Ssl(Arc<NotThreadSafe<Ssl>>),
    Ctx(Arc<Shared<SslContext>>),
}

/// `ssl_do_config` with `system` off: applies each command, and returns 1 only if all of them and
/// the final check succeed.
fn configure(target: Target, method: &SslMethod, name: *const c_char) -> c_int {
    if name.is_null() {
        let text = "name not specified (name == NULL)".to_owned();
        Error::ssl_with_text(SSL_R_INVALID_CONFIGURATION_NAME, text).raise();
        return 0;
    }
    // SAFETY: a configuration name is a NUL-terminated string.
    let name = unsafe { CStr::from_ptr(name) }
        .to_string_lossy()
        .into_owned();
    let Some(commands) = commands_named(&name) else {
        Error::ssl_with_text(SSL_R_INVALID_CONFIGURATION_NAME, format!("name={name}")).raise();
        return 0;
    };

    let mut flags = SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_CERTIFICATE | SSL_CONF_FLAG_REQUIRE_PRIVATE;
    if !method.server_versions.is_empty() {
        flags |= SSL_CONF_FLAG_SERVER;
    }
    if !method.client_versions.is_empty() {
        flags |= SSL_CONF_FLAG_CLIENT;
    }
    let mut cctx = SslConfigCtx::new();
    cctx.set_flags(flags);
    match target {
        Target::Ssl(ssl) => cctx.apply_to_ssl(ssl),
        Target::Ctx(ctx) => cctx.apply_to_ctx(ctx),
    }

    let mut failures = 0;
    for (command, value) in &commands {
        // As in OpenSSL, a dot at the start of a command name is skipped.
        let command = command
            .split_once('.')
            .map_or(command.as_str(), |(_, rest)| rest);
        if cctx.cmd(command, Some(value.as_str())) <= 0 {
            failures += 1;
        }
    }
    if !cctx.finish() {
        failures += 1;
    }
    c_int::from(failures == 0)
}

/// `ERR_R_PASSED_NULL_PARAMETER`, which OpenSSL raises when neither object is given.
fn passed_null() -> c_int {
    raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
    0
}

entry! {
    pub fn _SSL_config(ssl: *mut SSL, name: *const c_char) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return passed_null();
        };
        let method = ssl.get().method;
        configure(Target::Ssl(ssl), method, name)
    }
}

entry! {
    pub fn _SSL_CTX_config(ctx: *mut SSL_CTX, name: *const c_char) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            return passed_null();
        };
        let method = ctx.get().method;
        configure(Target::Ctx(ctx), method, name)
    }
}
