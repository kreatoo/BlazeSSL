//! `SSL_config` and `SSL_CTX_config`: apply a named set of commands from the `ssl_conf` module of
//! openssl.cnf, as `ssl/ssl_mcnf.c` does.
//!
//! libcrypto keeps the sets it loaded in its own state. That is not public, and its lookup takes a
//! module pointer in OpenSSL 4. So the file is read again with `NCONF`, from `OPENSSL_CONF` or the
//! default file, which is where libcrypto loads them from.

use std::ffi::{CStr, CString};

use super::ca_lists::{raise, ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER};
use super::*;
use crate::conf::SslConfigCtx;
use crate::libcrypto::conf::{default_file, Conf};
use crate::{Ssl, SslContext, SslMethod};

/// `SSL_CONF_FLAG_*` from `ssl.h`.
const SSL_CONF_FLAG_FILE: u32 = 0x2;
const SSL_CONF_FLAG_CLIENT: u32 = 0x4;
const SSL_CONF_FLAG_SERVER: u32 = 0x8;
const SSL_CONF_FLAG_CERTIFICATE: u32 = 0x20;
const SSL_CONF_FLAG_REQUIRE_PRIVATE: u32 = 0x40;

/// `SSL_R_INVALID_CONFIGURATION_NAME` from `sslerr.h`.
const SSL_R_INVALID_CONFIGURATION_NAME: c_int = 113;

/// Names and values, in the order of the file.
type Commands = Vec<(String, String)>;

/// The file is loaded again, from the file that libcrypto loads by default.
fn load_config() -> Option<Conf> {
    let path = default_file()?;
    Conf::load(&path)
}

/// The entries of a section, as (name, value). None if the section is missing, empty or broken.
fn section(conf: &Conf, name: &CStr) -> Option<Commands> {
    let entries = conf.section(name)?;
    (!entries.is_empty()).then_some(entries)
}

/// The sets of commands in the `ssl_conf` module, as `ssl_module_init` loads them. A module that
/// fails to load gives none, as libcrypto then has none either.
fn ssl_sets(conf: &Conf) -> Option<Vec<(String, Commands)>> {
    let modules = conf.string(None, c"openssl_conf")?;
    let modules = CString::new(modules).ok()?;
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
