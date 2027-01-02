//! `SSL_config`, `SSL_CTX_config` and the `system_default` set: apply a named set of commands from the
//! `ssl_conf` module of openssl.cnf, as `ssl/ssl_mcnf.c` does.
//!
//! The sets are the ones that libcrypto loaded, found as OpenSSL's libssl finds them. A libcrypto that
//! does not say where they are is read from the configuration file instead, once.

use std::ffi::{CStr, CString};
use std::sync::OnceLock;

use super::ca_lists::{raise, ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER};
use super::*;
use crate::conf::{SslConfigCtx, OPENSSL_3_5, OPENSSL_4_1};
use crate::libcrypto::conf::{self as lib_conf, default_file, Conf, SslSet};
use crate::libcrypto::err::Mark;
use crate::{Ssl, SslContext, SslMethod};

/// `SSL_CONF_FLAG_*` from `ssl.h`.
const SSL_CONF_FLAG_FILE: u32 = 0x2;
const SSL_CONF_FLAG_CLIENT: u32 = 0x4;
const SSL_CONF_FLAG_SERVER: u32 = 0x8;
const SSL_CONF_FLAG_SHOW_ERRORS: u32 = 0x10;
const SSL_CONF_FLAG_CERTIFICATE: u32 = 0x20;
const SSL_CONF_FLAG_REQUIRE_PRIVATE: u32 = 0x40;

/// `SSL_R_INVALID_CONFIGURATION_NAME` and `SSL_R_ERROR_IN_SYSTEM_DEFAULT_CONFIG` from `sslerr.h`.
const SSL_R_INVALID_CONFIGURATION_NAME: c_int = 113;
const SSL_R_ERROR_IN_SYSTEM_DEFAULT_CONFIG: c_int = 419;

/// Names and values, in the order of the file.
type Commands = Vec<(String, String)>;

/// The file is loaded again, from the file that libcrypto loads by default. Its `ssl_conf` sets are
/// read once, as libcrypto reads them once. This is only for a libcrypto that `lib_conf::ssl_set`
/// cannot read.
fn file_sets() -> &'static [(String, Commands)] {
    static SETS: OnceLock<Vec<(String, Commands)>> = OnceLock::new();
    SETS.get_or_init(|| {
        default_file()
            .and_then(|path| Conf::load(&path))
            .and_then(|conf| ssl_sets(&conf))
            .unwrap_or_default()
    })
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
            let commands = section(conf, &commands_section)?
                .into_iter()
                .map(|(command, value)| match command.split_once('.') {
                    // A dot at the start of a command name is skipped, as libcrypto does.
                    Some((_, rest)) => (rest.to_owned(), value),
                    None => (command, value),
                })
                .collect();
            Some((set, commands))
        })
        .collect()
}

/// The commands of the set called `name`. libcrypto's own sets are used when it can say where they
/// are, and otherwise the sets of the file. None when there is no such set.
fn commands_named(name: &CStr) -> Option<Commands> {
    match lib_conf::ssl_set(name) {
        SslSet::Found(commands) => Some(commands),
        SslSet::Missing => None,
        SslSet::Unavailable => file_sets()
            .iter()
            .find(|(set, _)| set.as_bytes() == name.to_bytes())
            .map(|(_, commands)| commands.clone()),
    }
}

/// What the commands are applied to.
enum Target {
    Ssl(Arc<NotThreadSafe<Ssl>>),
    Ctx(Arc<Shared<SslContext>>),
}

/// The commands of a set, applied as `ssl_do_config` applies them. Returns whether all of them and the
/// final check succeeded, and whether conf diagnostics are on. Diagnostics are read once the set is
/// found, as in OpenSSL.
fn configure(
    target: Target,
    method: &SslMethod,
    system: bool,
    commands: &Commands,
) -> (bool, bool) {
    let diagnostics = lib_conf::conf_diagnostics();
    let mut flags = SSL_CONF_FLAG_FILE;
    if !system {
        flags |= SSL_CONF_FLAG_CERTIFICATE | SSL_CONF_FLAG_REQUIRE_PRIVATE;
    }
    if diagnostics {
        flags |= SSL_CONF_FLAG_SHOW_ERRORS;
    }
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
    for (command, value) in commands {
        if cctx.cmd(command, Some(value.as_str())) <= 0 {
            failures += 1;
        }
    }
    if !cctx.finish() {
        failures += 1;
    }
    (failures == 0, diagnostics)
}

/// `ssl_do_config`: applies the set `name` to `target`. With `system` set, the name is `system_default`
/// when none is given, and a missing set is not an error. Returns what OpenSSL returns.
fn do_config(target: Target, method: &SslMethod, name: Option<&CStr>, system: bool) -> bool {
    let name = match (name, system) {
        (Some(name), _) => name,
        (None, true) => c"system_default",
        (None, false) => {
            let text = "name not specified (name == NULL)".to_owned();
            Error::ssl_with_text(SSL_R_INVALID_CONFIGURATION_NAME, text).raise();
            return false;
        }
    };

    // From OpenSSL 4.1, the errors of the call are dropped when it succeeds, so that `SSL_CTX_new`
    // does not succeed with stale errors on the queue.
    let mark = (crate::libcrypto::version() >= OPENSSL_4_1).then(Mark::new);
    let (ok, diagnostics) = match commands_named(name) {
        Some(commands) => configure(target, method, system, &commands),
        None => {
            if !system {
                let text = format!("name={}", name.to_string_lossy());
                Error::ssl_with_text(SSL_R_INVALID_CONFIGURATION_NAME, text).raise();
            }
            (false, false)
        }
    };
    let result = ok || (system && !diagnostics);
    match mark {
        Some(mark) if result => drop(mark),
        Some(mark) => mark.keep(),
        None => {}
    }
    result
}

/// Applies the `system_default` set to a new context, as `ssl_ctx_system_config` does. Returns false
/// when `SSL_CTX_new` must fail, which is so from OpenSSL 3.5 when a command fails with conf
/// diagnostics on. The error is raised then. Earlier releases ignore the result.
pub(crate) fn apply_system_default(ctx: Arc<Shared<SslContext>>) -> bool {
    let method = ctx.get().method;
    let ok = do_config(Target::Ctx(ctx), method, None, true);
    if !ok && crate::libcrypto::version() >= OPENSSL_3_5 {
        Error::ssl(SSL_R_ERROR_IN_SYSTEM_DEFAULT_CONFIG).raise();
        return false;
    }
    true
}

/// `ERR_R_PASSED_NULL_PARAMETER`, which OpenSSL raises when neither object is given.
fn passed_null() -> c_int {
    raise(ERR_LIB_SSL, ERR_R_PASSED_NULL_PARAMETER);
    0
}

/// The configuration name that the application gives. None for null.
fn config_name<'a>(name: *const c_char) -> Option<&'a CStr> {
    match name.is_null() {
        true => None,
        // SAFETY: a configuration name is a NUL-terminated string, which the caller keeps for the call.
        false => Some(unsafe { CStr::from_ptr(name) }),
    }
}

entry! {
    pub fn _SSL_config(ssl: *mut SSL, name: *const c_char) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return passed_null();
        };
        let method = ssl.get().method;
        c_int::from(do_config(
            Target::Ssl(ssl),
            method,
            config_name(name),
            false,
        ))
    }
}

entry! {
    pub fn _SSL_CTX_config(ctx: *mut SSL_CTX, name: *const c_char) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            return passed_null();
        };
        let method = ctx.get().method;
        c_int::from(do_config(
            Target::Ctx(ctx),
            method,
            config_name(name),
            false,
        ))
    }
}
