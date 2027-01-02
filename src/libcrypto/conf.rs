//! Configuration files, read with `NCONF`, and the `ssl_conf` sets that libcrypto loaded from them.
//!
//! [`Conf`] owns a loaded file. [`default_file`] gives the file that libcrypto loads when the
//! application does not name one. [`ssl_set`] gives a set of commands as libssl's own lookup does,
//! from the module that libcrypto keeps.

use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr;
use std::ffi::{CStr, CString};
#[cfg(ossl_abi = "3")]
use std::sync::OnceLock;

use super::mem;
use super::stack;
use super::sys::{
    self, CONF_get1_default_config_file, ConfValue, NCONF_free, NCONF_get_section,
    NCONF_get_string, NCONF_load, NCONF_new_ex,
};

/// The libcrypto versions whose `ssl_conf` module `ssl_set` reads: OpenSSL 4.0 and 4.1. The index that
/// keeps the module is internal to libcrypto, and the same in both. Later releases are read from the
/// configuration file instead, until they are checked.
#[cfg(ossl_abi = "4")]
const SSL_CONF_VERSIONS: core::ops::Range<core::ffi::c_ulong> = 0x4000_0000..0x4020_0000;

/// `OSSL_LIB_CTX_SSL_CONF_IMODULE` from `crypto/cryptlib.h`: the index of the `ssl_conf` module in a
/// library context, in OpenSSL 4.0 and 4.1.
#[cfg(ossl_abi = "4")]
const SSL_CONF_IMODULE: c_int = 23;

/// What libcrypto has for one set of the `ssl_conf` module.
pub enum SslSet {
    /// The commands of the set, in file order, as libcrypto stores them.
    Found(Vec<(String, String)>),
    /// There is no such set, or no `ssl_conf` module is loaded.
    Missing,
    /// This libcrypto does not say where its sets are, for this library. The file must be read.
    Unavailable,
}

/// The set of commands called `name`, from the `ssl_conf` module that libcrypto loaded. This is the
/// lookup that OpenSSL's libssl makes, so a set is found here exactly when OpenSSL finds it.
#[cfg(ossl_abi = "3")]
pub fn ssl_set(name: &CStr) -> SslSet {
    if cfg!(miri) {
        // Miri cannot load the configuration, so there is nothing to find.
        return SslSet::Missing;
    }
    if super::version() >> 28 != 3 {
        // Another major version is not this build, so the file is read instead.
        return SslSet::Unavailable;
    }
    let mut idx = 0usize;
    // SAFETY: `name` is a string, and `idx` receives the index of the set.
    if unsafe { sys::conf_ssl_name_find(name.as_ptr(), &mut idx) } != 1 {
        return SslSet::Missing;
    }
    // SAFETY: `idx` is an index that `conf_ssl_name_find` gave.
    let (cmds, count) = unsafe { set_at(idx) };
    commands_of(cmds, count)
}

/// The set of commands called `name`, from the `ssl_conf` module that libcrypto loaded. See the other
/// `ssl_set`: this is the OpenSSL 4.0 form, which looks in the module of the default context.
#[cfg(ossl_abi = "4")]
pub fn ssl_set(name: &CStr) -> SslSet {
    if cfg!(miri) {
        // Miri cannot load the configuration, so there is nothing to find.
        return SslSet::Missing;
    }
    if !SSL_CONF_VERSIONS.contains(&super::version()) {
        // Other releases are read from the file, until they are checked.
        return SslSet::Unavailable;
    }
    let Some(module) = ssl_conf_module() else {
        return SslSet::Missing;
    };
    let mut idx = 0usize;
    // SAFETY: `module` is the module of a library context, `name` is a string, and `idx` receives
    // the index of the set.
    if unsafe { sys::conf_ssl_name_find(module, name.as_ptr(), &mut idx) } != 1 {
        return SslSet::Missing;
    }
    // SAFETY: `module` and `idx` are as `conf_ssl_name_find` gave them.
    let (cmds, count) = unsafe { set_at_module(module, idx) };
    commands_of(cmds, count)
}

/// The commands of the set at `idx`, and their number. The pointer is null for no set.
///
/// # Safety
/// `idx` is an index that `conf_ssl_name_find` gave for the current module.
#[cfg(ossl_abi = "3")]
unsafe fn set_at(idx: usize) -> (*const c_void, usize) {
    let mut name: *const c_char = ptr::null();
    let mut count = 0usize;
    // SAFETY: `idx` is valid as the caller promises, and `name` and `count` are written for the set.
    let cmds = unsafe { sys::conf_ssl_get(idx, &mut name, &mut count) };
    (cmds, count)
}

/// The commands of the set at `idx` in `module`, and their number.
///
/// # Safety
/// `module` and `idx` are as `conf_ssl_name_find` gave them, and `module` is still loaded.
#[cfg(ossl_abi = "4")]
unsafe fn set_at_module(module: *mut c_void, idx: usize) -> (*const c_void, usize) {
    let mut name: *const c_char = ptr::null();
    let mut count = 0usize;
    // SAFETY: the caller promises `module` and `idx`, and `name` and `count` are written for the set.
    let cmds = unsafe { sys::conf_ssl_get(module, idx, &mut name, &mut count) };
    (cmds, count)
}

/// The commands at `cmds`, which has `count` of them. A null set is missing.
fn commands_of(cmds: *const c_void, count: usize) -> SslSet {
    if cmds.is_null() {
        return SslSet::Missing;
    }
    let found = (0..count)
        .map(|index| {
            let mut cmd: *mut c_char = ptr::null_mut();
            let mut arg: *mut c_char = ptr::null_mut();
            // SAFETY: `cmds` holds `count` commands, as `conf_ssl_get` gave them, and `index` is below
            // `count`. The strings live as long as the configuration.
            unsafe { sys::conf_ssl_get_cmd(cmds, index, &mut cmd, &mut arg) };
            (
                text(cmd.cast_const()).unwrap_or_default(),
                text(arg.cast_const()).unwrap_or_default(),
            )
        })
        .collect();
    SslSet::Found(found)
}

/// Whether errors in the configuration of the default context must be reported.
#[cfg(ossl_abi = "4")]
pub fn conf_diagnostics() -> bool {
    if cfg!(miri) {
        return false;
    }
    // SAFETY: null is the default library context.
    unsafe { sys::OSSL_LIB_CTX_get_conf_diagnostics(ptr::null_mut()) != 0 }
}

/// Whether errors in the configuration of the default context must be reported. OpenSSL 3.4 and later
/// have this. Earlier releases do not, so the answer is no, and the function is not linked.
#[cfg(ossl_abi = "3")]
pub fn conf_diagnostics() -> bool {
    type Getter = unsafe extern "C" fn(*mut c_void) -> c_int;
    static GETTER: OnceLock<Option<Getter>> = OnceLock::new();
    if cfg!(miri) {
        return false;
    }
    let getter = GETTER.get_or_init(|| {
        let name = c"OSSL_LIB_CTX_get_conf_diagnostics";
        // SAFETY: the name is a string. The search includes the libraries that this one needs.
        let address = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
        // SAFETY: a null pointer is `None`, and else this is the function, which has this type.
        unsafe { core::mem::transmute::<*mut c_void, Option<Getter>>(address) }
    });
    // SAFETY: null is the default library context.
    getter.is_some_and(|get| unsafe { get(ptr::null_mut()) != 0 })
}

/// The `ssl_conf` module of the default library context, or of the global default when the default
/// has none. This is the lookup of OpenSSL 4.0 and 4.1 in `ssl_do_lookup_module`.
#[cfg(ossl_abi = "4")]
fn ssl_conf_module() -> Option<*mut c_void> {
    // SAFETY: null is the default library context, and the index is the one OpenSSL 4.0 uses.
    let module = unsafe { sys::OSSL_LIB_CTX_get_data(ptr::null_mut(), SSL_CONF_IMODULE) };
    if !module.is_null() {
        return Some(module);
    }
    // SAFETY: no arguments. The global default lives for the whole process.
    let global = unsafe { sys::OSSL_LIB_CTX_get0_global_default() };
    // SAFETY: `global` is the global default library context, as given above.
    let module = unsafe { sys::OSSL_LIB_CTX_get_data(global, SSL_CONF_IMODULE) };
    (!module.is_null()).then_some(module)
}

/// `OPENSSL_init_crypto` with `opts`. Returns whether it worked.
///
/// # Safety
/// `settings` is null, or an `OPENSSL_INIT_SETTINGS` that the application gives, which libcrypto reads.
pub unsafe fn init_crypto(opts: u64, settings: *const c_void) -> bool {
    // SAFETY: the caller promises `settings`, as OpenSSL takes it.
    unsafe { sys::OPENSSL_init_crypto(opts, settings) == 1 }
}

/// The file that libcrypto loads by default, or None if there is none. It ignores `OPENSSL_CONF` in a
/// setuid program.
pub fn default_file() -> Option<CString> {
    // SAFETY: no arguments. The string is freed below.
    let file = unsafe { CONF_get1_default_config_file() };
    if file.is_null() {
        return None;
    }
    // SAFETY: `file` is a string from libcrypto, and it is copied before it is freed.
    let path = unsafe { CStr::from_ptr(file) }.to_owned();
    // SAFETY: `file` is from libcrypto's allocator, and is freed once.
    unsafe { mem::free(file) };
    Some(path)
}

/// A copy of the string at `raw`, or None for null.
fn text(raw: *const c_char) -> Option<String> {
    if raw.is_null() {
        return None;
    }
    // SAFETY: libcrypto gives a NUL-terminated string, which lives as long as the configuration.
    Some(
        unsafe { CStr::from_ptr(raw) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// A loaded `CONF`. It is freed when dropped.
pub struct Conf(*mut c_void);

impl Conf {
    /// Loads the file at `path`. None if there is no memory, or if the file does not load.
    pub fn load(path: &CStr) -> Option<Self> {
        // SAFETY: no library context and no method, which are the defaults.
        let conf = Self(unsafe { NCONF_new_ex(ptr::null_mut(), ptr::null()) });
        if conf.0.is_null() {
            return None;
        }
        let mut line: c_long = 0;
        // SAFETY: `conf` is new, `path` is a string, and `line` receives the line of an error.
        let loaded = unsafe { NCONF_load(conf.0, path.as_ptr(), &mut line) };
        (loaded > 0).then_some(conf)
    }

    /// The entries of the section `name`, as (name, value), in order. None if the section is missing
    /// a value, or if an entry is null.
    pub fn section(&self, name: &CStr) -> Option<Vec<(String, String)>> {
        // SAFETY: the configuration is loaded, and `name` is a string.
        let entries_of = unsafe { NCONF_get_section(self.0, name.as_ptr()) }.cast_const();
        // SAFETY: `stack` is null or a valid stack, as libcrypto gives it.
        let count = unsafe { stack::len(entries_of) };
        let mut entries = Vec::new();
        for index in 0..count {
            // SAFETY: `stack` is valid, and `index` is below its count.
            let entry = unsafe { stack::get(entries_of, index) };
            // SAFETY: an entry of this section is a `CONF_VALUE`, or null.
            let entry = unsafe { (entry as *const ConfValue).as_ref() }?;
            entries.push((text(entry.name)?, text(entry.value)?));
        }
        Some(entries)
    }

    /// The value of `name` in `group`, or in the default group when `group` is None. None if it is
    /// missing.
    pub fn string(&self, group: Option<&CStr>, name: &CStr) -> Option<String> {
        let group = group.map_or(ptr::null(), CStr::as_ptr);
        // SAFETY: the configuration is loaded, and the names are strings or null.
        let value = unsafe { NCONF_get_string(self.0, group, name.as_ptr()) };
        text(value)
    }
}

impl Drop for Conf {
    fn drop(&mut self) {
        // SAFETY: the configuration is ours, and is freed once. NCONF_free accepts null.
        unsafe { NCONF_free(self.0) };
    }
}
