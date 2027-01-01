//! Configuration files, read with `NCONF`.
//!
//! [`Conf`] owns a loaded file. [`default_file`] gives the file that libcrypto loads when the
//! application does not name one.

use core::ffi::{c_char, c_long, c_void};
use core::ptr;
use std::ffi::{CStr, CString};

use super::mem;
use super::stack;
use super::sys::{
    CONF_get1_default_config_file, ConfValue, NCONF_free, NCONF_get_section, NCONF_get_string,
    NCONF_load, NCONF_new_ex,
};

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
