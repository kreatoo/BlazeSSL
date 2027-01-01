//! Configuration files.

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
}
