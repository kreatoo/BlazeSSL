//! Certificates and keys from files, and the password for them.

use super::*;
use crate::files;

impl From<Error> for pem_password_cb {
    fn from(_: Error) -> Self {
        None
    }
}

entry! {
    pub fn _SSL_CTX_set_default_passwd_cb(object: *mut SSL_CTX, callback: pem_password_cb) {
        try_clone_arc!(object).get_mut().password.callback = callback;
    }
}

entry! {
    pub fn _SSL_CTX_set_default_passwd_cb_userdata(object: *mut SSL_CTX, userdata: *mut c_void) {
        try_clone_arc!(object).get_mut().password.userdata = userdata;
    }
}

entry! {
    pub fn _SSL_CTX_get_default_passwd_cb(object: *mut SSL_CTX) -> pem_password_cb {
        try_clone_arc!(object).get().password.callback
    }
}

entry! {
    pub fn _SSL_CTX_get_default_passwd_cb_userdata(object: *mut SSL_CTX) -> *mut c_void {
        try_clone_arc!(object).get().password.userdata
    }
}

entry! {
    pub fn _SSL_CTX_use_certificate_file(
        object: *mut SSL_CTX,
        file: *const c_char,
        file_type: c_int,
    ) -> c_int {
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::certificate(file, file_type, password)
            .and_then(|cert| object.get_mut().stage_certificate_end_entity(cert));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_CTX_use_certificate_chain_file(object: *mut SSL_CTX, file: *const c_char) -> c_int {
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::certificate_chain(file, password)
            .and_then(|chain| object.get_mut().stage_certificate_full_chain(chain));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_CTX_use_PrivateKey_file(
        object: *mut SSL_CTX,
        file: *const c_char,
        file_type: c_int,
    ) -> c_int {
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::private_key(file, file_type, password)
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_set_default_passwd_cb(object: *mut SSL, callback: pem_password_cb) {
        try_clone_arc!(object).get_mut().password.callback = callback;
    }
}

entry! {
    pub fn _SSL_set_default_passwd_cb_userdata(object: *mut SSL, userdata: *mut c_void) {
        try_clone_arc!(object).get_mut().password.userdata = userdata;
    }
}

entry! {
    pub fn _SSL_get_default_passwd_cb(object: *mut SSL) -> pem_password_cb {
        try_clone_arc!(object).get().password.callback
    }
}

entry! {
    pub fn _SSL_get_default_passwd_cb_userdata(object: *mut SSL) -> *mut c_void {
        try_clone_arc!(object).get().password.userdata
    }
}

entry! {
    pub fn _SSL_use_certificate_file(
        object: *mut SSL,
        file: *const c_char,
        file_type: c_int,
    ) -> c_int {
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::certificate(file, file_type, password)
            .and_then(|cert| object.get_mut().stage_certificate_end_entity(cert));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_use_certificate_chain_file(object: *mut SSL, file: *const c_char) -> c_int {
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::certificate_chain(file, password)
            .and_then(|chain| object.get_mut().stage_certificate_full_chain(chain));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_use_PrivateKey_file(
        object: *mut SSL,
        file: *const c_char,
        file_type: c_int,
    ) -> c_int {
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::private_key(file, file_type, password)
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}
