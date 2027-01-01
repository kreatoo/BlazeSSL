//! Certificates and keys from files, and the password for them.

use super::*;
use crate::callbacks;
use crate::libcrypto::files;
use crate::libcrypto::types::RSA;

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
        let raw = object;
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::certificate(file, file_type, password)
            .and_then(|cert| {
                security::check_certs(
                    security::LoadTarget::Ctx(raw.cast_const()),
                    &[cert.as_ref()],
                )
                .map(|()| cert)
            })
            .and_then(|cert| object.get_mut().stage_certificate_end_entity(cert));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_CTX_use_certificate_chain_file(object: *mut SSL_CTX, file: *const c_char) -> c_int {
        let raw = object;
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::certificate_chain(file, password)
            .and_then(|chain| {
                let ders: Vec<&[u8]> = chain.iter().map(|c| c.as_ref()).collect();
                security::check_certs(security::LoadTarget::Ctx(raw.cast_const()), &ders)
                    .map(|()| chain)
            })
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
        let raw = object;
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::certificate(file, file_type, password)
            .and_then(|cert| {
                security::check_certs(
                    security::LoadTarget::Ssl(raw.cast_const()),
                    &[cert.as_ref()],
                )
                .map(|()| cert)
            })
            .and_then(|cert| object.get_mut().stage_certificate_end_entity(cert));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_use_certificate_chain_file(object: *mut SSL, file: *const c_char) -> c_int {
        let raw = object;
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::certificate_chain(file, password)
            .and_then(|chain| {
                let ders: Vec<&[u8]> = chain.iter().map(|c| c.as_ref()).collect();
                security::check_certs(security::LoadTarget::Ssl(raw.cast_const()), &ders)
                    .map(|()| chain)
            })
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

entry! {
    pub fn _SSL_CTX_use_PrivateKey_ASN1(
        key_type: c_int,
        object: *mut SSL_CTX,
        der: *const c_uchar,
        len: c_long,
    ) -> c_int {
        let object = try_clone_arc!(object);
        // SAFETY: `der` is null, or points to `len` readable bytes, as OpenSSL requires.
        let result = unsafe { files::private_key_asn1(key_type, der, len) }
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_use_PrivateKey_ASN1(
        key_type: c_int,
        object: *mut SSL,
        der: *const c_uchar,
        len: c_long,
    ) -> c_int {
        let object = try_clone_arc!(object);
        // SAFETY: `der` is null, or points to `len` readable bytes, as OpenSSL requires.
        let result = unsafe { files::private_key_asn1(key_type, der, len) }
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    /// The argument order differs: the certificate takes the length first here, and the
    /// SSL one takes it last, as OpenSSL does.
    pub fn _SSL_CTX_use_certificate_ASN1(
        object: *mut SSL_CTX,
        len: c_int,
        der: *const c_uchar,
    ) -> c_int {
        let raw = object;
        let object = try_clone_arc!(object);
        // SAFETY: `der` is null, or points to `len` readable bytes, as OpenSSL requires.
        let result = unsafe { files::certificate_asn1(der, c_long::from(len)) }
            .and_then(|cert| {
                security::check_certs(
                    security::LoadTarget::Ctx(raw.cast_const()),
                    &[cert.as_ref()],
                )
                .map(|()| cert)
            })
            .and_then(|cert| object.get_mut().stage_certificate_end_entity(cert));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_use_certificate_ASN1(object: *mut SSL, der: *const c_uchar, len: c_int) -> c_int {
        let raw = object;
        let object = try_clone_arc!(object);
        // SAFETY: `der` is null, or points to `len` readable bytes, as OpenSSL requires.
        let result = unsafe { files::certificate_asn1(der, c_long::from(len)) }
            .and_then(|cert| {
                security::check_certs(
                    security::LoadTarget::Ssl(raw.cast_const()),
                    &[cert.as_ref()],
                )
                .map(|()| cert)
            })
            .and_then(|cert| object.get_mut().stage_certificate_end_entity(cert));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_CTX_use_RSAPrivateKey(object: *mut SSL_CTX, rsa: *mut RSA) -> c_int {
        let object = try_clone_arc!(object);
        // SAFETY: `rsa` is null, or an RSA key that the C caller keeps valid for the call.
        let result = unsafe { files::key_from_rsa(rsa) }
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_use_RSAPrivateKey(object: *mut SSL, rsa: *mut RSA) -> c_int {
        let object = try_clone_arc!(object);
        // SAFETY: `rsa` is null, or an RSA key that the C caller keeps valid for the call.
        let result = unsafe { files::key_from_rsa(rsa) }
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_CTX_use_RSAPrivateKey_ASN1(
        object: *mut SSL_CTX,
        der: *const c_uchar,
        len: c_long,
    ) -> c_int {
        let object = try_clone_arc!(object);
        // SAFETY: `der` is null, or points to `len` readable bytes, as OpenSSL requires.
        let result = unsafe { files::rsa_key_asn1(der, len) }
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_use_RSAPrivateKey_ASN1(
        object: *mut SSL,
        der: *const c_uchar,
        len: c_long,
    ) -> c_int {
        let object = try_clone_arc!(object);
        // SAFETY: `der` is null, or points to `len` readable bytes, as OpenSSL requires.
        let result = unsafe { files::rsa_key_asn1(der, len) }
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_CTX_use_RSAPrivateKey_file(
        object: *mut SSL_CTX,
        file: *const c_char,
        file_type: c_int,
    ) -> c_int {
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::rsa_private_key(file, file_type, password)
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_use_RSAPrivateKey_file(
        object: *mut SSL,
        file: *const c_char,
        file_type: c_int,
    ) -> c_int {
        let object = try_clone_arc!(object);
        let file = try_cstr!(file);
        let password = object.get().password;
        let result = files::rsa_private_key(file, file_type, password)
            .and_then(|key| object.get_mut().commit_private_key(key));
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_CTX_use_cert_and_key(
        object: *mut SSL_CTX,
        x509: *mut X509,
        pkey: *mut EVP_PKEY,
        chain: *mut stack_st_X509,
        override_: c_int,
    ) -> c_int {
        let raw = object;
        let object = try_clone_arc!(object);
        // SAFETY: `x509`, `pkey` and `chain` are as OpenSSL gives them, and live for the call.
        let args = unsafe { files::cert_and_key_args(x509, pkey, chain) };
        let result = args.and_then(|(cert, key, chain)| {
            {
                let cert_der = cert.der_bytes();
                let mut ders: Vec<&[u8]> = vec![&cert_der];
                ders.extend(chain.iter().flatten().map(|c| c.as_ref()));
                security::check_certs(security::LoadTarget::Ctx(raw.cast_const()), &ders)?;
            }
            object
                .get_mut()
                .auth_keys
                .use_cert_and_key(&cert, key, chain, override_ != 0)
        });
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    pub fn _SSL_use_cert_and_key(
        object: *mut SSL,
        x509: *mut X509,
        pkey: *mut EVP_PKEY,
        chain: *mut stack_st_X509,
        override_: c_int,
    ) -> c_int {
        let raw = object;
        let object = try_clone_arc!(object);
        // SAFETY: `x509`, `pkey` and `chain` are as OpenSSL gives them, and live for the call.
        let args = unsafe { files::cert_and_key_args(x509, pkey, chain) };
        let result = args.and_then(|(cert, key, chain)| {
            {
                let cert_der = cert.der_bytes();
                let mut ders: Vec<&[u8]> = vec![&cert_der];
                ders.extend(chain.iter().flatten().map(|c| c.as_ref()));
                security::check_certs(security::LoadTarget::Ssl(raw.cast_const()), &ders)?;
            }
            object
                .get_mut()
                .auth_keys
                .use_cert_and_key(&cert, key, chain, override_ != 0)
        });
        result.map_or_else(|err| err.raise().into(), |()| C_INT_SUCCESS)
    }
}

entry! {
    /// Like OpenSSL, a null SSL is ignored without an error on the queue.
    pub fn _SSL_certs_clear(object: *mut SSL) {
        if let Some(object) = clone_arc(object) {
            object.get_mut().auth_keys.clear();
        }
    }
}

entry! {
    pub fn _SSL_set_cert_cb(object: *mut SSL, cb: SSL_CTX_cert_cb_func, arg: *mut c_void) {
        if let Some(object) = clone_arc(object) {
            object.get_mut().cert_callback = callbacks::CertCallbackConfig { cb, context: arg };
        }
    }
}
