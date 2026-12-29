//! Cipher suites: looking them up, and choosing which to use.

use super::*;

entry! {
    pub fn _SSL_CTX_set_cipher_list(_ctx: *mut SSL_CTX, s: *const c_char) -> c_int {
        match try_str!(s) {
            "HIGH:!aNULL:!MD5" => C_INT_SUCCESS,
            _ => Error::not_supported("SSL_CTX_set_cipher_list")
                .raise()
                .into(),
        }
    }
}

entry! {
    pub fn _SSL_set_cipher_list(_ssl: *mut SSL, str: *const c_char) -> c_int {
        match try_str!(str) {
            "HIGH:!aNULL:!MD5" => C_INT_SUCCESS,
            _ => Error::not_supported("SSL_set_cipher_list").raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_get_current_cipher(ssl: *const SSL) -> *const SSL_CIPHER {
        try_clone_arc!(ssl)
            .get()
            .get_negotiated_cipher_suite_id()
            .and_then(crate::SslCipher::find_by_id)
            .map(|cipher| cipher as *const SSL_CIPHER)
            .unwrap_or_else(ptr::null)
    }
}

entry! {
    pub fn _SSL_CIPHER_find(_ssl: *const SSL, ptr: *const c_uchar) -> *const SSL_CIPHER {
        let slice = try_slice!(ptr, 2);
        let id = ((slice[0] as u16) << 8) | (slice[1] as u16);
        crate::SslCipher::find_by_id(rustls::CipherSuite::from(id))
            .map(|cipher| cipher as *const SSL_CIPHER)
            .unwrap_or_else(ptr::null)
    }
}

entry! {
    pub fn _SSL_CIPHER_get_bits(cipher: *const SSL_CIPHER, alg_bits: *mut c_int) -> c_int {
        let bits = try_ref_from_ptr!(cipher).bits as c_int;
        if !alg_bits.is_null() {
            unsafe { ptr::write(alg_bits, bits) };
        }
        bits
    }
}

entry! {
    pub fn _SSL_CIPHER_is_aead(cipher: *const SSL_CIPHER) -> c_int {
        // every cipher suite rustls has is an AEAD
        !cipher.is_null() as c_int
    }
}

entry! {
    pub fn _SSL_CIPHER_get_version(cipher: *const SSL_CIPHER) -> *const c_char {
        match try_from(cipher) {
            Some(cipher) => cipher.version,
            None => c"(NONE)",
        }
        .as_ptr()
    }
}

entry! {
    pub fn _SSL_CIPHER_get_name(cipher: *const SSL_CIPHER) -> *const c_char {
        match try_from(cipher) {
            Some(cipher) => cipher.openssl_name,
            None => c"(NONE)",
        }
        .as_ptr()
    }
}

entry! {
    pub fn _SSL_CIPHER_standard_name(cipher: *const SSL_CIPHER) -> *const c_char {
        match try_from(cipher) {
            Some(cipher) => cipher.standard_name,
            None => c"(NONE)",
        }
        .as_ptr()
    }
}

entry! {
    pub fn _SSL_CIPHER_get_id(cipher: *const SSL_CIPHER) -> u32 {
        try_ref_from_ptr!(cipher).openssl_id()
    }
}

entry! {
    pub fn _SSL_CIPHER_get_auth_nid(cipher: *const SSL_CIPHER) -> c_int {
        try_ref_from_ptr!(cipher).auth
    }
}

entry! {
    pub fn _SSL_CIPHER_get_kx_nid(cipher: *const SSL_CIPHER) -> c_int {
        try_ref_from_ptr!(cipher).kx
    }
}

entry! {
    pub fn _SSL_CIPHER_get_protocol_id(cipher: *const SSL_CIPHER) -> u16 {
        try_ref_from_ptr!(cipher).protocol_id()
    }
}

entry! {
    pub fn _SSL_CIPHER_description(
        cipher: *const SSL_CIPHER,
        buf: *mut c_char,
        size: c_int,
    ) -> *mut c_char {
        // rebind inside `ffi_panic_boundary` closure to make `unused_assignments` lint
        // more accurate
        let mut buf = buf;
        let description = try_ref_from_ptr!(cipher).description;
        let required_len = description.to_bytes_with_nul().len();

        if buf.is_null() {
            // safety: `required_len` is a compile-time constant, and is
            // a reasonable quantity to ask `OPENSSL_malloc` for.
            // In C cast rules, any `*mut c_void` can be viewed as a
            // `*mut c_char`.
            let allocd = unsafe { OPENSSL_malloc(required_len) as *mut c_char };
            if allocd.is_null() {
                return allocd;
            }
            buf = allocd;
        } else if size < (required_len as i32) {
            return ptr::null_mut();
        }

        unsafe {
            ptr::copy_nonoverlapping(description.as_ptr(), buf, required_len);
        };
        buf
    }
}

entry_stub! {
    pub fn _SSL_CTX_set_ciphersuites(_ctx: *mut SSL_CTX, _s: *const c_char) -> c_int;
}

entry_stub! {
    pub fn _SSL_get_shared_ciphers(
        _ssl: *const SSL,
        _buf: *mut c_char,
        _size: c_int,
    ) -> *mut c_char;
}

entry_stub! {
    pub fn _SSL_get_ciphers(_ssl: *const SSL) -> *mut stack_st_SSL_CIPHER;
}

entry_stub! {
    // nb: should return stack_st_SSL_COMP, but this isn't defined in openssl-sys
    pub fn _SSL_COMP_get_compression_methods() -> *mut stack_st_void;
}
