//! Cipher suites: looking them up, and choosing which to use.

use super::*;

use crate::cipher_list::{self, CipherConfig, CipherStack, ParseError};
use crate::libcrypto::types;
use crate::libcrypto::{self, evp_pkey, stack};
use crate::{Ssl, SslContext};

fn suiteb_cipher_string(s: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 4] = [b"SUITEB128ONLY", b"SUITEB128C2", b"SUITEB128", b"SUITEB192"];
    PREFIXES.iter().any(|prefix| {
        s.len() >= prefix.len()
            && if cfg!(ossl_abi = "4") {
                s[..prefix.len()].eq_ignore_ascii_case(prefix)
            } else {
                &s[..prefix.len()] == *prefix
            }
    })
}

fn cipher_bytes<'a>(s: *const c_char) -> Option<&'a [u8]> {
    cstr_from_ptr(s).map(|s| s.to_bytes())
}

/// `SSL_CTX_set_cipher_list`, for a string that is not NULL.
pub fn set_ctx_cipher_list(ctx: &Shared<SslContext>, list: &[u8]) -> Result<(), Error> {
    if suiteb_cipher_string(list) {
        return Err(Error::not_supported("Suite B cipher strings"));
    }
    let parsed = cipher_list::parse_cipher_list(list);
    let mut ctx = ctx.get_mut();
    if let Some(level) = parsed.security_level {
        ctx.set_security_level(level as c_int);
    }
    if parsed.error == Some(ParseError::InvalidCommand) {
        return Err(Error::ssl(cipher_list::SSL_R_INVALID_COMMAND));
    }
    let empty = parsed.tls12.is_empty();
    let tls13 = ctx.ciphers.tls13.clone();
    ctx.ciphers = CipherConfig::new(tls13, parsed.tls12);
    match empty {
        true => Err(Error::ssl(cipher_list::SSL_R_NO_CIPHER_MATCH)),
        false => Ok(()),
    }
}

/// `SSL_set_cipher_list`, for a string that is not NULL.
pub fn set_ssl_cipher_list(ssl: &NotThreadSafe<Ssl>, list: &[u8]) -> Result<(), Error> {
    if suiteb_cipher_string(list) {
        return Err(Error::not_supported("Suite B cipher strings"));
    }
    let parsed = cipher_list::parse_cipher_list(list);
    let mut ssl = ssl.get_mut();
    if let Some(level) = parsed.security_level {
        ssl.set_security_level(level as c_int);
    }
    if parsed.error == Some(ParseError::InvalidCommand) {
        return Err(Error::ssl(cipher_list::SSL_R_INVALID_COMMAND));
    }
    let empty = parsed.tls12.is_empty();
    let tls13 = ssl.cipher_tls13.clone();
    ssl.cipher_override = Some(CipherConfig::new(tls13, parsed.tls12));
    match empty {
        true => Err(Error::ssl(cipher_list::SSL_R_NO_CIPHER_MATCH)),
        false => Ok(()),
    }
}

/// `SSL_CTX_set_ciphersuites`, for a string that is not NULL.
pub fn set_ctx_ciphersuites(ctx: &Shared<SslContext>, list: &[u8]) -> Result<(), Error> {
    let list = cipher_list::parse_ciphersuites(list)
        .map_err(|_| Error::ssl(cipher_list::SSL_R_NO_CIPHER_MATCH))?;
    let mut ctx = ctx.get_mut();
    let tls12 = ctx.ciphers.tls12.clone();
    ctx.ciphers = CipherConfig::new(list, tls12);
    Ok(())
}

/// `SSL_set_ciphersuites`, for a string that is not NULL.
pub fn set_ssl_ciphersuites(ssl: &NotThreadSafe<Ssl>, list: &[u8]) -> Result<(), Error> {
    let parsed = cipher_list::parse_ciphersuites(list);
    let mut ssl = ssl.get_mut();
    if let Ok(list) = &parsed {
        ssl.cipher_tls13.clone_from(list);
    }
    // OpenSSL copies the lists of the context even when parsing fails.
    let (tls13, tls12) = match &ssl.cipher_override {
        Some(ciphers) => (ciphers.tls13.clone(), ciphers.tls12.clone()),
        None => {
            let ctx = ssl.ctx.get();
            (ctx.ciphers.tls13.clone(), ctx.ciphers.tls12.clone())
        }
    };
    let (tls13, result) = match parsed {
        Ok(list) => (list, Ok(())),
        Err(_) => (tls13, Err(Error::ssl(cipher_list::SSL_R_NO_CIPHER_MATCH))),
    };
    ssl.cipher_override = Some(CipherConfig::new(tls13, tls12));
    result
}

fn succeeded(result: Result<(), Error>) -> c_int {
    match result {
        Ok(()) => C_INT_SUCCESS,
        Err(err) => err.raise().into(),
    }
}

entry! {
    pub fn _SSL_CTX_set_cipher_list(ctx: *mut SSL_CTX, s: *const c_char) -> c_int {
        let ctx = try_clone_arc!(ctx);
        // OpenSSL has no error for a string that is NULL.
        let Some(list) = cipher_bytes(s) else {
            return 0;
        };
        succeeded(set_ctx_cipher_list(&ctx, list))
    }
}

entry! {
    pub fn _SSL_set_cipher_list(ssl: *mut SSL, s: *const c_char) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let Some(list) = cipher_bytes(s) else {
            return 0;
        };
        succeeded(set_ssl_cipher_list(&ssl, list))
    }
}

entry! {
    pub fn _SSL_CTX_set_ciphersuites(ctx: *mut SSL_CTX, s: *const c_char) -> c_int {
        let ctx = try_clone_arc!(ctx);
        let Some(list) = cipher_bytes(s) else {
            return Error::null_pointer().raise().into();
        };
        succeeded(set_ctx_ciphersuites(&ctx, list))
    }
}

entry! {
    pub fn _SSL_set_ciphersuites(ssl: *mut SSL, s: *const c_char) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let Some(list) = cipher_bytes(s) else {
            return Error::null_pointer().raise().into();
        };
        succeeded(set_ssl_ciphersuites(&ssl, list))
    }
}

entry! {
    pub fn _SSL_get_ciphers(ssl: *const SSL) -> *mut stack_st_SSL_CIPHER {
        let Some(ssl) = clone_arc(ssl) else {
            return ptr::null_mut();
        };
        let ssl = ssl.get();
        match &ssl.cipher_override {
            Some(ciphers) => ciphers.stack_ptr(),
            None => ssl.ctx.get().ciphers.stack_ptr(),
        }
    }
}

entry! {
    pub fn _SSL_CTX_get_ciphers(ctx: *const SSL_CTX) -> *mut stack_st_SSL_CIPHER {
        let Some(ctx) = clone_arc(ctx) else {
            return ptr::null_mut();
        };
        let stack = ctx.get().ciphers.stack_ptr();
        stack
    }
}

entry! {
    pub fn _SSL_get_cipher_list(ssl: *const SSL, n: c_int) -> *const c_char {
        if ssl.is_null() || n < 0 {
            return ptr::null();
        }
        let Some(ssl) = clone_arc(ssl) else {
            return ptr::null();
        };
        let ssl = ssl.get();
        let stack = match &ssl.cipher_override {
            Some(ciphers) => ciphers.stack_ptr(),
            None => ssl.ctx.get().ciphers.stack_ptr(),
        };
        if stack.is_null() {
            return ptr::null();
        }
        let count = unsafe { stack::len(stack) };
        if count <= n {
            return ptr::null();
        }
        let cipher = unsafe { stack::get(stack, n) } as *const SSL_CIPHER;
        if cipher.is_null() {
            return ptr::null();
        }
        unsafe { (*cipher).openssl_name.as_ptr() }
    }
}

entry! {
    pub fn _SSL_get1_supported_ciphers(ssl: *mut SSL) -> *mut stack_st_SSL_CIPHER {
        let Some(object) = clone_arc(ssl) else {
            return ptr::null_mut();
        };
        // The candidates are chosen with the borrow, then the callback is asked without it.
        let candidates: Vec<&'static SSL_CIPHER> = {
            let ssl = object.get();
            let ciphers: Vec<&'static SSL_CIPHER> = match &ssl.cipher_override {
                Some(ciphers) => ciphers
                    .tls13
                    .iter()
                    .chain(ciphers.tls12.iter())
                    .copied()
                    .collect(),
                None => {
                    let ctx = ssl.ctx.get();
                    ctx.ciphers
                        .tls13
                        .iter()
                        .chain(ctx.ciphers.tls12.iter())
                        .copied()
                        .collect()
                }
            };
            let negotiated = ssl.get_negotiated_cipher_suite_id();
            let min_ver = ssl.versions.min.map(u16::from).unwrap_or(0);
            let max_ver = ssl.versions.max.map(u16::from).unwrap_or(0xffff);
            let negotiated_tls13 = negotiated.map(|id| (u16::from(id) >> 8) == 0x13);
            // As in OpenSSL, a PSK suite is disabled for a client without a client callback.
            let psk_client = ssl.psk_client.client.is_some();
            ciphers
                .into_iter()
                .filter(|cipher| {
                    if cipher.is_scsv() || (cipher.is_psk() && !psk_client) {
                        return false;
                    }
                    match negotiated_tls13 {
                        Some(is_tls13) => cipher.is_tls13() == is_tls13,
                        None => {
                            let ver = if cipher.is_tls13() { 0x0304u16 } else { 0x0303 };
                            min_ver <= ver && ver <= max_ver
                        }
                    }
                })
                .collect()
        };
        let allowed = security::supported_ciphers(&object, candidates);
        match allowed.is_empty() {
            true => ptr::null_mut(),
            false => CipherStack::from_ciphers(&allowed).into_raw(),
        }
    }
}

entry! {
    pub fn _SSL_get_client_ciphers(ssl: *const SSL) -> *mut stack_st_SSL_CIPHER {
        let Some(ssl) = clone_arc(ssl) else {
            return ptr::null_mut();
        };
        let mut ssl = ssl.get_mut();
        if !ssl.is_server_like() {
            return ptr::null_mut();
        }
        match ssl.client_ciphers() {
            Some(ciphers) => ciphers.raw(),
            None => ptr::null_mut(),
        }
    }
}

entry! {
    pub fn _SSL_get_shared_ciphers(ssl: *const SSL, buf: *mut c_char, size: c_int) -> *mut c_char {
        if size < 2 || buf.is_null() {
            return ptr::null_mut();
        }
        unsafe { *buf = 0 };
        let Some(ssl) = clone_arc(ssl) else {
            return ptr::null_mut();
        };
        let mut ssl = ssl.get_mut();
        if !ssl.is_server_like() {
            return ptr::null_mut();
        }
        let srvr: Vec<&'static SSL_CIPHER> = match &ssl.cipher_override {
            Some(ciphers) => ciphers
                .tls13
                .iter()
                .chain(ciphers.tls12.iter())
                .copied()
                .collect(),
            None => {
                let ctx = ssl.ctx.get();
                ctx.ciphers
                    .tls13
                    .iter()
                    .chain(ctx.ciphers.tls12.iter())
                    .copied()
                    .collect()
            }
        };
        let Some(clnt) = ssl.client_ciphers() else {
            return buf;
        };
        let clnt_raw = clnt.raw();
        if clnt_raw.is_null() || srvr.is_empty() {
            return buf;
        }
        let num = unsafe { stack::len(clnt_raw) };
        if num <= 0 {
            return buf;
        }
        let mut p = buf;
        let mut remaining = size as usize;
        for i in 0..num {
            let cipher = unsafe { stack::get(clnt_raw, i) } as *const SSL_CIPHER;
            if cipher.is_null() {
                continue;
            }
            let cipher = unsafe { &*cipher };
            if !srvr.iter().any(|other| ptr::eq(*other, cipher)) {
                continue;
            }
            let name = cipher.openssl_name.to_bytes();
            if name.len() >= remaining {
                break;
            }
            unsafe {
                ptr::copy_nonoverlapping(name.as_ptr() as *const c_char, p, name.len());
                p = p.add(name.len());
                *p = b':' as c_char;
                p = p.add(1);
            }
            remaining -= name.len() + 1;
        }
        if p != buf {
            unsafe { *p.sub(1) = 0 };
        }
        buf
    }
}

entry! {
    pub fn _SSL_get_pending_cipher(ssl: *const SSL) -> *const SSL_CIPHER {
        let Some(ssl) = clone_arc(ssl) else {
            return ptr::null();
        };
        let negotiated = ssl.get().get_negotiated_cipher_suite_id();
        negotiated
            .and_then(crate::SslCipher::find_by_id)
            .map(|cipher| cipher as *const SSL_CIPHER)
            .unwrap_or_else(ptr::null)
    }
}

entry! {
    pub fn _SSL_get_current_cipher(ssl: *const SSL) -> *const SSL_CIPHER {
        let Some(ssl) = clone_arc(ssl) else {
            return ptr::null();
        };
        let negotiated = ssl.get().get_negotiated_cipher_suite_id();
        negotiated
            .and_then(crate::SslCipher::find_by_id)
            .map(|cipher| cipher as *const SSL_CIPHER)
            .unwrap_or_else(ptr::null)
    }
}

entry! {
    pub fn _SSL_CIPHER_find(_ssl: *const SSL, ptr: *const c_uchar) -> *const SSL_CIPHER {
        let slice = try_slice!(ptr, 2);
        let id = ((slice[0] as u16) << 8) | (slice[1] as u16);
        crate::SslCipher::find_by_protocol_id(id)
            .map(|cipher| cipher as *const SSL_CIPHER)
            .unwrap_or_else(ptr::null)
    }
}

entry! {
    pub fn _SSL_CIPHER_get_bits(cipher: *const SSL_CIPHER, alg_bits: *mut c_int) -> c_int {
        let Some(cipher) = try_from(cipher) else {
            return 0;
        };
        let bits = cipher.bits as c_int;
        if !alg_bits.is_null() {
            unsafe { ptr::write(alg_bits, bits) };
        }
        bits
    }
}

entry! {
    pub fn _SSL_CIPHER_is_aead(cipher: *const SSL_CIPHER) -> c_int {
        let Some(cipher) = try_from(cipher) else {
            return 0;
        };
        (!cipher.is_scsv() && !cipher.is_cbc_opt_in()) as c_int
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
    pub fn _SSL_CIPHER_get_cipher_nid(cipher: *const SSL_CIPHER) -> c_int {
        let Some(cipher) = try_from(cipher) else {
            return NID_undef;
        };
        match cipher.protocol_id() {
            0xc02b | 0xc02f | 0x1301 | 0x00a8 => types::NID_aes_128_gcm,
            0xc02c | 0xc030 | 0x1302 | 0x00a9 => types::NID_aes_256_gcm,
            0xc009 | 0xc013 | 0xc023 | 0xc027 => types::NID_aes_128_cbc,
            0xc00a | 0xc014 | 0xc024 | 0xc028 => types::NID_aes_256_cbc,
            0xcca8 | 0xcca9 | 0x1303 | 0xccab | 0xccac => types::NID_chacha20_poly1305,
            _ => NID_undef,
        }
    }
}

entry! {
    pub fn _SSL_CIPHER_get_digest_nid(cipher: *const SSL_CIPHER) -> c_int {
        let Some(cipher) = try_from(cipher) else {
            return NID_undef;
        };
        match cipher.protocol_id() {
            0x00ff | 0x5600 => types::NID_md5_sha1,
            0xc009 | 0xc00a | 0xc013 | 0xc014 => types::NID_sha1,
            0xc023 | 0xc027 => types::NID_sha256,
            0xc024 | 0xc028 => types::NID_sha384,
            // The AEAD suites have no MAC digest.
            _ => NID_undef,
        }
    }
}

entry! {
    pub fn _SSL_CIPHER_get_handshake_digest(cipher: *const SSL_CIPHER) -> *const types::EVP_MD {
        let Some(cipher) = try_from(cipher) else {
            return ptr::null();
        };
        let nid = match cipher.protocol_id() {
            0xc02c | 0xc030 | 0x1302 | 0x00a9 | 0xc024 | 0xc028 => types::NID_sha384,
            0xc02b | 0xc02f | 0xcca8 | 0xcca9 | 0x1301 | 0x1303 | 0x00a8 | 0xccab | 0xccac
            | 0xc023 | 0xc027 => types::NID_sha256,
            // What these suites have in TLS 1.0, which OpenSSL gives for them.
            0xc009 | 0xc00a | 0xc013 | 0xc014 => types::NID_md5_sha1,
            0x00ff | 0x5600 => types::NID_md5,
            _ => return ptr::null(),
        };
        evp_pkey::digest_by_nid(nid)
    }
}

entry! {
    pub fn _SSL_CIPHER_description(
        cipher: *const SSL_CIPHER,
        buf: *mut c_char,
        size: c_int,
    ) -> *mut c_char {
        let cipher = try_ref_from_ptr!(cipher);
        let description = cipher.description;
        let mut buf = buf;
        if buf.is_null() {
            // OpenSSL always allocates 128 bytes here.
            let allocd = libcrypto::mem::alloc(128).cast::<c_char>();
            if allocd.is_null() {
                return allocd;
            }
            buf = allocd;
        } else if size < 128 {
            return ptr::null_mut();
        }
        let bytes = description.to_bytes_with_nul();
        debug_assert!(bytes.len() <= 128);
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buf, bytes.len());
        }
        buf
    }
}

entry! {
    pub fn _SSL_bytes_to_cipher_list(
        ssl: *mut SSL,
        bytes: *const c_uchar,
        len: usize,
        isv2format: c_int,
        out_sk: *mut *mut stack_st_SSL_CIPHER,
        out_scsvs: *mut *mut stack_st_SSL_CIPHER,
    ) -> c_int {
        if ssl.is_null() {
            return 0;
        }
        let _ssl = try_clone_arc!(ssl);
        if cfg!(ossl_abi = "4") && isv2format != 0 {
            return 0;
        }
        if len == 0 {
            Error::ssl(cipher_list::SSL_R_NO_CIPHERS_SPECIFIED).raise();
            return 0;
        }
        if bytes.is_null() {
            return Error::null_pointer().raise().into();
        }
        let width = if isv2format != 0 { 3 } else { 2 };
        if !len.is_multiple_of(width) {
            Error::ssl(cipher_list::SSL_R_ERROR_IN_RECEIVED_CIPHER_LIST).raise();
            return 0;
        }
        let data = unsafe { core::slice::from_raw_parts(bytes, len) };
        let mut sk = CipherStack::new();
        let mut scsvs = CipherStack::new();
        let mut i = 0;
        while i < len {
            let (id, advance) = if isv2format != 0 {
                let lead = data[i];
                let id = u16::from_be_bytes([data[i + 1], data[i + 2]]);
                if lead == 0 {
                    (Some(id), 3)
                } else {
                    (None, 3)
                }
            } else {
                (Some(u16::from_be_bytes([data[i], data[i + 1]])), 2)
            };
            if let Some(id) = id {
                if let Some(cipher) = crate::SslCipher::find_by_protocol_id(id) {
                    if cipher.is_scsv() {
                        scsvs.push(cipher);
                    } else {
                        sk.push(cipher);
                    }
                }
            }
            i += advance;
        }
        let sk_raw = sk.into_raw();
        let scsv_raw = scsvs.into_raw();
        if out_sk.is_null() {
            cipher_list::free_raw_stack(sk_raw);
        } else {
            unsafe { *out_sk = sk_raw };
        }
        if out_scsvs.is_null() {
            cipher_list::free_raw_stack(scsv_raw);
        } else {
            unsafe { *out_scsvs = scsv_raw };
        }
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _OPENSSL_cipher_name(stdname: *const c_char) -> *const c_char {
        let Some(bytes) = cipher_bytes(stdname) else {
            return c"(NONE)".as_ptr();
        };
        match cipher_list::find_cipher_by_std_name(bytes) {
            Some(cipher) => cipher.openssl_name.as_ptr(),
            None => c"(NONE)".as_ptr(),
        }
    }
}

entry! {
    pub fn _OSSL_default_cipher_list() -> *const c_char {
        c"ALL:!COMPLEMENTOFDEFAULT:!eNULL".as_ptr()
    }
}

entry! {
    pub fn _OSSL_default_ciphersuites() -> *const c_char {
        c"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256".as_ptr()
    }
}
