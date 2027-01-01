//! What a client hello callback may ask for.

use super::*;
use crate::client_hello::ClientHello;
use crate::ffi::clone_arc;
use crate::libcrypto;

/// Give out a part of the client hello, which stays valid while the callback runs.
fn give(
    ssl: *mut SSL,
    out: *mut *const c_uchar,
    part: impl FnOnce(&ClientHello) -> &[u8],
) -> usize {
    let Some(ssl) = clone_arc::<SSL>(ssl) else {
        return 0;
    };
    let ssl = ssl.get();
    let Some(hello) = &ssl.raw_hello else {
        return 0;
    };
    let part = part(hello);
    if !out.is_null() {
        unsafe { out.write(part.as_ptr()) };
    }
    part.len()
}

entry! {
    pub fn _SSL_client_hello_isv2(_ssl: *mut SSL) -> c_int {
        0
    }
}

entry! {
    pub fn _SSL_client_hello_get0_legacy_version(ssl: *mut SSL) -> c_uint {
        let ssl = try_clone_arc!(ssl);
        let ssl = ssl.get();
        ssl.raw_hello
            .as_ref()
            .map(|hello| hello.legacy_version().into())
            .unwrap_or_default()
    }
}

entry! {
    pub fn _SSL_client_hello_get0_random(ssl: *mut SSL, out: *mut *const c_uchar) -> usize {
        give(ssl, out, ClientHello::random)
    }
}

entry! {
    pub fn _SSL_client_hello_get0_session_id(ssl: *mut SSL, out: *mut *const c_uchar) -> usize {
        give(ssl, out, ClientHello::session_id)
    }
}

entry! {
    pub fn _SSL_client_hello_get0_ciphers(ssl: *mut SSL, out: *mut *const c_uchar) -> usize {
        give(ssl, out, ClientHello::ciphers)
    }
}

entry! {
    pub fn _SSL_client_hello_get0_compression_methods(
        ssl: *mut SSL,
        out: *mut *const c_uchar,
    ) -> usize {
        give(ssl, out, ClientHello::compression_methods)
    }
}

entry! {
    pub fn _SSL_client_hello_get0_ext(
        ssl: *mut SSL,
        ext_type: c_uint,
        out: *mut *const c_uchar,
        out_len: *mut usize,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let ssl = ssl.get();
        let Some(hello) = &ssl.raw_hello else {
            return 0;
        };
        let found = hello
            .known_extensions(ssl.quic.is_some())
            .find(|(typ, _)| c_uint::from(*typ) == ext_type);
        let Some((_, data)) = found else {
            return 0;
        };
        unsafe {
            if !out.is_null() {
                out.write(data.as_ptr());
            }
            if !out_len.is_null() {
                out_len.write(data.len());
            }
        }
        1
    }
}

entry! {
    pub fn _SSL_client_hello_get1_extensions_present(
        ssl: *mut SSL,
        out: *mut *mut c_int,
        out_len: *mut usize,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let ssl = ssl.get();
        let Some(hello) = &ssl.raw_hello else {
            return 0;
        };
        if out.is_null() || out_len.is_null() {
            return 0;
        }

        let types: Vec<c_int> = hello
            .known_extensions(ssl.quic.is_some())
            .map(|(typ, _)| typ.into())
            .collect();
        let mut copy = ptr::null_mut();
        if !types.is_empty() {
            // the application frees this with `OPENSSL_free`
            let allocated: *mut c_void = libcrypto::mem::alloc(size_of_val(&types[..]));
            copy = allocated.cast::<c_int>();
            if copy.is_null() {
                return 0;
            }
            unsafe { ptr::copy_nonoverlapping(types.as_ptr(), copy, types.len()) };
        }
        unsafe {
            out.write(copy);
            out_len.write(types.len());
        }
        1
    }
}

entry! {
    pub fn _SSL_client_hello_get_extension_order(
        ssl: *mut SSL,
        out: *mut u16,
        out_len: *mut usize,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let ssl = ssl.get();
        let Some(hello) = &ssl.raw_hello else {
            return 0;
        };
        if out_len.is_null() {
            return 0;
        }

        let types: Vec<u16> = hello
            .known_extensions(ssl.quic.is_some())
            .map(|(typ, _)| typ)
            .collect();
        unsafe {
            if !out.is_null() && !types.is_empty() {
                if out_len.read() < types.len() {
                    return 0;
                }
                ptr::copy_nonoverlapping(types.as_ptr(), out, types.len());
            }
            out_len.write(types.len());
        }
        1
    }
}
