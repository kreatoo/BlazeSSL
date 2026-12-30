//! The randoms of a handshake, and the key update that the application asks for.

use super::*;
use crate::connection::Randoms;

/// The length of a random, `SSL3_RANDOM_SIZE`.
const RANDOM_LEN: usize = 32;

/// OpenSSL 4.0 gives 0 for a NULL `SSL` where OpenSSL 3.0 gives the length of a random.
const OPENSSL_4: bool = cfg!(ossl_abi = "4");

/// Copy a random into `out`, as `SSL_get_client_random` and `SSL_get_server_random` do. An `outlen`
/// of 0 asks for the length, and a longer one is cut to the length of the random.
fn copy_random(
    ssl: *const SSL,
    out: *mut c_uchar,
    outlen: usize,
    pick: fn(&Randoms) -> [u8; RANDOM_LEN],
) -> usize {
    let Some(ssl) = clone_arc(ssl) else {
        // OpenSSL 3.0 gives the length here. It crashes for any other use of NULL, which we do not.
        return match outlen == 0 && !OPENSSL_4 {
            true => RANDOM_LEN,
            false => 0,
        };
    };
    // We keep no randoms for a QUIC connection, so there is nothing to copy.
    if ssl.get().quic.is_some() {
        return 0;
    }
    if outlen == 0 {
        return RANDOM_LEN;
    }
    if out.is_null() {
        return 0;
    }
    let len = outlen.min(RANDOM_LEN);
    let random = pick(&ssl.get().randoms);
    let out = unsafe { core::slice::from_raw_parts_mut(out, len) };
    out.copy_from_slice(&random[..len]);
    len
}

entry! {
    pub fn _SSL_get_client_random(ssl: *const SSL, out: *mut c_uchar, outlen: usize) -> usize {
        copy_random(ssl, out, outlen, |randoms| randoms.client)
    }
}

entry! {
    pub fn _SSL_get_server_random(ssl: *const SSL, out: *mut c_uchar, outlen: usize) -> usize {
        copy_random(ssl, out, outlen, |randoms| randoms.server)
    }
}

// OpenSSL 3.5 and 4.0 give 0 for a NULL `SSL`, without an error. OpenSSL 3.0 crashes.

entry! {
    pub fn _SSL_key_update(ssl: *mut SSL, update_type: c_int) -> c_int {
        match clone_arc(ssl) {
            Some(ssl) => ssl.request_key_update(update_type),
            None => 0,
        }
    }
}

entry! {
    pub fn _SSL_get_key_update_type(ssl: *const SSL) -> c_int {
        match clone_arc(ssl) {
            Some(ssl) => ssl.key_update_type(),
            None => 0,
        }
    }
}
