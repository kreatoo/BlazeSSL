//! `SSL_sendfile`. BlazeSSL has no kernel TLS, so no BIO sends a file that way. OpenSSL refuses the
//! same way when the BIO has no kernel TLS, and the check comes after the same checks in every
//! version.

use super::*;

entry! {
    pub fn _SSL_sendfile(
        ssl: *mut SSL,
        _fd: c_int,
        _offset: c_long,
        _size: usize,
        _flags: c_int,
    ) -> isize {
        // OpenSSL gives 0 without an error for a NULL `SSL`.
        match clone_arc(ssl) {
            Some(ssl) => ssl.sendfile(),
            None => 0,
        }
    }
}
