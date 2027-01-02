//! Small functions that belong nowhere else.

use core::ffi::CStr;

use super::*;

entry! {
    pub fn _SSL_clear(ssl: *mut SSL) -> c_int {
        match try_clone_arc!(ssl).clear() {
            Ok(()) => C_INT_SUCCESS,
            Err(err) => err.raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_get_fd(ssl: *const SSL) -> c_int {
        // SAFETY: the read BIO is null or one that the SSL holds, and the SSL is alive here.
        unsafe { crate::libcrypto::bio::descriptor(try_clone_arc!(ssl, -1).get().get_rbio()) }
    }
}

entry! {
    pub fn _SSL_get_rfd(ssl: *const SSL) -> c_int {
        // SAFETY: the read BIO is null or one that the SSL holds, and the SSL is alive here.
        unsafe { crate::libcrypto::bio::descriptor(try_clone_arc!(ssl, -1).get().get_rbio()) }
    }
}

entry! {
    pub fn _SSL_get_wfd(ssl: *const SSL) -> c_int {
        // SAFETY: the write BIO is null or one that the SSL holds, and the SSL is alive here.
        unsafe { crate::libcrypto::bio::descriptor(try_clone_arc!(ssl, -1).get().get_wbio()) }
    }
}

entry! {
    pub fn _SSL_set_rfd(ssl: *mut SSL, fd: c_int) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let other = ssl.get().get_wbio();
        // SAFETY: `other` is null or a BIO that the SSL holds, and the SSL is alive here.
        let bio = unsafe { crate::libcrypto::bio::for_descriptor(fd, other) };
        if bio.is_null() {
            return 0;
        }
        // SAFETY: `bio` is not null (checked above), and it is ours to give to the SSL.
        unsafe { ssl.set_bio_pair(Some(bio), None) };
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_set_wfd(ssl: *mut SSL, fd: c_int) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let other = ssl.get().get_rbio();
        // SAFETY: `other` is null or a BIO that the SSL holds, and the SSL is alive here.
        let bio = unsafe { crate::libcrypto::bio::for_descriptor(fd, other) };
        if bio.is_null() {
            return 0;
        }
        // SAFETY: `bio` is not null (checked above), and it is ours to give to the SSL.
        unsafe { ssl.set_bio_pair(None, Some(bio)) };
        C_INT_SUCCESS
    }
}

/// The long and the short name of a state. rustls does not tell us which message is next, so a
/// handshake that is under way stays in its first state.
fn state_names(state: HandshakeState) -> (&'static CStr, &'static CStr) {
    match state {
        HandshakeState::Before => (c"before SSL initialization", c"PINIT"),
        HandshakeState::Finished => (c"SSL negotiation finished successfully", c"SSLOK"),
        HandshakeState::Error => (c"error", c"SSLERR"),
        HandshakeState::ClientAwaitingServerHello => (c"SSLv3/TLS write client hello", c"TWCH"),
        HandshakeState::ServerAwaitingClientHello => (c"SSLv3/TLS read client hello", c"TRCH"),
        HandshakeState::ClientReadingCertRequest => {
            (c"SSLv3/TLS read server certificate request", c"TRCR")
        }
        HandshakeState::FailedCert => (c"SSLv3/TLS read client certificate", c"TRCC"),
        HandshakeState::FailedCompressedCert => {
            (c"TLSv1.3 read client compressed certificate", c"TRCCC")
        }
        HandshakeState::FailedCertVerify => (c"SSLv3/TLS read certificate verify", c"TRCV"),
    }
}

entry! {
    pub fn _SSL_state_string_long(ssl: *const SSL) -> *const c_char {
        state_names(try_clone_arc!(ssl).handshake_state())
            .0
            .as_ptr()
    }
}

entry! {
    pub fn _SSL_state_string(ssl: *const SSL) -> *const c_char {
        state_names(try_clone_arc!(ssl).handshake_state())
            .1
            .as_ptr()
    }
}

entry! {
    pub fn _SSL_get_default_timeout(_ssl: *const SSL) -> c_long {
        crate::cache::DEFAULT_TIMEOUT as c_long
    }
}

entry! {
    pub fn _SSL_CTX_set_quiet_shutdown(ctx: *mut SSL_CTX, mode: c_int) {
        try_clone_arc!(ctx).get_mut().quiet_shutdown = mode;
    }
}

entry! {
    pub fn _SSL_CTX_get_quiet_shutdown(ctx: *const SSL_CTX) -> c_int {
        try_clone_arc!(ctx).get().quiet_shutdown
    }
}

entry! {
    pub fn _SSL_set_quiet_shutdown(ssl: *mut SSL, mode: c_int) {
        let ssl = try_clone_arc!(ssl);
        let mut ssl = ssl.get_mut();
        ssl.quiet_shutdown = mode;
        ssl.shutdown_flags.set_quiet(mode != 0);
    }
}

entry! {
    pub fn _SSL_get_quiet_shutdown(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).get().quiet_shutdown
    }
}

// Parameters for finite-field DHE. There are no such cipher suites here, and OpenSSL ignores the
// parameters too when none is enabled, so these succeed. Programs set them without being asked.

/// # Safety
/// `key` is null, or a key that the caller gives to us.
unsafe fn take_dh_parameters(key: *mut EVP_PKEY) -> c_int {
    if key.is_null() {
        return Error::null_pointer().raise().into();
    }
    // SAFETY: `key` is not null here, and the caller gives it to us.
    drop(unsafe { EvpPkey::from_donated(key) });
    C_INT_SUCCESS
}

entry! {
    pub fn _SSL_CTX_set0_tmp_dh_pkey(ctx: *mut SSL_CTX, key: *mut EVP_PKEY) -> c_int {
        let _ctx = try_clone_arc!(ctx);
        // SAFETY: the C caller gives `key` to us, as `SSL_CTX_set0_tmp_dh_pkey` takes it.
        unsafe { take_dh_parameters(key) }
    }
}

entry! {
    pub fn _SSL_set0_tmp_dh_pkey(ssl: *mut SSL, key: *mut EVP_PKEY) -> c_int {
        let _ssl = try_clone_arc!(ssl);
        // SAFETY: the C caller gives `key` to us, as `SSL_set0_tmp_dh_pkey` takes it.
        unsafe { take_dh_parameters(key) }
    }
}

pub type SSL_tmp_dh_callback =
    Option<unsafe extern "C" fn(ssl: *mut SSL, is_export: c_int, bits: c_int) -> *mut c_void>;

entry! {
    pub fn _SSL_CTX_set_tmp_dh_callback(_ctx: *mut SSL_CTX, _callback: SSL_tmp_dh_callback) {}
}

entry! {
    pub fn _SSL_set_tmp_dh_callback(_ssl: *mut SSL, _callback: SSL_tmp_dh_callback) {}
}
