//! The maximum fragment length, as `SSL_set_tlsext_max_fragment_length` and
//! `SSL_SESSION_get_max_fragment_length` give it. The extension is in the vendored rustls, in
//! `vendor/rustls/src/max_fragment.rs`.

use super::*;

/// The modes that OpenSSL accepts: 0 for none, or a code from 1 to 4 for 512 to 4096 bytes.
fn valid_mode(mode: u8) -> bool {
    mode == 0 || (1..=4).contains(&mode)
}

entry! {
    pub fn _SSL_CTX_set_tlsext_max_fragment_length(ctx: *mut SSL_CTX, mode: u8) -> c_int {
        // OpenSSL crashes for a NULL context. Nothing is set and nothing is reported here.
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        if !valid_mode(mode) {
            return Error::ssl(error::INVALID_MAX_FRAGMENT_LENGTH)
                .raise()
                .into();
        }
        ctx.get_mut().max_fragment_mode = mode;
        1
    }
}

entry! {
    pub fn _SSL_set_tlsext_max_fragment_length(ssl: *mut SSL, mode: u8) -> c_int {
        // OpenSSL gives 0 for a NULL `SSL`, and for a QUIC connection with a length, without an error.
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        if ssl.get().quic.is_some() && mode != 0 {
            return 0;
        }
        if !valid_mode(mode) {
            return Error::ssl(error::INVALID_MAX_FRAGMENT_LENGTH)
                .raise()
                .into();
        }
        ssl.get_mut().max_fragment_mode = mode;
        1
    }
}

entry! {
    pub fn _SSL_SESSION_get_max_fragment_length(sess: *const SSL_SESSION) -> u8 {
        // OpenSSL crashes for a NULL session. We give 0, which is the mode that it means.
        clone_arc(sess).map_or(0, |sess| sess.get().max_fragment_code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_zero_and_one_to_four_are_modes() {
        assert!(valid_mode(0));
        assert!((1..=4).all(valid_mode));
        for mode in [5, 255] {
            assert!(!valid_mode(mode));
        }
    }
}
