//! `SSL_ctrl` and its relatives, which many macros in `ssl.h` and `tls1.h` expand to.

use super::*;

entry! {
    pub fn _SSL_CTX_ctrl(ctx: *mut SSL_CTX, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long {
        let ctx = try_clone_arc!(ctx);

        match SslCtrl::try_from(cmd) {
            Ok(SslCtrl::Mode) => {
                const RUSTLS_DEFAULT_EQUIVALENTS: c_long = SSL_MODE_AUTO_RETRY
                    | SSL_MODE_ENABLE_PARTIAL_WRITE
                    | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER
                    | SSL_MODE_RELEASE_BUFFERS;
                match larg & !RUSTLS_DEFAULT_EQUIVALENTS {
                    // Application is requesting behaviour we already implement.
                    0 => C_INT_SUCCESS as c_long,
                    _ => {
                        log::warn!("unhandled SSL_CTX_set_mode({larg:x})");
                        0
                    }
                }
            }
            Ok(SslCtrl::SetMsgCallbackArg) => {
                log::warn!("unimplemented SSL_CTX_set_msg_callback_arg()");
                0
            }
            Ok(SslCtrl::SetMinProtoVersion) => {
                if larg < 0 || larg > u16::MAX.into() {
                    return 0;
                }
                ctx.get_mut().set_min_protocol_version(larg as u16);
                C_INT_SUCCESS as c_long
            }
            Ok(SslCtrl::GetMinProtoVersion) => ctx.get().get_min_protocol_version().into(),
            Ok(SslCtrl::SetMaxProtoVersion) => {
                if larg < 0 || larg > u16::MAX.into() {
                    return 0;
                }
                ctx.get_mut().set_max_protocol_version(larg as u16);
                C_INT_SUCCESS as c_long
            }
            Ok(SslCtrl::GetMaxProtoVersion) => ctx.get().get_max_protocol_version().into(),
            Ok(SslCtrl::SetTlsExtHostname)
            | Ok(SslCtrl::SetTlsExtServerNameCallback)
            | Ok(SslCtrl::SetTlsExtTicketKeyCallback)
            | Ok(SslCtrl::GetNegotiatedGroup) => {
                // not a defined operation in the OpenSSL API
                0
            }
            Ok(SslCtrl::SetChain) => {
                let chain = if parg.is_null() {
                    // this is `SSL_CTX_clear_chain_certs`
                    vec![]
                } else {
                    match larg {
                        // this is `SSL_CTX_set1_chain` (incs ref)
                        1 => OwnedX509Stack::new_copy(parg as *mut stack_st_X509).to_rustls(),
                        // this is `SSL_CTX_set0_chain` (retain ref)
                        _ => OwnedX509Stack::new(parg as *mut stack_st_X509).to_rustls(),
                    }
                };

                let result = ctx.get_mut().stage_certificate_chain_tail(chain);
                match result {
                    Err(e) => e.raise().into(),
                    Ok(()) => C_INT_SUCCESS as i64,
                }
            }
            Ok(SslCtrl::SetTlsExtServerNameArg) => {
                ctx.get_mut().set_servername_callback_context(parg);
                C_INT_SUCCESS as c_long
            }
            Ok(SslCtrl::SetSessCacheSize) => {
                if larg < 0 {
                    return 0;
                }
                ctx.get_mut().set_session_cache_size(larg as usize) as c_long
            }
            Ok(SslCtrl::GetSessCacheSize) => ctx.get().get_session_cache_size() as c_long,
            Ok(SslCtrl::SetSessCacheMode) => {
                if larg < 0 {
                    return 0;
                }
                ctx.get_mut().set_session_cache_mode(larg as u32) as c_long
            }
            Err(()) => {
                log::warn!("unimplemented _SSL_CTX_ctrl(..., {cmd}, {larg}, ...)");
                0
            }
        }
    }
}

entry! {
    pub fn _SSL_CTX_callback_ctrl(ctx: *mut SSL_CTX, cmd: c_int, fp: SSL_CTX_any_func) -> c_long {
        let ctx = try_clone_arc!(ctx);

        match SslCtrl::try_from(cmd) {
            Ok(SslCtrl::SetTlsExtServerNameCallback) => {
                // safety: same layout
                let fp = unsafe {
                    mem::transmute::<SSL_CTX_any_func, SSL_CTX_servername_callback_func>(fp)
                };
                ctx.get_mut().set_servername_callback(fp);
                C_INT_SUCCESS as c_long
            }
            Ok(SslCtrl::SetTlsExtTicketKeyCallback) => {
                log::warn!("ignoring tls ext ticket key callback");
                C_INT_SUCCESS as c_long
            }
            _ => 0,
        }
    }
}

entry! {
    pub fn _SSL_ctrl(ssl: *mut SSL, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long {
        let ssl = try_clone_arc!(ssl);

        match SslCtrl::try_from(cmd) {
            Ok(SslCtrl::Mode) => {
                log::warn!("unimplemented SSL_set_mode()");
                0
            }
            Ok(SslCtrl::SetMsgCallbackArg) => {
                log::warn!("unimplemented SSL_set_msg_callback_arg()");
                0
            }
            Ok(SslCtrl::SetMinProtoVersion) => {
                if larg < 0 || larg > u16::MAX.into() {
                    return 0;
                }
                ssl.get_mut().set_min_protocol_version(larg as u16);
                C_INT_SUCCESS as c_long
            }
            Ok(SslCtrl::GetMinProtoVersion) => ssl.get().get_min_protocol_version().into(),
            Ok(SslCtrl::SetMaxProtoVersion) => {
                if larg < 0 || larg > u16::MAX.into() {
                    return 0;
                }
                ssl.get_mut().set_max_protocol_version(larg as u16);
                C_INT_SUCCESS as c_long
            }
            Ok(SslCtrl::GetMaxProtoVersion) => ssl.get().get_max_protocol_version().into(),
            Ok(SslCtrl::SetTlsExtHostname) => {
                let hostname = try_str!(parg as *const c_char);
                ssl.get_mut().set_sni_hostname(hostname) as c_long
            }
            Ok(SslCtrl::SetChain) => {
                let chain = if parg.is_null() {
                    // this is `SSL_clear_chain_certs`
                    vec![]
                } else {
                    match larg {
                        // this is `SSL_set1_chain` (incs ref)
                        1 => OwnedX509Stack::new_copy(parg as *mut stack_st_X509).to_rustls(),
                        // this is `SSL_set0_chain` (retain ref)
                        _ => OwnedX509Stack::new(parg as *mut stack_st_X509).to_rustls(),
                    }
                };

                let result = ssl.get_mut().stage_certificate_chain_tail(chain);
                match result {
                    Ok(()) => C_INT_SUCCESS as i64,
                    Err(e) => e.raise().into(),
                }
            }
            Ok(SslCtrl::GetNegotiatedGroup) => ssl
                .get()
                .get_negotiated_key_exchange_group()
                .and_then(|group| named_group_to_nid(group.name()))
                .unwrap_or(NID_undef) as c_long,
            // not a defined operation in the OpenSSL API
            Ok(SslCtrl::SetTlsExtServerNameCallback)
            | Ok(SslCtrl::SetTlsExtTicketKeyCallback)
            | Ok(SslCtrl::SetTlsExtServerNameArg)
            | Ok(SslCtrl::SetSessCacheSize)
            | Ok(SslCtrl::GetSessCacheSize)
            | Ok(SslCtrl::SetSessCacheMode) => 0,
            Err(()) => {
                log::warn!("unimplemented _SSL_ctrl(..., {cmd}, {larg}, ...)");
                0
            }
        }
    }
}

// See `ssl.h` for macros starting `SSL_CTRL_`, eg. `SSL_CTRL_SET_TLSEXT_HOSTNAME`
num_enum! {
    enum SslCtrl {
        Mode = 33,
        SetMsgCallbackArg = 16,
        SetSessCacheSize = 42,
        GetSessCacheSize = 43,
        SetSessCacheMode = 44,
        SetTlsExtServerNameCallback = 53,
        SetTlsExtServerNameArg = 54,
        SetTlsExtHostname = 55,
        SetTlsExtTicketKeyCallback = 72,
        SetChain = 88,
        SetMinProtoVersion = 123,
        SetMaxProtoVersion = 124,
        GetMinProtoVersion = 130,
        GetMaxProtoVersion = 131,
        GetNegotiatedGroup = 134,
    }
}
