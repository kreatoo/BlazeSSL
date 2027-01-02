//! `SSL_ctrl` and its relatives, which many macros in `ssl.h` and `tls1.h` expand to.

use std::sync::atomic::Ordering;

use super::*;
use crate::ctrl_support::{self, ParsedGroups};
use crate::libcrypto::{evp_pkey, stack};
use crate::ticket::{TicketKeyCb, TICKET_KEYS_LEN};
use crate::SSL_OP_CIPHER_SERVER_PREFERENCE;
use rustls::crypto::SupportedKxGroup;
use rustls::{NamedGroup, ProtocolVersion};
use std::ffi::CStr;

// SSL_CTRL_* command numbers, from OpenSSL's ssl.h.
const SSL_CTRL_SET_TMP_DH: c_int = 3;
const SSL_CTRL_SET_TMP_ECDH: c_int = 4;
const SSL_CTRL_SET_TMP_DH_CB: c_int = 6;
const SSL_CTRL_GET_CLIENT_CERT_REQUEST: c_int = 9;
const SSL_CTRL_GET_NUM_RENEGOTIATIONS: c_int = 10;
const SSL_CTRL_CLEAR_NUM_RENEGOTIATIONS: c_int = 11;
const SSL_CTRL_GET_TOTAL_RENEGOTIATIONS: c_int = 12;
const SSL_CTRL_GET_FLAGS: c_int = 13;
const SSL_CTRL_EXTRA_CHAIN_CERT: c_int = 14;
const SSL_CTRL_SET_MSG_CALLBACK: c_int = 15;
const SSL_CTRL_SET_MSG_CALLBACK_ARG: c_int = 16;
const SSL_CTRL_SET_MTU: c_int = 17;
const SSL_CTRL_SESS_NUMBER: c_int = 20;
const SSL_CTRL_SESS_CONNECT: c_int = 21;
const SSL_CTRL_SESS_CONNECT_GOOD: c_int = 22;
const SSL_CTRL_SESS_CONNECT_RENEGOTIATE: c_int = 23;
const SSL_CTRL_SESS_ACCEPT: c_int = 24;
const SSL_CTRL_SESS_ACCEPT_GOOD: c_int = 25;
const SSL_CTRL_SESS_ACCEPT_RENEGOTIATE: c_int = 26;
const SSL_CTRL_SESS_HIT: c_int = 27;
const SSL_CTRL_SESS_CB_HIT: c_int = 28;
const SSL_CTRL_SESS_MISSES: c_int = 29;
const SSL_CTRL_SESS_TIMEOUTS: c_int = 30;
const SSL_CTRL_SESS_CACHE_FULL: c_int = 31;
const SSL_CTRL_MODE: c_int = 33;
const SSL_CTRL_GET_READ_AHEAD: c_int = 40;
const SSL_CTRL_SET_READ_AHEAD: c_int = 41;
const SSL_CTRL_SET_SESS_CACHE_SIZE: c_int = 42;
const SSL_CTRL_GET_SESS_CACHE_SIZE: c_int = 43;
const SSL_CTRL_SET_SESS_CACHE_MODE: c_int = 44;
const SSL_CTRL_GET_SESS_CACHE_MODE: c_int = 45;
const SSL_CTRL_GET_MAX_CERT_LIST: c_int = 50;
const SSL_CTRL_SET_MAX_CERT_LIST: c_int = 51;
const SSL_CTRL_SET_MAX_SEND_FRAGMENT: c_int = 52;
const SSL_CTRL_SET_TLSEXT_SERVERNAME_CB: c_int = 53;
const SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG: c_int = 54;
const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const SSL_CTRL_SET_TLSEXT_DEBUG_CB: c_int = 56;
const SSL_CTRL_SET_TLSEXT_DEBUG_ARG: c_int = 57;
const SSL_CTRL_GET_TLSEXT_TICKET_KEYS: c_int = 58;
const SSL_CTRL_SET_TLSEXT_TICKET_KEYS: c_int = 59;
const SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB: c_int = 63;
const SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG: c_int = 64;
const SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE: c_int = 65;
const SSL_CTRL_GET_TLSEXT_STATUS_REQ_EXTS: c_int = 66;
const SSL_CTRL_SET_TLSEXT_STATUS_REQ_EXTS: c_int = 67;
const SSL_CTRL_GET_TLSEXT_STATUS_REQ_IDS: c_int = 68;
const SSL_CTRL_SET_TLSEXT_STATUS_REQ_IDS: c_int = 69;
const SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP: c_int = 70;
const SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP: c_int = 71;
const SSL_CTRL_SET_TLSEXT_TICKET_KEY_CB: c_int = 72;
const SSL_CTRL_GET_RI_SUPPORT: c_int = 76;
const SSL_CTRL_CLEAR_MODE: c_int = 78;
const SSL_CTRL_SET_NOT_RESUMABLE_SESS_CB: c_int = 79;
const SSL_CTRL_GET_EXTRA_CHAIN_CERTS: c_int = 82;
const SSL_CTRL_CLEAR_EXTRA_CHAIN_CERTS: c_int = 83;
const SSL_CTRL_CHAIN: c_int = 88;
const SSL_CTRL_CHAIN_CERT: c_int = 89;
const SSL_CTRL_GET_GROUPS: c_int = 90;
const SSL_CTRL_SET_GROUPS: c_int = 91;
const SSL_CTRL_SET_GROUPS_LIST: c_int = 92;
const SSL_CTRL_GET_SHARED_GROUP: c_int = 93;
const SSL_CTRL_SET_SIGALGS: c_int = 97;
const SSL_CTRL_SET_SIGALGS_LIST: c_int = 98;
const SSL_CTRL_CERT_FLAGS: c_int = 99;
const SSL_CTRL_CLEAR_CERT_FLAGS: c_int = 100;
const SSL_CTRL_SET_CLIENT_SIGALGS: c_int = 101;
const SSL_CTRL_SET_CLIENT_SIGALGS_LIST: c_int = 102;
const SSL_CTRL_GET_CLIENT_CERT_TYPES: c_int = 103;
const SSL_CTRL_SET_CLIENT_CERT_TYPES: c_int = 104;
const SSL_CTRL_BUILD_CERT_CHAIN: c_int = 105;
const SSL_CTRL_SET_VERIFY_CERT_STORE: c_int = 106;
const SSL_CTRL_SET_CHAIN_CERT_STORE: c_int = 107;
const SSL_CTRL_GET_PEER_SIGNATURE_NID: c_int = 108;
const SSL_CTRL_GET_PEER_TMP_KEY: c_int = 109;
const SSL_CTRL_GET_RAW_CIPHERLIST: c_int = 110;
const SSL_CTRL_GET_EC_POINT_FORMATS: c_int = 111;
const SSL_CTRL_GET_CHAIN_CERTS: c_int = 115;
const SSL_CTRL_SELECT_CURRENT_CERT: c_int = 116;
const SSL_CTRL_SET_CURRENT_CERT: c_int = 117;
const SSL_CTRL_SET_DH_AUTO: c_int = 118;
const SSL_CTRL_GET_EXTMS_SUPPORT: c_int = 122;
const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
const SSL_CTRL_SET_MAX_PROTO_VERSION: c_int = 124;
const SSL_CTRL_SET_SPLIT_SEND_FRAGMENT: c_int = 125;
const SSL_CTRL_SET_MAX_PIPELINES: c_int = 126;
const SSL_CTRL_GET_TLSEXT_STATUS_REQ_TYPE: c_int = 127;
const SSL_CTRL_GET_TLSEXT_STATUS_REQ_CB: c_int = 128;
const SSL_CTRL_GET_TLSEXT_STATUS_REQ_CB_ARG: c_int = 129;
const SSL_CTRL_GET_MIN_PROTO_VERSION: c_int = 130;
const SSL_CTRL_GET_MAX_PROTO_VERSION: c_int = 131;
const SSL_CTRL_GET_SIGNATURE_NID: c_int = 132;
const SSL_CTRL_GET_TMP_KEY: c_int = 133;
const SSL_CTRL_GET_NEGOTIATED_GROUP: c_int = 134;
const SSL_CTRL_GET_IANA_GROUPS: c_int = 135;
const SSL_CTRL_SET_RETRY_VERIFY: c_int = 136;
const SSL_CTRL_GET_VERIFY_CERT_STORE: c_int = 137;
const SSL_CTRL_GET_CHAIN_CERT_STORE: c_int = 138;
const SSL_CTRL_GET0_IMPLEMENTED_GROUPS: c_int = 139;
const SSL_CTRL_GET_SIGNATURE_NAME: c_int = 140;
const SSL_CTRL_GET_PEER_SIGNATURE_NAME: c_int = 141;
const SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP_EX: c_int = 142;
const SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP_EX: c_int = 143;

// SSL_CERT_SET_* and SSL_OP_* values used here.
const SSL_CERT_SET_FIRST: c_long = 1;
const SSL_CERT_SET_NEXT: c_long = 2;
const SSL_CERT_SET_SERVER: c_long = 3;
const SSL_MAX_PIPELINES: c_long = 32;
const SSL3_RT_MAX_PLAIN_LENGTH: c_long = 16384;
/// Both Suite B flags.
const SSL_CERT_FLAG_SUITEB_128_LOS: c_long = 0x30000;

/// `ssl_set_version_bound` on a TLS method, for one bound. `Some(true)` sets the bound, `Some(false)`
/// accepts the version and ignores it, as OpenSSL does for a DTLS version, and `None` refuses it. From
/// OpenSSL 4.0, SSLv3 is refused.
pub(crate) fn tls_version_bound(version: c_long) -> Option<bool> {
    let lowest_tls: c_long = match crate::libcrypto::version() >= 0x4000_0000 {
        true => 0x0301,
        false => 0x0300,
    };
    match version {
        0 => Some(true),
        _ if (lowest_tls..=0x0304).contains(&version) => Some(true),
        _ if is_dtls_version(version) => Some(false),
        _ => None,
    }
}

/// Whether `SSL_CTX_set_min_proto_version` and its relatives accept `new` beside the `other` bound.
/// `Some(false)` is accepted and ignored, as OpenSSL does for DTLS versions. Mixing DTLS and TLS is
/// refused, as `ssl_check_allowed_versions` does. An empty range is accepted, and fails the handshake.
pub(crate) fn version_bound(new: c_long, other: c_long) -> Option<bool> {
    match tls_version_bound(new)? {
        true => (!is_dtls_version(other)).then_some(true),
        false => (other == 0).then_some(false),
    }
}

fn is_dtls_version(v: c_long) -> bool {
    v == 0x0100 || v >> 8 == 0xfe
}

fn mode_set(current: &mut c_long, larg: c_long) -> c_long {
    *current |= larg;
    *current
}

fn mode_clear(current: &mut c_long, larg: c_long) -> c_long {
    *current &= !larg;
    *current
}

fn set_max_cert_list(current: &mut c_long, larg: c_long) -> c_long {
    if larg < 0 {
        return 0;
    }
    let old = *current;
    *current = larg;
    old
}

fn set_max_send_fragment(max_send: &mut usize, split_send: &mut usize, larg: c_long) -> c_long {
    if !(512..=SSL3_RT_MAX_PLAIN_LENGTH).contains(&larg) {
        return 0;
    }
    *max_send = larg as usize;
    if *max_send < *split_send {
        *split_send = *max_send;
    }
    1
}

fn set_split_send_fragment(max_send: usize, split_send: &mut usize, larg: c_long) -> c_long {
    if larg <= 0 || (larg as usize) > max_send {
        return 0;
    }
    *split_send = larg as usize;
    1
}

fn set_max_pipelines(
    current: &mut c_long,
    read_ahead: Option<&mut c_long>,
    larg: c_long,
) -> c_long {
    if !(1..=SSL_MAX_PIPELINES).contains(&larg) {
        return 0;
    }
    *current = larg;
    if larg > 1 {
        if let Some(read_ahead) = read_ahead {
            *read_ahead = 1;
        }
    }
    1
}

/// `SSL_CTX_set1_client_certificate_types`. rustls always asks for `rsa_sign` (1) and
/// `ecdsa_sign` (64), so only a list of exactly those can be honoured. An empty list
/// restores the default.
fn client_cert_types(parg: *mut c_void, larg: c_long) -> Result<Option<Vec<u8>>, Error> {
    if parg.is_null() || larg <= 0 {
        return Ok(None);
    }
    let types = unsafe { core::slice::from_raw_parts(parg as *const u8, largest_usize(larg)) };
    if types.contains(&1) && types.contains(&64) && types.iter().all(|t| *t == 1 || *t == 64) {
        Ok(Some(types.to_vec()))
    } else {
        Err(Error::not_supported(
            "this list of client certificate types",
        ))
    }
}

fn write_ptr<T>(parg: *mut c_void, value: T) -> bool {
    if parg.is_null() {
        return false;
    }
    unsafe { ptr::write(parg as *mut T, value) };
    true
}

fn group_from_ec_key(parg: *mut c_void) -> Result<&'static dyn SupportedKxGroup, Error> {
    if parg.is_null() {
        return Err(Error::null_pointer());
    }
    let nid = unsafe { evp_pkey::curve_of_ec_key(parg.cast()) }
        .ok_or_else(|| Error::not_supported("EC_KEY without group"))?;
    ctrl_support::group_from_nid(nid)
}

/// # Safety
/// `parg` is null, or an `X509_STORE` that the caller keeps if `up_ref` is set, and gives to us
/// if it is not.
unsafe fn set_verify_store(
    slot: &mut Option<OwnedX509Store>,
    parg: *mut c_void,
    up_ref: bool,
) -> c_long {
    if parg.is_null() {
        *slot = None;
    } else if up_ref {
        // SAFETY: `parg` is not null here, and the caller keeps its reference.
        *slot = Some(unsafe { OwnedX509Store::new_incref(parg as *mut X509_STORE) });
    } else {
        // SAFETY: `parg` is not null here, and the caller gives us its reference.
        *slot = Some(unsafe { OwnedX509Store::new(parg as *mut X509_STORE) });
    }
    1
}

fn get_key_store(slot: &Option<OwnedX509Store>, parg: *mut c_void) -> c_long {
    let value = slot
        .as_ref()
        .map(|s| s.pointer())
        .unwrap_or(ptr::null_mut());
    write_ptr(parg, value) as c_long
}

/// # Safety
/// `parg` is not null. It is a stack that the caller keeps if `up_ref` is set, and gives to us
/// if it is not.
unsafe fn chain_tail_from_stack(parg: *mut c_void, up_ref: bool) -> Vec<CertificateDer<'static>> {
    // `new_copy` uprefs the items and duplicates the stack; `new` adopts
    // ownership. Both convert to DER and then drop our stack reference, which
    // is what set1_chain (copies) and set0_chain (takes ownership) need.
    let stack = if up_ref {
        // SAFETY: `parg` is not null, and the caller keeps the stack.
        unsafe { OwnedX509Stack::new_copy(parg as *mut stack_st_X509) }
    } else {
        // SAFETY: `parg` is not null, and the caller gives the stack to us.
        unsafe { OwnedX509Stack::new(parg as *mut stack_st_X509) }
    };
    stack.to_rustls()
}

/// # Safety
/// `parg` is null, or an `X509` that the caller gives to us if `donate` is set, and keeps if it is
/// not.
unsafe fn x509_der_from_ptr(
    parg: *mut c_void,
    donate: bool,
) -> Result<CertificateDer<'static>, Error> {
    if parg.is_null() {
        return Err(Error::null_pointer());
    }
    let x509 = if donate {
        // SAFETY: `parg` is not null here, and the caller gives us its reference.
        // Takes ownership of the caller's reference.
        unsafe { OwnedX509::new(parg as *mut X509) }
    } else {
        // SAFETY: `parg` is not null here, and the caller keeps its reference.
        unsafe { OwnedX509::new_incref(parg as *mut X509) }
    };
    Ok(CertificateDer::from(x509.der_bytes()))
}

/// ML-KEM, alone or in a hybrid, only exists in TLS 1.3.
fn group_allowed(group: NamedGroup, version: ProtocolVersion) -> bool {
    version == ProtocolVersion::TLSv1_3
        || !matches!(u16::from(group), 0x0200..=0x0202 | 0x11eb..=0x11ed)
}

fn shared_groups(ssl: &crate::Ssl) -> Vec<NamedGroup> {
    if !ssl.is_server() {
        return Vec::new();
    }
    if ssl.peer_groups.is_empty() {
        return Vec::new();
    }
    let ours: Vec<NamedGroup> = ssl.groups.iter().map(|g| g.name()).collect();
    let version = ssl.conn().and_then(|c| c.protocol_version());
    let mut out = Vec::new();
    let prefer_ours = ssl.raw_options & SSL_OP_CIPHER_SERVER_PREFERENCE != 0;
    if prefer_ours {
        for group in &ours {
            if ssl.peer_groups.contains(group)
                && version.map(|v| group_allowed(*group, v)).unwrap_or(true)
                && !out.contains(group)
            {
                out.push(*group);
            }
        }
    } else {
        for group in &ssl.peer_groups {
            if ours.contains(group)
                && version.map(|v| group_allowed(*group, v)).unwrap_or(true)
                && !out.contains(group)
            {
                out.push(*group);
            }
        }
    }
    out
}

entry! {
    pub fn _SSL_CTX_set_tlsext_ticket_key_evp_cb(
        ctx: *mut SSL_CTX,
        fp: crate::ticket::TicketKeyEvpCb,
    ) -> c_int {
        let ctx = try_clone_arc!(ctx);
        if let Ok(mut state) = ctx.get().ticket_state.lock() {
            state.evp_cb = fp;
        }
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_CTX_ctrl(ctx: *mut SSL_CTX, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long {
        let raw_ctx = ctx;
        if ctx.is_null() {
            // OpenSSL 3.5+ syntax checks a signature algorithm list without a context.
            return match cmd {
                SSL_CTRL_SET_SIGALGS_LIST | SSL_CTRL_SET_CLIENT_SIGALGS_LIST if !parg.is_null() => {
                    let list = unsafe { CStr::from_ptr(parg as *const c_char) };
                    list.to_str()
                        .is_ok_and(|s| ctrl_support::parse_sigalg_list(s).is_ok())
                        as c_long
                }
                _ => 0,
            };
        }
        let ctx = try_clone_arc!(ctx);
        match cmd {
            SSL_CTRL_GET_READ_AHEAD => ctx.get().read_ahead,
            SSL_CTRL_SET_READ_AHEAD => {
                let mut c = ctx.get_mut();
                let old = c.read_ahead;
                c.read_ahead = larg;
                old
            }
            SSL_CTRL_SET_MSG_CALLBACK_ARG => {
                ctx.get_mut().msg_callback_arg = parg;
                1
            }
            SSL_CTRL_GET_MAX_CERT_LIST => ctx.get().max_cert_list,
            SSL_CTRL_SET_MAX_CERT_LIST => {
                let mut c = ctx.get_mut();
                set_max_cert_list(&mut c.max_cert_list, larg)
            }
            SSL_CTRL_SET_SESS_CACHE_SIZE => {
                if larg < 0 {
                    return 0;
                }
                ctx.get_mut().set_session_cache_size(larg as usize) as c_long
            }
            SSL_CTRL_GET_SESS_CACHE_SIZE => ctx.get().get_session_cache_size() as c_long,
            SSL_CTRL_SET_SESS_CACHE_MODE => {
                ctx.get_mut().set_session_cache_mode(larg as u32) as c_long
            }
            SSL_CTRL_GET_SESS_CACHE_MODE => ctx.get().caches.get_mode() as c_long,
            SSL_CTRL_SESS_NUMBER => ctx.get().caches.number() as c_long,
            SSL_CTRL_SESS_CONNECT
            | SSL_CTRL_SESS_CONNECT_GOOD
            | SSL_CTRL_SESS_ACCEPT
            | SSL_CTRL_SESS_ACCEPT_GOOD
            | SSL_CTRL_SESS_HIT
            | SSL_CTRL_SESS_CB_HIT
            | SSL_CTRL_SESS_MISSES
            | SSL_CTRL_SESS_TIMEOUTS
            | SSL_CTRL_SESS_CACHE_FULL => {
                let stats = ctx.get().caches.stats();
                let counter = match cmd {
                    SSL_CTRL_SESS_CONNECT => &stats.connect,
                    SSL_CTRL_SESS_CONNECT_GOOD => &stats.connect_good,
                    SSL_CTRL_SESS_ACCEPT => &stats.accept,
                    SSL_CTRL_SESS_ACCEPT_GOOD => &stats.accept_good,
                    SSL_CTRL_SESS_HIT => &stats.hits,
                    SSL_CTRL_SESS_CB_HIT => &stats.cb_hits,
                    SSL_CTRL_SESS_MISSES => &stats.misses,
                    SSL_CTRL_SESS_TIMEOUTS => &stats.timeouts,
                    _ => &stats.cache_full,
                };
                counter.load(Ordering::Relaxed) as c_long
            }
            // rustls does not renegotiate.
            SSL_CTRL_SESS_CONNECT_RENEGOTIATE | SSL_CTRL_SESS_ACCEPT_RENEGOTIATE => 0,
            SSL_CTRL_MODE => {
                let mut c = ctx.get_mut();
                mode_set(&mut c.modes, larg)
            }
            SSL_CTRL_CLEAR_MODE => {
                let mut c = ctx.get_mut();
                mode_clear(&mut c.modes, larg)
            }
            SSL_CTRL_SET_MAX_SEND_FRAGMENT => {
                let mut c = ctx.get_mut();
                let c = &mut *c;
                set_max_send_fragment(&mut c.max_send_fragment, &mut c.split_send_fragment, larg)
            }
            SSL_CTRL_SET_SPLIT_SEND_FRAGMENT => {
                let mut c = ctx.get_mut();
                set_split_send_fragment(c.max_send_fragment, &mut c.split_send_fragment, larg)
            }
            SSL_CTRL_SET_MAX_PIPELINES => {
                let mut c = ctx.get_mut();
                let c = &mut *c;
                set_max_pipelines(&mut c.max_pipelines, None, larg)
            }
            SSL_CTRL_CERT_FLAGS => {
                // Suite B would restrict what may be negotiated, which we cannot promise.
                // `SSL_CERT_FLAG_TLS_STRICT` only adds checks on our own chain.
                let mut c = ctx.get_mut();
                if larg & SSL_CERT_FLAG_SUITEB_128_LOS != 0 {
                    // Applications rarely look at the result, so connecting fails too.
                    c.refused_settings.set("Suite B mode", true);
                    Error::not_supported("Suite B mode").raise();
                    return 0;
                }
                c.cert_flags |= larg as u32;
                c.cert_flags as c_long
            }
            SSL_CTRL_CLEAR_CERT_FLAGS => {
                let mut c = ctx.get_mut();
                if larg & SSL_CERT_FLAG_SUITEB_128_LOS != 0 {
                    c.refused_settings.set("Suite B mode", false);
                }
                c.cert_flags &= !(larg as u32);
                c.cert_flags as c_long
            }
            SSL_CTRL_SET_MIN_PROTO_VERSION => {
                let mut c = ctx.get_mut();
                let other = c.get_max_protocol_version() as c_long;
                match version_bound(larg, other) {
                    Some(true) => c.set_min_protocol_version(larg as u16),
                    Some(false) => {}
                    None => return 0,
                }
                1
            }
            SSL_CTRL_GET_MIN_PROTO_VERSION => ctx.get().get_min_protocol_version() as c_long,
            SSL_CTRL_SET_MAX_PROTO_VERSION => {
                let mut c = ctx.get_mut();
                let other = c.get_min_protocol_version() as c_long;
                match version_bound(larg, other) {
                    Some(true) => c.set_max_protocol_version(larg as u16),
                    Some(false) => {}
                    None => return 0,
                }
                1
            }
            SSL_CTRL_GET_MAX_PROTO_VERSION => ctx.get().get_max_protocol_version() as c_long,
            SSL_CTRL_SET_TMP_DH => {
                if parg.is_null() {
                    return Error::null_pointer().raise().into();
                }
                1
            }
            SSL_CTRL_SET_TMP_DH_CB => {
                Error::bad_data("SSL_CTRL_SET_TMP_DH_CB on SSL_CTX_ctrl").raise();
                0
            }
            SSL_CTRL_SET_DH_AUTO => 1,
            SSL_CTRL_SET_TMP_ECDH => {
                let group = match group_from_ec_key(parg) {
                    Ok(group) => group,
                    Err(e) => return e.raise().into(),
                };
                let mut c = ctx.get_mut();
                c.groups = vec![group];
                c.group_tuples = vec![0];
                c.group_shares.clear();
                1
            }
            SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG => {
                ctx.get_mut().set_servername_callback_context(parg);
                1
            }
            SSL_CTRL_SET_TLSEXT_TICKET_KEYS | SSL_CTRL_GET_TLSEXT_TICKET_KEYS => {
                let tick_keylen = TICKET_KEYS_LEN as c_long;
                if parg.is_null() {
                    return tick_keylen;
                }
                if larg != tick_keylen {
                    Error::bad_data("invalid ticket keys length").raise();
                    return 0;
                }
                let slice =
                    unsafe { core::slice::from_raw_parts_mut(parg as *mut u8, TICKET_KEYS_LEN) };
                if let Ok(mut state) = ctx.get().ticket_state.lock() {
                    if cmd == SSL_CTRL_SET_TLSEXT_TICKET_KEYS {
                        state.keys.copy_from_slice(slice);
                        state.keys_usable = true;
                    } else {
                        slice.copy_from_slice(&state.keys);
                    }
                    1
                } else {
                    0
                }
            }
            SSL_CTRL_GET_TLSEXT_STATUS_REQ_TYPE => ctx.get().status_type as c_long,
            SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE => {
                ctx.get_mut().status_type = larg as c_int;
                1
            }
            SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG => {
                ctx.get_mut().status_arg = parg;
                1
            }
            SSL_CTRL_GET_TLSEXT_STATUS_REQ_CB_ARG => {
                write_ptr(parg, ctx.get().status_arg) as c_long
            }
            SSL_CTRL_GET_TLSEXT_STATUS_REQ_CB => {
                let cb = ctx.get().status_cb;
                let raw = cb
                    .map(|f| f as *const () as *mut c_void)
                    .unwrap_or(ptr::null_mut());
                write_ptr(parg, raw) as c_long
            }
            SSL_CTRL_SET_GROUPS => {
                let nids = unsafe {
                    if parg.is_null() || larg < 0 {
                        return Error::null_pointer().raise().into();
                    }
                    core::slice::from_raw_parts(parg as *const c_int, largest_usize(larg))
                };
                match ctrl_support::parse_group_nids(nids) {
                    Ok(ParsedGroups {
                        groups,
                        tuples,
                        shares,
                    }) => {
                        let mut c = ctx.get_mut();
                        c.groups = groups;
                        c.group_tuples = tuples;
                        c.group_shares = shares;
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_GROUPS_LIST => {
                let s = try_str!(parg as *const c_char);
                match ctrl_support::parse_group_list(s) {
                    // with `larg` of 1, OpenSSL 3.5+ only checks the syntax
                    Ok(_) if larg == 1 => 1,
                    Ok(ParsedGroups {
                        groups,
                        tuples,
                        shares,
                    }) => {
                        let mut c = ctx.get_mut();
                        c.groups = groups;
                        c.group_tuples = tuples;
                        c.group_shares = shares;
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_SIGALGS => {
                let nids = unsafe {
                    if parg.is_null() || larg < 0 {
                        return Error::null_pointer().raise().into();
                    }
                    core::slice::from_raw_parts(parg as *const c_int, largest_usize(larg))
                };
                match ctrl_support::parse_sigalg_nids(nids) {
                    Ok(list) => {
                        ctx.get_mut().sigalgs = Some(list);
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_SIGALGS_LIST => {
                let s = try_str!(parg as *const c_char);
                match ctrl_support::parse_sigalg_list(s) {
                    Ok(list) => {
                        ctx.get_mut().sigalgs = Some(list);
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_CLIENT_SIGALGS => {
                let nids = unsafe {
                    if parg.is_null() || larg < 0 {
                        return Error::null_pointer().raise().into();
                    }
                    core::slice::from_raw_parts(parg as *const c_int, largest_usize(larg))
                };
                match ctrl_support::parse_sigalg_nids(nids) {
                    Ok(list) => {
                        ctx.get_mut().client_sigalgs = Some(list);
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_CLIENT_SIGALGS_LIST => {
                let s = try_str!(parg as *const c_char);
                match ctrl_support::parse_sigalg_list(s) {
                    Ok(list) => {
                        ctx.get_mut().client_sigalgs = Some(list);
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_CLIENT_CERT_TYPES => match client_cert_types(parg, larg) {
                Ok(types) => {
                    ctx.get_mut().client_cert_types = types;
                    1
                }
                Err(e) => e.raise().into(),
            },
            SSL_CTRL_BUILD_CERT_CHAIN => Error::not_supported("SSL_CTX_build_cert_chain")
                .raise()
                .into(),
            SSL_CTRL_SET_VERIFY_CERT_STORE => {
                let mut c = ctx.get_mut();
                // SAFETY: `parg` is null or an X509_STORE, as `SSL_CTX_ctrl` passes it here.
                unsafe { set_verify_store(&mut c.verify_store, parg, larg != 0) }
            }
            SSL_CTRL_SET_CHAIN_CERT_STORE => {
                let mut c = ctx.get_mut();
                // SAFETY: `parg` is null or an X509_STORE, as `SSL_CTX_ctrl` passes it here.
                unsafe { set_verify_store(&mut c.chain_store, parg, larg != 0) }
            }
            SSL_CTRL_GET_VERIFY_CERT_STORE => get_key_store(&ctx.get().verify_store, parg),
            SSL_CTRL_GET_CHAIN_CERT_STORE => get_key_store(&ctx.get().chain_store, parg),
            SSL_CTRL_EXTRA_CHAIN_CERT => {
                if parg.is_null() {
                    return Error::null_pointer().raise().into();
                }
                let mut c = ctx.get_mut();
                let stack = c
                    .extra_chain_certs
                    .get_or_insert_with(OwnedX509Stack::empty);
                // Takes ownership of the caller's X509 reference.
                c_long::from(unsafe { stack::push(stack.pointer(), parg) })
            }
            SSL_CTRL_GET_EXTRA_CHAIN_CERTS => {
                let mut c = ctx.get_mut();
                let stack = if c.extra_chain_certs.is_some() || larg != 0 {
                    c.extra_chain_certs
                        .as_ref()
                        .map(|s| s.pointer())
                        .unwrap_or(ptr::null_mut())
                } else {
                    c.auth_keys.current_chain_tail_stack()
                };
                write_ptr(parg, stack) as c_long
            }
            SSL_CTRL_CLEAR_EXTRA_CHAIN_CERTS => {
                ctx.get_mut().extra_chain_certs = None;
                1
            }
            SSL_CTRL_CHAIN => {
                if parg.is_null() {
                    match ctx.get_mut().auth_keys.clear_certificate_chain_tail() {
                        Ok(()) => 1,
                        Err(e) => e.raise().into(),
                    }
                } else {
                    // SAFETY: `parg` is not null here, and it is the stack the C caller passes.
                    let chain = unsafe { chain_tail_from_stack(parg, larg != 0) };
                    let ders: Vec<&[u8]> = chain.iter().map(|c| c.as_ref()).collect();
                    if let Err(e) =
                        security::check_ca(security::LoadTarget::Ctx(raw_ctx.cast_const()), &ders)
                    {
                        return e.raise().into();
                    }
                    match ctx.get_mut().auth_keys.stage_certificate_chain_tail(chain) {
                        Ok(()) => 1,
                        Err(e) => e.raise().into(),
                    }
                }
            }
            SSL_CTRL_CHAIN_CERT => {
                // SAFETY: `parg` is null, or an X509 that the C caller passes for this control.
                let der = match unsafe { x509_der_from_ptr(parg, larg == 0) } {
                    Ok(der) => der,
                    Err(e) => return e.raise().into(),
                };
                if let Err(e) = security::check_ca(
                    security::LoadTarget::Ctx(raw_ctx.cast_const()),
                    &[der.as_ref()],
                ) {
                    return e.raise().into();
                }
                match ctx.get_mut().auth_keys.add_certificate_chain_tail(der) {
                    Ok(()) => 1,
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_GET_CHAIN_CERTS => {
                let stack = ctx.get_mut().auth_keys.current_chain_tail_stack();
                write_ptr(parg, stack) as c_long
            }
            SSL_CTRL_SELECT_CURRENT_CERT => {
                if parg.is_null() {
                    return 0;
                }
                // SAFETY: `parg` is not null (checked above), and the caller keeps its reference.
                let x509 = unsafe { OwnedX509::new_incref(parg as *mut X509) };
                ctx.get_mut()
                    .auth_keys
                    .select_current_cert(&x509.der_bytes()) as c_long
            }
            SSL_CTRL_SET_CURRENT_CERT => {
                if larg == SSL_CERT_SET_FIRST || larg == SSL_CERT_SET_NEXT {
                    ctx.get_mut().auth_keys.set_current_cert_first_next(larg) as c_long
                } else {
                    0
                }
            }
            SSL_CTRL_GET0_IMPLEMENTED_GROUPS => {
                if parg.is_null() {
                    return 0;
                }
                let max = ctx.get().get_max_protocol_version();
                let names =
                    ctrl_support::implemented_group_names(larg != 0, max == 0 || max >= 0x0304);
                let ok = names
                    .iter()
                    .all(|name| unsafe { stack::push(parg, name.as_ptr().cast()) });
                c_long::from(ok)
            }
            _ => {
                log::warn!("unimplemented SSL_CTX_ctrl(..., {cmd}, {larg}, ...)");
                0
            }
        }
    }
}

fn largest_usize(v: c_long) -> usize {
    usize::try_from(v).unwrap_or(0)
}

entry! {
    pub fn _SSL_CTX_callback_ctrl(ctx: *mut SSL_CTX, cmd: c_int, fp: SSL_CTX_any_func) -> c_long {
        let ctx = try_clone_arc!(ctx);

        match cmd {
            SSL_CTRL_SET_TLSEXT_SERVERNAME_CB => {
                // safety: same layout
                let fp = unsafe {
                    mem::transmute::<SSL_CTX_any_func, SSL_CTX_servername_callback_func>(fp)
                };
                ctx.get_mut().set_servername_callback(fp);
                1
            }
            SSL_CTRL_SET_TLSEXT_TICKET_KEY_CB => {
                // safety: same layout
                let fp = unsafe { mem::transmute::<SSL_CTX_any_func, TicketKeyCb>(fp) };
                if let Ok(mut state) = ctx.get().ticket_state.lock() {
                    state.legacy_cb = fp;
                }
                1
            }
            SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB => {
                // safety: same layout
                let fp = unsafe { mem::transmute::<SSL_CTX_any_func, ctrl_support::StatusCb>(fp) };
                ctx.get_mut().status_cb = fp;
                1
            }
            SSL_CTRL_SET_MSG_CALLBACK => {
                // safety: same layout
                let fp = unsafe { mem::transmute::<SSL_CTX_any_func, SSL_CTX_msg_cb_func>(fp) };
                ctx.get_mut().msg_callback = fp;
                1
            }
            SSL_CTRL_SET_TMP_DH_CB => 1,
            SSL_CTRL_SET_NOT_RESUMABLE_SESS_CB => {
                let in_use = fp.is_some();
                ctx.get_mut()
                    .refused_settings
                    .set("not resumable session callback", in_use);
                if in_use {
                    Error::not_supported("not resumable session callback").raise();
                    0
                } else {
                    1
                }
            }
            _ => 0,
        }
    }
}

entry! {
    pub fn _SSL_callback_ctrl(ssl: *mut SSL, cmd: c_int, fp: SSL_CTX_any_func) -> c_long {
        let ssl = try_clone_arc!(ssl);
        match cmd {
            SSL_CTRL_SET_MSG_CALLBACK => {
                // safety: same layout
                let fp = unsafe { mem::transmute::<SSL_CTX_any_func, SSL_CTX_msg_cb_func>(fp) };
                ssl.get_mut().msg_callback = fp;
                1
            }
            SSL_CTRL_SET_TMP_DH_CB => 1,
            SSL_CTRL_SET_TLSEXT_DEBUG_CB => 1,
            SSL_CTRL_SET_NOT_RESUMABLE_SESS_CB => {
                let in_use = fp.is_some();
                ssl.get_mut()
                    .refused_settings
                    .set("not resumable session callback", in_use);
                if in_use {
                    Error::not_supported("not resumable session callback").raise();
                    0
                } else {
                    1
                }
            }
            _ => 0,
        }
    }
}

entry! {
    pub fn _SSL_ctrl(ssl: *mut SSL, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long {
        let raw_ssl = ssl;
        let ssl = try_clone_arc!(ssl);
        match cmd {
            SSL_CTRL_GET_READ_AHEAD => ssl.get().read_ahead,
            SSL_CTRL_SET_READ_AHEAD => {
                let mut s = ssl.get_mut();
                let old = s.read_ahead;
                s.read_ahead = larg;
                old
            }
            SSL_CTRL_SET_MSG_CALLBACK_ARG => {
                ssl.get_mut().msg_callback_arg = parg;
                1
            }
            SSL_CTRL_MODE => {
                let mut s = ssl.get_mut();
                mode_set(&mut s.modes, larg)
            }
            SSL_CTRL_CLEAR_MODE => {
                let mut s = ssl.get_mut();
                mode_clear(&mut s.modes, larg)
            }
            SSL_CTRL_GET_MAX_CERT_LIST => ssl.get().max_cert_list,
            SSL_CTRL_SET_MAX_CERT_LIST => {
                let mut s = ssl.get_mut();
                set_max_cert_list(&mut s.max_cert_list, larg)
            }
            SSL_CTRL_SET_MAX_SEND_FRAGMENT => {
                let mut s = ssl.get_mut();
                let s = &mut *s;
                let set = set_max_send_fragment(
                    &mut s.max_send_fragment,
                    &mut s.split_send_fragment,
                    larg,
                );
                if set == 1 {
                    s.apply_record_size();
                }
                set
            }
            SSL_CTRL_SET_SPLIT_SEND_FRAGMENT => {
                let mut s = ssl.get_mut();
                set_split_send_fragment(s.max_send_fragment, &mut s.split_send_fragment, larg)
            }
            SSL_CTRL_SET_MAX_PIPELINES => {
                let mut s = ssl.get_mut();
                let s = &mut *s;
                set_max_pipelines(&mut s.max_pipelines, Some(&mut s.read_ahead), larg)
            }
            SSL_CTRL_GET_RI_SUPPORT => {
                if ssl.get().conn().is_some() {
                    1
                } else {
                    0
                }
            }
            SSL_CTRL_SET_RETRY_VERIFY => {
                Error::not_supported("SSL_set_retry_verify").raise();
                0
            }
            SSL_CTRL_CERT_FLAGS => {
                // Suite B would restrict what may be negotiated, which we cannot promise.
                // `SSL_CERT_FLAG_TLS_STRICT` only adds checks on our own chain.
                let mut s = ssl.get_mut();
                if larg & SSL_CERT_FLAG_SUITEB_128_LOS != 0 {
                    // Applications rarely look at the result, so connecting fails too.
                    s.refused_settings.set("Suite B mode", true);
                    Error::not_supported("Suite B mode").raise();
                    return 0;
                }
                s.cert_flags |= larg as u32;
                s.cert_flags as c_long
            }
            SSL_CTRL_CLEAR_CERT_FLAGS => {
                let mut s = ssl.get_mut();
                if larg & SSL_CERT_FLAG_SUITEB_128_LOS != 0 {
                    s.refused_settings.set("Suite B mode", false);
                }
                s.cert_flags &= !(larg as u32);
                s.cert_flags as c_long
            }
            SSL_CTRL_GET_RAW_CIPHERLIST => {
                let s = ssl.get();
                if parg.is_null() {
                    return 2;
                }
                if s.raw_client_ciphers.is_empty() {
                    return 0;
                }
                let ptr = s.raw_client_ciphers.as_ptr();
                write_ptr(parg, ptr);
                s.raw_client_ciphers.len() as c_long
            }
            SSL_CTRL_GET_EXTMS_SUPPORT => {
                let s = ssl.get();
                match s.conn() {
                    // rustls does not say whether TLS1.2 used it, so do not claim so.
                    Some(conn) if !conn.is_handshaking() => 0,
                    _ => -1,
                }
            }
            SSL_CTRL_SET_MIN_PROTO_VERSION => {
                let mut s = ssl.get_mut();
                let other = s.get_max_protocol_version() as c_long;
                match version_bound(larg, other) {
                    Some(true) => s.set_min_protocol_version(larg as u16),
                    Some(false) => {}
                    None => return 0,
                }
                1
            }
            SSL_CTRL_GET_MIN_PROTO_VERSION => ssl.get().get_min_protocol_version() as c_long,
            SSL_CTRL_SET_MAX_PROTO_VERSION => {
                let mut s = ssl.get_mut();
                let other = s.get_min_protocol_version() as c_long;
                match version_bound(larg, other) {
                    Some(true) => s.set_max_protocol_version(larg as u16),
                    Some(false) => {}
                    None => return 0,
                }
                1
            }
            SSL_CTRL_GET_MAX_PROTO_VERSION => ssl.get().get_max_protocol_version() as c_long,
            SSL_CTRL_SET_TMP_DH => {
                if parg.is_null() {
                    return Error::null_pointer().raise().into();
                }
                1
            }
            SSL_CTRL_SET_DH_AUTO => 1,
            SSL_CTRL_SET_TMP_ECDH => {
                let group = match group_from_ec_key(parg) {
                    Ok(group) => group,
                    Err(e) => return e.raise().into(),
                };
                let mut s = ssl.get_mut();
                s.groups = vec![group];
                s.group_tuples = vec![0];
                s.group_shares.clear();
                1
            }
            SSL_CTRL_SET_TLSEXT_HOSTNAME => {
                if larg != 0 {
                    Error::bad_data("invalid server name type").raise();
                    return 0;
                }
                if parg.is_null() {
                    let mut s = ssl.get_mut();
                    s.sni_server_name = None;
                    s.sni_host = None;
                    s.server_name = None;
                    return 1;
                }
                let host = try_str!(parg as *const c_char);
                if host.is_empty() || host.len() > 255 {
                    Error::bad_data("invalid server name").raise();
                    return 0;
                }
                if ssl.get_mut().set_sni_hostname(host) {
                    1
                } else {
                    Error::bad_data("invalid server name").raise();
                    0
                }
            }
            SSL_CTRL_SET_TLSEXT_DEBUG_ARG => {
                ssl.get_mut().debug_arg = parg;
                1
            }
            SSL_CTRL_GET_TLSEXT_STATUS_REQ_TYPE => ssl.get().status_type as c_long,
            SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE => {
                ssl.get_mut().status_type = larg as c_int;
                1
            }
            SSL_CTRL_GET_TLSEXT_STATUS_REQ_EXTS => write_ptr(parg, ssl.get().status_exts) as c_long,
            SSL_CTRL_SET_TLSEXT_STATUS_REQ_EXTS => {
                ssl.get_mut().status_exts = parg;
                1
            }
            SSL_CTRL_GET_TLSEXT_STATUS_REQ_IDS => write_ptr(parg, ssl.get().status_ids) as c_long,
            SSL_CTRL_SET_TLSEXT_STATUS_REQ_IDS => {
                ssl.get_mut().status_ids = parg;
                1
            }
            SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP => {
                let (ptr, len) = ssl.get().ocsp_resp.get();
                if !write_ptr(parg, ptr) {
                    return 0;
                }
                if len == 0 || len > c_long::MAX as usize {
                    -1
                } else {
                    len as c_long
                }
            }
            SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP => {
                if parg.is_null() {
                    ssl.get_mut().ocsp_resp.take_raw(ptr::null_mut(), 0);
                } else if larg < 0 {
                    return 0;
                } else {
                    ssl.get_mut()
                        .ocsp_resp
                        .take_raw(parg as *mut c_uchar, larg as usize);
                }
                1
            }
            SSL_CTRL_CHAIN => {
                if parg.is_null() {
                    match ssl.get_mut().auth_keys.clear_certificate_chain_tail() {
                        Ok(()) => 1,
                        Err(e) => e.raise().into(),
                    }
                } else {
                    // SAFETY: `parg` is not null here, and it is the stack the C caller passes.
                    let chain = unsafe { chain_tail_from_stack(parg, larg != 0) };
                    let ders: Vec<&[u8]> = chain.iter().map(|c| c.as_ref()).collect();
                    if let Err(e) =
                        security::check_ca(security::LoadTarget::Ssl(raw_ssl.cast_const()), &ders)
                    {
                        return e.raise().into();
                    }
                    match ssl.get_mut().auth_keys.stage_certificate_chain_tail(chain) {
                        Ok(()) => 1,
                        Err(e) => e.raise().into(),
                    }
                }
            }
            SSL_CTRL_CHAIN_CERT => {
                // SAFETY: `parg` is null, or an X509 that the C caller passes for this control.
                let der = match unsafe { x509_der_from_ptr(parg, larg == 0) } {
                    Ok(der) => der,
                    Err(e) => return e.raise().into(),
                };
                if let Err(e) = security::check_ca(
                    security::LoadTarget::Ssl(raw_ssl.cast_const()),
                    &[der.as_ref()],
                ) {
                    return e.raise().into();
                }
                match ssl.get_mut().auth_keys.add_certificate_chain_tail(der) {
                    Ok(()) => 1,
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_GET_CHAIN_CERTS => {
                let stack = ssl.get_mut().auth_keys.current_chain_tail_stack();
                write_ptr(parg, stack) as c_long
            }
            SSL_CTRL_SELECT_CURRENT_CERT => {
                if parg.is_null() {
                    return 0;
                }
                // SAFETY: `parg` is not null (checked above), and the caller keeps its reference.
                let x509 = unsafe { OwnedX509::new_incref(parg as *mut X509) };
                ssl.get_mut()
                    .auth_keys
                    .select_current_cert(&x509.der_bytes()) as c_long
            }
            SSL_CTRL_SET_CURRENT_CERT => {
                if larg == SSL_CERT_SET_SERVER {
                    let done = ssl
                        .get()
                        .conn()
                        .map(|conn| !conn.is_handshaking())
                        .unwrap_or(false);
                    let is_server = ssl.get().is_server();
                    let has_cert = !ssl.get().get_certificate().is_null();
                    if is_server && done && has_cert {
                        1
                    } else {
                        0
                    }
                } else if larg == SSL_CERT_SET_FIRST || larg == SSL_CERT_SET_NEXT {
                    ssl.get_mut().auth_keys.set_current_cert_first_next(larg) as c_long
                } else {
                    0
                }
            }
            SSL_CTRL_GET_GROUPS => {
                let s = ssl.get();
                let len = s.peer_groups.len();
                if !parg.is_null() && len > 0 {
                    let out = unsafe { core::slice::from_raw_parts_mut(parg as *mut c_int, len) };
                    for (slot, group) in out.iter_mut().zip(s.peer_groups.iter()) {
                        *slot = named_group_to_nid(*group).unwrap_or(NID_undef);
                    }
                }
                len as c_long
            }
            SSL_CTRL_SET_GROUPS => {
                let nids = unsafe {
                    if parg.is_null() || larg < 0 {
                        return Error::null_pointer().raise().into();
                    }
                    core::slice::from_raw_parts(parg as *const c_int, largest_usize(larg))
                };
                match ctrl_support::parse_group_nids(nids) {
                    Ok(ParsedGroups {
                        groups,
                        tuples,
                        shares,
                    }) => {
                        let mut s = ssl.get_mut();
                        s.groups = groups;
                        s.group_tuples = tuples;
                        s.group_shares = shares;
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_GROUPS_LIST => {
                let text = try_str!(parg as *const c_char);
                match ctrl_support::parse_group_list(text) {
                    // with `larg` of 1, OpenSSL 3.5+ only checks the syntax
                    Ok(_) if larg == 1 => 1,
                    Ok(ParsedGroups {
                        groups,
                        tuples,
                        shares,
                    }) => {
                        let mut s = ssl.get_mut();
                        s.groups = groups;
                        s.group_tuples = tuples;
                        s.group_shares = shares;
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_GET_SHARED_GROUP => {
                let s = ssl.get();
                let shared = shared_groups(&s);
                if larg == -1 {
                    shared.len() as c_long
                } else if larg < 0 {
                    0
                } else if let Some(group) = shared.get(larg as usize) {
                    named_group_to_nid(*group).unwrap_or(0) as c_long
                } else {
                    NID_undef as c_long
                }
            }
            SSL_CTRL_GET_NEGOTIATED_GROUP => ssl
                .get()
                .get_negotiated_key_exchange_group()
                .and_then(|group| named_group_to_nid(group.name()))
                .unwrap_or(NID_undef) as c_long,
            SSL_CTRL_GET_IANA_GROUPS => {
                let s = ssl.get();
                if !parg.is_null() {
                    let ptr = if s.peer_group_ids.is_empty() {
                        ptr::null_mut()
                    } else {
                        s.peer_group_ids.as_ptr() as *mut u16
                    };
                    write_ptr(parg, ptr);
                }
                s.peer_group_ids.len() as c_long
            }
            SSL_CTRL_SET_SIGALGS => {
                let nids = unsafe {
                    if parg.is_null() || larg < 0 {
                        return Error::null_pointer().raise().into();
                    }
                    core::slice::from_raw_parts(parg as *const c_int, largest_usize(larg))
                };
                match ctrl_support::parse_sigalg_nids(nids) {
                    Ok(list) => {
                        ssl.get_mut().sigalgs = Some(list);
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_SIGALGS_LIST => {
                let text = try_str!(parg as *const c_char);
                match ctrl_support::parse_sigalg_list(text) {
                    Ok(list) => {
                        ssl.get_mut().sigalgs = Some(list);
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_CLIENT_SIGALGS => {
                let nids = unsafe {
                    if parg.is_null() || larg < 0 {
                        return Error::null_pointer().raise().into();
                    }
                    core::slice::from_raw_parts(parg as *const c_int, largest_usize(larg))
                };
                match ctrl_support::parse_sigalg_nids(nids) {
                    Ok(list) => {
                        ssl.get_mut().client_sigalgs = Some(list);
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_SET_CLIENT_SIGALGS_LIST => {
                let text = try_str!(parg as *const c_char);
                match ctrl_support::parse_sigalg_list(text) {
                    Ok(list) => {
                        ssl.get_mut().client_sigalgs = Some(list);
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_GET_CLIENT_CERT_TYPES => {
                // These are the types of a server's certificate request, which rustls does
                // not give a client. A server has none, in OpenSSL too.
                if !ssl.get().is_server() && !parg.is_null() {
                    write_ptr(parg, ptr::null::<u8>());
                }
                0
            }
            SSL_CTRL_SET_CLIENT_CERT_TYPES => {
                if !ssl.get().is_server() {
                    return 0;
                }
                match client_cert_types(parg, larg) {
                    Ok(types) => {
                        ssl.get_mut().client_cert_types = types;
                        1
                    }
                    Err(e) => e.raise().into(),
                }
            }
            SSL_CTRL_BUILD_CERT_CHAIN => {
                Error::not_supported("SSL_build_cert_chain").raise().into()
            }
            SSL_CTRL_SET_VERIFY_CERT_STORE => {
                let mut s = ssl.get_mut();
                // SAFETY: `parg` is null or an X509_STORE, as `SSL_ctrl` passes it here.
                unsafe { set_verify_store(&mut s.verify_store, parg, larg != 0) }
            }
            SSL_CTRL_SET_CHAIN_CERT_STORE => {
                let mut s = ssl.get_mut();
                // SAFETY: `parg` is null or an X509_STORE, as `SSL_ctrl` passes it here.
                unsafe { set_verify_store(&mut s.chain_store, parg, larg != 0) }
            }
            SSL_CTRL_GET_VERIFY_CERT_STORE => get_key_store(&ssl.get().verify_store, parg),
            SSL_CTRL_GET_CHAIN_CERT_STORE => get_key_store(&ssl.get().chain_store, parg),
            SSL_CTRL_GET_PEER_SIGNATURE_NID => {
                let Some(scheme) = ssl.get().verify_state.sig_scheme() else {
                    return 0;
                };
                if parg.is_null() {
                    return 0;
                }
                write_ptr(parg, ctrl_support::sigalg_digest_nid(scheme));
                1
            }
            SSL_CTRL_GET_SIGNATURE_NID => {
                let Some(scheme) = ssl.get().local_sig.lock().ok().and_then(|g| *g) else {
                    return 0;
                };
                if parg.is_null() {
                    return 0;
                }
                write_ptr(parg, ctrl_support::sigalg_digest_nid(scheme));
                1
            }
            SSL_CTRL_GET_PEER_SIGNATURE_NAME => {
                let Some(scheme) = ssl.get().verify_state.sig_scheme() else {
                    return 0;
                };
                if parg.is_null() {
                    return 0;
                }
                write_ptr(parg, ctrl_support::sigalg_name(scheme).as_ptr());
                1
            }
            SSL_CTRL_GET_SIGNATURE_NAME => {
                let Some(scheme) = ssl.get().local_sig.lock().ok().and_then(|g| *g) else {
                    return 0;
                };
                if parg.is_null() {
                    return 0;
                }
                write_ptr(parg, ctrl_support::sigalg_name(scheme).as_ptr());
                1
            }
            SSL_CTRL_GET_PEER_TMP_KEY | SSL_CTRL_GET_TMP_KEY => {
                // The key is written through `parg`. Without it there is nothing to write.
                if parg.is_null() {
                    return 0;
                }
                // Only the public part is known: the private key of our share is not kept.
                let own = cmd == SSL_CTRL_GET_TMP_KEY;
                let Some((group, share)) = ssl.get().key_share(own) else {
                    return 0;
                };
                let Some(key) = evp_pkey::public_key_from_share(group, &share) else {
                    return 0;
                };
                write_ptr(parg, key.into_raw());
                1
            }
            SSL_CTRL_GET_EC_POINT_FORMATS => {
                log::warn!("peer ec_point_formats is not supported");
                0
            }
            SSL_CTRL_GET_CLIENT_CERT_REQUEST
            | SSL_CTRL_GET_NUM_RENEGOTIATIONS
            | SSL_CTRL_CLEAR_NUM_RENEGOTIATIONS
            | SSL_CTRL_GET_TOTAL_RENEGOTIATIONS
            | SSL_CTRL_GET_FLAGS
            | SSL_CTRL_SET_MTU => 0,
            _ => {
                log::warn!("unimplemented SSL_ctrl(..., {cmd}, {larg}, ...)");
                0
            }
        }
    }
}
