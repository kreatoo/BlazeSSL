//! `SSL_SESSION`, and the session caches.

use core::ffi::c_ulong;
use std::ffi::CString;

use super::*;
use crate::cache::TimeBase;
use crate::client_session;
use crate::ffi::clone_arc;
use crate::session;

// What the getters below return if they panic.

impl From<Error> for SSL_CTX_new_session_cb {
    fn from(_: Error) -> Self {
        None
    }
}

impl From<Error> for SSL_CTX_sess_get_cb {
    fn from(_: Error) -> Self {
        None
    }
}

impl From<Error> for SSL_CTX_sess_remove_cb {
    fn from(_: Error) -> Self {
        None
    }
}

/// `SSL_MAX_SSL_SESSION_ID_LENGTH`
const MAX_ID_LENGTH: usize = 32;

/// Reason codes of `sslerr.h`.
const SESSION_ID_CONTEXT_TOO_LONG: c_int = 273;
const SESSION_ID_TOO_LONG: c_int = 408;

/// `SSL_SESSION_new` gives sessions this timeout.
const NEW_SESSION_TIMEOUT: u64 = 5 * 60 + 4;

/// The bytes at `ptr`, which may be NULL if there are none. None if they are longer than `max`.
fn short_bytes<'a>(ptr: *const c_uchar, len: usize, max: usize) -> Option<&'a [u8]> {
    match len {
        0 => Some(&[]),
        _ if len > max || ptr.is_null() => None,
        _ => Some(unsafe { core::slice::from_raw_parts(ptr, len) }),
    }
}

/// Write `value` to an output argument, unless the caller passed NULL.
fn out<T>(to: *mut T, value: T) {
    if !to.is_null() {
        unsafe { ptr::write(to, value) };
    }
}

fn bytes_pointer(bytes: &[u8]) -> *const c_uchar {
    match bytes.is_empty() {
        true => ptr::null(),
        false => bytes.as_ptr(),
    }
}

/// Give a new session to the application, which calls it.
fn new_session(sess: crate::SslSession) -> *mut SSL_SESSION {
    let sess = session::shared(sess);
    if !session::ensure_ex_data(&sess) {
        return Error::bad_data("ex_data construction failed")
            .raise()
            .into();
    }
    Arc::into_raw(sess) as *mut SSL_SESSION
}

entry! {
    pub fn _SSL_CTX_set_session_id_context(
        ctx: *mut SSL_CTX,
        sid_ctx: *const c_uchar,
        sid_ctx_len: c_uint,
    ) -> c_int {
        let ctx = try_clone_arc!(ctx);
        let len = c_uint_into_usize(sid_ctx_len);
        let Some(sid_ctx) = short_bytes(sid_ctx, len, SSL_MAX_SID_CTX_LENGTH) else {
            return Error::ssl(SESSION_ID_CONTEXT_TOO_LONG).raise().into();
        };
        ctx.get_mut().set_session_id_context(sid_ctx);
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_set_session_id_context(
        ssl: *mut SSL,
        sid_ctx: *const c_uchar,
        sid_ctx_len: c_uint,
    ) -> c_int {
        let ssl = try_clone_arc!(ssl);
        let len = c_uint_into_usize(sid_ctx_len);
        let Some(sid_ctx) = short_bytes(sid_ctx, len, SSL_MAX_SID_CTX_LENGTH) else {
            return Error::ssl(SESSION_ID_CONTEXT_TOO_LONG).raise().into();
        };
        ssl.get_mut().session_state.sid_ctx = sid_ctx.to_vec();
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_CTX_sess_set_new_cb(ctx: *mut SSL_CTX, new_session_cb: SSL_CTX_new_session_cb) {
        try_clone_arc!(ctx)
            .get_mut()
            .set_session_new_cb(new_session_cb)
    }
}

entry! {
    pub fn _SSL_CTX_sess_get_new_cb(ctx: *mut SSL_CTX) -> SSL_CTX_new_session_cb {
        clone_arc(ctx).and_then(|ctx| ctx.get().caches.new_callback())
    }
}

entry! {
    pub fn _SSL_CTX_sess_set_get_cb(ctx: *mut SSL_CTX, get_session_cb: SSL_CTX_sess_get_cb) {
        try_clone_arc!(ctx)
            .get_mut()
            .set_session_get_cb(get_session_cb)
    }
}

entry! {
    pub fn _SSL_CTX_sess_get_get_cb(ctx: *mut SSL_CTX) -> SSL_CTX_sess_get_cb {
        clone_arc(ctx).and_then(|ctx| ctx.get().caches.get_callback())
    }
}

entry! {
    pub fn _SSL_CTX_sess_set_remove_cb(
        ctx: *mut SSL_CTX,
        remove_session_cb: SSL_CTX_sess_remove_cb,
    ) {
        try_clone_arc!(ctx)
            .get_mut()
            .set_session_remove_cb(remove_session_cb)
    }
}

entry! {
    pub fn _SSL_CTX_sess_get_remove_cb(ctx: *mut SSL_CTX) -> SSL_CTX_sess_remove_cb {
        clone_arc(ctx).and_then(|ctx| ctx.get().caches.remove_callback())
    }
}

entry! {
    pub fn _SSL_CTX_get_timeout(ctx: *const SSL_CTX) -> c_long {
        try_clone_arc!(ctx).get().get_session_timeout() as c_long
    }
}

entry! {
    pub fn _SSL_CTX_set_timeout(ctx: *mut SSL_CTX, t: c_long) -> c_long {
        let t = if t < 0 { 0 } else { t as u64 };
        try_clone_arc!(ctx).get_mut().set_session_timeout(t) as c_long
    }
}

entry! {
    pub fn _SSL_session_reused(ssl: *const SSL) -> c_int {
        try_clone_arc!(ssl).get().was_session_reused() as c_int
    }
}

entry! {
    pub fn _SSL_get1_session(ssl: *mut SSL) -> *mut SSL_SESSION {
        let ssl = try_clone_arc!(ssl);
        client_session::current_session(&ssl)
            .map(|sess| Arc::into_raw(sess) as *mut SSL_SESSION)
            .unwrap_or_else(ptr::null_mut)
    }
}

entry! {
    pub fn _SSL_get_session(ssl: *const SSL) -> *mut SSL_SESSION {
        let ssl = try_clone_arc!(ssl);
        // The `SSL` keeps its reference.
        client_session::borrow(&client_session::current_session(&ssl))
    }
}

entry! {
    pub fn _SSL_set_session(ssl: *mut SSL, session: *mut SSL_SESSION) -> c_int {
        let ssl = try_clone_arc!(ssl);
        client_session::set_session(&ssl, clone_arc(session));
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_copy_session_id(to: *mut SSL, from: *const SSL) -> c_int {
        let to = try_clone_arc!(to);
        let from = try_clone_arc!(from);
        let session = client_session::current_session(&from);
        let (sid_ctx, auth_keys) = {
            let from = from.get();
            (from.session_state.sid_ctx.clone(), from.auth_keys.clone())
        };
        client_session::set_session(&to, session);
        let mut to = to.get_mut();
        to.session_state.sid_ctx = sid_ctx;
        to.auth_keys = auth_keys;
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_new() -> *mut SSL_SESSION {
        let mut sess = SSL_SESSION::empty(Vec::new(), NEW_SESSION_TIMEOUT);
        // OpenSSL avoids `X509_V_OK` here.
        sess.extra.verify_result = 1;
        new_session(sess)
    }
}

entry! {
    pub fn _SSL_SESSION_dup(src: *const SSL_SESSION) -> *mut SSL_SESSION {
        let src = try_clone_arc!(src);
        match session::duplicate(&src) {
            Some(copy) => Arc::into_raw(copy) as *mut SSL_SESSION,
            None => Error::bad_data("ex_data duplication failed").raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_SESSION_get_id(sess: *const SSL_SESSION, len: *mut c_uint) -> *const c_uchar {
        let sess = try_clone_arc!(sess);
        let sess = sess.get();
        let id = sess.get_id();
        out(len, id.len() as c_uint);
        // Never NULL, as in OpenSSL.
        id.as_ptr()
    }
}

entry! {
    pub fn _SSL_SESSION_set1_id(
        sess: *mut SSL_SESSION,
        sid: *const c_uchar,
        sid_len: c_uint,
    ) -> c_int {
        let sess = try_clone_arc!(sess);
        let Some(sid) = short_bytes(sid, c_uint_into_usize(sid_len), MAX_ID_LENGTH) else {
            return Error::ssl(SESSION_ID_TOO_LONG).raise().into();
        };
        let result = sess.get_mut().set_id(sid);
        match result {
            Ok(()) => C_INT_SUCCESS,
            Err(err) => err.raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_SESSION_get0_id_context(
        sess: *const SSL_SESSION,
        len: *mut c_uint,
    ) -> *const c_uchar {
        out(len, 0);
        let sess = try_clone_arc!(sess);
        let sess = sess.get();
        out(len, sess.context.len() as c_uint);
        sess.context.as_ptr()
    }
}

entry! {
    pub fn _SSL_SESSION_set1_id_context(
        sess: *mut SSL_SESSION,
        sid_ctx: *const c_uchar,
        sid_ctx_len: c_uint,
    ) -> c_int {
        let sess = try_clone_arc!(sess);
        let len = c_uint_into_usize(sid_ctx_len);
        let Some(sid_ctx) = short_bytes(sid_ctx, len, SSL_MAX_SID_CTX_LENGTH) else {
            return Error::ssl(SESSION_ID_CONTEXT_TOO_LONG).raise().into();
        };
        sess.get_mut().set_context(sid_ctx);
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_up_ref(sess: *mut SSL_SESSION) -> c_int {
        let sess = try_clone_arc!(sess);
        mem::forget(sess.clone());
        C_INT_SUCCESS
    }
}

// The time functions accept NULL.

entry! {
    pub fn _SSL_SESSION_set_time(sess: *mut SSL_SESSION, time: c_long) -> c_long {
        let Some(sess) = clone_arc(sess) else {
            return 0;
        };
        sess.get_mut().set_creation_time(time as u64);
        time
    }
}

entry! {
    pub fn _SSL_SESSION_get_time(sess: *const SSL_SESSION) -> c_long {
        clone_arc(sess).map_or(0, |sess| sess.get().get_creation_time() as c_long)
    }
}

entry! {
    pub fn _SSL_SESSION_set_time_ex(sess: *mut SSL_SESSION, time: time_t) -> time_t {
        let Some(sess) = clone_arc(sess) else {
            return 0;
        };
        sess.get_mut().set_creation_time(time as u64);
        time
    }
}

entry! {
    pub fn _SSL_SESSION_get_time_ex(sess: *const SSL_SESSION) -> time_t {
        clone_arc(sess).map_or(0, |sess| sess.get().get_creation_time() as time_t)
    }
}

entry! {
    pub fn _SSL_SESSION_set_timeout(sess: *mut SSL_SESSION, time_out: c_long) -> c_long {
        match clone_arc(sess) {
            Some(sess) if time_out >= 0 => {
                sess.get_mut().set_time_out(time_out as u64);
                1
            }
            _ => 0,
        }
    }
}

entry! {
    pub fn _SSL_SESSION_get_timeout(sess: *const SSL_SESSION) -> c_long {
        clone_arc(sess).map_or(0, |sess| sess.get().get_time_out() as c_long)
    }
}

entry! {
    pub fn _SSL_SESSION_get_protocol_version(sess: *const SSL_SESSION) -> c_int {
        try_clone_arc!(sess).get().extra.version
    }
}

entry! {
    pub fn _SSL_SESSION_set_protocol_version(sess: *mut SSL_SESSION, version: c_int) -> c_int {
        try_clone_arc!(sess).get_mut().extra.version = version;
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_get0_cipher(sess: *const SSL_SESSION) -> *const SSL_CIPHER {
        try_clone_arc!(sess).get().extra.cipher
    }
}

entry! {
    pub fn _SSL_SESSION_set_cipher(sess: *mut SSL_SESSION, cipher: *const SSL_CIPHER) -> c_int {
        try_clone_arc!(sess).get_mut().extra.cipher = cipher;
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_get0_peer(sess: *mut SSL_SESSION) -> *mut X509 {
        try_clone_arc!(sess)
            .get()
            .extra
            .peer
            .as_ref()
            .map_or(ptr::null_mut(), |peer| peer.borrow_ref())
    }
}

entry! {
    pub fn _SSL_SESSION_get0_hostname(sess: *const SSL_SESSION) -> *const c_char {
        try_clone_arc!(sess).get().hostname_pointer()
    }
}

entry! {
    pub fn _SSL_SESSION_set1_hostname(sess: *mut SSL_SESSION, hostname: *const c_char) -> c_int {
        let sess = try_clone_arc!(sess);
        sess.get_mut().extra.hostname = cstr_from_ptr(hostname).map(CString::from);
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_has_ticket(sess: *const SSL_SESSION) -> c_int {
        !try_clone_arc!(sess).get().extra.ticket.is_empty() as c_int
    }
}

entry! {
    pub fn _SSL_SESSION_get_ticket_lifetime_hint(sess: *const SSL_SESSION) -> c_ulong {
        try_clone_arc!(sess, 0).get().extra.ticket_lifetime_hint
    }
}

entry! {
    pub fn _SSL_SESSION_get0_ticket(
        sess: *const SSL_SESSION,
        tick: *mut *const c_uchar,
        len: *mut usize,
    ) {
        out(len, 0);
        out(tick, ptr::null());
        let sess = try_clone_arc!(sess);
        let sess = sess.get();
        out(len, sess.extra.ticket.len());
        out(tick, bytes_pointer(&sess.extra.ticket));
    }
}

entry! {
    pub fn _SSL_SESSION_get0_alpn_selected(
        sess: *const SSL_SESSION,
        alpn: *mut *const c_uchar,
        len: *mut usize,
    ) {
        out(alpn, ptr::null());
        out(len, 0);
        let sess = try_clone_arc!(sess);
        let sess = sess.get();
        out(alpn, bytes_pointer(&sess.extra.alpn));
        out(len, sess.extra.alpn.len());
    }
}

entry! {
    pub fn _SSL_SESSION_set1_alpn_selected(
        sess: *mut SSL_SESSION,
        alpn: *const c_uchar,
        len: usize,
    ) -> c_int {
        let sess = try_clone_arc!(sess);
        let alpn = match alpn.is_null() {
            true => Vec::new(),
            false => unsafe { core::slice::from_raw_parts(alpn, len) }.to_vec(),
        };
        sess.get_mut().extra.alpn = alpn;
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_get_max_early_data(sess: *const SSL_SESSION) -> u32 {
        try_clone_arc!(sess).get().extra.max_early_data
    }
}

entry! {
    pub fn _SSL_SESSION_set_max_early_data(sess: *mut SSL_SESSION, max: u32) -> c_int {
        try_clone_arc!(sess).get_mut().extra.max_early_data = max;
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_is_resumable(sess: *const SSL_SESSION) -> c_int {
        try_clone_arc!(sess).get().is_resumable() as c_int
    }
}

entry! {
    pub fn _SSL_SESSION_get_compress_id(_sess: *const SSL_SESSION) -> c_uint {
        // No compression.
        0
    }
}

entry! {
    pub fn _SSL_SESSION_set_ex_data(
        sess: *mut SSL_SESSION,
        idx: c_int,
        data: *mut c_void,
    ) -> c_int {
        let sess = try_clone_arc!(sess);
        if !session::ensure_ex_data(&sess) {
            return 0;
        }
        let result = sess.get_mut().extra.ex_data.set(idx, data);
        match result {
            Ok(()) => C_INT_SUCCESS,
            Err(err) => err.raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_SESSION_get_ex_data(sess: *const SSL_SESSION, idx: c_int) -> *mut c_void {
        try_clone_arc!(sess).get().extra.ex_data.get(idx)
    }
}

entry! {
    pub fn _SSL_CTX_add_session(ctx: *mut SSL_CTX, sess: *mut SSL_SESSION) -> c_int {
        let ctx = try_clone_arc!(ctx);
        let sess = try_clone_arc!(sess);
        let storage = ctx.get().caches.server_storage();
        storage.add(sess) as c_int
    }
}

entry! {
    pub fn _SSL_CTX_remove_session(ctx: *mut SSL_CTX, sess: *mut SSL_SESSION) -> c_int {
        let ctx = try_clone_arc!(ctx);
        let Some(sess) = clone_arc(sess) else {
            return 0;
        };
        let storage = ctx.get().caches.server_storage();
        storage.remove(&sess) as c_int
    }
}

/// `t` of zero means every session.
fn flush_sessions(ctx: *mut SSL_CTX, t: u64) {
    let ctx = try_clone_arc!(ctx);
    let storage = ctx.get().caches.server_storage();
    match t {
        0 => storage.flush_all(),
        t => storage.flush_expired(TimeBase(t)),
    }
}

entry! {
    pub fn _SSL_CTX_flush_sessions(ctx: *mut SSL_CTX, t: c_long) {
        flush_sessions(ctx, t as u64);
    }
}

entry! {
    pub fn _SSL_CTX_flush_sessions_ex(ctx: *mut SSL_CTX, t: time_t) {
        flush_sessions(ctx, t as u64);
    }
}

/// `d2i_SSL_SESSION`, which `PEM_read_*` also use.
pub(crate) fn decode_session(
    a: *mut *mut SSL_SESSION,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut SSL_SESSION {
    if !a.is_null() && !unsafe { ptr::read(a) }.is_null() {
        return Error::not_supported("d2i_SSL_SESSION into an existing object")
            .raise()
            .into();
    }

    if pp.is_null() {
        return Error::bad_data("d2i_SSL_SESSION with pp == NULL")
            .raise()
            .into();
    }

    let Ok(length) = usize::try_from(length) else {
        return Error::bad_data("d2i_SSL_SESSION with negative length")
            .raise()
            .into();
    };

    let ptr = unsafe { ptr::read(pp) };
    let slice = try_slice!(ptr, length);

    let decoded = match session::decode_client(slice) {
        Some((sess, consumed)) => sess.map(|sess| (sess, consumed)),
        None => SSL_SESSION::decode(slice).map(|(sess, rest)| (sess, slice.len() - rest.len())),
    };
    let Some((sess, consumed_bytes)) = decoded else {
        return Error::bad_data("cannot decode SSL_SESSION").raise().into();
    };

    let sess = new_session(sess);
    if !sess.is_null() {
        // move along *pp
        unsafe { ptr::write(pp, ptr.add(consumed_bytes)) };
        out(a, sess);
    }
    sess
}

entry! {
    pub fn _d2i_SSL_SESSION(
        a: *mut *mut SSL_SESSION,
        pp: *mut *const c_uchar,
        length: c_long,
    ) -> *mut SSL_SESSION {
        decode_session(a, pp, length)
    }
}

entry! {
    /// The library context and property query only matter for fetching algorithms, which the
    /// encoding does not use.
    pub fn _d2i_SSL_SESSION_ex(
        a: *mut *mut SSL_SESSION,
        pp: *mut *const c_uchar,
        length: c_long,
        _libctx: *mut c_void,
        _propq: *const c_char,
    ) -> *mut SSL_SESSION {
        decode_session(a, pp, length)
    }
}

/// `i2d_SSL_SESSION` of `sess`, or None if it cannot be encoded.
pub(crate) fn encode_session(sess: &Arc<Shared<crate::SslSession>>) -> Option<Vec<u8>> {
    let (is_client, encodable) = {
        let sess = sess.get();
        (sess.extra.is_client, sess.is_encodable())
    };
    if !encodable {
        return None;
    }
    match is_client {
        // rustls cannot serialise what a client needs to resume, so this only works here.
        true => session::encode_client(sess),
        false => Some(sess.get().encode()),
    }
}

entry! {
    pub fn _i2d_SSL_SESSION(sess: *const SSL_SESSION, pp: *mut *mut c_uchar) -> c_int {
        let Some(sess) = clone_arc(sess) else {
            return 0;
        };
        let Some(mut encoded) = encode_session(&sess) else {
            return 0;
        };

        if !pp.is_null() {
            let mut to = unsafe { ptr::read(pp) };
            // With NULL, allocate the buffer and leave `*pp` at its start.
            let allocated = to.is_null();
            if allocated {
                to = unsafe { OPENSSL_malloc(encoded.len()) }.cast();
                if to.is_null() {
                    return 0;
                }
            }
            unsafe {
                ptr::copy_nonoverlapping(encoded.as_ptr(), to, encoded.len());
                ptr::write(pp, if allocated { to } else { to.add(encoded.len()) });
            }
        }
        let len = encoded.len() as c_int;
        session::wipe(&mut encoded);
        len
    }
}

entry! {
    pub fn _SSL_SESSION_free(sess: *mut SSL_SESSION) {
        if let Some(sess) = donated_arc(sess) {
            session::release(sess);
        }
    }
}

entry! {
    pub fn _SSL_has_matching_session_id(
        ssl: *const SSL,
        id: *const c_uchar,
        id_len: c_uint,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let Some(id) = short_bytes(id, c_uint_into_usize(id_len), MAX_ID_LENGTH) else {
            return 0;
        };
        // OpenSSL also compares the version, which an SSL only has once its handshake has
        // started. Before that, no session matches.
        let version = ssl.get().conn().and_then(|conn| conn.protocol_version());
        let Some(version) = version else {
            return 0;
        };
        let storage = ssl.get().session_ctx.get().caches.server_storage();
        let same_version = c_int::from(u16::from(version));
        storage
            .find_by_id(id)
            .is_some_and(|sess| sess.get().extra.version == same_version) as c_int
    }
}

entry! {
    pub fn _SSL_SESSION_get_master_key(
        sess: *const SSL_SESSION,
        out: *mut c_uchar,
        outlen: usize,
    ) -> usize {
        let sess = try_clone_arc!(sess, 0);
        let Some(mut master) = sess.get().master_key() else {
            return 0;
        };
        let length = match outlen {
            0 => master.len(),
            _ if out.is_null() => {
                Error::null_pointer().raise();
                0
            }
            _ => {
                let copied = master.len().min(outlen);
                unsafe { ptr::copy_nonoverlapping(master.as_ptr(), out, copied) };
                copied
            }
        };
        session::wipe(&mut master);
        length
    }
}

entry! {
    pub fn _SSL_SESSION_get0_ticket_appdata(
        sess: *const SSL_SESSION,
        data: *mut *mut c_void,
        len: *mut usize,
    ) -> c_int {
        try_clone_arc!(sess);
        // Nothing can be set, so there is none.
        out(data, ptr::null_mut());
        out(len, 0);
        C_INT_SUCCESS
    }
}
