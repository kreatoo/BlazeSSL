//! `SSL_SESSION`, and the session caches.

use super::*;

entry! {
    pub fn _SSL_CTX_set_session_id_context(
        ctx: *mut SSL_CTX,
        sid_ctx: *const c_uchar,
        sid_ctx_len: c_uint,
    ) -> c_int {
        let sid_ctx = try_slice!(sid_ctx, c_uint_into_usize(sid_ctx_len));
        if sid_ctx.len() > SSL_MAX_SID_CTX_LENGTH {
            return Error::not_supported("excess sid_ctx_len").raise().into();
        }
        try_clone_arc!(ctx)
            .get_mut()
            .set_session_id_context(sid_ctx);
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
    pub fn _SSL_CTX_sess_set_get_cb(ctx: *mut SSL_CTX, get_session_cb: SSL_CTX_sess_get_cb) {
        try_clone_arc!(ctx)
            .get_mut()
            .set_session_get_cb(get_session_cb)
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
        try_clone_arc!(ssl)
            .get()
            .get_current_session()
            .map(|sess| Arc::into_raw(sess) as *mut SSL_SESSION)
            .unwrap_or_else(ptr::null_mut)
    }
}

entry! {
    pub fn _SSL_get_session(ssl: *const SSL) -> *mut SSL_SESSION {
        try_clone_arc!(ssl).get().borrow_current_session()
    }
}

entry! {
    pub fn _SSL_SESSION_get_id(sess: *const SSL_SESSION, len: *mut c_uint) -> *const c_uchar {
        if len.is_null() {
            return ptr::null();
        }

        let sess = try_clone_arc!(sess);
        let sess = sess.get();
        let id = sess.get_id();
        unsafe { *len = id.len() as c_uint };
        id.as_ptr()
    }
}

entry! {
    pub fn _SSL_SESSION_set1_id(
        sess: *mut SSL_SESSION,
        sid: *const c_uchar,
        sid_len: c_uint,
    ) -> c_int {
        let slice = try_slice!(sid, c_uint_into_usize(sid_len));
        match try_clone_arc!(sess).get_mut().set_id(slice) {
            Ok(()) => C_INT_SUCCESS,
            Err(err) => err.raise().into(),
        }
    }
}

entry! {
    pub fn _SSL_SESSION_up_ref(sess: *mut SSL_SESSION) -> c_int {
        let sess = try_clone_arc!(sess);
        mem::forget(sess.clone());
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _SSL_SESSION_set_time(sess: *mut SSL_SESSION, time: c_long) -> c_long {
        if time < 0 {
            return 0;
        }
        try_clone_arc!(sess)
            .get_mut()
            .set_creation_time(time as u64);
        C_INT_SUCCESS as c_long
    }
}

entry! {
    pub fn _SSL_SESSION_get_time(sess: *const SSL_SESSION) -> c_long {
        try_clone_arc!(sess).get().get_creation_time() as c_long
    }
}

entry! {
    pub fn _SSL_SESSION_set_time_ex(sess: *mut SSL_SESSION, time: time_t) -> time_t {
        if time < 0 {
            return 0;
        }
        try_clone_arc!(sess, 0)
            .get_mut()
            .set_creation_time(time as u64);
        time
    }
}

entry! {
    pub fn _SSL_SESSION_get_time_ex(sess: *const SSL_SESSION) -> time_t {
        try_clone_arc!(sess, 0).get().get_creation_time() as time_t
    }
}

entry! {
    pub fn _SSL_SESSION_set_timeout(sess: *mut SSL_SESSION, time_out: c_long) -> c_long {
        if time_out < 0 {
            return 0;
        }
        try_clone_arc!(sess).get_mut().set_time_out(time_out as u64);
        C_INT_SUCCESS as c_long
    }
}

entry! {
    pub fn _SSL_SESSION_get_timeout(sess: *const SSL_SESSION) -> c_long {
        try_clone_arc!(sess).get().get_time_out() as c_long
    }
}

entry! {
    pub fn _SSL_SESSION_set1_id_context(
        sess: *mut SSL_SESSION,
        sid_ctx: *const c_uchar,
        sid_ctx_len: c_uint,
    ) -> c_int {
        let slice = try_slice!(sid_ctx, c_uint_into_usize(sid_ctx_len));
        if slice.len() > SSL_MAX_SID_CTX_LENGTH {
            return Error::not_supported("excess sid_ctx_len").raise().into();
        }
        try_clone_arc!(sess).get_mut().set_context(slice);
        C_INT_SUCCESS
    }
}

entry! {
    pub fn _d2i_SSL_SESSION(
        a: *mut *mut SSL_SESSION,
        pp: *mut *const c_uchar,
        length: c_long,
    ) -> *mut SSL_SESSION {
        if !a.is_null() {
            return Error::not_supported("d2i_SSL_SESSION with a != NULL")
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

        let Some((sess, rest)) = SSL_SESSION::decode(slice) else {
            return Error::bad_data("cannot decode SSL_SESSION").raise().into();
        };
        let consumed_bytes = slice.len() - rest.len();

        // move along *pp
        unsafe { ptr::write(pp, ptr.add(consumed_bytes)) };
        to_arc_mut_ptr(Shared::new(sess))
    }
}

entry! {
    pub fn _i2d_SSL_SESSION(sess: *const SSL_SESSION, pp: *mut *mut c_uchar) -> c_int {
        let sess = try_clone_arc!(sess);
        let encoded = sess.get().encode();

        if !pp.is_null() {
            let ptr = unsafe { ptr::read(pp) };
            unsafe {
                ptr::copy_nonoverlapping(encoded.as_ptr(), ptr, encoded.len());
                ptr::write(pp, ptr.add(encoded.len()));
            }
        }
        encoded.len() as c_int
    }
}

entry! {
    pub fn _SSL_SESSION_free(sess: *mut SSL_SESSION) {
        free_arc(sess);
    }
}

entry_stub! {
    pub fn _SSL_set_session(_ssl: *mut SSL, _session: *mut SSL_SESSION) -> c_int;
}

entry_stub! {
    pub fn _SSL_set_session_id_context(
        _ssl: *mut SSL,
        _sid_ctx: *const c_uchar,
        _sid_ctx_len: c_uint,
    ) -> c_int;
}

entry_stub! {
    pub fn _SSL_CTX_remove_session(_ssl: *const SSL, _session: *mut SSL_SESSION) -> c_int;
}

// TODO: this could be implemented accurately by storing the SNI
// of the originating connection (but only for TLS1.2) in the `SslSession`
entry_stub! {
    pub fn _SSL_SESSION_get0_hostname(_sess: *const SSL_SESSION) -> *const c_char;
}

entry_stub! {
    pub fn _SSL_SESSION_get_compress_id(_ssl: *mut SSL) -> c_int;
}

entry_stub! {
    pub fn _SSL_SESSION_get_master_key(
        _sess: *const SSL_SESSION,
        _out: *mut c_uchar,
        _outlen: usize,
    ) -> usize;
}

entry_stub! {
    pub fn _SSL_SESSION_get_max_early_data(_sess: *const SSL_SESSION) -> u32;
}
