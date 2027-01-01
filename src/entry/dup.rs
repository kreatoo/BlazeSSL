//! `SSL_dup`, as `ssl/ssl_lib.c` does it.
//!
//! Once the handshake has started, the object is only referenced again. Before that, a new `SSL` is
//! made from the same context, and the settings that OpenSSL's `SSL_dup` copies are copied into it.
//! Everything else keeps what `SSL_new` gave it: ALPN, the TLS 1.3 cipher suites, the timeouts, and
//! so on, as in OpenSSL.

use super::*;
use crate::cipher_list::CipherConfig;
use crate::client_session;
use crate::libcrypto::x509::OwnedX509NameStack;
use crate::Ssl;

entry! {
    pub fn _SSL_dup(ssl: *mut SSL) -> *mut SSL {
        let original = try_clone_arc!(ssl);
        if original.handshake_state() != HandshakeState::Before {
            mem::forget(original);
            return ssl;
        }

        let copy_ptr = _SSL_new(_SSL_get_SSL_CTX(ssl));
        let Some(copy) = clone_arc(copy_ptr) else {
            return ptr::null_mut();
        };
        let session = client_session::current_session(&original);
        let data = original.get().ex_data.raw();
        if !copy_settings(&original.get(), &mut copy.get_mut()) {
            return abandon(copy, copy_ptr);
        }
        if session.is_some() {
            client_session::set_session(&copy, session);
        }

        // The application's duplication callbacks run in here, so nothing may be borrowed.
        let mut ex_data = copy.get_mut().ex_data.take();
        let copied = ex_data.dup_from(data);
        copy.get_mut().ex_data = ex_data;
        if !copied {
            return abandon(copy, copy_ptr);
        }
        drop(copy);
        copy_ptr
    }
}

/// Frees a copy that could not be finished. Nothing else refers to it.
fn abandon(copy: Arc<NotThreadSafe<Ssl>>, copy_ptr: *mut SSL) -> *mut SSL {
    drop(copy);
    _SSL_free(copy_ptr);
    ptr::null_mut()
}

/// Copies what `SSL_dup` copies, except the application's data and the session. Returns false if a
/// list of names could not be copied.
///
/// Certificate state is copied here, where OpenSSL shares it when the object has a session.
fn copy_settings(from: &Ssl, to: &mut Ssl) -> bool {
    let (Some(ca_names), Some(client_ca_names)) =
        (dup_names(&from.ca_names), dup_names(&from.client_ca_names))
    else {
        return false;
    };

    to.method = from.method;
    if from.status.role_chosen {
        to.set_role(from.mode);
    }
    to.versions = from.versions.clone();
    to.raw_options = from.raw_options;
    to.modes = from.modes;
    to.max_cert_list = from.max_cert_list;
    to.read_ahead = from.read_ahead;
    to.msg_callback = from.msg_callback;
    to.msg_callback_arg = from.msg_callback_arg;
    to.set_verify(from.verify_mode);
    // As in `SSL_set_verify`, a NULL callback keeps the current one.
    if from.verify_callback.is_some() {
        to.set_verify_callback(from.verify_callback);
    }
    to.verify_param.set_depth(from.verify_param.depth());
    to.verify_param.inherit_from(&from.verify_param);
    to.set_info_callback(from.info_callback.cb);
    to.shutdown_flags.set(from.shutdown_flags.get());
    to.password = from.password;
    to.ca_names = ca_names;
    to.client_ca_names = client_ca_names;

    // As `ssl_dane_dup`: the TLSA records are copied, and a record that fails stops the copy.
    let owner = to.ctx.clone();
    let dctx = owner.get().dane.ptr();
    // SAFETY: `dctx` is the DANE context of `owner`, which `copy_from` keeps while the copy lives.
    if !unsafe { to.dane.copy_from(&from.dane, owner, dctx) } {
        return false;
    }

    to.auth_keys = from.auth_keys.clone();
    to.cert_callback = from.cert_callback.clone();
    to.cert_flags = from.cert_flags;
    to.security_level = from.security_level;
    to.sec_cb = from.sec_cb;
    to.sec_ex = from.sec_ex;
    to.generate_session_id_cb = from.generate_session_id_cb;
    to.sigalgs = from.sigalgs.clone();
    to.client_sigalgs = from.client_sigalgs.clone();
    to.client_cert_types = from.client_cert_types.clone();
    to.server_cert_types = from.server_cert_types.clone();
    to.verify_store = from.verify_store.clone();
    to.chain_store = from.chain_store.clone();
    to.added_ips = from.added_ips.clone();
    to.status_type = from.status_type;
    // OpenSSL before 3.5.8 forgot these, so a copy did not check what the original did.
    to.ct_cb = from.ct_cb;
    to.ct_arg = from.ct_arg;

    to.refused_settings.merge(&from.refused_settings);
    to.cipher_override = from
        .cipher_override
        .as_ref()
        .map(|ciphers| CipherConfig::new(ciphers.tls13.clone(), ciphers.tls12.clone()));
    to.session_state.sid_ctx = from.session_state.sid_ctx.clone();
    true
}

/// `dup_ca_names`: a copy of a list of names, or nothing if there is no list. None if it failed.
fn dup_names(names: &Option<OwnedX509NameStack>) -> Option<Option<OwnedX509NameStack>> {
    match names {
        // SAFETY: `names` is a live stack that `from` holds, and it lives for the call.
        Some(names) => unsafe { OwnedX509NameStack::new_dup(names.pointer()) }.map(Some),
        None => Some(None),
    }
}
