//! Certificate compression, RFC 8879, as OpenSSL 3.2 and later have it. The algorithms, the
//! preference lists and the messages are in `cert_comp.rs` and `sign.rs`. rustls sends the messages
//! and checks the ones that the peer sends.
//!
//! A server sends a compressed chain only when the application made one for it. See
//! `docs/manual/compatibility.md` for the differences.

use super::*;
use crate::cert_comp;
use crate::libcrypto;
use crate::sign::{CertifiedKeySet, ChainInputs};
use crate::{ConnMode, HandshakeState, Ssl, SslContext, SSL_MODE_NO_AUTO_CHAIN};
use rustls::compress::{CertCompressor, PrecompressedCertificate};

/// `ERR_R_MALLOC_FAILURE`, which OpenSSL raises when it cannot copy the data of a compressed
/// certificate. This is `256 | ERR_R_FATAL` in this build's layout.
const ERR_R_MALLOC_FAILURE: c_int = 0x000C_0100;

/// `CRYPTO_memdup` refuses a length of `INT_MAX` or more, and an empty copy, since `CRYPTO_malloc`
/// gives NULL for 0 bytes. So OpenSSL refuses an empty message.
const MEMDUP_LIMIT: usize = c_int::MAX as usize;

/// The `len` values at `algs`, read as OpenSSL reads them. A NULL pointer gives none.
fn alg_list(algs: *const c_int, len: usize) -> impl Iterator<Item = c_int> {
    let (algs, len) = if algs.is_null() {
        (ptr::null(), 0)
    } else {
        (algs, len)
    };
    (0..len).map(move |i| unsafe { *algs.add(i) })
}

/// The chain inputs of a connection, as its handshake takes them.
fn ssl_chain_inputs(ssl: &Ssl) -> ChainInputs {
    // `auto_chain_store` borrows the context too, and two borrows at once can deadlock.
    let extra = ssl
        .ctx
        .get()
        .extra_chain_certs
        .as_ref()
        .map(|stack| stack.to_rustls())
        .unwrap_or_default();
    ChainInputs {
        extra,
        store: ssl.auto_chain_store(),
    }
}

/// The chain inputs of a context, as a connection made from it takes them.
fn ctx_chain_inputs(ctx: &SslContext) -> ChainInputs {
    let extra = ctx
        .extra_chain_certs
        .as_ref()
        .map(|stack| stack.to_rustls())
        .unwrap_or_default();
    let store = if ctx.modes & SSL_MODE_NO_AUTO_CHAIN != 0 || ctx.extra_chain_certs.is_some() {
        None
    } else {
        Some(ctx.chain_store.as_ref().unwrap_or(&ctx.cert_store).clone())
    };
    ChainInputs { extra, store }
}

/// What `SSL_compress_certs` and `SSL_CTX_compress_certs` do once the connection is checked. OpenSSL
/// compresses each algorithm of the list, or only `alg` if it is set. An algorithm that is not in
/// the list gives 0 without an error. zstd is in the default list, and this build cannot compress
/// with it, so asking for it by name is "not supported".
fn compress_keys(
    prefs: &[u16],
    alg: c_int,
    keys: &mut CertifiedKeySet,
    inputs: &ChainInputs,
) -> c_int {
    if alg != 0 && !cert_comp::has_alg(alg) {
        return 0;
    }
    let chosen: Vec<u16> = prefs
        .iter()
        .copied()
        .filter(|pref| alg == 0 || c_int::from(*pref) == alg)
        .collect();
    // An algorithm that this build cannot compress with is "unsupported", when it is asked for.
    if alg != 0 && !chosen.is_empty() && cert_comp::compressor(alg as u16).is_none() {
        Error::not_supported("SSL_compress_certs: this algorithm cannot be compressed").raise();
        return 0;
    }
    // Algorithms that cannot compress are skipped when every algorithm is asked for.
    let compressors: Vec<&'static dyn CertCompressor> = chosen
        .iter()
        .filter_map(|pref| cert_comp::compressor(*pref))
        .collect();
    match keys.precompress(&compressors, inputs) {
        Ok(kept) => c_int::from(kept > 0),
        // As in OpenSSL, a failed compression gives 0 without an error.
        Err(_) => 0,
    }
}

/// `SSL_get1_compressed_cert` and `SSL_CTX_get1_compressed_cert`: the current certificate,
/// compressed now with `alg`. The caller frees the copy with `OPENSSL_free`. Returns its length, or
/// 0 with `*data` and `*orig_len` untouched.
fn current_compressed(
    keys: &CertifiedKeySet,
    alg: c_int,
    data: *mut *mut c_uchar,
    orig_len: *mut usize,
    inputs: &ChainInputs,
) -> usize {
    if data.is_null() || orig_len.is_null() || !cert_comp::has_alg(alg) {
        return 0;
    }
    let Some(compressor) = u16::try_from(alg).ok().and_then(cert_comp::compressor) else {
        Error::not_supported("SSL_get1_compressed_cert: this algorithm cannot be compressed")
            .raise();
        return 0;
    };
    let Ok(Some(made)) = keys.compress_current(compressor, inputs) else {
        return 0;
    };
    let bytes = made.compressed();
    if bytes.is_empty() {
        return 0;
    }
    // The caller frees it with OPENSSL_free, so it comes from the same allocator.
    let out = libcrypto::mem::alloc(bytes.len()).cast::<c_uchar>();
    if out.is_null() && !bytes.is_empty() {
        return 0;
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        *data = out;
        *orig_len = made.uncompressed_len();
    }
    bytes.len()
}

/// `ossl_set1_compressed_cert`: the current key gets the data as its message for `alg`. OpenSSL
/// does not look at the data, and sends it as it is.
fn set_compressed(
    keys: &mut CertifiedKeySet,
    alg: c_int,
    data: *const c_uchar,
    comp_length: usize,
    orig_length: usize,
) -> c_int {
    // As in OpenSSL: an algorithm that this build does not have, or no data, is a failed copy.
    if (alg != 0 && !cert_comp::has_alg(alg))
        || data.is_null()
        || comp_length == 0
        || comp_length >= MEMDUP_LIMIT
    {
        Error::ssl(ERR_R_MALLOC_FAILURE).raise();
        return 0;
    }
    // The message is 24 bits long on the wire. A longer one is never sent, see `fits_in_message`.
    let bytes = unsafe { std::slice::from_raw_parts(data, comp_length) }.to_vec();
    let made = PrecompressedCertificate::from_application(
        cert_comp::algorithm(alg as u16),
        orig_length,
        bytes,
    );
    keys.set_application_compressed(made);
    1
}

entry! {
    pub fn _SSL_CTX_set1_cert_comp_preference(
        ctx: *mut SSL_CTX,
        algs: *const c_int,
        len: usize,
    ) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        let mut guard = ctx.get_mut();
        let fields = &mut *guard;
        cert_comp::set_prefs(&mut fields.cert_comp_prefs, alg_list(algs, len))
    }
}

entry! {
    pub fn _SSL_set1_cert_comp_preference(ssl: *mut SSL, algs: *const c_int, len: usize) -> c_int {
        // OpenSSL gives 0 for a NULL `SSL`.
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        let mut guard = ssl.get_mut();
        let fields = &mut *guard;
        cert_comp::set_prefs(&mut fields.cert_comp_prefs, alg_list(algs, len))
    }
}

entry! {
    pub fn _SSL_compress_certs(ssl: *mut SSL, alg: c_int) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        // As in OpenSSL: only a server, and only before its handshake.
        if !ssl.get().is_server_like() || ssl.handshake_state() != HandshakeState::Before {
            return 0;
        }
        let prefs = ssl.get().cert_comp_prefs.clone();
        let inputs = ssl_chain_inputs(&ssl.get());
        let mut guard = ssl.get_mut();
        let fields = &mut *guard;
        compress_keys(&prefs, alg, &mut fields.auth_keys, &inputs)
    }
}

entry! {
    pub fn _SSL_CTX_compress_certs(ctx: *mut SSL_CTX, alg: c_int) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        let mut guard = ctx.get_mut();
        let fields = &mut *guard;
        // OpenSSL compresses with a connection made from the context. A client has none to send. A
        // method for both sides counts as a server, as in `SSL_new`.
        if fields.method.mode() == ConnMode::Client {
            return 0;
        }
        let prefs = fields.cert_comp_prefs.clone();
        let inputs = ctx_chain_inputs(fields);
        compress_keys(&prefs, alg, &mut fields.auth_keys, &inputs)
    }
}

entry! {
    pub fn _SSL_get1_compressed_cert(
        ssl: *mut SSL,
        alg: c_int,
        data: *mut *mut c_uchar,
        orig_len: *mut usize,
    ) -> usize {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        if !ssl.get().is_server_like() || ssl.handshake_state() != HandshakeState::Before {
            return 0;
        }
        let inputs = ssl_chain_inputs(&ssl.get());
        let guard = ssl.get();
        current_compressed(&guard.auth_keys, alg, data, orig_len, &inputs)
    }
}

entry! {
    pub fn _SSL_CTX_get1_compressed_cert(
        ctx: *mut SSL_CTX,
        alg: c_int,
        data: *mut *mut c_uchar,
        orig_len: *mut usize,
    ) -> usize {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        if ctx.get().method.mode() == ConnMode::Client {
            return 0;
        }
        let guard = ctx.get();
        let inputs = ctx_chain_inputs(&guard);
        current_compressed(&guard.auth_keys, alg, data, orig_len, &inputs)
    }
}

entry! {
    pub fn _SSL_CTX_set1_compressed_cert(
        ctx: *mut SSL_CTX,
        algorithm: c_int,
        comp_data: *const c_uchar,
        comp_length: usize,
        orig_length: usize,
    ) -> c_int {
        let Some(ctx) = clone_arc(ctx) else {
            return 0;
        };
        let mut guard = ctx.get_mut();
        let fields = &mut *guard;
        set_compressed(
            &mut fields.auth_keys,
            algorithm,
            comp_data,
            comp_length,
            orig_length,
        )
    }
}

entry! {
    pub fn _SSL_set1_compressed_cert(
        ssl: *mut SSL,
        algorithm: c_int,
        comp_data: *const c_uchar,
        comp_length: usize,
        orig_length: usize,
    ) -> c_int {
        let Some(ssl) = clone_arc(ssl) else {
            return 0;
        };
        // Only a server sends certificates, so a client gets no compressed ones either.
        if !ssl.get().is_server() {
            return 0;
        }
        let mut guard = ssl.get_mut();
        let fields = &mut *guard;
        set_compressed(
            &mut fields.auth_keys,
            algorithm,
            comp_data,
            comp_length,
            orig_length,
        )
    }
}
