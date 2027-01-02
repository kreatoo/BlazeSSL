//! Session tickets in OpenSSL's format, with its ticket keys and ticket key callbacks.
//!
//! rustls hands over the serialised session; this wraps it as OpenSSL does:
//! `key_name[16] || iv || ciphertext || hmac`.
//!
//! rustls checks neither the age of a ticket nor `SSL_set_session_id_context`, so when the
//! session was made, its timeout and the context are stored in front of it, inside the
//! encryption, and checked here. A TLS 1.2 ticket that replaces a resumed one keeps the first
//! time, so that a session does not live for ever. TLS 1.3 starts again, as in OpenSSL.
//! A TLS 1.3 ticket also holds the session ID of its session, so a resumed session has it.

use core::ffi::{c_int, c_uchar, c_void};
use core::{fmt, ptr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::server::ProducesTickets;

use crate::cache::{SingleServerCache, TimeBase};
use crate::callbacks::SslCallbackContext;
use crate::entry::{SSL, SSL_SESSION};
use crate::error;
use crate::libcrypto;
use crate::libcrypto::cipher::{constant_time_eq, CipherCtx, EvpMacCtx, HmacCtx};
use crate::libcrypto::types::{EVP_CIPHER_CTX, EVP_MAC_CTX, HMAC_CTX};
use crate::not_thread_safe::Shared;
use crate::resumption;
use crate::session::{self, wipe};
use crate::SslSession;

/// The callback of `SSL_CTX_set_tlsext_ticket_key_cb`.
pub type TicketKeyCb = Option<
    unsafe extern "C" fn(
        ssl: *mut SSL,
        key_name: *mut c_uchar,
        iv: *mut c_uchar,
        ctx: *mut EVP_CIPHER_CTX,
        hctx: *mut HMAC_CTX,
        enc: c_int,
    ) -> c_int,
>;

/// The callback of `SSL_CTX_set_tlsext_ticket_key_evp_cb`.
pub type TicketKeyEvpCb = Option<
    unsafe extern "C" fn(
        ssl: *mut SSL,
        key_name: *mut c_uchar,
        iv: *mut c_uchar,
        ctx: *mut EVP_CIPHER_CTX,
        hctx: *mut EVP_MAC_CTX,
        enc: c_int,
    ) -> c_int,
>;

/// The callback of `SSL_CTX_set_session_ticket_cb` that makes the application's data for a ticket.
pub type TicketGenCb = Option<unsafe extern "C" fn(*mut SSL, *mut c_void) -> c_int>;

/// The callback of `SSL_CTX_set_session_ticket_cb` that is told about a ticket.
pub type TicketDecCb = Option<
    unsafe extern "C" fn(
        *mut SSL,
        *mut SSL_SESSION,
        *const c_uchar,
        usize,
        c_int,
        *mut c_void,
    ) -> c_int,
>;

// The `SSL_TICKET_*` values that the decrypt callback is told, from `ssl.h`.
const TICKET_EMPTY: c_int = 3;
const TICKET_NO_DECRYPT: c_int = 4;
const TICKET_SUCCESS: c_int = 5;
const TICKET_SUCCESS_RENEW: c_int = 6;
// The `SSL_TICKET_RETURN_*` values that the decrypt callback answers, from `ssl.h`.
const RETURN_ABORT: c_int = 0;
const RETURN_IGNORE: c_int = 1;
const RETURN_IGNORE_RENEW: c_int = 2;
const RETURN_USE: c_int = 3;
const RETURN_USE_RENEW: c_int = 4;

// Deprecated, so not in openssl-sys, but still the types the older callback is given.
const KEY_NAME_LEN: usize = 16;
const MAX_IV_LEN: usize = 16;
const MAX_MAC_LEN: usize = 64;
/// TLS 1.3 does not allow a longer ticket lifetime than seven days.
const MAX_LIFETIME: u64 = 7 * 24 * 60 * 60;

/// The length of `SSL_CTX_get_tlsext_ticket_keys`: key name, HMAC key and AES key.
pub const TICKET_KEYS_LEN: usize = 80;
/// The length of a TLS 1.3 session ID, as `SSL3_SSL_SESSION_ID_LENGTH`.
const TLS13_ID_LEN: usize = 32;

/// Ticket keys and callbacks of one `SSL_CTX`.
pub struct TicketKeyState {
    /// 16 bytes of key name, 32 of HMAC-SHA256 key, 32 of AES-256 key.
    pub keys: [u8; TICKET_KEYS_LEN],
    /// False if `keys` could not be filled with random bytes, so must not be used.
    pub keys_usable: bool,
    pub legacy_cb: TicketKeyCb,
    pub evp_cb: TicketKeyEvpCb,
    /// `SSL_CTX_set_session_ticket_cb`.
    pub gen_cb: TicketGenCb,
    pub dec_cb: TicketDecCb,
    /// The argument of both callbacks. It is kept as an address, so that the state is `Send`.
    pub cb_arg: usize,
}

impl TicketKeyState {
    pub fn new() -> Self {
        let mut keys = [0u8; TICKET_KEYS_LEN];
        // Miri cannot call libcrypto
        let keys_usable = !cfg!(miri) && libcrypto::random(&mut keys);
        Self {
            keys,
            keys_usable,
            legacy_cb: None,
            evp_cb: None,
            gen_cb: None,
            dec_cb: None,
            cb_arg: 0,
        }
    }
}

impl Drop for TicketKeyState {
    fn drop(&mut self) {
        wipe(&mut self.keys);
    }
}

/// The ticketer of one server connection.
pub struct OpenSslTicketer {
    state: Arc<Mutex<TicketKeyState>>,
    connection: Arc<SingleServerCache>,
    /// `SSL_CTX_set_timeout`, in seconds.
    timeout: u64,
}

/// The session that a ticket holds, as the application's callbacks see it.
type Session = Arc<Shared<SslSession>>;

/// The version of the encoding, the first byte of a body. Other values are refused, so an old or
/// changed encoding is never read as this one.
const BODY_VERSION: u8 = 2;

/// What a ticket's encryption holds besides the session: when the session was made, its timeout,
/// the session ID, the session ID context, and the application's data for the ticket.
///
/// The encoding is `version || created || time_out || context_len || context || id_len || id ||
/// appdata_len || appdata || session`, with the integers big endian. Only this library reads it,
/// inside the encryption.
struct Body<'a> {
    created: u64,
    time_out: u64,
    id: &'a [u8],
    context: &'a [u8],
    appdata: &'a [u8],
    session: &'a [u8],
}

impl<'a> Body<'a> {
    fn encode(
        created: TimeBase,
        time_out: u64,
        id: &[u8],
        context: &[u8],
        appdata: &[u8],
        session: &[u8],
    ) -> Option<Vec<u8>> {
        let context_len = u8::try_from(context.len()).ok()?;
        let id_len = u8::try_from(id.len()).ok()?;
        let appdata_len = u32::try_from(appdata.len()).ok()?;
        let mut body =
            Vec::with_capacity(23 + context.len() + id.len() + appdata.len() + session.len());
        body.push(BODY_VERSION);
        body.extend_from_slice(&created.0.to_be_bytes());
        body.extend_from_slice(&time_out.to_be_bytes());
        body.push(context_len);
        body.extend_from_slice(context);
        body.push(id_len);
        body.extend_from_slice(id);
        body.extend_from_slice(&appdata_len.to_be_bytes());
        body.extend_from_slice(appdata);
        body.extend_from_slice(session);
        Some(body)
    }

    fn parse(body: &'a [u8]) -> Option<Self> {
        let (&version, body) = body.split_first()?;
        if version != BODY_VERSION {
            return None;
        }
        let (created, rest) = body.split_first_chunk::<8>()?;
        let (time_out, rest) = rest.split_first_chunk::<8>()?;
        let (&context_len, rest) = rest.split_first()?;
        let (context, rest) = take(rest, usize::from(context_len))?;
        let (&id_len, rest) = rest.split_first()?;
        let (id, rest) = take(rest, usize::from(id_len))?;
        let (appdata_len, rest) = rest.split_first_chunk::<4>()?;
        let (appdata, session) = take(rest, u32::from_be_bytes(*appdata_len) as usize)?;
        Some(Self {
            created: u64::from_be_bytes(*created),
            time_out: u64::from_be_bytes(*time_out),
            id,
            context,
            appdata,
            session,
        })
    }
}

/// The first `len` bytes of `bytes`, and the rest, if there are that many.
fn take(bytes: &[u8], len: usize) -> Option<(&[u8], &[u8])> {
    (bytes.len() >= len).then(|| bytes.split_at(len))
}

/// The session of a ticket body, as `SSL_get_session` and the decrypt callback show it.
fn session_of(body: &Body<'_>) -> Session {
    let mut session = SslSession::new(
        Vec::new(),
        body.session.to_vec(),
        body.context.to_vec(),
        TimeBase(body.created),
        body.time_out,
    );
    session.describe_server_value(true);
    session.extra.ticket_appdata = (!body.appdata.is_empty()).then(|| body.appdata.to_vec());
    session::shared(session)
}

impl OpenSslTicketer {
    pub fn new(
        state: Arc<Mutex<TicketKeyState>>,
        connection: Arc<SingleServerCache>,
        timeout: u64,
    ) -> Self {
        Self {
            state,
            connection,
            timeout,
        }
    }

    fn has_callback(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.evp_cb.is_some() || state.legacy_cb.is_some())
    }

    fn keys_and_callbacks(&self) -> Option<Keys> {
        let state = self.state.lock().ok()?;
        match (state.evp_cb, state.legacy_cb) {
            (Some(cb), _) => Some(Keys::Evp(cb)),
            (None, Some(cb)) => Some(Keys::Legacy(cb)),
            (None, None) => state.keys_usable.then(|| Keys::Fixed(Box::new(state.keys))),
        }
    }

    /// The application's ticket callbacks and their argument. They are copied out, so that no lock
    /// is held while they run.
    fn app_callbacks(&self) -> (TicketGenCb, TicketDecCb, *mut c_void) {
        match self.state.lock() {
            Ok(state) => (state.gen_cb, state.dec_cb, state.cb_arg as *mut c_void),
            Err(_) => (None, None, ptr::null_mut()),
        }
    }

    /// Checks a decrypted ticket against this connection, after the decrypt callback has had its
    /// say, as OpenSSL does. `renew` says whether the ticket is replaced.
    fn accept(&self, body: &Body<'_>, session: Session, now: u64) -> Option<Vec<u8>> {
        if body.context != self.connection.context()
            || self.connection.refuses_offer()
            || self.connection.lacks_client_certificate(body.session)
        {
            return None;
        }
        if now >= body.created.saturating_add(body.time_out) {
            self.connection.count_timeout();
            return None;
        }
        self.connection
            .renewing(TimeBase(body.created), body.time_out);
        // The session that the ticket holds, with its ID.
        session.get_mut().id = body.id.to_vec();
        self.connection.accept_resumed(session);
        Some(body.session.to_vec())
    }

    /// The session ID that a new ticket holds. As OpenSSL, a TLS 1.3 session gets a new random ID
    /// for each ticket. A TLS 1.2 session has none here, as OpenSSL does when the client asks for
    /// tickets.
    fn ticket_id(&self, plain: &[u8]) -> Option<Vec<u8>> {
        if session::is_tls12_value(plain) {
            return Some(Vec::new());
        }
        let mut id = vec![0u8; TLS13_ID_LEN];
        if libcrypto::random(&mut id) {
            return Some(id);
        }
        self.connection.fail(error::INTERNAL_ERROR);
        None
    }

    /// The application's data for a new ticket of `plain`. The generate callback sets it, on the
    /// session that `SSL_get_session` shows while the callback runs. Without the callback, a
    /// resumed session keeps its data, as OpenSSL does. `None` if the callback failed.
    fn make_appdata(
        &self,
        plain: &[u8],
        created: TimeBase,
        time_out: u64,
        id: &[u8],
    ) -> Option<Vec<u8>> {
        let (generate, _, arg) = self.app_callbacks();
        let inherited = self.connection.resumed_appdata();
        let Some(generate) = generate else {
            return Some(inherited.unwrap_or_default());
        };
        let body = Body {
            created: created.0,
            time_out,
            id,
            context: self.connection.context(),
            appdata: inherited.as_deref().unwrap_or(&[]),
            session: plain,
        };
        let session = session_of(&body);
        let ssl = SslCallbackContext::ssl_ptr();
        let answer = {
            let _shown = resumption::show_ticket_session(ssl as usize, session.clone());
            // Not holding a lock while the application runs.
            // SAFETY: the application's callback takes the connection and the argument it gave, as
            // `SSL_CTX_set_session_ticket_cb` requires.
            unsafe { generate(ssl, arg) }
        };
        if answer == 0 {
            self.connection.fail(error::INTERNAL_ERROR);
            return None;
        }
        let appdata = session.get().extra.ticket_appdata.clone();
        // The ID that the ticket holds, which is the one the connection shows.
        session.get_mut().id = id.to_vec();
        self.connection.issued(session);
        Some(appdata.unwrap_or_default())
    }
}

impl fmt::Debug for OpenSslTicketer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The state holds secret keys.
        f.debug_struct("OpenSslTicketer").finish_non_exhaustive()
    }
}

// The callbacks are C function pointers, which OpenSSL also calls from any thread.
unsafe impl Send for OpenSslTicketer {}
unsafe impl Sync for OpenSslTicketer {}

impl ProducesTickets for OpenSslTicketer {
    fn enabled(&self) -> bool {
        self.keys_and_callbacks().is_some()
    }

    fn lifetime(&self) -> u32 {
        self.timeout.min(MAX_LIFETIME) as u32
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        // A resumed connection would report a certificate that a callback let through as good.
        // Without a session id context, we would only refuse the ticket later. OpenSSL before 4.1
        // sends it all the same, and then the client's next connection fails.
        if !self.connection.may_resume()
            || self.connection.lacks_context()
            || self.connection.declines_tickets()
        {
            return None;
        }
        self.connection.ticket_issued();
        // rustls replaces the ticket whenever it resumes, and OpenSSL does not always. In TLS 1.2 an
        // empty one leaves the client with what it has.
        if self.connection.keeps_ticket() {
            return None;
        }
        // As OpenSSL, a TLS 1.3 session starts again with each ticket.
        let (created, time_out) = match self.connection.renewal() {
            Some(renewal) if session::is_tls12_value(plain) => renewal,
            _ => (TimeBase(unix_time()?), self.timeout),
        };

        // Not holding the lock while the application's callback runs.
        let keys = self.keys_and_callbacks()?;
        let id = self.ticket_id(plain)?;
        let appdata = self.make_appdata(plain, created, time_out, &id)?;
        let mut body = Body::encode(
            created,
            time_out,
            &id,
            self.connection.context(),
            &appdata,
            plain,
        )?;
        let sealed = keys.seal(&body);
        wipe(&mut body);
        match sealed {
            // A ticket that does not fit in a handshake message cannot be sent.
            Ok(ticket) if u16::try_from(ticket.len()).is_ok() => {
                self.connection.ticket_sent(id, plain, &ticket, &appdata);
                Some(ticket)
            }
            Ok(_) => {
                self.connection.fail(error::INTERNAL_ERROR);
                None
            }
            Err(result) => {
                if result < 0 {
                    self.connection.fail(error::CALLBACK_FAILED);
                }
                None
            }
        }
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        // The body of the ticket, if it opened. An empty ticket has none.
        let mut body = Secret(Vec::new());
        let mut key_result = None;
        // Without usable keys the ticket is not read, and the callback is told NO_DECRYPT, as
        // OpenSSL tells it when a ticket does not decrypt.
        if let (false, Some(keys)) = (ticket.is_empty(), self.keys_and_callbacks()) {
            match keys.open(ticket) {
                Ok((opened, result)) => {
                    body = opened;
                    key_result = Some(result);
                }
                Err(result) if result < 0 => {
                    self.connection.fail(error::INTERNAL_ERROR);
                    return None;
                }
                Err(_) => {}
            }
        }
        let plain = {
            let parsed = Body::parse(&body.0);
            let is_tls13 = parsed
                .as_ref()
                .is_some_and(|parsed| !session::is_tls12_value(parsed.session));
            // A key callback decides on a renewal only with the answer 2, as OpenSSL does.
            let renew_status = match key_result {
                Some(result) if self.has_callback() => result == 2,
                _ => is_tls13,
            };
            let status = match (&parsed, ticket.is_empty()) {
                (Some(_), _) if renew_status => TICKET_SUCCESS_RENEW,
                (Some(_), _) => TICKET_SUCCESS,
                (None, true) => TICKET_EMPTY,
                (None, false) => TICKET_NO_DECRYPT,
            };
            let session = parsed.as_ref().map(session_of);
            let (_, decrypt, arg) = self.app_callbacks();
            let answer = decrypt.map(|decrypt| {
                let name = &ticket[..ticket.len().min(KEY_NAME_LEN)];
                let session = session.as_ref().map_or(ptr::null_mut(), |session| {
                    Arc::as_ptr(session) as *mut SSL_SESSION
                });
                // SAFETY: the application's callback takes the connection, the session, the key name and
                // the status, as `SSL_CTX_set_session_ticket_cb` requires. They live for this call.
                unsafe {
                    decrypt(
                        SslCallbackContext::ssl_ptr(),
                        session,
                        name.as_ptr(),
                        name.len(),
                        status,
                        arg,
                    )
                }
            });
            // What the answer says, as OpenSSL acts on it: the ticket is used, ignored or renewed.
            let renew = match answer {
                None => match status {
                    TICKET_SUCCESS | TICKET_SUCCESS_RENEW => renew_status,
                    _ => {
                        self.connection.expect_ticket(true);
                        return None;
                    }
                },
                Some(RETURN_ABORT) => {
                    self.connection.fail(error::INTERNAL_ERROR);
                    return None;
                }
                Some(RETURN_IGNORE) => {
                    self.connection.ignore_ticket();
                    return None;
                }
                Some(RETURN_IGNORE_RENEW) => {
                    self.connection.expect_ticket(true);
                    return None;
                }
                Some(answer @ (RETURN_USE | RETURN_USE_RENEW))
                    if matches!(status, TICKET_SUCCESS | TICKET_SUCCESS_RENEW) =>
                {
                    answer == RETURN_USE_RENEW
                }
                // A session that is not there, or an unknown answer, is a fatal error.
                Some(_) => {
                    self.connection.fail(error::INTERNAL_ERROR);
                    return None;
                }
            };
            self.connection.expect_ticket(renew);
            let (parsed, session) = (parsed?, session?);
            let now = unix_time()?;
            self.accept(&parsed, session, now)
        };
        plain
    }
}

/// What a ticket decrypted to. It is wiped when it is dropped.
struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn unix_time() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Where the cipher and MAC of a ticket come from.
enum Keys {
    Fixed(Box<[u8; TICKET_KEYS_LEN]>),
    Legacy(
        unsafe extern "C" fn(
            *mut SSL,
            *mut c_uchar,
            *mut c_uchar,
            *mut EVP_CIPHER_CTX,
            *mut HMAC_CTX,
            c_int,
        ) -> c_int,
    ),
    Evp(
        unsafe extern "C" fn(
            *mut SSL,
            *mut c_uchar,
            *mut c_uchar,
            *mut EVP_CIPHER_CTX,
            *mut EVP_MAC_CTX,
            c_int,
        ) -> c_int,
    ),
}

impl Keys {
    /// Set up the contexts to encrypt (writing `name` and `iv`) or to decrypt
    /// (reading them), and return the callback's answer too. If the ticket should not be issued
    /// or accepted, the error is that answer, or 0.
    fn init(
        &self,
        name: &mut [u8; KEY_NAME_LEN],
        iv: &mut [u8; MAX_IV_LEN],
        cipher: &mut CipherCtx,
        encrypt: bool,
    ) -> Result<(Mac, c_int), c_int> {
        match self {
            Self::Fixed(keys) => Self::init_fixed(keys, name, iv, cipher, encrypt)
                .map(|mac| (mac, 1))
                .ok_or(0),
            Self::Legacy(cb) => {
                let mac = HmacCtx::new().ok_or(0)?;
                let ssl = SslCallbackContext::ssl_ptr();
                // SAFETY: the callback takes these pointers for this call only. The name and the IV
                // have 16 bytes each, and the contexts are live until it returns.
                let result = unsafe {
                    cb(
                        ssl,
                        name.as_mut_ptr(),
                        iv.as_mut_ptr(),
                        cipher.pointer(),
                        mac.pointer(),
                        c_int::from(encrypt),
                    )
                };
                (result > 0)
                    .then_some((Mac::Hmac(mac), result))
                    .ok_or(result)
            }
            Self::Evp(cb) => {
                let mac = EvpMacCtx::new_hmac().ok_or(0)?;
                let ssl = SslCallbackContext::ssl_ptr();
                // SAFETY: the callback takes these pointers for this call only. The name and the IV
                // have 16 bytes each, and the contexts are live until it returns.
                let result = unsafe {
                    cb(
                        ssl,
                        name.as_mut_ptr(),
                        iv.as_mut_ptr(),
                        cipher.pointer(),
                        mac.pointer(),
                        c_int::from(encrypt),
                    )
                };
                (result > 0)
                    .then_some((Mac::Evp(mac), result))
                    .ok_or(result)
            }
        }
    }

    fn init_fixed(
        keys: &[u8; TICKET_KEYS_LEN],
        name: &mut [u8; KEY_NAME_LEN],
        iv: &mut [u8; MAX_IV_LEN],
        cipher: &mut CipherCtx,
        encrypt: bool,
    ) -> Option<Mac> {
        let mut mac = HmacCtx::new()?;
        if !mac.init_sha256(&keys[16..48]) {
            return None;
        }
        let key = &keys[48..];
        let ok = if encrypt {
            name.copy_from_slice(&keys[..KEY_NAME_LEN]);
            libcrypto::random(&mut iv[..]) && cipher.encrypt_init(key, &iv[..])
        } else {
            name[..] == keys[..KEY_NAME_LEN] && cipher.decrypt_init(key, &iv[..])
        };
        ok.then_some(Mac::Hmac(mac))
    }

    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>, c_int> {
        let mut cipher = CipherCtx::new().ok_or(0)?;
        let mut name = [0u8; KEY_NAME_LEN];
        let mut iv = [0u8; MAX_IV_LEN];
        let (mac, _) = self.init(&mut name, &mut iv, &mut cipher, true)?;
        Self::seal_with(plain, &mut cipher, mac, &name, &iv).ok_or(0)
    }

    fn seal_with(
        plain: &[u8],
        cipher: &mut CipherCtx,
        mut mac: Mac,
        name: &[u8; KEY_NAME_LEN],
        iv: &[u8; MAX_IV_LEN],
    ) -> Option<Vec<u8>> {
        let iv_len = iv_len_of(cipher)?;

        // room for one more block of padding
        let mut encrypted = vec![0u8; plain.len() + 64];
        let len = cipher.encrypt_update(&mut encrypted, plain)?;
        let final_len = cipher.encrypt_final(&mut encrypted[len as usize..])?;
        encrypted.truncate(len as usize + final_len as usize);

        let mut ticket = [&name[..], &iv[..iv_len], &encrypted].concat();
        let tag = mac.tag(&ticket)?;
        ticket.extend_from_slice(&tag);
        Some(ticket)
    }

    fn open(&self, ticket: &[u8]) -> Result<(Secret, c_int), c_int> {
        // the callback may read a full key name and IV before we know the IV length
        if ticket.len() < KEY_NAME_LEN + MAX_IV_LEN {
            return Err(0);
        }
        let mut cipher = CipherCtx::new().ok_or(0)?;
        let mut name = [0u8; KEY_NAME_LEN];
        let mut iv = [0u8; MAX_IV_LEN];
        name.copy_from_slice(&ticket[..KEY_NAME_LEN]);
        iv.copy_from_slice(&ticket[KEY_NAME_LEN..KEY_NAME_LEN + MAX_IV_LEN]);
        let (mac, result) = self.init(&mut name, &mut iv, &mut cipher, false)?;
        Self::open_with(ticket, &mut cipher, mac)
            .map(|plain| (plain, result))
            .ok_or(0)
    }

    fn open_with(ticket: &[u8], cipher: &mut CipherCtx, mut mac: Mac) -> Option<Secret> {
        let iv_len = iv_len_of(cipher)?;

        let mac_len = mac.len();
        if mac_len == 0 || ticket.len() <= KEY_NAME_LEN + iv_len + mac_len {
            return None;
        }
        let (signed, theirs) = ticket.split_at(ticket.len() - mac_len);
        let ours = mac.tag(signed)?;
        if !constant_time_eq(&ours, theirs) {
            return None;
        }

        let encrypted = &signed[KEY_NAME_LEN + iv_len..];
        let mut plain = Secret(vec![0u8; encrypted.len() + 64]);
        let len = cipher.decrypt_update(&mut plain.0, encrypted)?;
        let final_len = cipher.decrypt_final(&mut plain.0[len as usize..])?;
        plain.0.truncate(len as usize + final_len as usize);
        Some(plain)
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        if let Self::Fixed(keys) = self {
            wipe(&mut keys[..]);
        }
    }
}

/// An `HMAC_CTX` or `EVP_MAC_CTX`, owned. Each is freed when it is dropped.
enum Mac {
    Hmac(HmacCtx),
    Evp(EvpMacCtx),
}

impl Mac {
    fn len(&self) -> usize {
        let len = match self {
            Self::Hmac(ctx) => ctx.size(),
            Self::Evp(ctx) => ctx.mac_size(),
        };
        if len <= MAX_MAC_LEN {
            len
        } else {
            0
        }
    }

    fn update(&mut self, data: &[u8]) -> bool {
        match self {
            Self::Hmac(ctx) => ctx.update(data),
            Self::Evp(ctx) => ctx.update(data),
        }
    }

    fn finish(&mut self, out: &mut [u8; MAX_MAC_LEN]) -> Option<usize> {
        match self {
            Self::Hmac(ctx) => ctx.finish(out),
            Self::Evp(ctx) => ctx.finish(out),
        }
    }

    fn tag(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let mut out = [0u8; MAX_MAC_LEN];
        if !self.update(data) {
            return None;
        }
        let len = self.finish(&mut out)?;
        (len > 0).then(|| out[..len].to_vec())
    }
}

/// The IV length of the cipher that was set up, if it fits in an IV.
fn iv_len_of(cipher: &CipherCtx) -> Option<usize> {
    usize::try_from(cipher.iv_len())
        .ok()
        .filter(|len| *len <= MAX_IV_LEN)
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use crate::cache::{ResumeSettings, SessionCaches};

    fn connection(context: &[u8], verify_peer: bool) -> Arc<SingleServerCache> {
        SessionCaches::with_size(1).get_server(ResumeSettings {
            context: context.to_vec(),
            verify_peer,
            ..ResumeSettings::default()
        })
    }

    fn ticketer(context: &[u8], timeout: u64) -> OpenSslTicketer {
        let state = Arc::new(Mutex::new(TicketKeyState::new()));
        OpenSslTicketer::new(state, connection(context, false), timeout)
    }

    /// The body that `encrypt` seals for `session`, made as the ticketer would make it.
    fn body_of(
        t: &OpenSslTicketer,
        session: &[u8],
        created: TimeBase,
        time_out: u64,
        appdata: &[u8],
    ) -> Vec<u8> {
        Body::encode(
            created,
            time_out,
            &[],
            t.connection.context(),
            appdata,
            session,
        )
        .unwrap()
    }

    /// Whether `t` accepts `body` after the decrypt callback, as `decrypt` does.
    fn accepted(t: &OpenSslTicketer, body: &[u8], now: u64) -> Option<Vec<u8>> {
        let parsed = Body::parse(body)?;
        let session = session_of(&parsed);
        // A TLS 1.3 session is renewed, as `decrypt` decides.
        t.connection
            .expect_ticket(!session::is_tls12_value(parsed.session));
        t.accept(&parsed, session, now)
    }

    fn seal(t: &OpenSslTicketer, body: &[u8]) -> Vec<u8> {
        t.keys_and_callbacks().unwrap().seal(body).unwrap()
    }

    fn open(t: &OpenSslTicketer, ticket: &[u8]) -> Vec<u8> {
        let (body, _) = t.keys_and_callbacks().unwrap().open(ticket).unwrap();
        body.0.clone()
    }

    #[test]
    fn round_trip() {
        let t = ticketer(b"ctx", 300);
        let ticket = t.encrypt(b"a session").unwrap();
        assert_eq!(t.decrypt(&ticket).unwrap(), b"a session");
    }

    #[test]
    fn any_change_is_rejected() {
        let t = ticketer(b"", 300);
        let ticket = t.encrypt(b"a session").unwrap();
        for i in 0..ticket.len() {
            let mut changed = ticket.clone();
            changed[i] ^= 1;
            assert_eq!(t.decrypt(&changed), None, "byte {i}");
            assert_eq!(t.decrypt(&ticket[..i]), None, "length {i}");
        }
    }

    #[test]
    fn expiry_and_context_are_checked() {
        let t = ticketer(b"one", 300);
        let body = body_of(&t, b"a session", TimeBase(1000), 300, &[]);
        assert_eq!(accepted(&t, &body, 1299).unwrap(), b"a session");
        assert_eq!(accepted(&t, &body, 1300), None);
        let other = OpenSslTicketer::new(t.state.clone(), connection(b"two", false), 300);
        assert_eq!(other.decrypt(&t.encrypt(b"a session").unwrap()), None);
        assert_eq!(other.connection.failure(), None);
    }

    #[test]
    fn a_new_ticket_keeps_the_time_of_the_old_one() {
        let first = ticketer(b"ctx", 300);
        let now = unix_time().unwrap();
        let body = body_of(&first, b"a session", TimeBase(now - 200), 300, &[]);
        let old = seal(&first, &body);

        // This connection has a longer timeout, which must not apply to the old session.
        let second = OpenSslTicketer::new(first.state.clone(), connection(b"ctx", false), 9000);
        // the start of a TLS 1.2 session
        let session = [0, 3, 3];
        let body = body_of(&first, &session, TimeBase(now - 200), 300, &[]);
        let old_12 = seal(&first, &body);
        assert_eq!(second.decrypt(&old_12).unwrap(), session);
        // A TLS 1.2 ticket is only replaced if the key callback asks for that.
        assert_eq!(second.encrypt(&session), None);
        second.connection.renewing(TimeBase(now - 200), 300);
        second.connection.expect_ticket(true);
        let new = second.encrypt(&session).unwrap();
        let body = open(&second, &new);
        assert_eq!(body[1..9], (now - 200).to_be_bytes());
        assert_eq!(body[9..17], 300u64.to_be_bytes());
        assert_eq!(accepted(&second, &body, now + 100), None);

        // TLS 1.3 starts again.
        assert_eq!(second.decrypt(&old).unwrap(), b"a session");
        let new = second.encrypt(b"a session").unwrap();
        let body = open(&second, &new);
        assert_ne!(body[1..9], (now - 200).to_be_bytes());
        assert_eq!(body[9..17], 9000u64.to_be_bytes());
    }

    #[test]
    fn a_ticket_without_a_certificate_is_not_one_with() {
        // the start of a TLS 1.2 session without, and with, a client certificate
        let without = [0, 3, 3, 0, 0, 0, 0, 0];
        let with = [0, 3, 3, 0, 0, 0, 0, 1, 0, 0, 4, 0, 0, 1, 9];
        let issuing = ticketer(b"ctx", 300);
        let strict = SessionCaches::with_size(1).get_server(ResumeSettings {
            context: b"ctx".to_vec(),
            verify_peer: true,
            require_client_cert: true,
            ..ResumeSettings::default()
        });
        let strict = OpenSslTicketer::new(issuing.state.clone(), strict, 300);
        for (session, accepted) in [(&without[..], false), (&with[..], true)] {
            let ticket = issuing.encrypt(session).unwrap();
            assert_eq!(strict.decrypt(&ticket).is_some(), accepted);
        }
    }

    #[test]
    fn a_verifying_server_without_context_refuses() {
        let issuing = ticketer(b"", 300);
        let ticket = issuing.encrypt(b"a session").unwrap();
        let strict = OpenSslTicketer::new(issuing.state.clone(), connection(b"", true), 300);
        assert_eq!(strict.decrypt(&ticket), None);
        assert_eq!(strict.connection.failure(), Some(277));
        // nor does it send one
        let strict = OpenSslTicketer::new(issuing.state.clone(), connection(b"", true), 300);
        assert_eq!(strict.encrypt(b"a session"), None);
        assert_eq!(strict.connection.failure(), None);
    }

    #[test]
    fn the_session_id_is_inside_the_encrypted_body() {
        let t = ticketer(b"ctx", 300);
        let id = [7u8; TLS13_ID_LEN];
        let body = Body::encode(TimeBase(1000), 300, &id, b"ctx", &[], b"a session").unwrap();
        let opened = open(&t, &seal(&t, &body));
        let parsed = Body::parse(&opened).unwrap();
        assert_eq!(parsed.id, &id[..]);
        assert_eq!(parsed.session, b"a session");
    }

    #[test]
    fn the_appdata_is_inside_the_encrypted_body() {
        let t = ticketer(b"ctx", 300);
        let body = body_of(&t, b"a session", TimeBase(1000), 300, b"app");
        let opened = open(&t, &seal(&t, &body));
        let parsed = Body::parse(&opened).unwrap();
        assert_eq!(parsed.appdata, b"app");
        assert_eq!(parsed.session, b"a session");
        let session = session_of(&parsed);
        assert_eq!(
            session.get().extra.ticket_appdata.clone(),
            Some(b"app".to_vec())
        );
    }

    #[test]
    fn only_the_current_version_of_a_body_is_read() {
        let body = Body::encode(TimeBase(1), 2, &[], b"c", b"", b"s").unwrap();
        assert_eq!(body[0], BODY_VERSION);
        for version in [0, BODY_VERSION + 1, 0x03, 0xff] {
            let mut changed = body.clone();
            changed[0] = version;
            assert!(Body::parse(&changed).is_none(), "version {version}");
        }
        // A body without the version byte is read as a different version, so it is refused.
        assert!(Body::parse(&body[1..]).is_none());
    }

    #[test]
    fn a_short_body_does_not_parse() {
        let body = Body::encode(TimeBase(1), 2, &[], b"c", b"ab", b"s").unwrap();
        // version, created, time-out, context, id, appdata length and appdata
        for len in 0..26 {
            assert!(Body::parse(&body[..len]).is_none(), "length {len}");
        }
        let parsed = Body::parse(&body[..26]).unwrap();
        assert_eq!(parsed.session, b"");
        assert_eq!(Body::parse(&body).unwrap().session, b"s");
    }
}
