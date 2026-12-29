//! Session tickets in OpenSSL's format, with its ticket keys and ticket key callbacks.
//!
//! rustls hands over the serialised session; this wraps it as OpenSSL does:
//! `key_name[16] || iv || ciphertext || hmac`.
//!
//! rustls checks neither the age of a ticket nor `SSL_set_session_id_context`, so both
//! are stored in front of the session, inside the encryption, and checked here.

use core::ffi::{c_int, c_uchar, c_uint, c_void};
use core::{fmt, ptr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use openssl_sys::{
    CRYPTO_memcmp, EVP_CIPHER_CTX_free, EVP_CIPHER_CTX_get_iv_length, EVP_CIPHER_CTX_new,
    EVP_DecryptFinal_ex, EVP_DecryptInit_ex, EVP_DecryptUpdate, EVP_EncryptFinal_ex,
    EVP_EncryptInit_ex, EVP_EncryptUpdate, EVP_MAC_CTX_free, EVP_MAC_CTX_get_mac_size,
    EVP_MAC_CTX_new, EVP_MAC_fetch, EVP_MAC_final, EVP_MAC_free, EVP_MAC_update, EVP_aes_256_cbc,
    EVP_sha256, RAND_bytes, EVP_CIPHER_CTX, EVP_MAC_CTX, EVP_MD, HMAC_CTX,
};
use rustls::server::ProducesTickets;

use crate::callbacks::SslCallbackContext;
use crate::entry::SSL;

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

// Deprecated, so not in openssl-sys, but still the types the older callback is given.
extern "C" {
    fn HMAC_CTX_new() -> *mut HMAC_CTX;
    fn HMAC_CTX_free(ctx: *mut HMAC_CTX);
    fn HMAC_Init_ex(
        ctx: *mut HMAC_CTX,
        key: *const c_void,
        len: c_int,
        md: *const EVP_MD,
        impl_: *mut c_void,
    ) -> c_int;
    fn HMAC_Update(ctx: *mut HMAC_CTX, data: *const c_uchar, len: usize) -> c_int;
    fn HMAC_Final(ctx: *mut HMAC_CTX, md: *mut c_uchar, len: *mut c_uint) -> c_int;
    fn HMAC_size(ctx: *const HMAC_CTX) -> usize;
}

const KEY_NAME_LEN: usize = 16;
const MAX_IV_LEN: usize = 16;
const MAX_MAC_LEN: usize = 64;
/// TLS 1.3 does not allow a longer ticket lifetime than seven days.
const MAX_LIFETIME: u64 = 7 * 24 * 60 * 60;

/// The length of `SSL_CTX_get_tlsext_ticket_keys`: key name, HMAC key and AES key.
pub const TICKET_KEYS_LEN: usize = 80;

/// Ticket keys and callbacks of one `SSL_CTX`.
pub struct TicketKeyState {
    /// 16 bytes of key name, 32 of HMAC-SHA256 key, 32 of AES-256 key.
    pub keys: [u8; TICKET_KEYS_LEN],
    /// False if `keys` could not be filled with random bytes, so must not be used.
    pub keys_usable: bool,
    pub legacy_cb: TicketKeyCb,
    pub evp_cb: TicketKeyEvpCb,
}

impl TicketKeyState {
    pub fn new() -> Self {
        let mut keys = [0u8; TICKET_KEYS_LEN];
        #[cfg(not(miri))]
        let keys_usable = unsafe { RAND_bytes(keys.as_mut_ptr(), keys.len() as c_int) } == 1;
        #[cfg(miri)]
        let keys_usable = false;
        Self {
            keys,
            keys_usable,
            legacy_cb: None,
            evp_cb: None,
        }
    }
}

/// The ticketer of one server connection.
pub struct OpenSslTicketer {
    state: Arc<Mutex<TicketKeyState>>,
    /// The session id context of the connection.
    context: Vec<u8>,
    /// `SSL_CTX_set_timeout`, in seconds.
    timeout: u64,
}

impl OpenSslTicketer {
    pub fn new(state: Arc<Mutex<TicketKeyState>>, context: Vec<u8>, timeout: u64) -> Self {
        Self {
            state,
            context,
            timeout,
        }
    }

    fn keys_and_callbacks(&self) -> Option<Keys> {
        let state = self.state.lock().ok()?;
        match (state.evp_cb, state.legacy_cb) {
            (Some(cb), _) => Some(Keys::Evp(cb)),
            (None, Some(cb)) => Some(Keys::Legacy(cb)),
            (None, None) => state.keys_usable.then(|| Keys::Fixed(Box::new(state.keys))),
        }
    }

    fn wrap(&self, session: &[u8], now: u64) -> Vec<u8> {
        let mut body = Vec::with_capacity(9 + self.context.len() + session.len());
        body.extend_from_slice(&now.saturating_add(self.timeout).to_be_bytes());
        body.push(self.context.len() as u8);
        body.extend_from_slice(&self.context);
        body.extend_from_slice(session);
        body
    }

    /// The session in `body`, if it is still valid and belongs to this context.
    fn unwrap(&self, body: &[u8], now: u64) -> Option<Vec<u8>> {
        let (expiry, rest) = body.split_first_chunk::<8>()?;
        let (&len, rest) = rest.split_first()?;
        if rest.len() < usize::from(len) {
            return None;
        }
        let (context, session) = rest.split_at(usize::from(len));
        (now < u64::from_be_bytes(*expiry) && context == self.context).then(|| session.to_vec())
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
        // Not holding the lock while the application's callback runs.
        let keys = self.keys_and_callbacks()?;
        unsafe { keys.seal(&self.wrap(plain, unix_time()?)) }
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let keys = self.keys_and_callbacks()?;
        let body = unsafe { keys.open(ticket) }?;
        self.unwrap(&body, unix_time()?)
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
    /// (reading them). `None` if the ticket should not be issued or accepted.
    ///
    /// # Safety
    /// `name` must point to 16 writable bytes and `iv` to 16 writable bytes.
    unsafe fn init(
        &self,
        name: *mut u8,
        iv: *mut u8,
        cipher: &CipherCtx,
        encrypt: bool,
    ) -> Option<Mac> {
        match self {
            Self::Fixed(keys) => {
                let mac = Mac::hmac()?;
                let Mac::Hmac(hctx) = mac else {
                    return None;
                };
                if HMAC_Init_ex(
                    hctx,
                    keys[16..48].as_ptr() as *const c_void,
                    32,
                    EVP_sha256(),
                    ptr::null_mut(),
                ) != 1
                {
                    return None;
                }
                let key = keys[48..].as_ptr();
                let ok = if encrypt {
                    ptr::copy_nonoverlapping(keys.as_ptr(), name, KEY_NAME_LEN);
                    RAND_bytes(iv, MAX_IV_LEN as c_int) == 1
                        && EVP_EncryptInit_ex(cipher.0, EVP_aes_256_cbc(), ptr::null_mut(), key, iv)
                            == 1
                } else {
                    core::slice::from_raw_parts(name, KEY_NAME_LEN) == &keys[..KEY_NAME_LEN]
                        && EVP_DecryptInit_ex(cipher.0, EVP_aes_256_cbc(), ptr::null_mut(), key, iv)
                            == 1
                };
                ok.then_some(mac)
            }
            // A result of 2 asks for a new ticket. TLS 1.3 sends new ones anyway, and
            // rustls cannot renew a TLS 1.2 ticket.
            Self::Legacy(cb) => {
                let mac = Mac::hmac()?;
                let Mac::Hmac(hctx) = mac else {
                    return None;
                };
                let ssl = SslCallbackContext::ssl_ptr();
                (cb(ssl, name, iv, cipher.0, hctx, c_int::from(encrypt)) > 0).then_some(mac)
            }
            Self::Evp(cb) => {
                let mac = Mac::evp()?;
                let Mac::Evp(hctx) = mac else {
                    return None;
                };
                let ssl = SslCallbackContext::ssl_ptr();
                (cb(ssl, name, iv, cipher.0, hctx, c_int::from(encrypt)) > 0).then_some(mac)
            }
        }
    }

    unsafe fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let cipher = CipherCtx::new()?;
        let mut name = [0u8; KEY_NAME_LEN];
        let mut iv = [0u8; MAX_IV_LEN];
        let mut mac = self.init(name.as_mut_ptr(), iv.as_mut_ptr(), &cipher, true)?;
        let iv_len = cipher.iv_len()?;

        // room for one more block of padding
        let mut encrypted = vec![0u8; plain.len() + 64];
        let (mut len, mut final_len) = (0, 0);
        if EVP_EncryptUpdate(
            cipher.0,
            encrypted.as_mut_ptr(),
            &mut len,
            plain.as_ptr(),
            c_int::try_from(plain.len()).ok()?,
        ) != 1
            || EVP_EncryptFinal_ex(
                cipher.0,
                encrypted.as_mut_ptr().add(len as usize),
                &mut final_len,
            ) != 1
        {
            return None;
        }
        encrypted.truncate(len as usize + final_len as usize);

        let mut ticket = [&name[..], &iv[..iv_len], &encrypted].concat();
        let tag = mac.tag(&ticket)?;
        ticket.extend_from_slice(&tag);
        Some(ticket)
    }

    unsafe fn open(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        // the callback may read a full key name and IV before we know the IV length
        if ticket.len() < KEY_NAME_LEN + MAX_IV_LEN {
            return None;
        }
        let cipher = CipherCtx::new()?;
        let mut head = [0u8; KEY_NAME_LEN + MAX_IV_LEN];
        head.copy_from_slice(&ticket[..KEY_NAME_LEN + MAX_IV_LEN]);
        let (name, iv) = head.split_at_mut(KEY_NAME_LEN);
        let mut mac = self.init(name.as_mut_ptr(), iv.as_mut_ptr(), &cipher, false)?;
        let iv_len = cipher.iv_len()?;

        let mac_len = mac.len();
        if mac_len == 0 || ticket.len() <= KEY_NAME_LEN + iv_len + mac_len {
            return None;
        }
        let (signed, theirs) = ticket.split_at(ticket.len() - mac_len);
        let ours = mac.tag(signed)?;
        if ours.len() != theirs.len()
            || CRYPTO_memcmp(
                ours.as_ptr() as *const c_void,
                theirs.as_ptr() as *const c_void,
                ours.len(),
            ) != 0
        {
            return None;
        }

        let encrypted = &signed[KEY_NAME_LEN + iv_len..];
        let mut plain = vec![0u8; encrypted.len() + 64];
        let (mut len, mut final_len) = (0, 0);
        if EVP_DecryptUpdate(
            cipher.0,
            plain.as_mut_ptr(),
            &mut len,
            encrypted.as_ptr(),
            c_int::try_from(encrypted.len()).ok()?,
        ) != 1
            || EVP_DecryptFinal_ex(
                cipher.0,
                plain.as_mut_ptr().add(len as usize),
                &mut final_len,
            ) != 1
        {
            return None;
        }
        plain.truncate(len as usize + final_len as usize);
        Some(plain)
    }
}

/// An `HMAC_CTX` or `EVP_MAC_CTX`, owned.
enum Mac {
    Hmac(*mut HMAC_CTX),
    Evp(*mut EVP_MAC_CTX),
}

impl Mac {
    unsafe fn hmac() -> Option<Self> {
        let ctx = HMAC_CTX_new();
        (!ctx.is_null()).then(|| Self::Hmac(ctx))
    }

    unsafe fn evp() -> Option<Self> {
        let mac = EVP_MAC_fetch(ptr::null_mut(), c"HMAC".as_ptr(), ptr::null());
        if mac.is_null() {
            return None;
        }
        let ctx = EVP_MAC_CTX_new(mac);
        EVP_MAC_free(mac);
        (!ctx.is_null()).then(|| Self::Evp(ctx))
    }

    unsafe fn len(&self) -> usize {
        let len = match self {
            Self::Hmac(ctx) => HMAC_size(*ctx),
            Self::Evp(ctx) => EVP_MAC_CTX_get_mac_size(*ctx),
        };
        if len <= MAX_MAC_LEN {
            len
        } else {
            0
        }
    }

    unsafe fn tag(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let mut out = [0u8; MAX_MAC_LEN];
        let len = match self {
            Self::Hmac(ctx) => {
                let mut len: c_uint = 0;
                (HMAC_Update(*ctx, data.as_ptr(), data.len()) == 1
                    && HMAC_Final(*ctx, out.as_mut_ptr(), &mut len) == 1)
                    .then_some(len as usize)
            }
            Self::Evp(ctx) => {
                let mut len = 0;
                (EVP_MAC_update(*ctx, data.as_ptr(), data.len()) == 1
                    && EVP_MAC_final(*ctx, out.as_mut_ptr(), &mut len, out.len()) == 1)
                    .then_some(len)
            }
        }?;
        (len > 0).then(|| out[..len].to_vec())
    }
}

impl Drop for Mac {
    fn drop(&mut self) {
        unsafe {
            match self {
                Self::Hmac(ctx) => HMAC_CTX_free(*ctx),
                Self::Evp(ctx) => EVP_MAC_CTX_free(*ctx),
            }
        }
    }
}

struct CipherCtx(*mut EVP_CIPHER_CTX);

impl CipherCtx {
    unsafe fn new() -> Option<Self> {
        let ctx = EVP_CIPHER_CTX_new();
        (!ctx.is_null()).then(|| Self(ctx))
    }

    /// The IV length of the cipher that was set up, if one was and it fits.
    unsafe fn iv_len(&self) -> Option<usize> {
        usize::try_from(EVP_CIPHER_CTX_get_iv_length(self.0))
            .ok()
            .filter(|len| *len <= MAX_IV_LEN)
    }
}

impl Drop for CipherCtx {
    fn drop(&mut self) {
        unsafe { EVP_CIPHER_CTX_free(self.0) }
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;

    fn ticketer(context: &[u8], timeout: u64) -> OpenSslTicketer {
        let state = Arc::new(Mutex::new(TicketKeyState::new()));
        OpenSslTicketer::new(state, context.to_vec(), timeout)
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
        let body = t.wrap(b"a session", 1000);
        assert_eq!(t.unwrap(&body, 1299).unwrap(), b"a session");
        assert_eq!(t.unwrap(&body, 1300), None);
        let other = OpenSslTicketer::new(t.state.clone(), b"two".to_vec(), 300);
        assert_eq!(other.decrypt(&t.encrypt(b"a session").unwrap()), None);
    }
}
