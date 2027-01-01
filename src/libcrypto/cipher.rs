//! Ciphers and MACs: libcrypto's `EVP_CIPHER_CTX`, `EVP_MAC_CTX` and `HMAC_CTX`, each owned, and a
//! comparison of bytes whose time does not depend on the bytes.
//!
//! Each owning type frees its context when it is dropped. `pointer` gives the raw context to the
//! application's callbacks, which do not own it.
//!
//! Our own setup uses AES-256-CBC and HMAC with SHA-256. A callback may choose others.

use core::ffi::{c_int, c_uint};
use core::ptr;

use super::sys::{
    CRYPTO_memcmp, EVP_CIPHER_CTX_free, EVP_CIPHER_CTX_get_iv_length, EVP_CIPHER_CTX_new,
    EVP_DecryptFinal_ex, EVP_DecryptInit_ex, EVP_DecryptUpdate, EVP_EncryptFinal_ex,
    EVP_EncryptInit_ex, EVP_EncryptUpdate, EVP_MAC_CTX_free, EVP_MAC_CTX_get_mac_size,
    EVP_MAC_CTX_new, EVP_MAC_fetch, EVP_MAC_final, EVP_MAC_free, EVP_MAC_update, EVP_aes_256_cbc,
    EVP_sha256, HMAC_CTX_free, HMAC_CTX_new, HMAC_Final, HMAC_Init_ex, HMAC_Update, HMAC_size,
    EVP_CIPHER_CTX, EVP_MAC_CTX, HMAC_CTX,
};

/// The largest block of a cipher, in bytes (`EVP_MAX_BLOCK_LENGTH`). Output for `n` bytes of input needs `n`
/// plus this much room.
const MAX_BLOCK: usize = 32;
/// The largest digest, in bytes (`EVP_MAX_MD_SIZE`).
const MAX_MD_SIZE: usize = 64;
/// The key and the IV of AES-256-CBC, in bytes.
const KEY_LEN: usize = 32;
const IV_LEN: usize = 16;

/// An `EVP_CIPHER_CTX`, owned. [`Self::encrypt_init`] and [`Self::decrypt_init`] choose AES-256-CBC. An
/// application's callback that gets [`Self::pointer`] may choose another cipher.
pub struct CipherCtx(*mut EVP_CIPHER_CTX);

impl CipherCtx {
    /// A new context. `None` if there is no memory.
    pub fn new() -> Option<Self> {
        // SAFETY: no arguments.
        let ctx = unsafe { EVP_CIPHER_CTX_new() };
        (!ctx.is_null()).then_some(Self(ctx))
    }

    /// The raw context. It stays owned by `self`.
    pub fn pointer(&self) -> *mut EVP_CIPHER_CTX {
        self.0
    }

    /// The IV length of the cipher that is set up, as libcrypto gives it.
    pub fn iv_len(&self) -> c_int {
        // SAFETY: the context is ours.
        unsafe { EVP_CIPHER_CTX_get_iv_length(self.0) }
    }

    /// Sets up encryption with `key` and `iv`. False if they are not the lengths of AES-256-CBC.
    #[must_use]
    pub fn encrypt_init(&mut self, key: &[u8], iv: &[u8]) -> bool {
        self.init(true, key, iv)
    }

    /// Sets up decryption with `key` and `iv`. False if they are not the lengths of AES-256-CBC.
    #[must_use]
    pub fn decrypt_init(&mut self, key: &[u8], iv: &[u8]) -> bool {
        self.init(false, key, iv)
    }

    fn init(&mut self, encrypt: bool, key: &[u8], iv: &[u8]) -> bool {
        if key.len() != KEY_LEN || iv.len() != IV_LEN {
            return false;
        }
        // SAFETY: the context is ours. The key and the IV have the lengths of the cipher. No engine is used.
        let ok = unsafe {
            if encrypt {
                EVP_EncryptInit_ex(
                    self.0,
                    EVP_aes_256_cbc(),
                    ptr::null_mut(),
                    key.as_ptr(),
                    iv.as_ptr(),
                )
            } else {
                EVP_DecryptInit_ex(
                    self.0,
                    EVP_aes_256_cbc(),
                    ptr::null_mut(),
                    key.as_ptr(),
                    iv.as_ptr(),
                )
            }
        };
        ok == 1
    }

    /// Encrypts `input` into the start of `out`, and returns the number of bytes written. `out` needs
    /// room for `input` and one block more. `None` on failure, and if `out` is too small.
    pub fn encrypt_update(&mut self, out: &mut [u8], input: &[u8]) -> Option<c_int> {
        if out.len() < input.len() + MAX_BLOCK {
            return None;
        }
        let inl = c_int::try_from(input.len()).ok()?;
        let mut len = 0;
        // SAFETY: `out` has room for `input` and one block more, which is the most libcrypto writes.
        let ok =
            unsafe { EVP_EncryptUpdate(self.0, out.as_mut_ptr(), &mut len, input.as_ptr(), inl) };
        (ok == 1).then_some(len)
    }

    /// Writes the last block of the encryption to the start of `out`, and returns its length. `out`
    /// needs room for one block. `None` on failure, and if `out` is too small.
    pub fn encrypt_final(&mut self, out: &mut [u8]) -> Option<c_int> {
        if out.len() < MAX_BLOCK {
            return None;
        }
        let mut len = 0;
        // SAFETY: `out` has room for one block, which is the most libcrypto writes.
        let ok = unsafe { EVP_EncryptFinal_ex(self.0, out.as_mut_ptr(), &mut len) };
        (ok == 1).then_some(len)
    }

    /// Decrypts `input` into the start of `out`, and returns the number of bytes written. `out` needs
    /// room for `input` and one block more. `None` on failure, and if `out` is too small.
    pub fn decrypt_update(&mut self, out: &mut [u8], input: &[u8]) -> Option<c_int> {
        if out.len() < input.len() + MAX_BLOCK {
            return None;
        }
        let inl = c_int::try_from(input.len()).ok()?;
        let mut len = 0;
        // SAFETY: `out` has room for `input` and one block more, which is the most libcrypto writes.
        let ok =
            unsafe { EVP_DecryptUpdate(self.0, out.as_mut_ptr(), &mut len, input.as_ptr(), inl) };
        (ok == 1).then_some(len)
    }

    /// Writes the last block of the decryption to the start of `out`, and returns its length. `out`
    /// needs room for one block. `None` on failure, and if `out` is too small.
    pub fn decrypt_final(&mut self, out: &mut [u8]) -> Option<c_int> {
        if out.len() < MAX_BLOCK {
            return None;
        }
        let mut len = 0;
        // SAFETY: `out` has room for one block, which is the most libcrypto writes.
        let ok = unsafe { EVP_DecryptFinal_ex(self.0, out.as_mut_ptr(), &mut len) };
        (ok == 1).then_some(len)
    }
}

impl Drop for CipherCtx {
    fn drop(&mut self) {
        // SAFETY: the context is ours, and it is freed once.
        unsafe { EVP_CIPHER_CTX_free(self.0) };
    }
}

/// An `HMAC_CTX`, owned.
pub struct HmacCtx(*mut HMAC_CTX);

impl HmacCtx {
    /// A new context. `None` if there is no memory.
    pub fn new() -> Option<Self> {
        // SAFETY: no arguments.
        let ctx = unsafe { HMAC_CTX_new() };
        (!ctx.is_null()).then_some(Self(ctx))
    }

    /// The raw context. It stays owned by `self`.
    pub fn pointer(&self) -> *mut HMAC_CTX {
        self.0
    }

    /// Sets the key, with SHA-256. False on failure, and for a key too long for a C int.
    #[must_use]
    pub fn init_sha256(&mut self, key: &[u8]) -> bool {
        let Ok(len) = c_int::try_from(key.len()) else {
            return false;
        };
        // SAFETY: the key has `len` bytes. No engine is used.
        let ok = unsafe {
            HMAC_Init_ex(
                self.0,
                key.as_ptr().cast(),
                len,
                EVP_sha256(),
                ptr::null_mut(),
            )
        };
        ok == 1
    }

    /// Adds `data` to the MAC.
    #[must_use]
    pub fn update(&mut self, data: &[u8]) -> bool {
        // SAFETY: the context is ours, and the data has the length given.
        unsafe { HMAC_Update(self.0, data.as_ptr(), data.len()) == 1 }
    }

    /// Writes the MAC to the start of `out`, and returns its length.
    pub fn finish(&mut self, out: &mut [u8; MAX_MD_SIZE]) -> Option<usize> {
        let mut len: c_uint = 0;
        // SAFETY: `out` has room for the largest digest, which is the most libcrypto writes.
        let ok = unsafe { HMAC_Final(self.0, out.as_mut_ptr(), &mut len) };
        (ok == 1).then_some(len as usize)
    }

    /// The length of the MAC.
    pub fn size(&self) -> usize {
        // SAFETY: the context is ours.
        unsafe { HMAC_size(self.0) }
    }
}

impl Drop for HmacCtx {
    fn drop(&mut self) {
        // SAFETY: the context is ours, and it is freed once.
        unsafe { HMAC_CTX_free(self.0) };
    }
}

/// An `EVP_MAC_CTX` for HMAC, owned.
pub struct EvpMacCtx(*mut EVP_MAC_CTX);

impl EvpMacCtx {
    /// A new context for HMAC, from the MAC that libcrypto fetches. `None` if there is none.
    pub fn new_hmac() -> Option<Self> {
        // SAFETY: the name is a static string, and there are no other arguments.
        let mac = unsafe { EVP_MAC_fetch(ptr::null_mut(), c"HMAC".as_ptr(), ptr::null()) };
        if mac.is_null() {
            return None;
        }
        // SAFETY: `mac` was fetched just now.
        let ctx = unsafe { EVP_MAC_CTX_new(mac) };
        // SAFETY: `mac` is ours, and it is not used again here. The context keeps what it needs.
        unsafe { EVP_MAC_free(mac) };
        (!ctx.is_null()).then_some(Self(ctx))
    }

    /// The raw context. It stays owned by `self`.
    pub fn pointer(&self) -> *mut EVP_MAC_CTX {
        self.0
    }

    /// Adds `data` to the MAC.
    #[must_use]
    pub fn update(&mut self, data: &[u8]) -> bool {
        // SAFETY: the context is ours, and the data has the length given.
        unsafe { EVP_MAC_update(self.0, data.as_ptr(), data.len()) == 1 }
    }

    /// Writes the MAC to the start of `out`, and returns its length.
    pub fn finish(&mut self, out: &mut [u8; MAX_MD_SIZE]) -> Option<usize> {
        let mut len = 0;
        // SAFETY: `out` has `out.len()` bytes, and libcrypto writes no more than that.
        let ok = unsafe { EVP_MAC_final(self.0, out.as_mut_ptr(), &mut len, out.len()) };
        (ok == 1).then_some(len)
    }

    /// The length of the MAC.
    pub fn mac_size(&self) -> usize {
        // SAFETY: the context is ours.
        unsafe { EVP_MAC_CTX_get_mac_size(self.0) }
    }
}

impl Drop for EvpMacCtx {
    fn drop(&mut self) {
        // SAFETY: the context is ours, and it is freed once.
        unsafe { EVP_MAC_CTX_free(self.0) };
    }
}

/// Whether `a` and `b` hold the same bytes. The time depends on the lengths, not on the bytes.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // SAFETY: each pointer goes with the length of its slice, and both slices have `a.len()` bytes.
    a.len() == b.len()
        && unsafe { CRYPTO_memcmp(a.as_ptr().cast(), b.as_ptr().cast(), a.len()) } == 0
}
