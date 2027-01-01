//! The data of an `OSSL_ECHSTORE`: the ECHConfig entries, their private keys, and the forms that
//! OpenSSL reads and writes for them. Each function follows `ssl/ech/ech_store.c`, and checks the
//! same things in the same order, so a store read by either library gives the same results.
//!
//! The keys are made and read by libcrypto, as OpenSSL does, so nothing here depends on the crypto
//! engine. The client half, which needs HPKE from the engine, is in `client.rs`.

use core::ffi::{c_char, c_int, c_void};
use std::ffi::{CStr, CString};
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::bio::BIO;
use openssl_sys::EVP_PKEY;

use crate::error::{Error, ERR_R_INTERNAL_ERROR, PASSED_INVALID_ARGUMENT};

/// `OSSL_ECH_RFC9849_VERSION`, the only ECHConfig version that OpenSSL 4.0 supports.
pub const VERSION: u16 = 0xfe0d;
/// `OSSL_ECH_MIN_ECHCONFIG_LEN`
const MIN_ECHCONFIG_LEN: usize = 32;
/// `OSSL_ECH_MAX_ECHCONFIG_LEN`
const MAX_ECHCONFIG_LEN: usize = 1500;
/// `OSSL_ECH_MAX_PUBLICNAME`
const MAX_PUBLIC_NAME: usize = 255;
/// `OSSL_ECH_MAX_ECHCONFIGEXT_LEN`
const MAX_EXTENSION_LEN: usize = 512;
/// `OSSL_ECH_CRYPTO_VAR_SIZE`: the largest public key that is read or made.
const CRYPTO_VAR_SIZE: usize = 2048;
/// `OSSL_HPKE_AEAD_ID_EXPORTONLY`
const AEAD_EXPORT_ONLY: u16 = 0xffff;
/// `SSL_R_ECH_DECODE_ERROR`
pub const DECODE_ERROR: c_int = 426;
/// `SSL_R_BAD_ECHCONFIG_EXTENSION`
pub const BAD_EXTENSION: c_int = 425;
/// The PEM label of ECHConfig, `PEM_STRING_ECHCONFIG`
const PEM_LABEL: &str = "ECHCONFIG";

/// `OSSL_HPKE_SUITE`: a KEM, a KDF and an AEAD, as their identifiers.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite {
    pub kem: u16,
    pub kdf: u16,
    pub aead: u16,
}

extern "C" {
    fn OSSL_HPKE_keygen(
        suite: Suite,
        pub_key: *mut u8,
        pub_len: *mut usize,
        priv_key: *mut *mut EVP_PKEY,
        ikm: *const u8,
        ikm_len: usize,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> c_int;
    fn OSSL_HPKE_suite_check(suite: Suite) -> c_int;
    fn EVP_PKEY_get1_encoded_public_key(pkey: *mut EVP_PKEY, ppub: *mut *mut u8) -> usize;
    fn OSSL_HPKE_str2suite(text: *const c_char, suite: *mut Suite) -> c_int;
    fn BIO_read_ex(bio: *mut BIO, data: *mut c_void, len: usize, read: *mut usize) -> c_int;
    fn PEM_read_bio(
        bio: *mut openssl_sys::BIO,
        name: *mut *mut c_char,
        header: *mut *mut c_char,
        data: *mut *mut u8,
        len: *mut std::ffi::c_long,
    ) -> c_int;
    fn PEM_read_bio_PrivateKey_ex(
        bio: *mut openssl_sys::BIO,
        key: *mut *mut EVP_PKEY,
        cb: *mut c_void,
        u: *mut c_void,
        libctx: *mut c_void,
        propq: *const c_char,
    ) -> *mut EVP_PKEY;
}

/// `OSSL_HPKE_suite_check`: whether libcrypto has the suite.
pub fn suite_supported(suite: Suite) -> bool {
    // Safety: a plain value in, no pointers.
    unsafe { OSSL_HPKE_suite_check(suite) == 1 }
}

/// `OSSL_HPKE_str2suite`: a suite from its text, such as `x25519,hkdf-sha256,aes-128-gcm`.
pub fn str2suite(text: &str) -> Option<Suite> {
    let text = CString::new(text).ok()?;
    let mut suite = Suite {
        kem: 0,
        kdf: 0,
        aead: 0,
    };
    // Safety: the text is NUL-terminated, and the suite is written only on success.
    let ok = unsafe { OSSL_HPKE_str2suite(text.as_ptr(), &mut suite) };
    (ok == 1).then_some(suite)
}

/// Raise `reason` on the error queue, as `ERR_raise` does in OpenSSL.
fn raise(reason: c_int) {
    Error::ssl(reason).raise();
}

/// A private key, held as a reference, as `ee->keyshare` is in OpenSSL.
pub struct Key(*mut EVP_PKEY);

// Safety: an EVP_PKEY is reference counted, and the store only reads it after it is loaded.
unsafe impl Send for Key {}
unsafe impl Sync for Key {}

impl Key {
    /// Take the reference that `pkey` holds, with no count of its own.
    fn donated(pkey: *mut EVP_PKEY) -> Option<Self> {
        (!pkey.is_null()).then_some(Self(pkey))
    }

    /// A new reference to a key that the application holds, or `None` for NULL.
    pub fn new_incref(pkey: *mut EVP_PKEY) -> Option<Self> {
        if pkey.is_null() {
            return None;
        }
        // Safety: the application's key is live, and the count goes up by one for this reference.
        unsafe { openssl_sys::EVP_PKEY_up_ref(pkey) };
        Some(Self(pkey))
    }

    /// The encoded public key, as `EVP_PKEY_get1_encoded_public_key` gives it: the raw key for X25519,
    /// and the point for an EC key. OpenSSL reads the same bytes when it matches an ECHConfig.
    fn public_bytes(&self) -> Option<Vec<u8>> {
        let mut out = std::ptr::null_mut::<u8>();
        // Safety: the key is live, and libcrypto allocates `out`, which is freed below.
        let len = unsafe { EVP_PKEY_get1_encoded_public_key(self.0, &mut out) };
        if out.is_null() {
            return None;
        }
        // Safety: libcrypto gave `len` bytes at `out`, which are copied before the buffer is freed.
        let bytes = (len > 0).then(|| unsafe { std::slice::from_raw_parts(out, len) }.to_vec());
        // Safety: `out` came from libcrypto's allocator, through OPENSSL_malloc.
        unsafe { openssl_sys::OPENSSL_free(out.cast()) };
        bytes
    }

    fn matches(&self, other: &Self) -> bool {
        // Safety: both are live keys.
        unsafe { openssl_sys::EVP_PKEY_eq(self.0, other.0) == 1 }
    }

    /// The key itself, for `PEM_write_bio_PrivateKey` and the other libcrypto calls.
    pub fn as_ptr(&self) -> *mut EVP_PKEY {
        self.0
    }
}

impl Clone for Key {
    fn clone(&self) -> Self {
        // Safety: `self.0` is a live key, and the count goes up by one.
        unsafe { openssl_sys::EVP_PKEY_up_ref(self.0) };
        Self(self.0)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // Safety: this reference is ours, and is released once.
        unsafe { openssl_sys::EVP_PKEY_free(self.0) };
    }
}

/// One ECHConfig, with the private key that goes with it, if any. It is `OSSL_ECHSTORE_ENTRY`.
#[derive(Clone)]
pub struct Entry {
    pub version: u16,
    pub config_id: u8,
    pub public_key: Vec<u8>,
    pub suites: Vec<Suite>,
    pub max_name_length: u8,
    pub public_name: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
    /// The ECHConfig as it was read or made: version, length, and contents.
    pub encoded: Vec<u8>,
    /// When the entry was read or made, in seconds since the epoch.
    pub loaded: i64,
    pub for_retry: bool,
    pub key: Option<Key>,
}

/// An `OSSL_ECHSTORE`. The pointers are libcrypto's, and the store only passes them on.
#[derive(Clone)]
pub struct Store {
    pub entries: Vec<Entry>,
    pub propq: Option<CString>,
    pub libctx: *mut c_void,
}

// Safety: the library context and the property query belong to the application, and the store only
// passes them to libcrypto, as OpenSSL's store does.
unsafe impl Send for Store {}
unsafe impl Sync for Store {}

/// The time now, in seconds since the epoch, as `time(0)` gives it.
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// A cursor over bytes, with the reads of OpenSSL's `PACKET`.
struct Packet<'a>(&'a [u8]);

impl<'a> Packet<'a> {
    fn u8(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn u16(&mut self) -> Option<u16> {
        let high = self.u8()?;
        let low = self.u8()?;
        Some(u16::from_be_bytes([high, low]))
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.0.len() < len {
            return None;
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(head)
    }

    fn prefixed8(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }

    fn prefixed16(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

/// The alphabet of `B64_alphabet` in `ech_store.c`. It is wider than base64: it has `;`.
const B64_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=;";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Decode standard base64 with padding. The input has no whitespace.
pub fn base64_decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let chunks = text.len() / 4;
    for (index, chunk) in text.chunks(4).enumerate() {
        let last = index + 1 == chunks;
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        // Padding is only at the end of the last chunk, and only as two or one `=`.
        if pad > 0 && !last {
            return None;
        }
        match pad {
            0 => {}
            1 if chunk[3] == b'=' && chunk[2] != b'=' => {}
            2 if chunk[2] == b'=' && chunk[3] == b'=' => {}
            _ => return None,
        }
        let mut n = 0u32;
        for &c in &chunk[..4 - pad] {
            let value = BASE64.iter().position(|&b| b == c)? as u32;
            n = (n << 6) | value;
        }
        n <<= 6 * pad as u32;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Encode standard base64 with padding.
fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(BASE64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The PEM text of `data` with `label`, as `PEM_write_bio` writes it.
pub fn pem_text(label: &str, data: &[u8]) -> String {
    let mut out = format!("-----BEGIN {label}-----\n");
    let encoded = base64_encode(data);
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

/// Read everything that `in` has, until it reads nothing.
pub fn read_bio(bio: *mut BIO) -> Vec<u8> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut read = 0usize;
        // Safety: `bio` is the application's BIO, and the buffer is `chunk.len()` long.
        let ok = unsafe { BIO_read_ex(bio, chunk.as_mut_ptr().cast(), chunk.len(), &mut read) };
        if ok != 1 || read == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..read]);
    }
    data
}

/// The next PEM block of the BIO, with `PEM_read_bio`: its label and its decoded data. The BIO is left
/// after the block. `None` at the end of the input, or for a block that libcrypto cannot read.
fn next_pem(bio: *mut BIO) -> Option<(String, Vec<u8>)> {
    let mut name: *mut c_char = std::ptr::null_mut();
    let mut header: *mut c_char = std::ptr::null_mut();
    let mut data: *mut u8 = std::ptr::null_mut();
    let mut len: std::ffi::c_long = 0;
    // Safety: the BIO is the application's, and the pointers are written by libcrypto, which
    // allocates them. They are freed below.
    let ok = unsafe { PEM_read_bio(bio.cast(), &mut name, &mut header, &mut data, &mut len) };
    let result = (ok == 1 && !name.is_null() && !data.is_null()).then(|| {
        // Safety: libcrypto gave `len` bytes at `data`, and `name` is a NUL-terminated string.
        let label = unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned();
        let bytes =
            unsafe { std::slice::from_raw_parts(data, usize::try_from(len).unwrap_or(0)) }.to_vec();
        (label, bytes)
    });
    // Safety: the allocations are libcrypto's, and each is freed once.
    unsafe {
        openssl_sys::OPENSSL_free(name.cast());
        openssl_sys::OPENSSL_free(header.cast());
        openssl_sys::OPENSSL_free(data.cast());
    }
    result
}

/// Write `text` to `bio`. Returns false when the BIO refuses it.
pub fn write_bio(bio: *mut BIO, text: &[u8]) -> bool {
    let Ok(len) = c_int::try_from(text.len()) else {
        return false;
    };
    // Safety: `bio` is the application's BIO, and the slice is `len` bytes long.
    unsafe { openssl_sys::BIO_write(bio.cast(), text.as_ptr().cast(), len) == len }
}

/// Whether `label` is a private key in a PEM file, as `PEM_read_bio_PrivateKey` accepts them.
fn is_key_label(label: &str) -> bool {
    label.ends_with("PRIVATE KEY")
}

/// Parse a private key from a PEM block, with libcrypto.
fn parse_key(block: &[u8], libctx: *mut c_void, propq: Option<&CString>) -> Option<Key> {
    let Ok(len) = c_int::try_from(block.len()) else {
        return None;
    };
    // Safety: the block is `len` bytes long, and the BIO is freed below.
    unsafe {
        let bio = openssl_sys::BIO_new_mem_buf(block.as_ptr().cast(), len);
        if bio.is_null() {
            return None;
        }
        let propq = propq.map_or(std::ptr::null(), |q| q.as_ptr());
        let mut pkey = std::ptr::null_mut();
        let found = PEM_read_bio_PrivateKey_ex(
            bio,
            &mut pkey,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libctx,
            propq,
        );
        openssl_sys::BIO_free_all(bio);
        if found.is_null() {
            return None;
        }
        Key::donated(found)
    }
}

impl Entry {
    /// Whether this entry is the public part of `key`.
    fn is_public_part_of(&self, key: &Key) -> bool {
        key.public_bytes()
            .is_some_and(|public| public == self.public_key)
    }
}

/// Decode one ECHConfig from `pkt`, as `ech_decode_one_entry` does. An unknown version is skipped:
/// the result is `Ok(None)`. Errors are raised on the queue, in OpenSSL's order.
fn decode_one(
    pkt: &mut Packet<'_>,
    key: Option<&Key>,
    for_retry: bool,
) -> Result<Option<Entry>, ()> {
    let start = pkt.0;
    let Some(version) = pkt.u16() else {
        raise(DECODE_ERROR);
        return Err(());
    };
    let Some(content) = pkt.prefixed16() else {
        raise(DECODE_ERROR);
        return Err(());
    };
    if version != VERSION {
        return Ok(None);
    }
    let mut v = Packet(content);
    let config_id = v.u8();
    let kem = v.u16();
    let public_key = v.prefixed16();
    let suites = v.prefixed16();
    let (Some(config_id), Some(kem), Some(public_key), Some(suites)) =
        (config_id, kem, public_key, suites)
    else {
        raise(DECODE_ERROR);
        return Err(());
    };
    // A list of suites has a multiple of four octets, and at least one suite.
    if suites.is_empty() || suites.len() % 4 != 0 {
        raise(DECODE_ERROR);
        return Err(());
    }
    let suites: Vec<Suite> = suites
        .chunks(4)
        .map(|c| Suite {
            kem,
            kdf: u16::from_be_bytes([c[0], c[1]]),
            aead: u16::from_be_bytes([c[2], c[3]]),
        })
        .collect();
    let (Some(max_name_length), Some(public_name)) = (v.u8(), v.prefixed8()) else {
        raise(DECODE_ERROR);
        return Err(());
    };
    if public_name.contains(&0) || public_name.len() < 4 {
        raise(DECODE_ERROR);
        return Err(());
    }
    let Some(exts) = v.prefixed16() else {
        raise(DECODE_ERROR);
        return Err(());
    };
    let mut extensions = Vec::new();
    let mut ext_pkt = Packet(exts);
    while !ext_pkt.0.is_empty() {
        let parsed = ext_pkt.u16().zip(ext_pkt.prefixed16());
        let Some((ext_type, ext)) = parsed else {
            raise(BAD_EXTENSION);
            raise(DECODE_ERROR);
            return Err(());
        };
        if ext.len() >= MAX_EXTENSION_LEN {
            raise(BAD_EXTENSION);
            raise(DECODE_ERROR);
            return Err(());
        }
        extensions.push((ext_type, ext.to_vec()));
    }
    // The encoding is the version, the length and the contents that were read.
    let encoded = start[..4 + (content.len() - v.0.len())].to_vec();
    let mut entry = Entry {
        version,
        config_id,
        public_key: public_key.to_vec(),
        suites,
        max_name_length,
        public_name: public_name.to_vec(),
        extensions,
        encoded,
        loaded: now_secs(),
        for_retry: false,
        key: None,
    };
    if let Some(key) = key {
        if entry.is_public_part_of(key) {
            entry.key = Some(key.clone());
            entry.for_retry = for_retry;
        }
    }
    Ok(Some(entry))
}

/// `ech_final_config_checks`: whether an entry is good enough to keep. Some failures are raised on
/// the queue, and the public name rules are not.
fn final_checks(entry: &Entry) -> bool {
    let usable = entry
        .suites
        .iter()
        .any(|s| suite_supported(*s) && s.aead != AEAD_EXPORT_ONLY);
    if !usable {
        raise(PASSED_INVALID_ARGUMENT);
        return false;
    }
    if entry.extensions.iter().any(|(t, _)| t & 0x8000 != 0) {
        raise(PASSED_INVALID_ARGUMENT);
        return false;
    }
    public_name_ok(&entry.public_name)
}

/// The rules of `ech_final_config_checks` for a public name, which raise nothing.
fn public_name_ok(name: &[u8]) -> bool {
    if name.is_empty()
        || name[0] == b'.'
        || name[name.len() - 1] == b'.'
        || name.len() > MAX_PUBLIC_NAME
    {
        return false;
    }
    if !valid_host_name(name) {
        return false;
    }
    // The last label must not look like an address: not all digits, and not `0x` hex.
    let mut last = match name.iter().rposition(|&c| c == b'.') {
        Some(dot) => &name[dot..],
        None => name,
    };
    if last.len() < 2 {
        return false;
    }
    if last[0] == b'.' {
        last = &last[1..];
    }
    if last.iter().all(u8::is_ascii_digit) {
        return false;
    }
    !(last.len() > 2
        && last[0] == b'0'
        && (last[1] == b'x' || last[1] == b'X')
        && last[2..].iter().all(u8::is_ascii_hexdigit))
}

/// `X509_VERIFY_PARAM_add1_host` with the default check, as `validate_hostname_part` does it.
fn valid_host_name(name: &[u8]) -> bool {
    if name.len() < 2 || name.len() > 256 {
        return false;
    }
    let mut part_len = 0usize;
    let mut prev = 0u8;
    for (i, &c) in name.iter().enumerate() {
        if c == b'.' {
            if part_len == 0 && i != 0 {
                return false;
            }
            if prev == b'-' {
                return false;
            }
            part_len = 0;
        } else {
            if part_len == 0 && c == b'-' {
                return false;
            }
            let label_ok = (c.is_ascii_alphanumeric() || c == b'_') && c != b'.' && c != b'-';
            if !label_ok && c != b'-' {
                return false;
            }
            part_len += 1;
        }
        if part_len > 63 {
            return false;
        }
        prev = c;
    }
    prev != b'.' && prev != b'-'
}

/// The ECHConfig of a new key pair, with one suite, as `OSSL_ECHSTORE_new_config` encodes it.
fn encode_config(
    config_id: u8,
    version: u16,
    max_name_length: u8,
    public_name: &[u8],
    public: &[u8],
    suite: Suite,
) -> Vec<u8> {
    let mut contents = vec![config_id];
    contents.extend_from_slice(&suite.kem.to_be_bytes());
    contents.extend_from_slice(&(public.len() as u16).to_be_bytes());
    contents.extend_from_slice(public);
    contents.extend_from_slice(&4u16.to_be_bytes());
    contents.extend_from_slice(&suite.kdf.to_be_bytes());
    contents.extend_from_slice(&suite.aead.to_be_bytes());
    contents.push(max_name_length);
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name);
    contents.extend_from_slice(&0u16.to_be_bytes());
    let mut out = version.to_be_bytes().to_vec();
    out.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    out.extend_from_slice(&contents);
    out
}

impl Store {
    /// `OSSL_ECHSTORE_new`: an empty store.
    pub fn new(libctx: *mut c_void, propq: Option<CString>) -> Self {
        Self {
            entries: Vec::new(),
            propq,
            libctx,
        }
    }

    /// The ECHConfigList of the entries, with its two-octet length, as an offer uses it.
    pub fn config_list(&self) -> Vec<u8> {
        let body: Vec<u8> = self
            .entries
            .iter()
            .flat_map(|e| e.encoded.iter().copied())
            .collect();
        let mut out = (body.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    /// `OSSL_ECHSTORE_num_keys`
    pub fn num_keys(&self) -> usize {
        self.entries.iter().filter(|e| e.key.is_some()).count()
    }

    /// `OSSL_ECHSTORE_new_config`. Makes the key pair with libcrypto, and checks the new entry.
    pub fn new_config(
        &mut self,
        version: u16,
        max_name_length: u8,
        public_name: &[u8],
        suite: Suite,
    ) -> bool {
        if public_name.is_empty() || public_name.len() > MAX_PUBLIC_NAME {
            raise(PASSED_INVALID_ARGUMENT);
            return false;
        }
        if version != VERSION {
            raise(PASSED_INVALID_ARGUMENT);
            return false;
        }
        let mut config_id = [0u8; 1];
        // Safety: the buffer is one byte long.
        if unsafe { openssl_sys::RAND_bytes(config_id.as_mut_ptr(), 1) } != 1 {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        }
        let mut public = vec![0u8; CRYPTO_VAR_SIZE];
        let mut public_len = public.len();
        let mut key = std::ptr::null_mut();
        let propq = self.propq.as_ref().map_or(std::ptr::null(), |q| q.as_ptr());
        // Safety: the buffers are as long as the lengths say, and `key` receives a new reference.
        let made = unsafe {
            OSSL_HPKE_keygen(
                suite,
                public.as_mut_ptr(),
                &mut public_len,
                &mut key,
                std::ptr::null(),
                0,
                self.libctx,
                propq,
            )
        };
        let Some(key) = Key::donated(key).filter(|_| made == 1) else {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        };
        public.truncate(public_len);
        let encoded = encode_config(
            config_id[0],
            version,
            max_name_length,
            public_name,
            &public,
            suite,
        );
        let entry = Entry {
            version,
            config_id: config_id[0],
            public_key: public,
            suites: vec![suite],
            max_name_length,
            public_name: public_name.to_vec(),
            extensions: Vec::new(),
            encoded,
            loaded: now_secs(),
            for_retry: false,
            key: Some(key),
        };
        if !final_checks(&entry) {
            return false;
        }
        self.entries.push(entry);
        true
    }

    /// `ech_decode_and_flatten`: read an ECHConfigList in binary, and keep each good entry.
    fn decode_list(&mut self, list: &[u8], key: Option<&Key>, for_retry: bool) -> bool {
        if list.len() < MIN_ECHCONFIG_LEN || list.len() >= MAX_ECHCONFIG_LEN {
            Error::null_pointer().raise();
            return false;
        }
        let mut outer = Packet(list);
        let Some(body) = outer.prefixed16() else {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        };
        let mut pkt = Packet(body);
        while !pkt.0.is_empty() {
            let Ok(entry) = decode_one(&mut pkt, key, for_retry) else {
                raise(ERR_R_INTERNAL_ERROR);
                return false;
            };
            let Some(entry) = entry else {
                continue;
            };
            if !final_checks(&entry) {
                return false;
            }
            self.entries.push(entry);
        }
        true
    }

    /// `ech_read_priv_echconfiglist`: read a binary or base64 ECHConfigList, and check that the key,
    /// if there is one, is the public part of an entry in the store.
    pub fn read_list(&mut self, input: &[u8], key: Option<&Key>, for_retry: bool) -> bool {
        if input.len() >= MAX_ECHCONFIG_LEN {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        }
        let binary = match format_of(input) {
            Some(Format::Binary) => input.to_vec(),
            Some(Format::Base64) => match base64_decode(input) {
                Some(bytes) if !bytes.is_empty() => bytes,
                _ => {
                    raise(ERR_R_INTERNAL_ERROR);
                    return false;
                }
            },
            None => {
                raise(PASSED_INVALID_ARGUMENT);
                return false;
            }
        };
        if !self.decode_list(&binary, key, for_retry) {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        }
        if let Some(key) = key {
            if !self
                .entries
                .iter()
                .any(|e| e.key.as_ref().is_some_and(|k| k.matches(key)))
            {
                return false;
            }
        }
        true
    }

    /// `OSSL_ECHSTORE_set1_key_and_read_pem`: the next PEM block of the BIO must be an ECHConfigList.
    /// The BIO is left after that block, as `PEM_read_bio` leaves it.
    pub fn read_pem_with_key(&mut self, bio: *mut BIO, key: Option<&Key>, for_retry: bool) -> bool {
        let Some((label, data)) = next_pem(bio) else {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        };
        if label != PEM_LABEL {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        }
        if !self.read_list(&data, key, for_retry) {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        }
        true
    }

    /// `OSSL_ECHSTORE_read_pem`: a private key block, if the first block is one, then the
    /// ECHConfigList. A first block that is an ECHConfigList is read with no key. The BIO is left
    /// after the last block read.
    pub fn read_pem(&mut self, bio: *mut BIO, for_retry: bool) -> bool {
        let Some((label, data)) = next_pem(bio) else {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        };
        if !is_key_label(&label) {
            if label != PEM_LABEL || !self.read_list(&data, None, for_retry) {
                raise(ERR_R_INTERNAL_ERROR);
                return false;
            }
            return true;
        }
        let text = pem_text(&label, &data);
        let key = parse_key(text.as_bytes(), self.libctx, self.propq.as_ref());
        let Some(key) = key else {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        };
        self.read_pem_with_key(bio, Some(&key), for_retry)
    }

    /// `OSSL_ECHSTORE_downselect`: keep the entry at `index` (or the last one).
    pub fn downselect(&mut self, index: c_int) -> bool {
        let num = self.entries.len();
        if num == 0 {
            raise(PASSED_INVALID_ARGUMENT);
            return false;
        }
        if index <= ALL {
            raise(PASSED_INVALID_ARGUMENT);
            return false;
        }
        let chosen = if index == LAST {
            num - 1
        } else if index as usize >= num {
            raise(PASSED_INVALID_ARGUMENT);
            return false;
        } else {
            index as usize
        };
        let kept = self.entries.swap_remove(chosen);
        self.entries = vec![kept];
        true
    }

    /// `OSSL_ECHSTORE_flush_keys`: remove the keys loaded at least `age` seconds ago, and their entries.
    pub fn flush_keys(&mut self, age: i64) -> bool {
        if self.entries.is_empty() {
            raise(PASSED_INVALID_ARGUMENT);
            return false;
        }
        let now = now_secs();
        self.entries
            .retain(|e| e.key.is_none() || e.loaded.saturating_add(age) > now);
        true
    }

    /// The text of `OSSL_ECHSTORE_get1_info` for `entry`: `[version,config_id,public_name,[suites],key,max,exts]`.
    pub fn info_text(entry: &Entry) -> String {
        let mut out = String::new();
        if entry.version != VERSION {
            let _ = write!(out, "[Unsupported version ({:04x})]", entry.version);
            return out;
        }
        let _ = write!(
            out,
            "[{:04x},{:02x},{},[",
            entry.version,
            entry.config_id,
            String::from_utf8_lossy(&entry.public_name)
        );
        let suites: Vec<String> = entry
            .suites
            .iter()
            .map(|s| format!("{:04x},{:04x},{:04x}", s.kem, s.kdf, s.aead))
            .collect();
        out.push_str(&suites.join(","));
        out.push_str("],");
        for b in &entry.public_key {
            let _ = write!(out, "{b:02x}");
        }
        let _ = write!(
            out,
            ",{:02x},{:02x}]",
            entry.max_name_length,
            entry.extensions.len()
        );
        out
    }

    /// `OSSL_ECHSTORE_write_pem` for one entry, or for all of them (`index` is `ALL`).
    pub fn pem_for(&self, index: c_int, bio: *mut BIO) -> bool {
        if self.entries.is_empty()
            || index >= self.entries.len() as c_int
            || (index < 0 && index != LAST && index != ALL)
        {
            raise(PASSED_INVALID_ARGUMENT);
            return false;
        }
        if index == ALL {
            let list = self.config_list();
            return write_bio(bio, pem_text(PEM_LABEL, &list).as_bytes());
        }
        let chosen = if index == LAST {
            self.entries.len() - 1
        } else {
            index as usize
        };
        let entry = &self.entries[chosen];
        if let Some(key) = &entry.key {
            // Safety: `bio` is the application's BIO, and the key is live.
            let ok = unsafe {
                openssl_sys::PEM_write_bio_PrivateKey(
                    bio.cast(),
                    key.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    0,
                    None,
                    std::ptr::null_mut(),
                )
            };
            if ok != 1 {
                raise(ERR_R_INTERNAL_ERROR);
                return false;
            }
        }
        if !write_bio(bio, pem_text(PEM_LABEL, &entry.encoded).as_bytes()) {
            raise(ERR_R_INTERNAL_ERROR);
            return false;
        }
        true
    }
}

/// `OSSL_ECHSTORE_LAST` and `OSSL_ECHSTORE_ALL`.
pub const LAST: c_int = -1;
pub const ALL: c_int = -2;

enum Format {
    Binary,
    Base64,
}

/// `ech_check_format`: whether the input is a binary ECHConfigList or base64 text.
fn format_of(input: &[u8]) -> Option<Format> {
    if input.len() <= 4 {
        return None;
    }
    let declared = usize::from(input[0]) * 256 + usize::from(input[1]);
    if input.len() == 2 + declared
        && input[2] == (VERSION >> 8) as u8
        && input[3] == (VERSION & 0xff) as u8
    {
        return Some(Format::Binary);
    }
    if input.iter().all(|c| B64_ALPHABET.contains(c)) {
        return Some(Format::Base64);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7748 section 6.1: Alice's private key and its public key.
    const ALICE_PRIVATE: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    const ALICE_PUBLIC: [u8; 32] = [
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7,
        0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b,
        0x4e, 0x6a,
    ];

    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn a_key_has_its_public_part() {
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&ALICE_PRIVATE);
        let pem = pem_text("PRIVATE KEY", &der);
        let key = parse_key(pem.as_bytes(), std::ptr::null_mut(), None).expect("the key parses");
        assert_eq!(key.public_bytes().as_deref(), Some(&ALICE_PUBLIC[..]));
    }

    #[test]
    fn base64_round_trips() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let text = base64_encode(data);
            assert_eq!(base64_decode(text.as_bytes()).as_deref(), Some(data));
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
    }

    #[test]
    fn base64_refuses_bad_text() {
        assert!(base64_decode(b"Zm8").is_none());
        assert!(base64_decode(b"Zm=8").is_none());
        assert!(base64_decode(b"Z===").is_none());
        assert!(base64_decode(b"Zm9v;mFy").is_none());
    }

    #[test]
    fn pem_lines_are_64_wide() {
        let text = pem_text("ECHCONFIG", &[0u8; 100]);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "-----BEGIN ECHCONFIG-----");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines.last(), Some(&"-----END ECHCONFIG-----"));
    }

    #[test]
    fn a_public_name_must_fit_the_rules() {
        assert!(public_name_ok(b"example.com"));
        assert!(public_name_ok(b"a_b.example"));
        assert!(!public_name_ok(b"a"));
        assert!(!public_name_ok(b"-a.example"));
        assert!(!public_name_ok(b"a-.example"));
        assert!(!public_name_ok(b"a..example"));
        assert!(!public_name_ok(b"example.com."));
        assert!(!public_name_ok(&[b'a'; 64]));
        assert!(!public_name_ok(b"1.2.3.4"));
        assert!(!public_name_ok(b".example.com"));
        assert!(!public_name_ok(b"example.0x1f"));
    }

    #[test]
    fn a_binary_list_and_a_base64_list_are_told_apart() {
        let binary = [0u8, 4, 0xfe, 0x0d, 1, 2];
        assert!(matches!(format_of(&binary), Some(Format::Binary)));
        assert!(matches!(format_of(b"AAAAAA"), Some(Format::Base64)));
        assert!(format_of(b"ab c d").is_none());
        assert!(format_of(b"ab").is_none());
    }
}
