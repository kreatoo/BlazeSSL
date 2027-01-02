//! Certificates, chains, names and stores, as libcrypto's `X509` objects.
//!
//! [`OwnedX509`] owns one reference to an `X509`. [`OwnedX509Stack`] owns a stack of them, and
//! [`OwnedX509Store`] owns a trust store. [`OwnedX509NameStack`] holds a list of CA names. The types convert
//! to and from the DER values that rustls uses.

use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void, CStr};
use core::{ptr, slice};

use rustls::pki_types::CertificateDer;

use crate::error::{self, Error};
use crate::libcrypto::err;
use crate::libcrypto::evp_pkey::EvpPkey;
#[cfg(ossl_abi = "4")]
use crate::libcrypto::sys::X509_VERIFY_PARAM_add1_ip_asc;
use crate::libcrypto::sys::{
    a2i_IPADDRESS, d2i_X509, d2i_X509_NAME, i2d_X509, i2d_X509_NAME, i2d_X509_PUBKEY,
    stack_st_X509, stack_st_X509_NAME, ASN1_OCTET_STRING_free, ERR_pop_to_mark, ERR_set_mark,
    OPENSSL_free, OPENSSL_sk_dup, OPENSSL_sk_new, OPENSSL_sk_new_null, OPENSSL_sk_num,
    OPENSSL_sk_pop_free, OPENSSL_sk_push, OPENSSL_sk_value, X509LookupMethod, X509_LOOKUP_ctrl,
    X509_LOOKUP_file, X509_LOOKUP_hash_dir, X509_LOOKUP_store, X509_NAME_cmp, X509_NAME_dup,
    X509_NAME_free, X509_STORE_add_lookup, X509_STORE_free, X509_STORE_load_file,
    X509_STORE_load_path, X509_STORE_load_store, X509_STORE_new, X509_STORE_set_default_paths,
    X509_STORE_up_ref, X509_VERIFY_PARAM_add1_host, X509_VERIFY_PARAM_free,
    X509_VERIFY_PARAM_get0_email, X509_VERIFY_PARAM_get0_host, X509_VERIFY_PARAM_get0_peername,
    X509_VERIFY_PARAM_get1_ip_asc, X509_VERIFY_PARAM_get_depth, X509_VERIFY_PARAM_get_hostflags,
    X509_VERIFY_PARAM_inherit, X509_VERIFY_PARAM_new, X509_VERIFY_PARAM_set1,
    X509_VERIFY_PARAM_set1_host, X509_VERIFY_PARAM_set1_ip, X509_VERIFY_PARAM_set1_ip_asc,
    X509_VERIFY_PARAM_set_depth, X509_VERIFY_PARAM_set_hostflags, X509_VERIFY_PARAM_set_purpose,
    X509_VERIFY_PARAM_set_trust, X509_check_private_key, X509_free, X509_get0_pubkey,
    X509_get_X509_PUBKEY, X509_get_extension_flags, X509_get_signature_info, X509_get_subject_name,
    X509_up_ref, OPENSSL_STACK, X509, X509_NAME, X509_STORE, X509_VERIFY_PARAM,
};

/// What is known about the signature of a certificate, for the security callback.
pub struct SignatureInfo {
    /// The certificate is signed with its own key.
    pub self_signed: bool,
    /// The number of the digest, or zero.
    pub digest_nid: c_int,
    /// The number of the key type, or zero.
    pub key_nid: c_int,
    /// The strength of the signature, or -1 if it is not known.
    pub security_bits: c_int,
}

impl SignatureInfo {
    /// # Safety
    /// `cert` is a valid certificate.
    pub unsafe fn of(cert: *const X509) -> Self {
        /// `EXFLAG_SS`
        const SELF_SIGNED: u32 = 0x2000;
        let mut info = Self {
            self_signed: X509_get_extension_flags(cert) & SELF_SIGNED != 0,
            digest_nid: 0,
            key_nid: 0,
            security_bits: 0,
        };
        let found = X509_get_signature_info(
            cert,
            &mut info.digest_nid,
            &mut info.key_nid,
            &mut info.security_bits,
            ptr::null_mut(),
        );
        if found != 1 {
            info.security_bits = -1;
        }
        info
    }
}

/// A copy of a C string, or `None` for null.
///
/// # Safety
/// `raw` is null or a valid string.
unsafe fn text(raw: *const c_char) -> Option<Vec<u8>> {
    (!raw.is_null()).then(|| CStr::from_ptr(raw).to_bytes().to_vec())
}

/// Safe, owning wrapper around an OpenSSL `STACK_OF(X509)` object.
///
/// The items are owned by the stack.
#[derive(Debug)]
pub struct OwnedX509Stack {
    raw: *mut stack_st_X509,
}

impl OwnedX509Stack {
    /// Make an empty stack.
    pub fn empty() -> Self {
        Self {
            raw: unsafe { OPENSSL_sk_new_null() as *mut stack_st_X509 },
        }
    }

    /// Make one by adopting ownership of an existing pointer.
    ///
    /// # Safety
    /// `raw` is null, or a stack whose items each hold one reference, which this takes over.
    /// Nothing else frees the stack.
    pub unsafe fn new(raw: *mut stack_st_X509) -> Self {
        Self { raw }
    }

    /// Make one by copying existing stack.
    ///
    /// # Safety
    /// `other` is null, or a live stack whose items are live certificates.
    pub unsafe fn new_copy(other: *const stack_st_X509) -> Self {
        let mut ret = Self::empty();

        let len = match unsafe { OPENSSL_sk_num(other as *const OPENSSL_STACK) } {
            -1 => 0,
            x => x as usize,
        };

        for index in 0..len {
            let item_ptr = unsafe {
                OPENSSL_sk_value(other as *const OPENSSL_STACK, index as c_int) as *mut X509
            };
            // item_ptr belongs to caller.
            // SAFETY: `item_ptr` is a live certificate in `other`. The `up_ref` below gives
            // back the reference that `item` drops.
            let item = unsafe { OwnedX509::new(item_ptr) };
            // item belongs to `OwnedX509` -- ensure caller's ref is not stolen
            item.up_ref();
            // `ret` takes its own ref
            ret.push(&item);
        }

        ret
    }

    pub fn from_rustls(certs: &Vec<CertificateDer<'static>>) -> Result<Self, Error> {
        let mut r = Self::empty();
        for c in certs {
            let item = OwnedX509::parse_der(c.as_ref())
                .ok_or_else(|| Error::bad_data("cannot parse certificate"))?;
            r.push(&item);
        }
        Ok(r)
    }

    /// Add the given cert to the top (end) of the stack.
    pub fn push(&mut self, cert: &OwnedX509) {
        unsafe {
            OPENSSL_sk_push(
                self.raw as *mut OPENSSL_STACK,
                cert.up_ref() as *const c_void,
            );
        }
    }

    /// Leaks our pointer to the caller.
    ///
    /// We retain ownership.  The caller could modify the returned
    /// object under our feet; that is an inherent property of the
    /// OpenSSL `SSL_get_peer_cert_chain` API.
    pub fn pointer(&self) -> *mut stack_st_X509 {
        self.raw
    }

    /// Leak the first X509* to the caller.
    ///
    /// null is returned if the stack is empty, or itself null.
    pub fn borrow_top_ref(&self) -> *mut X509 {
        self.borrowed_item(0)
    }

    /// Convert contents to rustls's representation.
    ///
    /// This copies the whole chain.
    pub fn to_rustls(&self) -> Vec<CertificateDer<'static>> {
        let len = self.len();
        let mut r = Vec::with_capacity(len);

        for i in 0..len {
            let item = self.item(i);
            r.push(CertificateDer::from(item.der_bytes()));
        }

        r
    }

    /// Owned reference of item at `index`.
    pub fn item(&self, index: usize) -> OwnedX509 {
        let donate = self.borrowed_item(index);
        unsafe { X509_up_ref(donate) };
        // SAFETY: callers pass an `index` below `len()`, so `donate` is a live certificate of the
        // stack. The reference taken above is the one that the new `OwnedX509` takes over.
        unsafe { OwnedX509::new(donate) }
    }

    /// Plain, borrowed pointer to the item at `index`.
    fn borrowed_item(&self, index: usize) -> *mut X509 {
        unsafe { OPENSSL_sk_value(self.raw as *const OPENSSL_STACK, index as c_int) as *mut X509 }
    }

    fn len(&self) -> usize {
        match unsafe { OPENSSL_sk_num(self.raw as *const OPENSSL_STACK) } {
            -1 => 0,
            x => x as usize,
        }
    }
}

impl Clone for OwnedX509Stack {
    fn clone(&self) -> Self {
        // up-ref each item
        for i in 0..self.len() {
            unsafe { X509_up_ref(self.borrowed_item(i)) };
        }
        // then shallow copy the stack
        Self {
            raw: unsafe { OPENSSL_sk_dup(self.raw as *const OPENSSL_STACK) as *mut stack_st_X509 },
        }
    }
}

impl Drop for OwnedX509Stack {
    fn drop(&mut self) {
        unsafe {
            OPENSSL_sk_pop_free(self.raw as *mut OPENSSL_STACK, Some(free_x509_ptr));
        }
    }
}

/// Safe, owning wrapper around an OpenSSL `STACK_OF(X509_NAME)` object.
///
/// The items are owned by the stack.  A null underlying stack is possible only
/// if allocation failed; an `OwnedX509NameStack` normally comes from `empty`,
/// `new` or `new_dup`.
#[derive(Debug)]
pub struct OwnedX509NameStack {
    raw: *mut stack_st_X509_NAME,
}

impl OwnedX509NameStack {
    /// Make an empty stack.
    pub fn empty() -> Self {
        Self {
            raw: unsafe { OPENSSL_sk_new_null() as *mut stack_st_X509_NAME },
        }
    }

    /// Make an empty stack whose comparator compares names with `X509_NAME_cmp`,
    /// as the stack of names received from a peer does in OpenSSL.
    pub(crate) fn empty_with_name_cmp() -> Self {
        Self {
            raw: unsafe { OPENSSL_sk_new(Some(x509_name_slot_cmp)) as *mut stack_st_X509_NAME },
        }
    }

    /// Make one by adopting ownership of an existing pointer.
    ///
    /// # Safety
    /// `raw` is null, or a stack whose names each hold one reference, which this takes over.
    /// Nothing else frees the stack.
    pub unsafe fn new(raw: *mut stack_st_X509_NAME) -> Self {
        Self { raw }
    }

    /// Duplicate a stack of names, as `SSL_dup_CA_list` does.
    ///
    /// A null input gives an empty stack.  Returns `None` if a name could not
    /// be duplicated or added.
    ///
    /// # Safety
    /// `other` is null, or a live stack of live names.
    pub unsafe fn new_dup(other: *const stack_st_X509_NAME) -> Option<Self> {
        let ret = Self::empty();
        if ret.raw.is_null() {
            return None;
        }
        let len = match unsafe { OPENSSL_sk_num(other as *const OPENSSL_STACK) } {
            -1 => 0,
            x => x as usize,
        };
        for index in 0..len {
            let item = unsafe {
                OPENSSL_sk_value(other as *const OPENSSL_STACK, index as c_int) as *const X509_NAME
            };
            let dup = unsafe { X509_NAME_dup(item) };
            if dup.is_null() {
                return None;
            }
            if unsafe { OPENSSL_sk_push(ret.raw as *mut OPENSSL_STACK, dup as *const c_void) } <= 0
            {
                unsafe { X509_NAME_free(dup) };
                return None;
            }
        }
        Some(ret)
    }

    /// Leak our pointer to the caller, giving up ownership.
    pub fn into_raw(self) -> *mut stack_st_X509_NAME {
        let raw = self.raw;
        core::mem::forget(self);
        raw
    }

    /// Leaks our pointer to the caller without giving up ownership.
    pub fn pointer(&self) -> *mut stack_st_X509_NAME {
        self.raw
    }

    pub fn len(&self) -> usize {
        match unsafe { OPENSSL_sk_num(self.raw as *const OPENSSL_STACK) } {
            -1 => 0,
            x => x as usize,
        }
    }

    /// Plain, borrowed pointer to the item at `index`.
    pub fn item(&self, index: usize) -> *const X509_NAME {
        unsafe {
            OPENSSL_sk_value(self.raw as *const OPENSSL_STACK, index as c_int) as *const X509_NAME
        }
    }

    /// Add an owned name to the end of the stack.
    ///
    /// On failure the name is freed and false is returned.
    pub fn push(&mut self, name: OwnedX509Name) -> bool {
        let raw = name.into_raw();
        if unsafe { OPENSSL_sk_push(self.raw as *mut OPENSSL_STACK, raw as *const c_void) } > 0 {
            true
        } else {
            unsafe { X509_NAME_free(raw) };
            false
        }
    }

    /// DER encodings of each name in the stack.
    pub fn ders(&self) -> Vec<Vec<u8>> {
        (0..self.len())
            .filter_map(|i| x509_name_der(self.item(i)))
            .collect()
    }
}

impl Drop for OwnedX509NameStack {
    fn drop(&mut self) {
        unsafe {
            OPENSSL_sk_pop_free(self.raw as *mut OPENSSL_STACK, Some(free_x509_name_ptr));
        }
    }
}

/// Safe, owning wrapper around an OpenSSL `X509_NAME`.
#[derive(Debug)]
pub struct OwnedX509Name {
    raw: *mut X509_NAME,
}

impl OwnedX509Name {
    /// Adopt an existing reference.
    pub(crate) fn new(raw: *mut X509_NAME) -> Self {
        Self { raw }
    }

    /// Duplicate the subject name of a certificate.
    pub(crate) fn from_subject(cert: *const X509) -> Option<Self> {
        let subject = unsafe { X509_get_subject_name(cert) };
        let raw = unsafe { X509_NAME_dup(subject) };
        (!raw.is_null()).then_some(Self { raw })
    }

    /// Parse a DER-encoded `X509_NAME`, requiring that all of `data` is used.
    pub(crate) fn parse_der(data: &[u8]) -> Option<Self> {
        let start = data.as_ptr();
        let mut ptr = start;
        let raw = unsafe { d2i_X509_NAME(ptr::null_mut(), &mut ptr, data.len() as c_long) };
        if raw.is_null() {
            return None;
        }
        if (ptr as usize) != (start as usize) + data.len() {
            unsafe { X509_NAME_free(raw) };
            return None;
        }
        Some(Self { raw })
    }

    pub(crate) fn der_bytes(&self) -> Option<Vec<u8>> {
        x509_name_der(self.raw)
    }

    pub(crate) fn into_raw(self) -> *mut X509_NAME {
        let raw = self.raw;
        core::mem::forget(self);
        raw
    }
}

impl Drop for OwnedX509Name {
    fn drop(&mut self) {
        unsafe { X509_NAME_free(self.raw) };
    }
}

/// The DER encoding of an `X509_NAME`, including its outer SEQUENCE.
pub(crate) fn x509_name_der(name: *const X509_NAME) -> Option<Vec<u8>> {
    if name.is_null() {
        return None;
    }
    let mut ptr: *mut c_uchar = ptr::null_mut();
    let len = unsafe { i2d_X509_NAME(name, &mut ptr) };
    if len <= 0 || ptr.is_null() {
        if !ptr.is_null() {
            unsafe { OPENSSL_free(ptr.cast()) };
        }
        return None;
    }
    let len = len as usize;
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(unsafe { slice::from_raw_parts(ptr, len) });
    unsafe { OPENSSL_free(ptr.cast()) };
    Some(v)
}

/// `xname_sk_cmp` of `ssl/ssl_cert.c`: the length of the DER encoding, and then its bytes.
#[cfg(ossl_abi = "3")]
unsafe extern "C" fn name_der_cmp(a: *const c_void, b: *const c_void) -> c_int {
    // SAFETY: the stack gives pointers to two of its slots, which hold live names.
    let (a, b) = unsafe { (*a.cast::<*const X509_NAME>(), *b.cast::<*const X509_NAME>()) };
    let key = |name| x509_name_der(name).map(|der| (der.len(), der));
    key(a).cmp(&key(b)) as c_int
}

/// Sorts the names as a lookup in a stack does before OpenSSL 3.5. It keeps the stack's own comparator.
///
/// # Safety
/// `stack` is null, or a live stack of live names that nothing else uses during the call.
#[cfg(ossl_abi = "3")]
pub unsafe fn sort_names(stack: *mut stack_st_X509_NAME) {
    use super::sys::{OPENSSL_sk_set_cmp_func, OPENSSL_sk_sort};
    if stack.is_null() {
        return;
    }
    let stack = stack.cast::<OPENSSL_STACK>();
    // SAFETY: the stack is valid as the caller promises, and the comparator is for names.
    unsafe {
        let own = OPENSSL_sk_set_cmp_func(stack, Some(name_der_cmp));
        OPENSSL_sk_sort(stack);
        OPENSSL_sk_set_cmp_func(stack, own);
    }
}

unsafe extern "C" fn x509_name_slot_cmp(a: *const c_void, b: *const c_void) -> c_int {
    let a = unsafe { *(a as *const *const X509_NAME) };
    let b = unsafe { *(b as *const *const X509_NAME) };
    unsafe { X509_NAME_cmp(a, b) }
}

unsafe extern "C" fn free_x509_ptr(ptr: *mut c_void) {
    unsafe { X509_free(ptr.cast()) };
}

unsafe extern "C" fn free_x509_name_ptr(ptr: *mut c_void) {
    unsafe { X509_NAME_free(ptr.cast()) };
}

/// Safe, owning wrapper around an OpenSSL X509 object.
#[derive(Debug)]
pub struct OwnedX509 {
    raw: *mut X509,
}

impl OwnedX509 {
    /// Create a new one, from parsing DER certificate data.
    pub fn parse_der(data: &[u8]) -> Option<Self> {
        let raw = unsafe {
            d2i_X509(
                ptr::null_mut(),
                &mut data.as_ptr() as *mut *const u8,
                data.len() as c_long,
            )
        };

        if raw.is_null() {
            None
        } else {
            Some(Self { raw })
        }
    }

    /// Create a new one, from a (donated) existing ref.
    ///
    /// # Safety
    /// `raw` is null, or a certificate with one reference, which this takes over. Nothing else
    /// frees that reference.
    pub unsafe fn new(raw: *mut X509) -> Self {
        Self { raw }
    }

    /// Create a new one, by incrementing an existing ref.
    ///
    /// # Safety
    /// `raw` is a valid certificate that is not null, and it stays valid for the call.
    pub unsafe fn new_incref(raw: *mut X509) -> Self {
        debug_assert!(!raw.is_null());
        unsafe { X509_up_ref(raw) };
        Self { raw }
    }

    /// Return the DER-encoded bytes for this object.
    pub fn der_bytes(&self) -> Vec<u8> {
        let (ptr, len) = unsafe {
            let mut ptr = ptr::null_mut();
            let len = i2d_X509(self.raw, &mut ptr);
            (ptr, len)
        };

        if len <= 0 {
            return vec![];
        }
        let len = len as usize;

        let mut v = Vec::with_capacity(len);
        v.extend_from_slice(unsafe { slice::from_raw_parts(ptr, len) });

        unsafe { OPENSSL_free(ptr as *mut _) };
        v
    }

    /// The DER-encoded `SubjectPublicKeyInfo`, or nothing if there is none.
    pub fn public_key_info(&self) -> Vec<u8> {
        let mut ptr: *mut c_uchar = ptr::null_mut();
        // SAFETY: the certificate keeps its key, and libcrypto allocates the encoding.
        unsafe {
            let len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(self.raw), &mut ptr);
            if len <= 0 || ptr.is_null() {
                return vec![];
            }
            let info = slice::from_raw_parts(ptr, len as usize).to_vec();
            OPENSSL_free(ptr.cast());
            info
        }
    }

    /// The public key, unless libcrypto does not know that kind of key.
    pub fn public_key(&self) -> Option<EvpPkey> {
        // SAFETY: `X509_get0_pubkey` returns borrow of X509's public key ref.
        // `EvpPkey::new_incref` obtains its own ref.
        let key = unsafe { X509_get0_pubkey(self.raw) };
        // SAFETY: `key` is not null, as `then` checks, and it is valid while `self` is.
        (!key.is_null()).then(|| unsafe { EvpPkey::new_incref(key) })
    }

    /// Whether `key` belongs to this certificate. If not, the reason is on the error queue.
    pub fn matches(&self, key: &EvpPkey) -> bool {
        // SAFETY: we own both.
        unsafe { X509_check_private_key(self.raw, key.borrow_ref()) == 1 }
    }

    /// Give out our reference.
    ///
    /// This DOES NOT take a reference.  See `SSL_get0_peer_certificate`.
    pub fn borrow_ref(&self) -> *mut X509 {
        self.raw
    }

    /// Another owner of the same object.
    pub fn share(&self) -> Self {
        Self { raw: self.up_ref() }
    }

    /// Give out a new reference.
    ///
    /// See `SSL_get1_peer_certificate`.
    pub fn up_ref(&self) -> *mut X509 {
        unsafe {
            if !self.raw.is_null() {
                X509_up_ref(self.raw);
            }
        }
        self.raw
    }
}

impl Drop for OwnedX509 {
    fn drop(&mut self) {
        unsafe {
            X509_free(self.raw);
        }
    }
}

#[derive(Debug)]
pub struct OwnedX509Store {
    raw: *mut X509_STORE,
}

impl OwnedX509Store {
    /// Create a new one, from a (donated) existing ref.
    ///
    /// # Safety
    /// `store` is null, or an `X509_STORE` with one reference, which this takes over.
    pub unsafe fn new(store: *mut X509_STORE) -> Self {
        Self { raw: store }
    }

    /// Create a new one, by incrementing an existing ref.
    ///
    /// # Safety
    /// `store` is a valid `X509_STORE` that is not null, and it stays valid for the call.
    pub unsafe fn new_incref(store: *mut X509_STORE) -> Self {
        unsafe { X509_STORE_up_ref(store) };
        Self { raw: store }
    }

    // These report failure on the OpenSSL error stack themselves, so they only return
    // whether they worked.

    /// Trust the certificates in the PEM file `path`.
    pub fn load_file(&self, path: &CStr) -> bool {
        unsafe { X509_STORE_load_file(self.raw, path.as_ptr()) == 1 }
    }

    /// Look for issuers in the hashed directory `path` when they are needed.
    pub fn load_path(&self, path: &CStr) -> bool {
        unsafe { X509_STORE_load_path(self.raw, path.as_ptr()) == 1 }
    }

    /// Look for issuers in the `OSSL_STORE` at `uri` when they are needed.
    pub fn load_store(&self, uri: &CStr) -> bool {
        unsafe { X509_STORE_load_store(self.raw, uri.as_ptr()) == 1 }
    }

    /// Use the system's default certificate file, directory and store.
    pub fn use_default_paths(&self) -> bool {
        unsafe { X509_STORE_set_default_paths(self.raw) == 1 }
    }

    pub fn use_default_file(&self) -> bool {
        const X509_L_FILE_LOAD: c_int = 1;
        self.use_default(unsafe { X509_LOOKUP_file() }, X509_L_FILE_LOAD)
    }

    pub fn use_default_dir(&self) -> bool {
        const X509_L_ADD_DIR: c_int = 2;
        self.use_default(unsafe { X509_LOOKUP_hash_dir() }, X509_L_ADD_DIR)
    }

    pub fn use_default_store(&self) -> bool {
        const X509_L_ADD_STORE: c_int = 3;
        self.use_default(unsafe { X509_LOOKUP_store() }, X509_L_ADD_STORE)
    }

    fn use_default(&self, method: *mut X509LookupMethod, command: c_int) -> bool {
        const X509_FILETYPE_DEFAULT: c_long = 3;
        unsafe {
            let lookup = X509_STORE_add_lookup(self.raw, method);
            if lookup.is_null() {
                return false;
            }
            // A default location that does not exist is not an error.
            ERR_set_mark();
            X509_LOOKUP_ctrl(
                lookup,
                command,
                ptr::null(),
                X509_FILETYPE_DEFAULT,
                ptr::null_mut(),
            );
            ERR_pop_to_mark();
        }
        true
    }

    pub fn pointer(&self) -> *mut X509_STORE {
        self.raw
    }
}

impl Default for OwnedX509Store {
    fn default() -> Self {
        Self {
            raw: unsafe { X509_STORE_new() },
        }
    }
}

impl Clone for OwnedX509Store {
    fn clone(&self) -> Self {
        unsafe {
            X509_STORE_up_ref(self.raw);
        }
        Self { raw: self.raw }
    }
}

impl Drop for OwnedX509Store {
    fn drop(&mut self) {
        unsafe {
            X509_STORE_free(self.raw);
        }
    }
}

/// Safe, owning wrapper around an OpenSSL `X509_VERIFY_PARAM`.
#[derive(Debug)]
pub struct OwnedVerifyParam {
    raw: *mut X509_VERIFY_PARAM,
}

impl OwnedVerifyParam {
    /// Create a new one that starts with the settings of `parent`.
    pub fn inherit(parent: &Self) -> Self {
        let ret = Self::default();
        unsafe { X509_VERIFY_PARAM_inherit(ret.raw, parent.raw) };
        ret
    }

    /// Inherit the settings of `parent` into this one, as `X509_VERIFY_PARAM_inherit` does.
    pub fn inherit_from(&self, parent: &Self) {
        unsafe { X509_VERIFY_PARAM_inherit(self.raw, parent.raw) };
    }

    /// Leaks our pointer to the caller, who may change the settings. We retain ownership.
    pub fn pointer(&self) -> *mut X509_VERIFY_PARAM {
        self.raw
    }

    /// Take over every setting that is set in `other`.
    ///
    /// # Safety
    /// `other` is null, which changes nothing, or a valid parameter set that lives for the call.
    pub unsafe fn copy_from(&self, other: *const X509_VERIFY_PARAM) -> bool {
        unsafe { X509_VERIFY_PARAM_set1(self.raw, other) == 1 }
    }

    pub fn set_purpose(&self, purpose: c_int) -> bool {
        unsafe { X509_VERIFY_PARAM_set_purpose(self.raw, purpose) == 1 }
    }

    pub fn set_trust(&self, trust: c_int) -> bool {
        unsafe { X509_VERIFY_PARAM_set_trust(self.raw, trust) == 1 }
    }

    pub fn set_host_flags(&self, flags: c_uint) {
        unsafe { X509_VERIFY_PARAM_set_hostflags(self.raw, flags) }
    }

    pub fn host_flags(&self) -> c_uint {
        unsafe { X509_VERIFY_PARAM_get_hostflags(self.raw) }
    }

    /// The names that a certificate must have one of.
    pub fn hosts(&self) -> Vec<Vec<u8>> {
        // Asking for what is not there can raise an error.
        let _mark = err::Mark::new();
        (0..)
            .map_while(|index| {
                // SAFETY: a name is null, or a string that lives as long as the parameters.
                unsafe { text(X509_VERIFY_PARAM_get0_host(self.raw, index)) }
            })
            .collect()
    }

    /// The address that a certificate must have. libcrypto only shows the first one.
    pub fn ip(&self) -> Option<Vec<u8>> {
        let _mark = err::Mark::new();
        // SAFETY: the string is ours, and is freed after the copy.
        unsafe {
            let raw = X509_VERIFY_PARAM_get1_ip_asc(self.raw);
            let copy = text(raw);
            OPENSSL_free(raw.cast());
            copy
        }
    }

    /// The email address that a certificate must have.
    pub fn email(&self) -> Option<Vec<u8>> {
        let _mark = err::Mark::new();
        // SAFETY: as in `hosts`.
        unsafe { text(X509_VERIFY_PARAM_get0_email(self.raw)) }
    }

    /// The name in the peer's certificate that matched. We retain ownership.
    pub fn peer_name(&self) -> *const c_char {
        unsafe { X509_VERIFY_PARAM_get0_peername(self.raw) }
    }

    pub fn depth(&self) -> c_int {
        unsafe { X509_VERIFY_PARAM_get_depth(self.raw) }
    }

    pub fn set_depth(&self, depth: c_int) {
        unsafe { X509_VERIFY_PARAM_set_depth(self.raw, depth) }
    }

    /// Expect a certificate for `host`, which may also be an IP address. None expects no name.
    pub fn set_host(&self, host: Option<&CStr>) -> bool {
        // Forget both, also if only one of them is set again.
        self.set_dns_name(None);
        self.set_ip(None);
        host.is_none() || self.set_ip(host) || self.set_dns_name(host)
    }

    /// Accept a certificate for `host` as well, which may be an IP address if there is none yet.
    pub fn add_host(&self, host: Option<&CStr>) -> Result<(), Error> {
        let Some(host) = host else {
            return Ok(());
        };
        // SAFETY: libcrypto allocates what it returns, and we free it.
        let (is_ip, has_ip) = unsafe {
            let parsed = a2i_IPADDRESS(host.as_ptr());
            ASN1_OCTET_STRING_free(parsed);
            let old = match parsed.is_null() {
                true => ptr::null_mut(),
                false => X509_VERIFY_PARAM_get1_ip_asc(self.raw),
            };
            OPENSSL_free(old.cast());
            (!parsed.is_null(), !old.is_null())
        };
        let added = match (is_ip, has_ip) {
            (true, true) => return Err(Error::ssl(error::PASSED_INVALID_ARGUMENT)),
            (true, false) => self.set_ip(Some(host)),
            (false, _) => self.add_dns_name(host),
        };
        added.then_some(()).ok_or_else(Error::queued)
    }

    pub fn set_dns_name(&self, name: Option<&CStr>) -> bool {
        let name = name.map_or(ptr::null(), CStr::as_ptr);
        unsafe { X509_VERIFY_PARAM_set1_host(self.raw, name, 0) == 1 }
    }

    pub fn add_dns_name(&self, name: &CStr) -> bool {
        unsafe { X509_VERIFY_PARAM_add1_host(self.raw, name.as_ptr(), 0) == 1 }
    }

    pub fn set_ip(&self, address: Option<&CStr>) -> bool {
        match address {
            Some(address) => unsafe {
                X509_VERIFY_PARAM_set1_ip_asc(self.raw, address.as_ptr()) == 1
            },
            None => unsafe { X509_VERIFY_PARAM_set1_ip(self.raw, ptr::null(), 0) == 1 },
        }
    }

    /// Accept a certificate for another IP address too, which OpenSSL can do from 4.0 on.
    pub fn add_ip(&self, address: &CStr) -> bool {
        #[cfg(ossl_abi = "4")]
        unsafe {
            X509_VERIFY_PARAM_add1_ip_asc(self.raw, address.as_ptr()) == 1
        }
        #[cfg(not(ossl_abi = "4"))]
        {
            let _ = address;
            false
        }
    }
}

impl Default for OwnedVerifyParam {
    fn default() -> Self {
        Self {
            raw: unsafe { X509_VERIFY_PARAM_new() },
        }
    }
}

impl Drop for OwnedVerifyParam {
    fn drop(&mut self) {
        unsafe { X509_VERIFY_PARAM_free(self.raw) };
    }
}

// SAFETY: the reference count is atomic, libcrypto fills the caches of a certificate under its lock, and we
// never change a certificate.
unsafe impl Send for OwnedX509 {}
unsafe impl Sync for OwnedX509 {}
// SAFETY: as for `OwnedX509`, and one owner has the stack.
unsafe impl Send for OwnedX509Stack {}

// SAFETY: `X509_NAME` contents are only read or duplicated through the stack, and
// the names are not shared across threads except behind the same ownership rules.
unsafe impl Send for OwnedX509NameStack {}
unsafe impl Send for OwnedX509Name {}

unsafe impl Send for OwnedX509Store {}
unsafe impl Sync for OwnedX509Store {}
