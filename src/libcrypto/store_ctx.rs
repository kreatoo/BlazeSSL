//! The context of one certificate check, as libcrypto's `X509_STORE_CTX`.
//!
//! [`StoreCtx`] owns the context and frees it when it is dropped. It borrows the store, the leaf and the
//! untrusted chain, and the borrow lasts as long as the context. [`CtxParam`] is the verify parameters of the
//! context. The functions at the end give the issuer in a chain and the ex_data index of the `SSL`.

use core::ffi::{c_int, c_void, CStr};
use core::marker::PhantomData;
use core::ptr;
use std::sync::OnceLock;

use super::dane;
use super::stack;
use super::sys::{
    stack_st_X509, CRYPTO_get_ex_new_index, SslDaneSt, X509_STORE_CTX_free,
    X509_STORE_CTX_get0_param, X509_STORE_CTX_get1_chain, X509_STORE_CTX_get_error,
    X509_STORE_CTX_init, X509_STORE_CTX_new, X509_STORE_CTX_set_default,
    X509_STORE_CTX_set_ex_data, X509_STORE_CTX_set_verify_cb, X509_STORE_CTX_verify_cb,
    X509_VERIFY_PARAM_move_peername, X509_VERIFY_PARAM_set1, X509_VERIFY_PARAM_set1_host,
    X509_VERIFY_PARAM_set_auth_level, X509_verify_cert, EVP_PKEY, X509, X509_STORE, X509_STORE_CTX,
    X509_VERIFY_PARAM,
};
use super::x509::{OwnedX509, OwnedX509Stack, OwnedX509Store};

/// The context of one check of a chain. It is freed when it is dropped.
///
/// The context keeps pointers to the store, the leaf and the untrusted chain that [`StoreCtx::init`] gives.
/// They must be dropped after the context, which the lifetime `'a` makes the compiler check.
pub struct StoreCtx<'a> {
    raw: *mut X509_STORE_CTX,
    borrows: PhantomData<&'a ()>,
}

impl<'a> StoreCtx<'a> {
    /// An empty context, or None if there is no memory.
    pub fn new() -> Option<Self> {
        // SAFETY: no arguments.
        let raw = unsafe { X509_STORE_CTX_new() };
        (!raw.is_null()).then_some(Self {
            raw,
            borrows: PhantomData,
        })
    }

    /// Sets the context up to check `leaf` against `store`, with `untrusted` as the chain that is not
    /// trusted. Returns whether libcrypto accepted it. The other methods are used after this.
    pub fn init(
        &mut self,
        store: &'a OwnedX509Store,
        leaf: &'a OwnedX509,
        untrusted: Option<&'a OwnedX509Stack>,
    ) -> bool {
        let chain = untrusted.map_or(ptr::null_mut(), OwnedX509Stack::pointer);
        // SAFETY: the context is ours. The store, the leaf and the chain live as long as `'a`, which
        // lasts as long as the context.
        unsafe { X509_STORE_CTX_init(self.raw, store.pointer(), leaf.borrow_ref(), chain) == 1 }
    }

    /// Sets the context up to check the raw public key `key`, with `store`. Returns false when libcrypto
    /// has no such function, or when it fails.
    ///
    /// # Safety
    /// `key` is a valid key, and it lives as long as the context.
    pub unsafe fn init_raw_key(&mut self, store: &'a OwnedX509Store, key: *mut EVP_PKEY) -> bool {
        let Some(address) = init_rpk_address() else {
            return false;
        };
        // SAFETY: the address is `X509_STORE_CTX_init_rpk`, whose signature is `InitRpk`. The context is
        // ours, and the store lives as long as `'a`.
        unsafe {
            let init = core::mem::transmute::<usize, InitRpk>(address);
            init(self.raw, store.pointer(), key) == 1
        }
    }

    /// The context as libcrypto sees it. It is valid while `self` lives.
    pub fn as_ptr(&self) -> *mut X509_STORE_CTX {
        self.raw
    }

    /// The verify parameters of the context, which it owns. Use this after [`StoreCtx::init`].
    pub fn param(&self) -> CtxParam<'_> {
        // SAFETY: the context is ours, and the parameters it gives belong to it.
        let raw = unsafe { X509_STORE_CTX_get0_param(self.raw) };
        CtxParam {
            raw,
            borrows: PhantomData,
        }
    }

    /// Stores `data` at `index` in the context's ex_data. Returns whether it worked.
    pub fn set_ex_data(&self, index: c_int, data: *mut c_void) -> bool {
        // SAFETY: the context is ours. libcrypto stores the pointer and does not read it.
        unsafe { X509_STORE_CTX_set_ex_data(self.raw, index, data) == 1 }
    }

    /// Sets the purpose of the check, by its name. libcrypto's result is ignored.
    pub fn set_default(&self, name: &CStr) {
        // SAFETY: the context is ours, and `name` is a string that lives for the call.
        unsafe { X509_STORE_CTX_set_default(self.raw, name.as_ptr()) };
    }

    /// Sets the callback that libcrypto calls at each step of the check.
    pub fn set_verify_cb(&self, callback: X509_STORE_CTX_verify_cb) {
        // SAFETY: the context is ours. The callback is stored, and it is a function, not data.
        unsafe { X509_STORE_CTX_set_verify_cb(self.raw, callback) };
    }

    /// Checks the chain, as `X509_verify_cert` does. The number is libcrypto's: a positive one is a
    /// success, and the caller makes that test.
    pub fn verify_cert(&self) -> c_int {
        // SAFETY: the context was set up by `init`, which the caller has done.
        unsafe { X509_verify_cert(self.raw) }
    }

    /// The error of the last step of the check, as `X509_STORE_CTX_get_error` gives it.
    pub fn error_code(&self) -> c_int {
        // SAFETY: the context is ours.
        unsafe { X509_STORE_CTX_get_error(self.raw) }
    }

    /// An owned copy of the chain that the check built, or None if there is none.
    pub fn chain(&self) -> Option<OwnedX509Stack> {
        // SAFETY: the context is ours. The list that it gives is ours to free.
        let raw = unsafe { X509_STORE_CTX_get1_chain(self.raw) };
        // SAFETY: `raw` is not null, as `then` checks, and it is the list that is ours to free.
        (!raw.is_null()).then(|| unsafe { OwnedX509Stack::new(raw) })
    }

    /// Lets DANE take part in the check. See [`dane::attach`].
    ///
    /// # Safety
    /// `state` is the DANE state of a connection, and it lives as long as the check uses the context.
    pub unsafe fn attach_dane(&self, state: *mut SslDaneSt) {
        // SAFETY: the context is ours, and the caller keeps `state` alive, as the function requires.
        unsafe { dane::attach(self.raw, state) };
    }
}

impl Drop for StoreCtx<'_> {
    fn drop(&mut self) {
        // SAFETY: the context was made by libcrypto, and it is freed once, here.
        unsafe { X509_STORE_CTX_free(self.raw) };
    }
}

/// The verify parameters of a [`StoreCtx`]. They belong to the context, which this borrows.
pub struct CtxParam<'c> {
    raw: *mut X509_VERIFY_PARAM,
    borrows: PhantomData<&'c ()>,
}

impl CtxParam<'_> {
    /// Sets the security level of the check.
    pub fn set_auth_level(&self, level: c_int) {
        // SAFETY: the parameters belong to the context, which this borrows.
        unsafe { X509_VERIFY_PARAM_set_auth_level(self.raw, level) };
    }

    /// Copies the settings of `from` into these. Returns whether it worked.
    ///
    /// # Safety
    /// `from` is a valid parameter set, and it lives for the call.
    pub unsafe fn copy_from(&self, from: *const X509_VERIFY_PARAM) -> bool {
        // SAFETY: the caller keeps `from` valid, and these parameters belong to the context.
        unsafe { X509_VERIFY_PARAM_set1(self.raw, from) == 1 }
    }

    /// Sets the name that the certificate must have. Returns whether it worked.
    pub fn set_host(&self, name: &CStr) -> bool {
        // SAFETY: the parameters belong to the context, and `name` lives for the call.
        unsafe { X509_VERIFY_PARAM_set1_host(self.raw, name.as_ptr(), 0) == 1 }
    }

    /// Moves the peer name that the check matched into `to`.
    ///
    /// # Safety
    /// `to` is a valid parameter set, and it lives for the call.
    pub unsafe fn move_peername_to(&self, to: *mut X509_VERIFY_PARAM) {
        // SAFETY: the caller keeps `to` valid, and `self.raw` belongs to the context.
        unsafe { X509_VERIFY_PARAM_move_peername(to, self.raw) };
    }
}

// OpenSSL 3.0 and 3.1 have no `X509_STORE_CTX_init_rpk`. The function is looked up when it is needed, so
// the library loads on those releases.

type InitRpk = unsafe extern "C" fn(*mut X509_STORE_CTX, *mut X509_STORE, *mut EVP_PKEY) -> c_int;

/// The address of `X509_STORE_CTX_init_rpk` in the libcrypto that is loaded, if it has one.
fn init_rpk_address() -> Option<usize> {
    static ADDRESS: OnceLock<Option<usize>> = OnceLock::new();
    *ADDRESS.get_or_init(|| {
        // SAFETY: the name is a NUL-terminated C string. RTLD_DEFAULT is a null handle on glibc
        // and musl, which searches every object loaded before this one.
        let symbol =
            unsafe { libc::dlsym(ptr::null_mut(), c"X509_STORE_CTX_init_rpk".as_ptr().cast()) };
        (!symbol.is_null()).then_some(symbol as usize)
    })
}

/// Whether the libcrypto that is loaded can check raw public keys. OpenSSL 3.0 and 3.1 cannot.
pub fn checks_raw_keys() -> bool {
    init_rpk_address().is_some()
}

/// The certificate after the leaf in a verified chain, which is its issuer. None when there is no such
/// certificate.
///
/// # Safety
/// `chain` is null or a certificate stack, and it lives for the call.
pub unsafe fn chain_issuer(chain: *const stack_st_X509) -> Option<*mut X509> {
    // SAFETY: `chain` is null or a stack that lives for the call, as the caller promised.
    if chain.is_null() || unsafe { stack::len(chain) } <= 1 {
        return None;
    }
    // SAFETY: the stack has at least two items, and it lives for the call.
    let issuer = unsafe { stack::get(chain, 1) } as *mut X509;
    (!issuer.is_null()).then_some(issuer)
}

/// Where callbacks find the `SSL` in an `X509_STORE_CTX`, or -1 if there is no room for it.
pub fn ssl_ex_data_index() -> c_int {
    const CRYPTO_EX_INDEX_X509_STORE_CTX: c_int = 5;
    static INDEX: OnceLock<c_int> = OnceLock::new();

    *INDEX.get_or_init(|| {
        // SAFETY: the name is a static string. The other pointers are null.
        unsafe {
            CRYPTO_get_ex_new_index(
                CRYPTO_EX_INDEX_X509_STORE_CTX,
                0,
                c"SSL for verify callback".as_ptr() as *mut c_void,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        }
    })
}
