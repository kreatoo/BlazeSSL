//! Private and public keys, as libcrypto's `EVP_PKEY` objects.
//!
//! [`EvpPkey`] owns one reference to an `EVP_PKEY`. It signs and verifies with the `EVP_DigestSign` and
//! `EVP_DigestVerify` functions. The functions at the end of this module, such as [`rsa_pss_sha256`], give
//! the signature scheme for a rustls scheme.

use crate::libcrypto::sys::{
    d2i_PUBKEY, i2d_PUBKEY, EC_GROUP_get_curve_name, EC_KEY_get0_group, ERR_pop_to_mark,
    ERR_set_mark, EVP_DigestSign, EVP_DigestSignInit, EVP_DigestVerify, EVP_DigestVerifyInit,
    EVP_MD_CTX_free, EVP_MD_CTX_new, EVP_PKEY_CTX_set_rsa_padding,
    EVP_PKEY_CTX_set_rsa_pss_saltlen, EVP_PKEY_CTX_set_signature_md, EVP_PKEY_copy_parameters,
    EVP_PKEY_eq, EVP_PKEY_free, EVP_PKEY_get_group_name, EVP_PKEY_get_security_bits, EVP_PKEY_is_a,
    EVP_PKEY_missing_parameters, EVP_PKEY_up_ref, EVP_get_digestbynid, EVP_sha256, EVP_sha384,
    EVP_sha512, OPENSSL_free, EC_KEY, EVP_MD, EVP_MD_CTX, EVP_PKEY, EVP_PKEY_CTX,
    RSA_PKCS1_PADDING, RSA_PKCS1_PSS_PADDING,
};
use core::ffi::{c_int, c_long, CStr};
use core::{fmt, ptr};
use std::slice;

/// Safe, owning wrapper around an OpenSSL EVP_PKEY.
#[derive(Debug)]
pub struct EvpPkey {
    pkey: *const EVP_PKEY,
}

impl EvpPkey {
    /// Use a pre-existing private key, incrementing ownership.
    ///
    /// `pkey` continues to belong to the caller.
    ///
    /// # Safety
    /// `pkey` is a valid key that is not null, and it stays valid for the call.
    pub unsafe fn new_incref(pkey: *mut EVP_PKEY) -> Self {
        debug_assert!(!pkey.is_null());
        unsafe { EVP_PKEY_up_ref(pkey) };
        Self { pkey }
    }

    /// Take over the caller's reference.
    ///
    /// # Safety
    /// `pkey` is a valid key that is not null, and the reference that the caller gives is one that
    /// nothing else frees.
    pub unsafe fn from_donated(pkey: *mut EVP_PKEY) -> Self {
        debug_assert!(!pkey.is_null());
        Self { pkey }
    }

    /// Read a DER-encoded `SubjectPublicKeyInfo` that is the whole of `info`, as a raw public key
    /// must be. Trailing bytes and a key without its parameters are refused, as OpenSSL refuses
    /// them in `tls_process_rpk`. Errors that libcrypto queues are removed.
    pub fn from_public_key_info(info: &[u8]) -> Option<Self> {
        let mut start = info.as_ptr();
        let length = c_long::try_from(info.len()).ok()?;
        // SAFETY: libcrypto reads at most `length` bytes from `start`, and advances `start` past
        // what it reads. The error queue is restored to the mark below.
        unsafe { ERR_set_mark() };
        let pkey = unsafe { d2i_PUBKEY(ptr::null_mut(), &mut start, length) };
        let whole = !pkey.is_null()
            && start as usize - info.as_ptr() as usize == info.len()
            && unsafe { EVP_PKEY_missing_parameters(pkey) } == 0;
        unsafe { ERR_pop_to_mark() };
        if whole {
            Some(Self { pkey })
        } else {
            if !pkey.is_null() {
                // SAFETY: libcrypto gave us the reference, and it is not kept.
                unsafe { EVP_PKEY_free(pkey) };
            }
            None
        }
    }

    /// Check a signature made with `sign`.
    pub fn verify(&self, scheme: &dyn EvpScheme, message: &[u8], signature: &[u8]) -> bool {
        SignCtx::for_verify(scheme.digest(), self.borrow_ref())
            .and_then(|mut ctx| {
                scheme.configure_ctx(&mut ctx)?;
                Some(ctx.verify(message, signature))
            })
            .unwrap_or(false)
    }

    /// Sign a message, returning the signature.
    pub fn sign(&self, scheme: &dyn EvpScheme, message: &[u8]) -> Result<Vec<u8>, ()> {
        let mut ctx = SignCtx::new(scheme.digest(), self.pkey as *mut EVP_PKEY).ok_or(())?;
        scheme.configure_ctx(&mut ctx).ok_or(())?;
        ctx.sign(message)
    }

    pub fn algorithm(&self) -> rustls::SignatureAlgorithm {
        if self.is_rsa_type() {
            rustls::SignatureAlgorithm::RSA
        } else if self.is_ecdsa_type() {
            rustls::SignatureAlgorithm::ECDSA
        } else if self.is_ed25519_type() {
            rustls::SignatureAlgorithm::ED25519
        } else if self.is_ed448_type() {
            rustls::SignatureAlgorithm::ED448
        } else {
            rustls::SignatureAlgorithm::Unknown(0)
        }
    }

    /// Whether TLS has certificates with this kind of key.
    pub fn is_for_certificates(&self) -> bool {
        self.algorithm() != rustls::SignatureAlgorithm::Unknown(0) || self.is_a(c"DSA")
    }

    /// An RSA key restricted to PSS signatures, which OpenSSL keeps apart from plain RSA
    /// keys and announces with other code points.
    pub fn is_rsa_pss(&self) -> bool {
        self.is_a(c"RSA-PSS")
    }

    /// Whether an RSA-PSS key may sign with the digest of `scheme`. Its parameters can name one.
    pub fn allows_digest(&self, scheme: &dyn EvpScheme) -> bool {
        // Setting up is refused if not. SAFETY: these only change the error queue.
        unsafe { ERR_set_mark() };
        let allowed = SignCtx::new(scheme.digest(), self.borrow_ref())
            .and_then(|mut ctx| scheme.configure_ctx(&mut ctx))
            .is_some();
        unsafe { ERR_pop_to_mark() };
        allowed
    }

    /// The TLS number of an ECDSA key's curve, if it is one rustls has signature schemes for.
    pub fn curve(&self) -> Option<u16> {
        let mut name = [0u8; 64];
        let mut len = 0;
        // SAFETY: `name` has room for the length we give.
        let ok = unsafe {
            EVP_PKEY_get_group_name(self.pkey, name.as_mut_ptr().cast(), name.len(), &mut len)
        };
        match (ok == 1).then(|| name.get(..len))?? {
            b"prime256v1" => Some(23),
            b"secp384r1" => Some(24),
            b"secp521r1" => Some(25),
            _ => None,
        }
    }

    /// Return the Subject Public Key Info bytes for this key.
    pub fn subject_public_key_info(&self) -> Vec<u8> {
        let (ptr, len) = unsafe {
            let mut ptr = ptr::null_mut();
            let len = i2d_PUBKEY(self.pkey, &mut ptr);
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

    /// Caller borrows our reference.
    pub fn borrow_ref(&self) -> *mut EVP_PKEY {
        self.pkey as *mut EVP_PKEY
    }

    /// Whether the two keys have the same public part, and the same type and parameters.
    pub fn is_same_as(&self, other: &Self) -> bool {
        // SAFETY: both keys are ours.
        unsafe { EVP_PKEY_eq(self.pkey, other.pkey) == 1 }
    }

    /// Whether the key has no parameters, such as the group of an EC key.
    pub fn lacks_parameters(&self) -> bool {
        // SAFETY: the key is ours.
        unsafe { EVP_PKEY_missing_parameters(self.pkey) != 0 }
    }

    /// Takes the parameters of `other`. A negative result of libcrypto is not a failure, as in OpenSSL.
    pub fn copy_parameters_from(&self, other: &Self) -> bool {
        // SAFETY: both keys are ours.
        unsafe { EVP_PKEY_copy_parameters(self.borrow_ref(), other.pkey) != 0 }
    }

    /// The strength of the key in bits, or a value below 1 if libcrypto does not know it.
    pub fn security_bits(&self) -> c_int {
        // SAFETY: the key is ours.
        unsafe { EVP_PKEY_get_security_bits(self.pkey) }
    }

    fn is_rsa_type(&self) -> bool {
        self.is_a(c"RSA") || self.is_a(c"RSA-PSS")
    }

    fn is_ecdsa_type(&self) -> bool {
        self.is_a(c"EC")
    }

    fn is_ed25519_type(&self) -> bool {
        self.is_a(c"ED25519")
    }

    fn is_ed448_type(&self) -> bool {
        self.is_a(c"ED448")
    }

    fn is_a(&self, which: &CStr) -> bool {
        unsafe { EVP_PKEY_is_a(self.pkey, which.as_ptr()) == 1 }
    }
}

impl Clone for EvpPkey {
    fn clone(&self) -> Self {
        unsafe { EVP_PKEY_up_ref(self.pkey as *mut EVP_PKEY) };
        Self { pkey: self.pkey }
    }
}

impl Drop for EvpPkey {
    fn drop(&mut self) {
        // safety: cast to *mut is safe, because refcounting is assumed atomic
        unsafe { EVP_PKEY_free(self.pkey as *mut EVP_PKEY) };
    }
}

// We assume read-only (const *EVP_PKEY) functions on EVP_PKEYs are thread safe,
// and refcounting is atomic. The actual facts are not documented.
unsafe impl Sync for EvpPkey {}
unsafe impl Send for EvpPkey {}

pub trait EvpScheme: fmt::Debug {
    fn digest(&self) -> *mut EVP_MD;
    fn configure_ctx(&self, ctx: &mut SignCtx) -> Option<()>;
}

/// The digest SHA-256, which is static.
pub fn sha256() -> *const EVP_MD {
    // SAFETY: no arguments.
    unsafe { EVP_sha256() }
}

/// The digest SHA-384, which is static.
pub fn sha384() -> *const EVP_MD {
    // SAFETY: no arguments.
    unsafe { EVP_sha384() }
}

/// The digest with this number, which is static. Null if there is none.
pub fn digest_by_nid(nid: c_int) -> *const EVP_MD {
    // SAFETY: any number is valid.
    unsafe { EVP_get_digestbynid(nid) }
}

/// The number of the curve of an `EC_KEY`, or `None` if the key has no group.
///
/// # Safety
/// `key` is a valid `EC_KEY`.
pub unsafe fn curve_of_ec_key(key: *const EC_KEY) -> Option<c_int> {
    let group = EC_KEY_get0_group(key);
    (!group.is_null()).then(|| EC_GROUP_get_curve_name(group))
}

pub fn rsa_pkcs1_sha256() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(RsaPkcs1(unsafe { EVP_sha256() }))
}

pub fn rsa_pkcs1_sha384() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(RsaPkcs1(unsafe { EVP_sha384() }))
}

pub fn rsa_pkcs1_sha512() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(RsaPkcs1(unsafe { EVP_sha512() }))
}

#[derive(Debug)]
struct RsaPkcs1(*const EVP_MD);

impl EvpScheme for RsaPkcs1 {
    fn digest(&self) -> *mut EVP_MD {
        self.0 as *mut EVP_MD
    }

    fn configure_ctx(&self, ctx: &mut SignCtx) -> Option<()> {
        ctx.set_signature_md(self.0)
            .and_then(|_| ctx.set_rsa_padding(RSA_PKCS1_PADDING))
    }
}

unsafe impl Sync for RsaPkcs1 {}
unsafe impl Send for RsaPkcs1 {}

pub fn rsa_pss_sha256() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(RsaPss(unsafe { EVP_sha256() }))
}

pub fn rsa_pss_sha384() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(RsaPss(unsafe { EVP_sha384() }))
}

pub fn rsa_pss_sha512() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(RsaPss(unsafe { EVP_sha512() }))
}

#[derive(Debug)]
struct RsaPss(*const EVP_MD);

impl EvpScheme for RsaPss {
    fn digest(&self) -> *mut EVP_MD {
        self.0 as *mut EVP_MD
    }

    fn configure_ctx(&self, ctx: &mut SignCtx) -> Option<()> {
        const RSA_PSS_SALTLEN_DIGEST: c_int = -1;
        ctx.set_signature_md(self.0)
            .and_then(|_| ctx.set_rsa_padding(RSA_PKCS1_PSS_PADDING))
            .and_then(|_| ctx.set_pss_saltlen(RSA_PSS_SALTLEN_DIGEST))
    }
}

unsafe impl Sync for RsaPss {}
unsafe impl Send for RsaPss {}

pub fn ed25519() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(Ed25519)
}

#[derive(Debug)]
struct Ed25519;

impl EvpScheme for Ed25519 {
    fn digest(&self) -> *mut EVP_MD {
        // "When calling EVP_DigestSignInit() or EVP_DigestVerifyInit(), the
        // digest type parameter MUST be set to NULL."
        // <https://www.openssl.org/docs/man3.0/man7/EVP_SIGNATURE-ED25519.html>
        ptr::null_mut()
    }

    fn configure_ctx(&self, _: &mut SignCtx) -> Option<()> {
        // "No additional parameters can be set during one-shot signing or verification."
        Some(())
    }
}

pub fn ecdsa_sha256() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(Ecdsa(unsafe { EVP_sha256() }))
}

pub fn ecdsa_sha384() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(Ecdsa(unsafe { EVP_sha384() }))
}

pub fn ecdsa_sha512() -> Box<dyn EvpScheme + Send + Sync> {
    Box::new(Ecdsa(unsafe { EVP_sha512() }))
}

#[derive(Debug)]
struct Ecdsa(*const EVP_MD);

impl EvpScheme for Ecdsa {
    fn digest(&self) -> *mut EVP_MD {
        self.0 as *mut EVP_MD
    }

    fn configure_ctx(&self, _: &mut SignCtx) -> Option<()> {
        Some(())
    }
}

unsafe impl Sync for Ecdsa {}
unsafe impl Send for Ecdsa {}

/// Owning wrapper for a signing `EVP_MD_CTX`
pub(crate) struct SignCtx {
    md_ctx: *mut EVP_MD_CTX,
    // owned by `md_ctx`
    pkey_ctx: *mut EVP_PKEY_CTX,
}

impl SignCtx {
    fn new(md: *mut EVP_MD, pkey: *mut EVP_PKEY) -> Option<Self> {
        let md_ctx = unsafe { EVP_MD_CTX_new() };
        let mut pkey_ctx = ptr::null_mut();

        match unsafe { EVP_DigestSignInit(md_ctx, &mut pkey_ctx, md, ptr::null_mut(), pkey) } {
            1 => {}
            _ => {
                unsafe { EVP_MD_CTX_free(md_ctx) };
                return None;
            }
        };

        Some(Self { md_ctx, pkey_ctx })
    }

    fn for_verify(md: *mut EVP_MD, pkey: *mut EVP_PKEY) -> Option<Self> {
        let mut ctx = Self {
            md_ctx: unsafe { EVP_MD_CTX_new() },
            pkey_ctx: ptr::null_mut(),
        };
        // SAFETY: `ctx` frees what it has, also if this fails.
        let ok = unsafe {
            EVP_DigestVerifyInit(ctx.md_ctx, &mut ctx.pkey_ctx, md, ptr::null_mut(), pkey)
        };
        (ok == 1).then_some(ctx)
    }

    fn verify(self, message: &[u8], signature: &[u8]) -> bool {
        // SAFETY: each pointer goes with its length.
        let ok = unsafe {
            EVP_DigestVerify(
                self.md_ctx,
                signature.as_ptr(),
                signature.len(),
                message.as_ptr(),
                message.len(),
            )
        };
        ok == 1
    }

    fn set_signature_md(&mut self, md: *const EVP_MD) -> Option<()> {
        unsafe { EVP_PKEY_CTX_set_signature_md(self.pkey_ctx, md) == 1 }.then_some(())
    }

    fn set_rsa_padding(&mut self, pad: c_int) -> Option<()> {
        unsafe { EVP_PKEY_CTX_set_rsa_padding(self.pkey_ctx, pad) == 1 }.then_some(())
    }

    fn set_pss_saltlen(&mut self, saltlen: c_int) -> Option<()> {
        unsafe { EVP_PKEY_CTX_set_rsa_pss_saltlen(self.pkey_ctx, saltlen) == 1 }.then_some(())
    }

    fn sign(self, data: &[u8]) -> Result<Vec<u8>, ()> {
        // determine length
        let mut max_len = 0;
        match unsafe {
            EVP_DigestSign(
                self.md_ctx,
                ptr::null_mut(),
                &mut max_len,
                data.as_ptr(),
                data.len(),
            )
        } {
            1 => {}
            _ => return Err(()),
        };

        // do the signature
        let mut out = vec![0u8; max_len];
        let mut actual_len = max_len;

        match unsafe {
            EVP_DigestSign(
                self.md_ctx,
                out.as_mut_ptr(),
                &mut actual_len,
                data.as_ptr(),
                data.len(),
            )
        } {
            1 => {}
            _ => return Err(()),
        }

        out.truncate(actual_len);
        Ok(out)
    }
}

impl Drop for SignCtx {
    fn drop(&mut self) {
        unsafe { EVP_MD_CTX_free(self.md_ctx) };
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::io::Cursor;

    use crate::libcrypto::sys::d2i_AutoPrivateKey;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    fn new_from_der_bytes(data: PrivateKeyDer<'static>) -> Option<EvpPkey> {
        let mut old_ptr = ptr::null_mut();
        let mut data_ptr = data.secret_der().as_ptr();
        let data_len = data.secret_der().len();
        let pkey = unsafe { d2i_AutoPrivateKey(&mut old_ptr, &mut data_ptr, data_len as c_long) };

        if pkey.is_null() {
            None
        } else {
            Some(EvpPkey { pkey })
        }
    }

    #[test]
    fn supports_rsaencryption_keys() {
        let der = PrivateKeyDer::from_pem_reader(
            &mut &include_bytes!("../../test-ca/rsa/server.key")[..],
        )
        .unwrap();
        let key = new_from_der_bytes(der).unwrap();
        println!("{key:?}");
        assert_eq!(key.algorithm(), rustls::SignatureAlgorithm::RSA);
        assert_eq!(
            key.sign(rsa_pkcs1_sha256().as_ref(), b"hello")
                .unwrap()
                .len(),
            256
        );
        assert_eq!(
            key.sign(rsa_pkcs1_sha384().as_ref(), b"hello")
                .unwrap()
                .len(),
            256
        );
        assert_eq!(
            key.sign(rsa_pkcs1_sha512().as_ref(), b"hello")
                .unwrap()
                .len(),
            256
        );
        assert_eq!(
            key.sign(rsa_pss_sha256().as_ref(), b"hello").unwrap().len(),
            256
        );
        assert_eq!(
            key.sign(rsa_pss_sha384().as_ref(), b"hello").unwrap().len(),
            256
        );
        assert_eq!(
            key.sign(rsa_pss_sha512().as_ref(), b"hello").unwrap().len(),
            256
        );
    }

    #[test]
    fn pkey_spki() {
        for (key_path, cert_path) in &[
            ("test-ca/rsa/server.key", "test-ca/rsa/server.cert"),
            (
                "test-ca/ecdsa-p256/server.key",
                "test-ca/ecdsa-p256/server.cert",
            ),
            (
                "test-ca/ecdsa-p384/server.key",
                "test-ca/ecdsa-p384/server.cert",
            ),
            (
                "test-ca/ecdsa-p521/server.key",
                "test-ca/ecdsa-p521/server.cert",
            ),
            ("test-ca/ed25519/server.key", "test-ca/ed25519/server.cert"),
        ] {
            let key_der = std::fs::read(key_path).unwrap();
            let cert_der = std::fs::read(cert_path).unwrap();

            let key_der = PrivateKeyDer::from_pem_reader(&mut Cursor::new(&key_der)).unwrap();
            let key = new_from_der_bytes(key_der).unwrap();

            let cert_der = CertificateDer::from_pem_reader(&mut Cursor::new(cert_der)).unwrap();
            let parsed_cert = rustls::server::ParsedCertificate::try_from(&cert_der).unwrap();

            let cert_spki = parsed_cert.subject_public_key_info();
            let key_spki = key.subject_public_key_info();
            assert_eq!(&key_spki, cert_spki.as_ref());
        }
    }
}

/// How [`generate`] sets up a key before it is made.
#[cfg(test)]
#[derive(Clone, Copy)]
pub enum KeyParams {
    /// libcrypto's defaults.
    Default,
    /// The size of an RSA key, in bits.
    RsaBits(c_int),
    /// The NID of an elliptic curve.
    Curve(c_int),
}

/// A key of type `id` (an `EVP_PKEY_*` number), made by libcrypto. The caller owns one reference to it.
/// It panics if libcrypto fails.
#[cfg(test)]
pub fn generate(id: c_int, params: KeyParams) -> *mut EVP_PKEY {
    use crate::libcrypto::sys::{
        EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_id, EVP_PKEY_CTX_set_ec_paramgen_curve_nid,
        EVP_PKEY_CTX_set_rsa_keygen_bits, EVP_PKEY_keygen, EVP_PKEY_keygen_init,
    };
    // SAFETY: each pointer is checked before it is used, and the context is freed before return.
    unsafe {
        let ctx = EVP_PKEY_CTX_new_id(id, ptr::null_mut());
        assert!(!ctx.is_null());
        assert_eq!(EVP_PKEY_keygen_init(ctx), 1);
        match params {
            KeyParams::Default => {}
            KeyParams::RsaBits(bits) => {
                assert_eq!(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits), 1);
            }
            KeyParams::Curve(nid) => {
                assert_eq!(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid), 1);
            }
        }
        let mut key = ptr::null_mut();
        assert_eq!(EVP_PKEY_keygen(ctx, &mut key), 1);
        EVP_PKEY_CTX_free(ctx);
        key
    }
}

#[cfg(test)]
mod raw_key_tests {
    use super::*;

    /// P-256 with its generator point, with its parameters, as an SubjectPublicKeyInfo.
    const SPKI: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    /// The same key without its parameters.
    const SPKI_NO_PARAMS: &str = "304f300906072a8648ce3d0201034200046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    use crate::libcrypto::sys::{ERR_clear_error, ERR_peek_error};
    fn queued() -> bool {
        // SAFETY: no arguments.
        unsafe { ERR_peek_error() != 0 }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn a_whole_key_is_read() {
        // SAFETY: no arguments; clears what the other tests may have left.
        unsafe { ERR_clear_error() };
        assert!(EvpPkey::from_public_key_info(&bytes(SPKI)).is_some());
        assert!(!queued());
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn trailing_bytes_are_refused_without_errors() {
        // SAFETY: no arguments.
        unsafe { ERR_clear_error() };
        let mut info = bytes(SPKI);
        info.push(0);
        assert!(EvpPkey::from_public_key_info(&info).is_none());
        assert!(!queued());
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn a_key_without_parameters_is_refused() {
        // SAFETY: no arguments.
        unsafe { ERR_clear_error() };
        assert!(EvpPkey::from_public_key_info(&bytes(SPKI_NO_PARAMS)).is_none());
        assert!(!queued());
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn garbage_is_refused_without_errors() {
        // SAFETY: no arguments.
        unsafe { ERR_clear_error() };
        assert!(EvpPkey::from_public_key_info(&[0x30, 0x03, 0x01, 0x02, 0x03]).is_none());
        assert!(EvpPkey::from_public_key_info(&[]).is_none());
        assert!(!queued());
    }
}
