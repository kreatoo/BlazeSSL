//! Certified keys: the certificates and private keys that a server or a client offers.
//!
//! The application adds them with functions such as `SSL_CTX_use_certificate` and
//! `SSL_CTX_use_PrivateKey`. [`CertifiedKeySet`] keeps them by signature algorithm. A resolver then picks
//! the key that matches the algorithms that the peer accepts.

use core::ffi::c_int;
use std::collections::HashMap;
use std::ptr;
use std::sync::{Arc, Mutex};

use rustls::client::ResolvesClientCert;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use rustls::server::{CertificateType, ClientHello, ResolvesServerCert};
use rustls::sign;
use rustls::{NamedGroup, ProtocolVersion};
use rustls::{SignatureAlgorithm, SignatureScheme};

use crate::callbacks::SslCallbackContext;
use crate::ctrl_support::{
    is_rsa_pss_pss, StatusCallback, RSA_PSS_PSS_SHA256, RSA_PSS_PSS_SHA384, RSA_PSS_PSS_SHA512,
};
use crate::entry::security::{refusal_of_chain, CheckedCert};
use crate::error;
use crate::libcrypto::err;
use crate::libcrypto::evp_pkey::{
    ecdsa_sha256, ecdsa_sha384, ecdsa_sha512, ed25519, rsa_pkcs1_sha256, rsa_pkcs1_sha384,
    rsa_pkcs1_sha512, rsa_pss_sha256, rsa_pss_sha384, rsa_pss_sha512, EvpPkey, EvpScheme,
};
use crate::libcrypto::types::{self, EVP_PKEY, X509};
use crate::libcrypto::x509::{OwnedX509, OwnedX509Stack, OwnedX509Store};
use crate::verifier::build_chain;

/// The signature algorithm choices of an SSL or SSL_CTX, passed to the
/// signer/resolver and used to select the certificate.
pub type ChosenScheme = Arc<Mutex<Option<SignatureScheme>>>;

#[derive(Clone, Debug, Default)]
pub struct SigningPolicy {
    /// Configured algorithms in preference order, or None for the defaults.
    pub schemes: Option<Arc<Vec<SignatureScheme>>>,
    /// SSL_OP_CIPHER_SERVER_PREFERENCE (or the equivalent for sigalgs).
    pub prefer_server: bool,
    /// Where the scheme actually used for our CertificateVerify is recorded.
    pub record: Option<ChosenScheme>,
    /// The protocol version, where it is known when the certificate is chosen.
    pub version: Option<ProtocolVersion>,
    /// What to build the chain from, for a certificate which came without one.
    pub chain_store: Option<OwnedX509Store>,
    /// Our cipher suites in order, if a server's order decides.
    pub suites: Vec<u16>,
    /// Schemes that the security callback refused, which we do not sign with.
    pub refused: Vec<SignatureScheme>,
    /// Set when the chosen chain was refused, so that the connection fails with the reason.
    pub failure: Arc<Mutex<Option<c_int>>>,
    /// The RFC 7250 certificate types that we can send, in order, for this side's own certificate.
    /// None means X.509 only, as before.
    pub send_types: Option<Vec<u8>>,
}

impl SigningPolicy {
    pub fn new(
        schemes: Option<Vec<SignatureScheme>>,
        prefer_server: bool,
        record: ChosenScheme,
    ) -> Self {
        Self {
            schemes: schemes.map(Arc::new),
            prefer_server,
            record: Some(record),
            version: None,
            chain_store: None,
            suites: Vec::new(),
            refused: Vec::new(),
            failure: Default::default(),
            send_types: None,
        }
    }

    /// Order the schemes `offered` by the peer according to our configuration.
    pub fn order(&self, offered: &[SignatureScheme]) -> Vec<SignatureScheme> {
        let offered: Vec<SignatureScheme> = offered
            .iter()
            .copied()
            .filter(|s| !self.refused.contains(s))
            .collect();
        match &self.schemes {
            Some(allowed) => {
                if self.prefer_server {
                    allowed
                        .iter()
                        .copied()
                        .filter(|s| offered.contains(s))
                        .collect()
                } else {
                    offered
                        .iter()
                        .copied()
                        .filter(|s| allowed.contains(s))
                        .collect()
                }
            }
            None => {
                if self.prefer_server {
                    crate::ctrl_support::default_sigalgs()
                        .into_iter()
                        .filter(|s| offered.contains(s))
                        .collect()
                } else {
                    offered.to_vec()
                }
            }
        }
    }
}

/// What a server adds to a certificate when it sends the chain: the extra certificates of the
/// context, and the store that builds a chain for a lone certificate. See `KeySetItem::compression_chain`.
pub struct ChainInputs {
    pub extra: Vec<CertificateDer<'static>>,
    pub store: Option<OwnedX509Store>,
}

/// This matches up to the implied state machine in `SSL_CTX_use_certificate_chain_file`
/// and `SSL_CTX_use_PrivateKey_file`, and matching man pages.
#[derive(Clone, Default, Debug)]
pub struct CertifiedKeySet {
    by_algorithm: HashMap<u8, KeySetItem>,

    /// The algorithm of the most-recently altered item.
    last_algorithm: Option<SignatureAlgorithm>,

    /// The most-recently provided cert chain tail.
    ///
    /// Because a cert chain tail does not contain its end-entity cert,
    /// we can't determine which algorithm it is for until we see the
    /// end-entity cert.
    ///
    /// This is used only if `last_algorithm` does not record the right
    /// slot in `by_algorithm`.
    pending_cert_chain_tail: Option<Vec<CertificateDer<'static>>>,
}

impl CertifiedKeySet {
    /// Set the entirety of the current certificate chain to `chain`.
    ///
    /// `chain[0]` is the end-entity cert.
    pub fn stage_certificate_full_chain(
        &mut self,
        mut chain: Vec<CertificateDer<'static>>,
    ) -> Result<(), error::Error> {
        match chain.is_empty() {
            false => {
                self.stage_certificate_end_entity(chain.remove(0))?;
                self.stage_certificate_chain_tail(chain)
            }
            true => Err(error::Error::bad_data("empty certificate full chain")),
        }
    }

    /// Set the "bottom part" of the current certificate chain to `chain`.
    ///
    /// This does not contain the end-entity certificate.  That must be provided separately
    /// with `stage_certificate_end_entity()`.
    pub fn stage_certificate_chain_tail(
        &mut self,
        chain: Vec<CertificateDer<'static>>,
    ) -> Result<(), error::Error> {
        if let Some(alg) = self.last_algorithm {
            let item = self.item_mut(alg);
            item.adopt_chain_tail(Some(chain));
            item.promote()
        } else {
            self.pending_cert_chain_tail = Some(chain);
            Ok(())
        }
    }

    /// `SSL_CTX_set0_chain(ctx, NULL)` / `SSL_CTX_clear_chain_certs`.
    pub fn clear_certificate_chain_tail(&mut self) -> Result<(), error::Error> {
        self.pending_cert_chain_tail = None;
        if let Some(alg) = self.last_algorithm {
            let item = self.item_mut(alg);
            item.set_chain_tail(None);
            item.promote()?;
        }
        Ok(())
    }

    /// Append one certificate to the current chain tail (`add0/add1_chain_cert`).
    pub fn add_certificate_chain_tail(
        &mut self,
        cert: CertificateDer<'static>,
    ) -> Result<(), error::Error> {
        if let Some(alg) = self.last_algorithm {
            let item = self.item_mut(alg);
            let mut tail = item.cert_chain_tail.clone().unwrap_or_default();
            tail.push(cert);
            item.set_chain_tail(Some(tail));
            item.promote()
        } else {
            self.pending_cert_chain_tail
                .get_or_insert_with(Vec::new)
                .push(cert);
            Ok(())
        }
    }

    /// The key that certificate compression uses: the current one, or RSA when none was chosen. OpenSSL
    /// starts with its `cert->key` at the RSA slot too.
    fn compression_algorithm(&self) -> SignatureAlgorithm {
        self.last_algorithm.unwrap_or(SignatureAlgorithm::RSA)
    }

    /// `SSL_CTX_compress_certs` and `SSL_compress_certs`: see `cert_comp::compress_keys`.
    pub fn precompress(
        &mut self,
        compressors: &[&dyn rustls::compress::CertCompressor],
        inputs: &ChainInputs,
    ) -> Result<usize, rustls::compress::CompressionFailed> {
        crate::cert_comp::compress_keys(self.by_algorithm.values_mut(), compressors, inputs)
    }

    /// The compressed form of the current certificate, for `SSL_get1_compressed_cert`. `None` if
    /// there is no current key.
    pub fn compress_current(
        &self,
        compressor: &dyn rustls::compress::CertCompressor,
        inputs: &ChainInputs,
    ) -> Result<
        Option<rustls::compress::PrecompressedCertificate>,
        rustls::compress::CompressionFailed,
    > {
        let chain = self
            .item(self.compression_algorithm())
            .and_then(|item| item.compression_chain(inputs))
            .unwrap_or_default();
        rustls::compress::PrecompressedCertificate::compress_chain(compressor, &chain).map(Some)
    }

    /// `SSL_CTX_set1_compressed_cert`: the current key gets `made`.
    pub fn set_application_compressed(&mut self, made: rustls::compress::PrecompressedCertificate) {
        let alg = self.compression_algorithm();
        self.item_mut(alg).set_application_compressed(made);
    }

    /// The chain tail of the current certificate, as an OpenSSL stack, for
    /// `SSL_CTX_get0_chain_certs`.  The pointer stays valid until the chain changes.
    pub fn current_chain_tail_stack(&mut self) -> *mut types::stack_st_X509 {
        if let Some(alg) = self.last_algorithm {
            if let Some(item) = self.by_algorithm.get_mut(&u8::from(alg)) {
                if let Some(tail) = &item.cert_chain_tail {
                    if item.chain_tail_stack.is_none() {
                        item.chain_tail_stack = if tail.is_empty() {
                            None
                        } else {
                            OwnedX509Stack::from_rustls(tail).ok()
                        };
                    }
                    return item
                        .chain_tail_stack
                        .as_ref()
                        .map(|s| s.pointer())
                        .unwrap_or(ptr::null_mut());
                }
            }
        }
        ptr::null_mut()
    }

    /// Select an already loaded certificate as current (SSL_(CTX_)select_current_cert).
    pub fn select_current_cert(&mut self, der: &[u8]) -> bool {
        let mut found = None;
        for (alg, item) in &self.by_algorithm {
            if item.key.is_some()
                && item
                    .cert_end_entity
                    .as_ref()
                    .map(|c| c.as_ref() == der)
                    .unwrap_or(false)
            {
                found = Some(algorithm_from_key(*alg));
                break;
            }
        }
        if let Some(alg) = found {
            self.last_algorithm = Some(alg);
            true
        } else {
            false
        }
    }

    /// SSL_(CTX_)set_current_cert with SSL_CERT_SET_FIRST or _NEXT.
    pub fn set_current_cert_first_next(&mut self, op: core::ffi::c_long) -> bool {
        let mut algorithms: Vec<u8> = self
            .by_algorithm
            .iter()
            .filter_map(|(alg, item)| item.constructed.as_ref().map(|_| *alg))
            .collect();
        algorithms.sort_unstable();
        let next = match op {
            1 => algorithms.first().copied(),
            2 => {
                let current = self.last_algorithm.map(u8::from);
                match current {
                    Some(cur) => algorithms.into_iter().find(|a| *a > cur),
                    None => None,
                }
            }
            _ => None,
        };
        if let Some(alg) = next {
            self.last_algorithm = Some(algorithm_from_key(alg));
            true
        } else {
            false
        }
    }

    pub fn stage_certificate_end_entity(
        &mut self,
        end: CertificateDer<'static>,
    ) -> Result<(), error::Error> {
        let cert = OwnedX509::parse_der(end.as_ref())
            .ok_or_else(|| error::Error::bad_data("cannot parse certificate"))?;
        self.stage_certificate_x509(end, cert)
    }

    /// As `stage_certificate_end_entity`, for a certificate object that the application gave, as
    /// `SSL_CTX_use_certificate` and `SSL_use_certificate` do. `end` is its DER form.
    pub fn stage_certificate_x509(
        &mut self,
        end: CertificateDer<'static>,
        cert: OwnedX509,
    ) -> Result<(), error::Error> {
        let key = cert
            .public_key()
            .ok_or_else(|| error::Error::ssl(error::X509_LIB))?;
        let alg = slot(&key)?;
        self.last_algorithm = Some(alg);

        let tail = self.pending_cert_chain_tail.take();
        let item = self.item_mut(alg);
        item.adopt_chain_tail(tail);
        if let Some(key) = &item.key {
            if !cert.matches(key) {
                // The application is replacing both, and the new key comes next.
                item.key = None;
                item.raw_spki = None;
                item.constructed = None;
            }
            // OpenSSL does this in both cases
            err::clear();
        }
        item.end_entity_x509 = Some(Arc::new(cert));
        item.cert_end_entity = Some(end);
        item.promote()
    }

    pub fn commit_private_key(&mut self, key: EvpPkey) -> Result<(), error::Error> {
        let alg = slot(&key)?;
        if let Some(cert) = self.item(alg).and_then(KeySetItem::certificate) {
            if !cert.matches(&key) {
                return Err(error::Error::queued());
            }
        }
        self.last_algorithm = Some(alg);

        let tail = self.pending_cert_chain_tail.take();
        let item = self.item_mut(alg);
        item.adopt_chain_tail(tail);
        item.raw_spki = Some(key.subject_public_key_info());
        item.key = Some(key);
        item.promote()
    }

    /// `SSL_CTX_use_cert_and_key` and `SSL_use_cert_and_key`. Without a key, the certificate's own
    /// public key stands in for it, as OpenSSL does; signing then fails at the handshake.
    pub fn use_cert_and_key(
        &mut self,
        cert: &OwnedX509,
        key: Option<EvpPkey>,
        chain: Option<Vec<CertificateDer<'static>>>,
        replace: bool,
    ) -> Result<(), error::Error> {
        let public = cert.public_key().ok_or_else(error::Error::queued)?;
        let key = match key {
            Some(key) => {
                match_parameters(&key, &public)?;
                if !key.is_same_as(&public) {
                    return Err(error::Error::ssl(error::PRIVATE_KEY_MISMATCH));
                }
                key
            }
            None => public.clone(),
        };
        let alg = slot(&public)?;
        if !replace && self.item(alg).is_some_and(KeySetItem::occupied) {
            return Err(error::Error::ssl(error::NOT_REPLACING_CERTIFICATE));
        }

        // Replaces the whole item, which is what OpenSSL's chain and key assignments amount to.
        let mut item = KeySetItem {
            cert_end_entity: Some(CertificateDer::from(cert.der_bytes())),
            end_entity_x509: Some(Arc::new(cert.share())),
            raw_spki: Some(key.subject_public_key_info()),
            key: Some(key),
            ..KeySetItem::default()
        };
        item.set_chain_tail(chain);
        item.promote()?;
        self.by_algorithm.insert(u8::from(alg), item);
        self.last_algorithm = Some(alg);
        self.pending_cert_chain_tail = None;
        Ok(())
    }

    /// `SSL_certs_clear`: every certificate, key and chain.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// For `SSL_check_private_key`
    pub fn check_private_key(&self) -> Result<(), error::Error> {
        let item = self.last_algorithm.and_then(|alg| self.item(alg));
        let cert = item
            .and_then(KeySetItem::certificate)
            .ok_or_else(|| error::Error::ssl(error::NO_CERTIFICATE_ASSIGNED))?;
        let key = item
            .and_then(|item| item.key.as_ref())
            .ok_or_else(|| error::Error::ssl(error::NO_PRIVATE_KEY_ASSIGNED))?;
        match cert.matches(key) {
            true => Ok(()),
            false => Err(error::Error::queued()),
        }
    }

    pub fn client_resolver_with(
        &self,
        extra_chain: &[CertificateDer<'static>],
        policy: SigningPolicy,
    ) -> Option<Arc<dyn ResolvesClientCert>> {
        Some(Arc::new(ResolverByAlgorithm::new(
            &self.by_algorithm,
            extra_chain,
            policy,
        )))
    }

    /// Whether any certificate is set. OpenSSL prefers SHA-256 suites for an old-style PSK callback
    /// only when none is.
    pub fn has_certificate(&self) -> bool {
        self.by_algorithm
            .values()
            .any(|item| item.constructed.is_some())
    }

    pub fn server_resolver_with(
        &self,
        extra_chain: &[CertificateDer<'static>],
        policy: SigningPolicy,
        status: Option<StatusCallback>,
    ) -> Option<Arc<dyn ResolvesServerCert>> {
        let mut resolver = ResolverByAlgorithm::new(&self.by_algorithm, extra_chain, policy);
        resolver.status = status;
        Some(Arc::new(resolver))
    }

    /// The error for a client that none of our certificates fits.
    ///
    /// In TLS 1.2 the kind of certificate belongs to the cipher suite, which OpenSSL chooses first.
    /// It counts a plain RSA certificate even if the client accepts no signature by it. `may_change` tells
    /// whether a callback could have given a server without a certificate something for TLS 1.3.
    pub fn why_none_fits(
        &self,
        version: ProtocolVersion,
        rsa_suites: bool,
        offered: &[SignatureScheme],
        may_change: bool,
    ) -> c_int {
        let has = |slot| {
            self.item(slot)
                .is_some_and(|item| item.constructed.is_some())
        };
        let signature = match version {
            ProtocolVersion::TLSv1_3 => {
                may_change
                    || self
                        .by_algorithm
                        .values()
                        .any(|item| item.constructed.is_some())
            }
            _ => {
                rsa_suites
                    && (has(SignatureAlgorithm::RSA)
                        || has(RSA_PSS_SLOT) && offered.iter().copied().any(is_rsa_pss_pss))
            }
        };
        match signature {
            true => error::NO_SUITABLE_SIGNATURE_ALGORITHM,
            false => error::NO_SHARED_CIPHER,
        }
    }

    /// For `SSL_get_certificate`
    pub fn borrow_current_cert(&self) -> *mut X509 {
        self.last_algorithm
            .and_then(|alg| self.item(alg))
            .map(|item| match (&item.constructed, &item.end_entity_x509) {
                (_, Some(cert)) => cert.borrow_ref(),
                (Some(ck), None) => ck.borrow_cert(),
                (None, None) => ptr::null_mut(),
            })
            .unwrap_or(ptr::null_mut())
    }

    /// For `SSL_get_privatekey`
    pub fn borrow_current_key(&self) -> *mut EVP_PKEY {
        self.last_algorithm
            .and_then(|alg| self.item(alg))
            .and_then(|item| item.key.as_ref())
            .map(|key| key.borrow_ref())
            .unwrap_or(ptr::null_mut())
    }

    fn item(&self, alg: SignatureAlgorithm) -> Option<&KeySetItem> {
        self.by_algorithm.get(&u8::from(alg))
    }

    fn item_mut(&mut self, alg: SignatureAlgorithm) -> &mut KeySetItem {
        self.by_algorithm.entry(u8::from(alg)).or_default()
    }
}

#[derive(Clone, Debug, Default)]
pub struct KeySetItem {
    /// Compressed certificate messages, one for each algorithm, made by `SSL_compress_certs` or
    /// given by `SSL_CTX_set1_compressed_cert`. Dropped whenever the certificate or key changes.
    precompressed: Vec<Arc<rustls::compress::PrecompressedCertificate>>,

    /// Most recent certificate chain tail.
    cert_chain_tail: Option<Vec<CertificateDer<'static>>>,

    /// X509 view of `cert_chain_tail`, for SSL_CTX_get0_chain_certs.
    chain_tail_stack: Option<OwnedX509Stack>,

    /// Most recent end-entity certificate.
    cert_end_entity: Option<CertificateDer<'static>>,

    /// The end-entity certificate object that the application gave, kept as OpenSSL keeps it, so
    /// that `SSL_get_certificate` returns the same pointer. `None` when only the DER is known.
    end_entity_x509: Option<Arc<OwnedX509>>,

    /// Most recent value from `SSL_CTX_use_PrivateKey_file`
    key: Option<EvpPkey>,

    /// The SubjectPublicKeyInfo of `key`, made once when the key is set, for a raw public key.
    raw_spki: Option<Vec<u8>>,

    /// The key and certificate we're currently using.
    ///
    /// This is constructed eagerly to validate the cert/key are consistent.
    constructed: Option<OpenSslCertifiedKey>,
}

impl KeySetItem {
    /// Whether a certificate, key or chain is set, which `use_cert_and_key` refuses to replace.
    fn occupied(&self) -> bool {
        self.cert_end_entity.is_some() || self.key.is_some() || self.cert_chain_tail.is_some()
    }

    fn certificate(&self) -> Option<OwnedX509> {
        OwnedX509::parse_der(self.cert_end_entity.as_ref()?.as_ref())
    }

    /// The chain that the server sends for this key, built as `ResolverByAlgorithm` and
    /// `certified_key` build it. `None` without an end-entity certificate.
    pub fn compression_chain(&self, inputs: &ChainInputs) -> Option<Vec<CertificateDer<'static>>> {
        let end = self.cert_end_entity.as_ref()?;
        let mut chain = vec![end.clone()];
        chain.extend(self.cert_chain_tail.iter().flatten().cloned());
        if chain.len() == 1 {
            chain.extend(inputs.extra.iter().cloned());
        }
        if let (1, Some(store)) = (chain.len(), &inputs.store) {
            if let Some(built) = build_chain(store, &chain[0]) {
                chain = built;
            }
        }
        Some(chain)
    }

    /// Keep `made` in place of the message of its algorithm, as OpenSSL does. The old one goes in
    /// both cases. `made` is kept only if it is smaller than the message. Returns whether it was.
    pub fn replace_precompressed(
        &mut self,
        made: rustls::compress::PrecompressedCertificate,
    ) -> bool {
        let algorithm = made.algorithm();
        self.precompressed
            .retain(|entry| entry.algorithm() != algorithm);
        let kept = made.is_smaller();
        if kept {
            self.precompressed.push(Arc::new(made));
        }
        kept
    }

    /// Keep a message that the application made, in place of the one of its algorithm.
    pub fn set_application_compressed(&mut self, made: rustls::compress::PrecompressedCertificate) {
        let algorithm = made.algorithm();
        self.precompressed
            .retain(|entry| entry.algorithm() != algorithm);
        self.precompressed.push(Arc::new(made));
    }

    fn adopt_chain_tail(&mut self, cert_chain_tail: Option<Vec<CertificateDer<'static>>>) {
        if let Some(tail) = cert_chain_tail {
            self.set_chain_tail(Some(tail));
        }
    }

    fn set_chain_tail(&mut self, tail: Option<Vec<CertificateDer<'static>>>) {
        self.chain_tail_stack = match &tail {
            Some(t) if !t.is_empty() => OwnedX509Stack::from_rustls(t).ok(),
            _ => None,
        };
        self.cert_chain_tail = tail;
    }

    /// If `self` has enough parts (a key and at least an end-entity cert) then fill in
    /// `constructed`.
    fn promote(&mut self) -> Result<(), error::Error> {
        // Every change of the certificate or the key comes here, so the compressed messages go.
        self.precompressed.clear();
        let Some(key) = &self.key else {
            return Ok(());
        };

        // Reconstitute full chain from parts.
        let chain = match (&self.cert_end_entity, &self.cert_chain_tail) {
            (Some(end_entity), Some(tail)) => {
                let mut chain = tail.clone();
                chain.insert(0, end_entity.clone());
                chain
            }
            (Some(end_entity), None) => vec![end_entity.clone()],
            _ => return Ok(()),
        };

        self.constructed = Some(OpenSslCertifiedKey::new(chain, key.clone())?);
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(super) struct OpenSslCertifiedKey {
    key: EvpPkey,
    openssl_chain: OwnedX509Stack,
    rustls_chain: Vec<CertificateDer<'static>>,
    /// The same certificates, as the security callback is asked about them.
    checked: Arc<Vec<(CertificateDer<'static>, CheckedCert)>>,
}

impl OpenSslCertifiedKey {
    pub(super) fn new(
        chain: Vec<CertificateDer<'static>>,
        key: EvpPkey,
    ) -> Result<Self, error::Error> {
        let openssl_chain = OwnedX509Stack::from_rustls(&chain)?;
        let checked = chain
            .iter()
            .enumerate()
            .map(|(index, der)| (der.clone(), CheckedCert::new(openssl_chain.item(index))))
            .collect();
        Ok(Self {
            key,
            openssl_chain,
            checked: Arc::new(checked),
            rustls_chain: chain,
        })
    }

    fn borrow_cert(&self) -> *mut X509 {
        self.openssl_chain.borrow_top_ref()
    }
}

/// One certificate and its key.
#[derive(Debug)]
struct Candidate {
    key: EvpPkey,
    chain: Vec<CertificateDer<'static>>,
    checked: Arc<Vec<(CertificateDer<'static>, CheckedCert)>>,
    precompressed: Vec<Arc<rustls::compress::PrecompressedCertificate>>,
}

#[derive(Debug)]
struct ResolverByAlgorithm {
    keys: HashMap<u8, Candidate>,
    policy: SigningPolicy,
    /// A server's OCSP stapling callback, if the client asked for a response.
    status: Option<StatusCallback>,
    /// The raw public keys, one for each key that was set, with or without a certificate. A
    /// `None` here means that raw public keys are not offered by this resolver.
    raw: Option<Box<Self>>,
    /// Whether this resolver is the raw one, whose candidates have a key's SubjectPublicKeyInfo as
    /// their chain.
    raw_mode: bool,
}

impl ResolverByAlgorithm {
    fn new(
        by_algorithm: &HashMap<u8, KeySetItem>,
        extra_chain: &[CertificateDer<'static>],
        policy: SigningPolicy,
    ) -> Self {
        // Raw public keys are made only when the application asks for them, so a connection without
        // them does no extra work.
        let wants_raw = crate::rpk::includes_rpk(policy.send_types.as_deref());
        let mut keys = HashMap::new();
        let mut raw_keys = HashMap::new();
        for (alg, item) in by_algorithm.iter() {
            if let (true, Some(key), Some(spki)) = (wants_raw, &item.key, &item.raw_spki) {
                // A raw public key needs no certificate, and it ignores any the key has.
                raw_keys.insert(
                    *alg,
                    Candidate {
                        key: key.clone(),
                        chain: vec![CertificateDer::from(spki.clone())],
                        checked: Arc::new(Vec::new()),
                        precompressed: Vec::new(),
                    },
                );
            }
            let Some(constructed) = &item.constructed else {
                continue;
            };
            let mut chain = constructed.rustls_chain.clone();
            if chain.len() == 1 {
                chain.extend(extra_chain.iter().cloned());
            }
            keys.insert(
                *alg,
                Candidate {
                    key: constructed.key.clone(),
                    chain,
                    checked: constructed.checked.clone(),
                    precompressed: item.precompressed.clone(),
                },
            );
        }
        let raw = wants_raw.then(|| {
            Box::new(Self {
                keys: raw_keys,
                policy: policy.clone(),
                status: None,
                raw: None,
                raw_mode: true,
            })
        });
        Self {
            keys,
            policy,
            status: None,
            raw,
            raw_mode: false,
        }
    }

    /// The raw public key resolver, if this one has keys for them.
    fn raw_resolver(&self) -> Option<&Self> {
        self.raw.as_deref()
    }

    /// The RFC 7250 types that this side can send, as rustls lists them.
    fn send_types(&self) -> Option<Vec<CertificateType>> {
        self.policy.send_types.as_deref().map(crate::rpk::to_rustls)
    }

    /// Choose a certificate together with the scheme to sign with, as OpenSSL does: the
    /// first of our schemes, in order, for which there is a certificate that fits.
    fn choose(
        &self,
        offered: &[SignatureScheme],
        fits: impl Fn(&Candidate, SignatureScheme) -> bool,
    ) -> Option<(&Candidate, SignatureScheme)> {
        self.policy.order(offered).into_iter().find_map(|scheme| {
            let evp = evp_scheme(scheme)?;
            self.keys
                .get(&u8::from(scheme_algorithm(&scheme)))
                .filter(|candidate| fits(candidate, scheme))
                .filter(|candidate| {
                    !is_rsa_pss_pss(scheme) || candidate.key.allows_digest(evp.as_ref())
                })
                .map(|candidate| (candidate, scheme))
        })
    }

    /// What is sent for `candidate`. None if the security callback refuses the chain. Then the
    /// connection fails with that reason, as OpenSSL fails at the Certificate message. The callback is
    /// asked here, where the chain is complete. rustls also comes here for a handshake that it then
    /// resumes, so this must be cheap.
    ///
    /// A raw public key is not asked about: OpenSSL checks the security level of a raw key only when
    /// it verifies one, in libcrypto's `check_key_level`, and it never calls the callback for it.
    fn certified_key(
        &self,
        candidate: &Candidate,
        scheme: SignatureScheme,
    ) -> Option<sign::CertifiedKey> {
        let mut chain = candidate.chain.clone();
        // A certificate without any configured chain gets one from the store. A raw key has none.
        if let (1, Some(store), false) = (chain.len(), &self.policy.chain_store, self.raw_mode) {
            if let Some(built) = build_chain(store, &chain[0]) {
                chain = built;
            }
        }
        if !self.raw_mode {
            if let Some(reason) =
                refusal_of_chain(SslCallbackContext::ssl_ptr(), &chain, &candidate.checked)
            {
                if let Ok(mut failure) = self.policy.failure.lock() {
                    *failure = Some(reason);
                }
                return None;
            }
        }
        let mut key = sign::CertifiedKey::new(
            chain,
            Arc::new(OpenSslKey {
                key: candidate.key.clone(),
                chosen: Some(scheme),
                record: self.policy.record.clone(),
            }),
        );
        key.precompressed = candidate.precompressed.clone();
        Some(key)
    }
}

/// Whether an ECDSA key's curve is the one TLS1.3 ties to `scheme`.
fn curve_matches(key: &EvpPkey, scheme: SignatureScheme) -> bool {
    matches!(
        (key.curve(), scheme),
        (Some(23), SignatureScheme::ECDSA_NISTP256_SHA256)
            | (Some(24), SignatureScheme::ECDSA_NISTP384_SHA384)
            | (Some(25), SignatureScheme::ECDSA_NISTP521_SHA512)
    )
}

impl ResolvesClientCert for ResolverByAlgorithm {
    fn has_certs(&self) -> bool {
        !self.keys.is_empty()
    }

    fn client_certificate_types(&self) -> Option<Vec<CertificateType>> {
        self.send_types()
    }

    fn resolve_for_type(
        &self,
        root_hint_subjects: &[&[u8]],
        schemes: &[SignatureScheme],
        cert_type: CertificateType,
    ) -> Option<Arc<sign::CertifiedKey>> {
        if cert_type == CertificateType::RawPublicKey {
            return self
                .raw_resolver()?
                .resolve_client(root_hint_subjects, schemes);
        }
        self.resolve_client(root_hint_subjects, schemes)
    }

    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Option<Arc<sign::CertifiedKey>> {
        self.resolve_client(root_hint_subjects, schemes)
    }
}

impl ResolverByAlgorithm {
    /// The client's certificate for the schemes, from the keys with certificates.
    fn resolve_client(
        &self,
        _root_hint_subjects: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Option<Arc<sign::CertifiedKey>> {
        let ecdsa = |candidate: &Candidate| candidate.key.algorithm() == SignatureAlgorithm::ECDSA;
        // With the version unknown, first try to satisfy TLS1.3, then take what TLS1.2
        // allows.
        let exact = self.choose(schemes, |candidate, scheme| {
            !ecdsa(candidate) || curve_matches(&candidate.key, scheme)
        });
        let chosen = exact.or_else(|| match self.policy.version {
            Some(ProtocolVersion::TLSv1_3) => None,
            _ => self.choose(schemes, |candidate, _| {
                !ecdsa(candidate) || candidate.key.curve().is_some()
            }),
        });
        let (candidate, scheme) = chosen?;
        self.certified_key(candidate, scheme).map(Arc::new)
    }
}

impl ResolvesServerCert for ResolverByAlgorithm {
    fn server_certificate_types(&self) -> Option<Vec<CertificateType>> {
        self.send_types()
    }

    fn resolve_for_type(
        &self,
        client_hello: ClientHello<'_>,
        cert_type: CertificateType,
    ) -> Option<Arc<sign::CertifiedKey>> {
        if cert_type == CertificateType::RawPublicKey {
            return ResolvesServerCert::resolve(self.raw_resolver()?, client_hello);
        }
        ResolvesServerCert::resolve(self, client_hello)
    }

    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<sign::CertifiedKey>> {
        let tls13 = self.policy.version == Some(ProtocolVersion::TLSv1_3);
        let groups = client_hello.named_groups().unwrap_or_default();
        let offered = client_hello.signature_schemes();
        let (candidate, scheme) = if tls13 {
            self.choose(offered, |candidate, scheme| {
                !is_pkcs1(scheme)
                    && (candidate.key.algorithm() != SignatureAlgorithm::ECDSA
                        || curve_matches(&candidate.key, scheme))
            })?
        } else {
            // In TLS1.2 the cipher suite comes first, and says which kind of key signs. An
            // ECDSA key may use any hash, but the client has to support its curve.
            let theirs: Vec<u16> = client_hello
                .cipher_suites()
                .iter()
                .map(|suite| u16::from(*suite))
                .collect();
            let (order, other) = match self.policy.suites.is_empty() {
                true => (&theirs, &theirs),
                false => (&self.policy.suites, &theirs),
            };
            order
                .iter()
                .filter(|suite| other.contains(suite))
                .find_map(|suite| {
                    let rsa = signed_by_rsa(*suite)?;
                    self.choose(offered, |candidate, _| {
                        let algorithm = candidate.key.algorithm();
                        if (algorithm == SignatureAlgorithm::RSA) != rsa {
                            return false;
                        }
                        algorithm != SignatureAlgorithm::ECDSA
                            || candidate.key.curve().is_some_and(|curve| {
                                groups.is_empty() || groups.contains(&NamedGroup::from(curve))
                            })
                    })
                })?
        };

        let mut certified = self.certified_key(candidate, scheme)?;
        if let Some(status) = self.status.filter(|status| status.cb.is_some()) {
            let end_entity = certified.cert.first()?.clone();
            // rustls asks again after a hello retry request, and OpenSSL calls the callback
            // for both client hellos too.
            certified.ocsp = status.staple(&end_entity).ok()?;
        }
        Some(Arc::new(certified))
    }
}

/// Whether a TLS 1.2 cipher suite needs an RSA or an ECDSA certificate.
pub fn signed_by_rsa(suite: u16) -> Option<bool> {
    match suite {
        0xc02f | 0xc030 | 0xcca8 | 0xc013 | 0xc014 | 0xc027 | 0xc028 => Some(true),
        0xc02b | 0xc02c | 0xcca9 | 0xc009 | 0xc00a | 0xc023 | 0xc024 => Some(false),
        _ => None,
    }
}

fn is_pkcs1(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::RSA_PKCS1_SHA256
            | SignatureScheme::RSA_PKCS1_SHA384
            | SignatureScheme::RSA_PKCS1_SHA512
    )
}

pub fn evp_scheme(scheme: SignatureScheme) -> Option<Box<dyn EvpScheme + Send + Sync>> {
    Some(match scheme {
        SignatureScheme::RSA_PSS_SHA256 | RSA_PSS_PSS_SHA256 => rsa_pss_sha256(),
        SignatureScheme::RSA_PSS_SHA384 | RSA_PSS_PSS_SHA384 => rsa_pss_sha384(),
        SignatureScheme::RSA_PSS_SHA512 | RSA_PSS_PSS_SHA512 => rsa_pss_sha512(),
        SignatureScheme::RSA_PKCS1_SHA256 => rsa_pkcs1_sha256(),
        SignatureScheme::RSA_PKCS1_SHA384 => rsa_pkcs1_sha384(),
        SignatureScheme::RSA_PKCS1_SHA512 => rsa_pkcs1_sha512(),
        SignatureScheme::ECDSA_NISTP256_SHA256 => ecdsa_sha256(),
        SignatureScheme::ECDSA_NISTP384_SHA384 => ecdsa_sha384(),
        SignatureScheme::ECDSA_NISTP521_SHA512 => ecdsa_sha512(),
        SignatureScheme::ED25519 => ed25519(),
        _ => return None,
    })
}

/// Where a key goes among the certificates. RSA-PSS keys have their own place, as in OpenSSL.
fn slot(key: &EvpPkey) -> Result<SignatureAlgorithm, error::Error> {
    match (key.is_rsa_pss(), key.is_for_certificates()) {
        (true, _) => Ok(RSA_PSS_SLOT),
        (_, true) => Ok(key.algorithm()),
        _ => Err(error::Error::ssl(error::UNKNOWN_CERTIFICATE_TYPE)),
    }
}

const RSA_PSS_SLOT: SignatureAlgorithm = SignatureAlgorithm::Unknown(9);

/// Fill in the parameters that one of two keys lacks, such as an EC group, from the other, as
/// `ssl_set_cert_and_key` does. The C truth values are kept: a negative return is not a failure.
fn match_parameters(key: &EvpPkey, public: &EvpPkey) -> Result<(), error::Error> {
    let copied = match (key.lacks_parameters(), public.lacks_parameters()) {
        (true, true) => return Err(error::Error::ssl(error::MISSING_PARAMETERS)),
        (true, false) => key.copy_parameters_from(public),
        (false, true) => public.copy_parameters_from(key),
        (false, false) => true,
    };
    match copied {
        true => Ok(()),
        false => Err(error::Error::ssl(error::COPY_PARAMETERS_FAILED)),
    }
}

fn algorithm_from_key(key: u8) -> SignatureAlgorithm {
    match key {
        1 => SignatureAlgorithm::RSA,
        2 => SignatureAlgorithm::DSA,
        3 => SignatureAlgorithm::ECDSA,
        7 => SignatureAlgorithm::ED25519,
        8 => SignatureAlgorithm::ED448,
        other => SignatureAlgorithm::Unknown(other),
    }
}

fn scheme_algorithm(scheme: &SignatureScheme) -> SignatureAlgorithm {
    use SignatureScheme::*;
    match *scheme {
        scheme if is_rsa_pss_pss(scheme) => RSA_PSS_SLOT,
        RSA_PKCS1_SHA1 | RSA_PKCS1_SHA256 | RSA_PKCS1_SHA384 | RSA_PKCS1_SHA512
        | RSA_PSS_SHA256 | RSA_PSS_SHA384 | RSA_PSS_SHA512 => SignatureAlgorithm::RSA,
        ECDSA_SHA1_Legacy
        | ECDSA_NISTP256_SHA256
        | ECDSA_NISTP384_SHA384
        | ECDSA_NISTP521_SHA512 => SignatureAlgorithm::ECDSA,
        ED25519 => SignatureAlgorithm::ED25519,
        ED448 => SignatureAlgorithm::ED448,
        _ => SignatureAlgorithm::Unknown(0),
    }
}

#[derive(Debug)]
struct OpenSslKey {
    key: EvpPkey,
    /// The scheme chosen together with this certificate.
    chosen: Option<SignatureScheme>,
    record: Option<ChosenScheme>,
}

impl sign::SigningKey for OpenSslKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn sign::Signer>> {
        let scheme = self.chosen.filter(|scheme| {
            // We chose it from the peer's list, but for a TLS 1.2 server rustls only leaves the
            // schemes that it knows for the cipher suite.
            offered.contains(scheme) || is_rsa_pss_pss(*scheme)
        })?;
        let pscheme = evp_scheme(scheme)?;
        if let Some(mut slot) = self.record.as_ref().and_then(|record| record.lock().ok()) {
            *slot = Some(scheme);
        }
        Some(Box::new(OpenSslSigner {
            pkey: self.key.clone(),
            pscheme,
            scheme,
        }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(
            self.key.subject_public_key_info(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.key.algorithm()
    }
}

#[derive(Debug)]
struct OpenSslSigner {
    pkey: EvpPkey,
    pscheme: Box<dyn EvpScheme + Send + Sync>,
    scheme: SignatureScheme,
}

impl sign::Signer for OpenSslSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.pkey
            .sign(self.pscheme.as_ref(), message)
            .map_err(|_| rustls::Error::General("signing failed".to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(all(test, not(miri)))]
mod pss_tests {
    use crate::libcrypto::evp_pkey::{self, KeyParams};

    use super::*;

    #[test]
    fn rsa_pss_keys_have_their_own_place() {
        let key = evp_pkey::generate(types::EVP_PKEY_RSA_PSS, KeyParams::Default);
        // SAFETY: `key` is a new key from `generate`, and it is valid.
        let key = unsafe { EvpPkey::new_incref(key) };
        assert_eq!(key.algorithm(), SignatureAlgorithm::RSA);
        let mut keys = CertifiedKeySet::default();
        keys.commit_private_key(key.clone()).unwrap();
        assert!(keys.item(SignatureAlgorithm::RSA).is_none());
        assert!(keys.item(RSA_PSS_SLOT).is_some());

        let public = EvpPkey::from_public_key_info(&key.subject_public_key_info()).unwrap();
        assert!(public.is_rsa_pss());
        let scheme = evp_scheme(RSA_PSS_PSS_SHA256).unwrap();
        let mut signature = key.sign(scheme.as_ref(), b"hello").unwrap();
        assert!(public.verify(scheme.as_ref(), b"hello", &signature));
        assert!(!public.verify(scheme.as_ref(), b"hullo", &signature));
        let other = evp_scheme(RSA_PSS_PSS_SHA384).unwrap();
        assert!(!public.verify(other.as_ref(), b"hello", &signature));
        signature[10] ^= 1;
        assert!(!public.verify(scheme.as_ref(), b"hello", &signature));
    }
}
