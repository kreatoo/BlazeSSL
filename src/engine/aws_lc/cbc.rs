//! The TLS 1.2 ECDHE CBC cipher suites, for AWS-LC. They are off by default: a cipher string must name
//! them. See `engine.rs`.
//!
//! The record protection is AWS-LC's TLS CBC AEAD. It does the MAC, the padding and the AES-CBC, in
//! constant time. This file does not write any padding or MAC code. Its one job is to give the AEAD
//! the keys and the record, and to turn the result into the TLS 1.2 record layout.
//!
//! The record body is the explicit IV (16 random bytes), then the CBC ciphertext of the plaintext, the
//! MAC and the padding. Any failure while opening a record gives `Error::DecryptError`, and nothing more.

use core::mem::MaybeUninit;

use aws_lc_sys::{
    evp_aead_direction_t, evp_aead_direction_t_evp_aead_open, evp_aead_direction_t_evp_aead_seal,
    EVP_AEAD_CTX_cleanup, EVP_AEAD_CTX_init_with_direction, EVP_AEAD_CTX_open, EVP_AEAD_CTX_seal,
    EVP_aead_aes_128_cbc_sha1_tls, EVP_aead_aes_128_cbc_sha256_tls, EVP_aead_aes_256_cbc_sha1_tls,
    EVP_aead_aes_256_cbc_sha384_tls, RAND_bytes, EVP_AEAD, EVP_AEAD_CTX,
};
use rustls::crypto::aws_lc_rs::hash::{SHA256, SHA384};
use rustls::crypto::aws_lc_rs::tls12::{PRF_SHA256, PRF_SHA384};
use rustls::crypto::cipher::{
    make_tls12_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, KeyBlockShape,
    MessageDecrypter, MessageEncrypter, OutboundChunks, OutboundOpaqueMessage,
    OutboundPlainMessage, PrefixedPayload, Tls12AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::KeyExchangeAlgorithm;
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SignatureScheme, SupportedCipherSuite, Tls12CipherSuite,
};
use zeroize::Zeroizing;

/// The AES block size, which is also the size of the explicit IV.
const BLOCK_LEN: usize = 16;

/// The TLS 1.2 additional data without the length: sequence number, content type and version.
const AD_LEN: usize = 11;

/// The largest plaintext of a record, as in rustls's `MAX_FRAGMENT_LEN`.
const MAX_FRAGMENT_LEN: usize = 16384;

// The suites with SHA-1 or SHA-256 in the name use SHA-256 for the PRF and the transcript hash. Those with
// SHA-384 use SHA-384 for both.

/// TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, with HMAC-SHA1.
pub static TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: ECDSA_SCHEMES,
        aead_alg: &AES_128_CBC_SHA1,
        prf_provider: &PRF_SHA256,
    });

/// TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, with HMAC-SHA1.
pub static TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: ECDSA_SCHEMES,
        aead_alg: &AES_256_CBC_SHA1,
        prf_provider: &PRF_SHA256,
    });

/// TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, with HMAC-SHA1.
pub static TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: RSA_SCHEMES,
        aead_alg: &AES_128_CBC_SHA1,
        prf_provider: &PRF_SHA256,
    });

/// TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, with HMAC-SHA1.
pub static TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: RSA_SCHEMES,
        aead_alg: &AES_256_CBC_SHA1,
        prf_provider: &PRF_SHA256,
    });

/// TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, with HMAC-SHA256.
pub static TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: ECDSA_SCHEMES,
        aead_alg: &AES_128_CBC_SHA256,
        prf_provider: &PRF_SHA256,
    });

/// TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, with HMAC-SHA256.
pub static TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
            hash_provider: &SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: RSA_SCHEMES,
        aead_alg: &AES_128_CBC_SHA256,
        prf_provider: &PRF_SHA256,
    });

/// TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, with HMAC-SHA384. Its PRF is SHA-384.
pub static TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
            hash_provider: &SHA384,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: ECDSA_SCHEMES,
        aead_alg: &AES_256_CBC_SHA384,
        prf_provider: &PRF_SHA384,
    });

/// TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, with HMAC-SHA384. Its PRF is SHA-384.
pub static TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
            hash_provider: &SHA384,
            confidentiality_limit: u64::MAX,
        },
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: RSA_SCHEMES,
        aead_alg: &AES_256_CBC_SHA384,
        prf_provider: &PRF_SHA384,
    });

/// The CBC suites that the AWS-LC engine has. They are TLS 1.2 only, and they are not in the default
/// list. See `engine.rs`.
pub static CBC_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
];

/// The signature schemes of the ECDSA suites, as in rustls's AES-GCM suites.
static ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

/// The signature schemes of the RSA suites, as in rustls's AES-GCM suites.
static RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

static AES_128_CBC_SHA1: CbcAlgorithm = CbcAlgorithm {
    aes_key_len: 16,
    mac_len: 20,
    aead: EVP_aead_aes_128_cbc_sha1_tls,
};

static AES_256_CBC_SHA1: CbcAlgorithm = CbcAlgorithm {
    aes_key_len: 32,
    mac_len: 20,
    aead: EVP_aead_aes_256_cbc_sha1_tls,
};

static AES_128_CBC_SHA256: CbcAlgorithm = CbcAlgorithm {
    aes_key_len: 16,
    mac_len: 32,
    aead: EVP_aead_aes_128_cbc_sha256_tls,
};

static AES_256_CBC_SHA384: CbcAlgorithm = CbcAlgorithm {
    aes_key_len: 32,
    mac_len: 48,
    aead: EVP_aead_aes_256_cbc_sha384_tls,
};

/// One of AWS-LC's TLS CBC AEADs. It gives the sizes of the key and of the MAC.
#[derive(Clone, Copy)]
struct CbcAlgorithm {
    /// The length of the AES key.
    aes_key_len: usize,
    /// The length of the HMAC key and of the HMAC output.
    mac_len: usize,
    /// The function that gives the AEAD. It is one of AWS-LC's `EVP_aead_*_cbc_*_tls`.
    aead: unsafe extern "C" fn() -> *const EVP_AEAD,
}

impl CbcAlgorithm {
    fn evp_aead(self) -> *const EVP_AEAD {
        // SAFETY: each `aead` is one of AWS-LC's functions that return a pointer to a static AEAD.
        // They take no arguments and have no preconditions.
        unsafe { (self.aead)() }
    }
}

impl Tls12AeadAlgorithm for CbcAlgorithm {
    fn encrypter(&self, key: AeadKey, iv: &[u8], _extra: &[u8]) -> Box<dyn MessageEncrypter> {
        // The MAC key is the `iv` argument. See `Tls12AeadAlgorithm::mac_key_len`.
        Box::new(CbcEncrypter::new(*self, iv, key.as_ref()))
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        Box::new(CbcDecrypter::new(*self, iv, key.as_ref()))
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: self.aes_key_len,
            fixed_iv_len: 0,
            explicit_nonce_len: 0,
        }
    }

    fn mac_key_len(&self) -> usize {
        self.mac_len
    }

    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        // The secrets of a CBC suite have no `ConnectionTrafficSecrets` variant.
        Err(UnsupportedOperationError)
    }
}

/// An AWS-LC TLS CBC context for one direction. It is freed when it is dropped.
struct Context {
    ctx: Box<MaybeUninit<EVP_AEAD_CTX>>,
}

// SAFETY: a context owns its AWS-LC state. It has no thread-local part, so moving it to another
// thread is sound. Only `seal` and `open` use the state, and both take `&mut self`, so two threads
// never use one context at once.
unsafe impl Send for Context {}

// SAFETY: a shared reference to a context gives only `as_ptr`, which reads no state. Nothing
// uses the state through `&Context`, so sharing the reference is sound.
unsafe impl Sync for Context {}

impl Context {
    /// Starts a context in direction `dir`. The key of AWS-LC is the MAC key, then the AES key.
    /// It returns `None` if AWS-LC refuses the key.
    fn new(
        alg: CbcAlgorithm,
        mac_key: &[u8],
        enc_key: &[u8],
        dir: evp_aead_direction_t,
    ) -> Option<Self> {
        let mut key: Zeroizing<Vec<u8>> =
            Zeroizing::new(Vec::with_capacity(mac_key.len() + enc_key.len()));
        key.extend_from_slice(mac_key);
        key.extend_from_slice(enc_key);

        let mut ctx: Box<MaybeUninit<EVP_AEAD_CTX>> = Box::new(MaybeUninit::uninit());
        let slot: &mut MaybeUninit<EVP_AEAD_CTX> = &mut ctx;
        // SAFETY: `slot` is valid for writes of one `EVP_AEAD_CTX`. `evp_aead` is a static AEAD.
        // `key` is valid for `key.len()` bytes during the call, and AWS-LC copies the key out of
        // it. The context is initialised only if AWS-LC returns 1, and only then is it kept.
        let ok = unsafe {
            EVP_AEAD_CTX_init_with_direction(
                slot.as_mut_ptr(),
                alg.evp_aead(),
                key.as_ptr(),
                key.len(),
                0,
                dir,
            )
        };
        (ok == 1).then_some(Self { ctx })
    }

    fn as_ptr(&self) -> *const EVP_AEAD_CTX {
        let slot: &MaybeUninit<EVP_AEAD_CTX> = &self.ctx;
        slot.as_ptr()
    }

    /// Seals `input` into `out`, which must be exactly the size of the output. It returns the
    /// number of bytes written, or `None` on failure.
    fn seal(&mut self, nonce: &[u8], ad: &[u8], input: &[u8], out: &mut [u8]) -> Option<usize> {
        let mut written = 0usize;
        // SAFETY: the context is initialised, because `new` returned it, and it is used only in
        // the seal direction, because the encrypter starts it that way. `nonce`, `input` and `ad`
        // are valid for their lengths. `out` is valid for `out.len()` bytes of writes, and it does
        // not overlap `input`. `written` is a valid `size_t`. AWS-LC checks the lengths.
        let ok = unsafe {
            EVP_AEAD_CTX_seal(
                self.as_ptr(),
                out.as_mut_ptr(),
                &mut written,
                out.len(),
                nonce.as_ptr(),
                nonce.len(),
                input.as_ptr(),
                input.len(),
                ad.as_ptr(),
                ad.len(),
            )
        };
        (ok == 1 && written <= out.len()).then_some(written)
    }

    /// Opens `buf` in place. On success the plaintext is at the start of `buf`, and the length of the
    /// plaintext is returned. It returns `None` on any failure.
    fn open(&mut self, nonce: &[u8], ad: &[u8], buf: &mut [u8]) -> Option<usize> {
        let len = buf.len();
        let ptr = buf.as_mut_ptr();
        let mut written = 0usize;
        // SAFETY: the context is initialised, and it is used only in the open direction. `nonce` and
        // `ad` are valid for their lengths. `ptr` is valid for `len` bytes of reads and writes. The
        // input and the output are the same buffer, which AWS-LC allows for `open`. `max_out_len` is
        // `len`, which is at least the input length. `written` is a valid `size_t`.
        let ok = unsafe {
            EVP_AEAD_CTX_open(
                self.as_ptr(),
                ptr,
                &mut written,
                len,
                nonce.as_ptr(),
                nonce.len(),
                ptr,
                len,
                ad.as_ptr(),
                ad.len(),
            )
        };
        (ok == 1 && written <= len).then_some(written)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        let slot: &mut MaybeUninit<EVP_AEAD_CTX> = &mut self.ctx;
        // SAFETY: the context was initialised by `EVP_AEAD_CTX_init_with_direction`, which returned 1.
        // This is the only cleanup of it, because `Drop` runs once.
        unsafe { EVP_AEAD_CTX_cleanup(slot.as_mut_ptr()) };
    }
}

/// Fills `out` with random bytes from AWS-LC. It returns false if that fails.
fn random_bytes(out: &mut [u8]) -> bool {
    // SAFETY: `out` is valid for writes of `out.len()` bytes, and RAND_bytes writes no more than that.
    unsafe { RAND_bytes(out.as_mut_ptr(), out.len()) == 1 }
}

/// The encrypter of a CBC suite. It seals records with a random explicit IV.
struct CbcEncrypter {
    /// `None` if AWS-LC refused the key. Then every record fails to encrypt.
    ctx: Option<Context>,
    mac_len: usize,
}

impl CbcEncrypter {
    fn new(alg: CbcAlgorithm, mac_key: &[u8], enc_key: &[u8]) -> Self {
        Self {
            ctx: Context::new(alg, mac_key, enc_key, evp_aead_direction_t_evp_aead_seal),
            mac_len: alg.mac_len,
        }
    }

    /// The length of the tag that AWS-LC adds: the MAC and the padding, from 1 to 16 bytes.
    fn tag_len(&self, payload_len: usize) -> usize {
        let mac_and_data = payload_len + self.mac_len;
        self.mac_len + BLOCK_LEN - mac_and_data % BLOCK_LEN
    }

    fn seal(
        &mut self,
        typ: ContentType,
        version: ProtocolVersion,
        payload: &OutboundChunks<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(payload.len());

        let mut iv = [0u8; BLOCK_LEN];
        if !random_bytes(&mut iv) {
            return Err(Error::EncryptError);
        }

        let mut plain: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(payload.len()));
        payload.copy_to_vec(&mut plain);
        let ad = make_tls12_aad(seq, typ, version, 0);

        let ctx = self.ctx.as_mut().ok_or(Error::EncryptError)?;
        let mut sealed = vec![0u8; total_len - BLOCK_LEN];
        let written = ctx
            .seal(&iv, &ad[..AD_LEN], &plain, &mut sealed)
            .ok_or(Error::EncryptError)?;
        if written != sealed.len() {
            return Err(Error::EncryptError);
        }

        let mut out = PrefixedPayload::with_capacity(total_len);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&sealed);
        Ok(OutboundOpaqueMessage::new(typ, version, out))
    }
}

impl MessageEncrypter for CbcEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        self.seal(msg.typ, msg.version, &msg.payload, seq)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        BLOCK_LEN + payload_len + self.tag_len(payload_len)
    }
}

/// The decrypter of a CBC suite. It opens records with the explicit IV at their start.
struct CbcDecrypter {
    /// `None` if AWS-LC refused the key. Then every record fails to decrypt.
    ctx: Option<Context>,
}

impl CbcDecrypter {
    fn new(alg: CbcAlgorithm, mac_key: &[u8], enc_key: &[u8]) -> Self {
        Self {
            ctx: Context::new(alg, mac_key, enc_key, evp_aead_direction_t_evp_aead_open),
        }
    }
}

impl MessageDecrypter for CbcDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let ad = make_tls12_aad(seq, msg.typ, msg.version, 0);

        let plain_len = {
            let ctx = self.ctx.as_mut().ok_or(Error::DecryptError)?;
            let payload: &mut [u8] = &mut msg.payload;
            // The explicit IV and at least one block of ciphertext.
            if payload.len() < 2 * BLOCK_LEN {
                return Err(Error::DecryptError);
            }
            let (iv, body) = payload.split_at_mut(BLOCK_LEN);
            let plain_len = ctx
                .open(iv, &ad[..AD_LEN], body)
                .ok_or(Error::DecryptError)?;
            // AWS-LC gives less than it got, because the MAC and the padding are gone.
            if plain_len >= body.len() {
                return Err(Error::DecryptError);
            }
            plain_len
        };

        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        Ok(msg.into_plain_message_range(BLOCK_LEN..BLOCK_LEN + plain_len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn algorithms() -> [CbcAlgorithm; 4] {
        [
            AES_128_CBC_SHA1,
            AES_256_CBC_SHA1,
            AES_128_CBC_SHA256,
            AES_256_CBC_SHA384,
        ]
    }

    fn keys(alg: CbcAlgorithm) -> (Vec<u8>, Vec<u8>) {
        (vec![0x5a; alg.mac_len], vec![0xa5; alg.aes_key_len])
    }

    /// Seals `plain` with a fresh encrypter, and returns the record body.
    fn seal_record(alg: CbcAlgorithm, seq: u64, plain: &[u8]) -> Vec<u8> {
        let (mac, enc) = keys(alg);
        let mut sender = CbcEncrypter::new(alg, &mac, &enc);
        let chunks: [&[u8]; 1] = [plain];
        let msg = sender
            .seal(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                &OutboundChunks::new(&chunks),
                seq,
            )
            .unwrap();
        let body: &[u8] = msg.payload.as_ref();
        assert_eq!(body.len(), sender.encrypted_payload_len(plain.len()));
        body.to_vec()
    }

    /// Opens `record` with a fresh decrypter, and returns the plaintext.
    fn open_record(alg: CbcAlgorithm, seq: u64, record: &mut [u8]) -> Result<Vec<u8>, Error> {
        let (mac, enc) = keys(alg);
        let mut receiver = CbcDecrypter::new(alg, &mac, &enc);
        let msg = InboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            record,
        );
        receiver
            .decrypt(msg, seq)
            .map(|plain| plain.payload.to_vec())
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn each_algorithm_round_trips() {
        for alg in algorithms() {
            let plain = pattern(100);
            let mut record = seal_record(alg, 3, &plain);
            assert_eq!(open_record(alg, 3, &mut record).unwrap(), plain);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn records_of_edge_lengths_round_trip() {
        for alg in algorithms() {
            for len in [0, 1, 15, 16, 17, 16384] {
                let plain = pattern(len);
                let mut record = seal_record(alg, 9, &plain);
                assert_eq!(open_record(alg, 9, &mut record).unwrap(), plain, "{len}");
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn a_changed_tag_is_refused() {
        for alg in algorithms() {
            let mut record = seal_record(alg, 1, &pattern(40));
            let last = record.len() - 1;
            record[last] ^= 0x01;
            assert!(matches!(
                open_record(alg, 1, &mut record),
                Err(Error::DecryptError)
            ));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn a_changed_last_block_is_refused() {
        for alg in algorithms() {
            let mut record = seal_record(alg, 1, &pattern(40));
            let at = record.len() - BLOCK_LEN;
            record[at] ^= 0x80;
            assert!(matches!(
                open_record(alg, 1, &mut record),
                Err(Error::DecryptError)
            ));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn a_record_of_the_wrong_sequence_number_is_refused() {
        let alg = AES_128_CBC_SHA1;
        let mut record = seal_record(alg, 1, &pattern(20));
        assert!(matches!(
            open_record(alg, 2, &mut record),
            Err(Error::DecryptError)
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn short_records_are_refused_without_a_panic() {
        for alg in algorithms() {
            for len in 0..=40 {
                let mut record = vec![0u8; len];
                assert!(
                    matches!(open_record(alg, 0, &mut record), Err(Error::DecryptError)),
                    "{len}"
                );
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn the_key_block_has_the_mac_key_and_no_fixed_iv() {
        for alg in algorithms() {
            let shape = alg.key_block_shape();
            assert_eq!(shape.enc_key_len, alg.aes_key_len);
            assert_eq!(shape.fixed_iv_len, 0);
            assert_eq!(shape.explicit_nonce_len, 0);
            assert_eq!(alg.mac_key_len(), alg.mac_len);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
    fn the_suites_have_the_right_sizes() {
        let expected = [
            (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, 16, 20),
            (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, 32, 20),
            (CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, 16, 20),
            (CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, 32, 20),
            (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, 16, 32),
            (CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, 16, 32),
            (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, 32, 48),
            (CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, 32, 48),
        ];
        assert_eq!(CBC_CIPHER_SUITES.len(), expected.len());
        for (id, enc_len, mac_len) in expected {
            let found = CBC_CIPHER_SUITES.iter().find(|suite| suite.suite() == id);
            let SupportedCipherSuite::Tls12(suite) = *found.unwrap_or_else(|| panic!("{id:?}"))
            else {
                panic!("{id:?} is not a TLS 1.2 suite");
            };
            assert_eq!(
                suite.aead_alg.key_block_shape().enc_key_len,
                enc_len,
                "{id:?}"
            );
            assert_eq!(suite.aead_alg.mac_key_len(), mac_len, "{id:?}");
        }
    }
}
