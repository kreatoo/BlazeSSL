use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::common_state::{CommonState, Side};
use crate::conn::ConnectionRandoms;
use crate::crypto;
use crate::crypto::cipher::{
    AeadKey, KeyBlockShape, MessageDecrypter, MessageEncrypter, Tls12AeadAlgorithm,
};
use crate::crypto::hash;
use crate::enums::{AlertDescription, SignatureScheme};
use crate::error::{Error, InvalidMessage};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::handshake::{KeyExchangeAlgorithm, KxDecode};
use crate::suites::{CipherSuiteCommon, PartiallyExtractedSecrets, SupportedCipherSuite};

/// A TLS 1.2 cipher suite supported by rustls.
pub struct Tls12CipherSuite {
    /// Common cipher suite fields.
    pub common: CipherSuiteCommon,

    /// How to compute the TLS1.2 PRF for the suite's hash function.
    ///
    /// If you have a TLS1.2 PRF implementation, you should directly implement the [`crypto::tls12::Prf`] trait.
    ///
    /// If not, you can implement the [`crypto::hmac::Hmac`] trait (and associated), and then use
    /// [`crypto::tls12::PrfUsingHmac`].
    pub prf_provider: &'static dyn crypto::tls12::Prf,

    /// How to exchange/agree keys.
    ///
    /// In TLS1.2, the key exchange method (eg, Elliptic Curve Diffie-Hellman with Ephemeral keys -- ECDHE)
    /// is baked into the cipher suite, but the details to achieve it are negotiated separately.
    ///
    /// This controls how protocol messages (like the `ClientKeyExchange` message) are interpreted
    /// once this cipher suite has been negotiated.
    pub kx: KeyExchangeAlgorithm,

    /// How to sign messages for authentication.
    ///
    /// This is a set of [`SignatureScheme`]s that are usable once this cipher suite has been
    /// negotiated.
    ///
    /// The precise scheme used is then chosen from this set by the selected authentication key.
    pub sign: &'static [SignatureScheme],

    /// How to produce a [`MessageDecrypter`] or [`MessageEncrypter`]
    /// from raw key material.
    pub aead_alg: &'static dyn Tls12AeadAlgorithm,
}

impl Tls12CipherSuite {
    /// Resolve the set of supported [`SignatureScheme`]s from the
    /// offered signature schemes.  If we return an empty
    /// set, the handshake terminates.
    pub fn resolve_sig_schemes(&self, offered: &[SignatureScheme]) -> Vec<SignatureScheme> {
        self.sign
            .iter()
            .filter(|pref| offered.contains(pref))
            .cloned()
            .collect()
    }

    /// Return `true` if this is backed by a FIPS-approved implementation.
    ///
    /// This means all the constituent parts that do cryptography return `true` for `fips()`.
    pub fn fips(&self) -> bool {
        self.common.fips() && self.prf_provider.fips() && self.aead_alg.fips()
    }
}

impl Tls12CipherSuite {
    /// Whether this suite authenticates with a pre-shared key, so that it has no certificate.
    pub(crate) fn is_psk(&self) -> bool {
        matches!(
            self.kx,
            KeyExchangeAlgorithm::PSK | KeyExchangeAlgorithm::ECDHE_PSK
        )
    }
}

impl From<&'static Tls12CipherSuite> for SupportedCipherSuite {
    fn from(s: &'static Tls12CipherSuite) -> Self {
        Self::Tls12(s)
    }
}

impl PartialEq for Tls12CipherSuite {
    fn eq(&self, other: &Self) -> bool {
        self.common.suite == other.common.suite
    }
}

impl fmt::Debug for Tls12CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12CipherSuite")
            .field("suite", &self.common.suite)
            .finish()
    }
}

/// TLS1.2 per-connection keying material
pub(crate) struct ConnectionSecrets {
    pub(crate) randoms: ConnectionRandoms,
    suite: &'static Tls12CipherSuite,
    pub(crate) master_secret: [u8; 48],
}

impl ConnectionSecrets {
    pub(crate) fn from_key_exchange(
        kx: Box<dyn crypto::ActiveKeyExchange>,
        peer_pub_key: &[u8],
        ems_seed: Option<hash::Output>,
        randoms: ConnectionRandoms,
        suite: &'static Tls12CipherSuite,
    ) -> Result<Self, Error> {
        let mut ret = Self {
            randoms,
            suite,
            master_secret: [0u8; 48],
        };

        let (label, seed) = match ems_seed {
            Some(seed) => ("extended master secret", Seed::Ems(seed)),
            None => (
                "master secret",
                Seed::Randoms(join_randoms(&ret.randoms.client, &ret.randoms.server)),
            ),
        };

        // The API contract for for_key_exchange is that the caller guarantees `label` and `seed`
        // slice parameters are non-empty.
        // `label` is guaranteed non-empty because it's assigned from a `&str` above.
        // `seed.as_ref()` is guaranteed non-empty by documentation on the AsRef impl.
        ret.suite
            .prf_provider
            .for_key_exchange(
                &mut ret.master_secret,
                kx,
                peer_pub_key,
                label.as_bytes(),
                seed.as_ref(),
            )?;

        Ok(ret)
    }

    /// Makes the secrets from a premaster secret that is not a key exchange's, as for a PSK suite.
    pub(crate) fn from_premaster_secret(
        premaster: &[u8],
        ems_seed: Option<hash::Output>,
        randoms: ConnectionRandoms,
        suite: &'static Tls12CipherSuite,
    ) -> Self {
        let mut ret = Self {
            randoms,
            suite,
            master_secret: [0u8; 48],
        };

        let (label, seed) = match ems_seed {
            Some(seed) => ("extended master secret", Seed::Ems(seed)),
            None => (
                "master secret",
                Seed::Randoms(join_randoms(&ret.randoms.client, &ret.randoms.server)),
            ),
        };

        // As in `from_key_exchange`, `label` and `seed` are non-empty.
        suite.prf_provider.for_secret(
            &mut ret.master_secret,
            premaster,
            label.as_bytes(),
            seed.as_ref(),
        );

        ret
    }

    pub(crate) fn new_resume(
        randoms: ConnectionRandoms,
        suite: &'static Tls12CipherSuite,
        master_secret: &[u8],
    ) -> Self {
        let mut ret = Self {
            randoms,
            suite,
            master_secret: [0u8; 48],
        };
        ret.master_secret
            .copy_from_slice(master_secret);
        ret
    }

    /// Make a `MessageCipherPair` based on the given supported ciphersuite `self.suite`,
    /// and the session's `secrets`.
    pub(crate) fn make_cipher_pair(&self, side: Side) -> MessageCipherPair {
        // Make a key block, and chop it up.
        let key_block = self.make_key_block();
        let shape = self.suite.aead_alg.key_block_shape();
        let parts = split_key_block(&key_block, self.suite.aead_alg.mac_key_len(), &shape);

        let (write, read) = match side {
            Side::Client => (parts.client, parts.server),
            Side::Server => (parts.server, parts.client),
        };

        (
            self.suite
                .aead_alg
                .decrypter(AeadKey::new(read.key), read.iv),
            self.suite
                .aead_alg
                .encrypter(AeadKey::new(write.key), write.iv, parts.extra),
        )
    }

    fn make_key_block(&self) -> Zeroizing<Vec<u8>> {
        let shape = self.suite.aead_alg.key_block_shape();
        let mac_key_len = self.suite.aead_alg.mac_key_len();

        let len =
            2 * (mac_key_len + shape.enc_key_len + shape.fixed_iv_len) + shape.explicit_nonce_len;

        let mut out = Zeroizing::new(vec![0u8; len]);

        // NOTE: opposite order to above for no good reason.
        // Don't design security protocols on drugs, kids.
        let randoms = join_randoms(&self.randoms.server, &self.randoms.client);
        self.suite.prf_provider.for_secret(
            &mut out,
            &self.master_secret,
            b"key expansion",
            &randoms,
        );

        out
    }

    pub(crate) fn suite(&self) -> &'static Tls12CipherSuite {
        self.suite
    }

    pub(crate) fn master_secret(&self) -> &[u8] {
        &self.master_secret[..]
    }

    fn make_verify_data(&self, handshake_hash: &hash::Output, label: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 12];

        self.suite.prf_provider.for_secret(
            &mut out,
            &self.master_secret,
            label,
            handshake_hash.as_ref(),
        );

        out
    }

    pub(crate) fn client_verify_data(&self, handshake_hash: &hash::Output) -> Vec<u8> {
        self.make_verify_data(handshake_hash, b"client finished")
    }

    pub(crate) fn server_verify_data(&self, handshake_hash: &hash::Output) -> Vec<u8> {
        self.make_verify_data(handshake_hash, b"server finished")
    }

    pub(crate) fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) {
        let mut randoms = Vec::new();
        randoms.extend_from_slice(&self.randoms.client);
        randoms.extend_from_slice(&self.randoms.server);
        if let Some(context) = context {
            assert!(context.len() <= 0xffff);
            (context.len() as u16).encode(&mut randoms);
            randoms.extend_from_slice(context);
        }

        self.suite
            .prf_provider
            .for_secret(output, &self.master_secret, label, &randoms);
    }

    pub(crate) fn extract_secrets(&self, side: Side) -> Result<PartiallyExtractedSecrets, Error> {
        // Make a key block, and chop it up
        let key_block = self.make_key_block();
        let shape = self.suite.aead_alg.key_block_shape();
        let parts = split_key_block(&key_block, self.suite.aead_alg.mac_key_len(), &shape);

        let client_secrets = self.suite.aead_alg.extract_keys(
            AeadKey::new(parts.client.key),
            parts.client.iv,
            parts.extra,
        )?;
        let server_secrets = self.suite.aead_alg.extract_keys(
            AeadKey::new(parts.server.key),
            parts.server.iv,
            parts.extra,
        )?;

        let (tx, rx) = match side {
            Side::Client => (client_secrets, server_secrets),
            Side::Server => (server_secrets, client_secrets),
        };
        Ok(PartiallyExtractedSecrets { tx, rx })
    }
}

impl Drop for ConnectionSecrets {
    fn drop(&mut self) {
        self.master_secret.zeroize();
    }
}

enum Seed {
    Ems(hash::Output),
    Randoms([u8; 64]),
}

impl AsRef<[u8]> for Seed {
    /// This is guaranteed to return a non-empty slice.
    fn as_ref(&self) -> &[u8] {
        match self {
            // seed is a hash::Output, which is a fixed, non-zero length array.
            Self::Ems(seed) => seed.as_ref(),
            // randoms is a fixed, non-zero length array.
            Self::Randoms(randoms) => randoms.as_ref(),
        }
    }
}

fn join_randoms(first: &[u8; 32], second: &[u8; 32]) -> [u8; 64] {
    let mut randoms = [0u8; 64];
    randoms[..32].copy_from_slice(first);
    randoms[32..].copy_from_slice(second);
    randoms
}

/// The keys of one direction, from a key block.
#[derive(Clone, Copy)]
struct DirectionKeys<'a> {
    /// The AEAD key, or the cipher key of a suite with a MAC key.
    key: &'a [u8],

    /// The `iv` argument of the suite's encrypter, decrypter and `extract_keys`: the MAC key when
    /// the suite has one, and the fixed IV otherwise.
    iv: &'a [u8],
}

impl<'a> DirectionKeys<'a> {
    fn new(mac_key: &'a [u8], key: &'a [u8], fixed_iv: &'a [u8]) -> Self {
        // No suite has both, and there is one argument for them.
        debug_assert!(mac_key.is_empty() || fixed_iv.is_empty());
        let iv = if mac_key.is_empty() { fixed_iv } else { mac_key };
        Self { key, iv }
    }
}

/// A key block, split as RFC 5246 section 6.3 orders it.
struct KeyBlockParts<'a> {
    client: DirectionKeys<'a>,
    server: DirectionKeys<'a>,

    /// The explicit nonce bytes, which are the `extra` argument of the encrypter.
    extra: &'a [u8],
}

/// Split `key_block` into the client MAC key, the server MAC key, the client key, the server key,
/// the client fixed IV, the server fixed IV and the explicit nonce bytes, in that order.
///
/// `mac_key_len` is zero for AEAD suites, and then the MAC keys are empty.
fn split_key_block<'a>(
    key_block: &'a [u8],
    mac_key_len: usize,
    shape: &KeyBlockShape,
) -> KeyBlockParts<'a> {
    let (client_mac, key_block) = key_block.split_at(mac_key_len);
    let (server_mac, key_block) = key_block.split_at(mac_key_len);
    let (client_key, key_block) = key_block.split_at(shape.enc_key_len);
    let (server_key, key_block) = key_block.split_at(shape.enc_key_len);
    let (client_fixed_iv, key_block) = key_block.split_at(shape.fixed_iv_len);
    let (server_fixed_iv, extra) = key_block.split_at(shape.fixed_iv_len);

    KeyBlockParts {
        client: DirectionKeys::new(client_mac, client_key, client_fixed_iv),
        server: DirectionKeys::new(server_mac, server_key, server_fixed_iv),
        extra,
    }
}

type MessageCipherPair = (Box<dyn MessageDecrypter>, Box<dyn MessageEncrypter>);

pub(crate) fn decode_kx_params<'a, T: KxDecode<'a>>(
    kx_algorithm: KeyExchangeAlgorithm,
    common: &mut CommonState,
    kx_params: &'a [u8],
) -> Result<T, Error> {
    let mut rd = Reader::init(kx_params);
    let kx_params = T::decode(&mut rd, kx_algorithm)?;
    match rd.any_left() {
        false => Ok(kx_params),
        true => Err(common.send_fatal_alert(
            AlertDescription::DecodeError,
            InvalidMessage::InvalidDhParams,
        )),
    }
}

/// The longest PSK identity, which OpenSSL also allows (`PSK_MAX_IDENTITY_LEN`).
pub(crate) const PSK_MAX_IDENTITY_LEN: usize = 256;

/// The longest PSK, which OpenSSL also allows (`PSK_MAX_PSK_LEN`).
pub(crate) const PSK_MAX_PSK_LEN: usize = 512;

/// Makes the premaster secret of a PSK suite (RFC 4279 section 2, RFC 5489 section 2): `other`
/// with its 2 byte length, then the PSK with its 2 byte length.
///
/// For plain PSK, `other` is as many zero bytes as the PSK is long. For ECDHE_PSK it is the ECDHE
/// shared secret.
pub(crate) fn psk_premaster_secret(
    other: &[u8],
    psk: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let too_long = || Error::General("PSK premaster secret is too long".to_owned());
    let other_len = u16::try_from(other.len()).map_err(|_| too_long())?;
    let psk_len = u16::try_from(psk.len()).map_err(|_| too_long())?;

    let mut premaster = Vec::with_capacity(4 + other.len() + psk.len());
    premaster.extend_from_slice(&other_len.to_be_bytes());
    premaster.extend_from_slice(other);
    premaster.extend_from_slice(&psk_len.to_be_bytes());
    premaster.extend_from_slice(psk);
    Ok(Zeroizing::new(premaster))
}

pub(crate) const DOWNGRADE_SENTINEL: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];

#[cfg(test)]
#[macro_rules_attribute::apply(test_for_each_provider)]
mod tests {
    use super::provider::kx_group::X25519;
    use super::*;
    use crate::common_state::{CommonState, Side};
    use crate::msgs::handshake::{ServerEcdhParams, ServerKeyExchangeParams};

    #[test]
    fn server_ecdhe_remaining_bytes() {
        let key = X25519.start().unwrap();
        let server_params = ServerEcdhParams::new(&*key);
        let mut server_buf = Vec::new();
        server_params.encode(&mut server_buf);
        server_buf.push(34);

        let mut common = CommonState::new(Side::Client);
        assert!(
            decode_kx_params::<ServerKeyExchangeParams>(
                KeyExchangeAlgorithm::ECDHE,
                &mut common,
                &server_buf
            )
            .is_err()
        );
    }

    #[test]
    fn client_ecdhe_invalid() {
        let mut common = CommonState::new(Side::Server);
        assert!(
            decode_kx_params::<ServerKeyExchangeParams>(
                KeyExchangeAlgorithm::ECDHE,
                &mut common,
                &[34],
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod key_block_tests {
    use super::*;

    #[test]
    fn key_block_with_mac_keys_splits_in_rfc5246_order() {
        // 20 byte MAC keys, 16 byte keys and 8 explicit bytes. No suite has a MAC key and a fixed IV.
        let shape = KeyBlockShape {
            enc_key_len: 16,
            fixed_iv_len: 0,
            explicit_nonce_len: 8,
        };
        let key_block: Vec<u8> = (0..2 * (20 + 16) + 8)
            .map(|i| i as u8)
            .collect();

        let parts = split_key_block(&key_block, 20, &shape);
        assert_eq!(parts.client.iv, &key_block[0..20]);
        assert_eq!(parts.server.iv, &key_block[20..40]);
        assert_eq!(parts.client.key, &key_block[40..56]);
        assert_eq!(parts.server.key, &key_block[56..72]);
        assert_eq!(parts.extra, &key_block[72..80]);
    }

    #[test]
    fn key_block_without_mac_keys_keeps_fixed_ivs() {
        let shape = KeyBlockShape {
            enc_key_len: 16,
            fixed_iv_len: 4,
            explicit_nonce_len: 0,
        };
        let key_block: Vec<u8> = (0..2 * (16 + 4)).map(|i| i as u8).collect();

        let parts = split_key_block(&key_block, 0, &shape);
        assert_eq!(parts.client.key, &key_block[0..16]);
        assert_eq!(parts.server.key, &key_block[16..32]);
        assert_eq!(parts.client.iv, &key_block[32..36]);
        assert_eq!(parts.server.iv, &key_block[36..40]);
        assert!(parts.extra.is_empty());
    }
}
