//! Ephemeral ECDH on secp521r1 (NIST P-521), for the AWS-LC provider. This is the same as the
//! groups in `kx.rs`, which is shared with ring, and ring has no P-521. So it is in its own file.

use alloc::boxed::Box;

use super::ring_like::agreement;
use super::ring_like::rand::SystemRandom;
use crate::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use crate::ffdhe_groups::FfdheGroup;
use crate::rand::GetRandomFailed;
use crate::{Error, NamedGroup, PeerMisbehaved};

/// This is the secp521r1 key exchange, ephemeral ECDH on P-521. See RFC 8446 section 4.2.7.
pub static SECP521R1: &dyn SupportedKxGroup = &Secp521r1;

/// The length of an uncompressed P-521 point: a tag byte and two coordinates of 66 bytes.
const POINT_LEN: usize = 133;

#[derive(Debug)]
struct Secp521r1;

impl SupportedKxGroup for Secp521r1 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let rng = SystemRandom::new();
        let priv_key = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P521, &rng)
            .map_err(|_| GetRandomFailed)?;

        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| GetRandomFailed)?;

        Ok(Box::new(KeyExchange { priv_key, pub_key }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }

    fn fips(&self) -> bool {
        // NIST SP 800-56A approves P-521, so the group is approved in FIPS mode.
        super::fips()
    }
}

/// An in-progress key exchange: our private key, and our public point.
struct KeyExchange {
    priv_key: agreement::EphemeralPrivateKey,
    pub_key: agreement::PublicKey,
}

impl ActiveKeyExchange for KeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        // The peer's point must be uncompressed and have the length of P-521. The library
        // then checks that it is on the curve.
        if peer_pub_key.len() != POINT_LEN || peer_pub_key.first() != Some(&0x04) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let peer_key = agreement::UnparsedPublicKey::new(&agreement::ECDH_P521, peer_pub_key);
        super::ring_shim::agree_ephemeral(self.priv_key, &peer_key)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }

    fn pub_key(&self) -> &[u8] {
        self.pub_key.as_ref()
    }
}
