//! External pre-shared keys (PSKs) for TLS1.3.
//!
//! An external PSK is used as the TLS1.3 PSK as it is, without the import of RFC 9258: its
//! identity is offered unchanged, and its binder key is derived with the label "ext binder".
//! A handshake that uses one authenticates both peers by their knowledge of the PSK, and sends
//! no certificates. See RFC 8446 section 4.2.11.

use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::bs_debug::BsDebug;
use crate::crypto::hash::HashAlgorithm;

/// An external pre-shared key (PSK), provisioned to both peers outside of TLS.
///
/// The PSK is used with `psk_dhe_ke` only, and not for early data. It can be used with the
/// cipher suites whose hash function is [`ExternalPsk::hash`], which is the hash function that
/// the PSK's binder and key schedule use.
pub struct ExternalPsk {
    identity: Vec<u8>,
    secret: Zeroizing<Vec<u8>>,
    hash: HashAlgorithm,
}

impl ExternalPsk {
    /// Makes an external PSK with `identity` and `secret`, for cipher suites that use `hash`.
    pub fn new(identity: Vec<u8>, secret: Vec<u8>, hash: HashAlgorithm) -> Self {
        Self {
            identity,
            secret: Zeroizing::new(secret),
            hash,
        }
    }

    /// The PSK identity, which is offered unchanged in the `pre_shared_key` extension.
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    pub(crate) fn secret(&self) -> &[u8] {
        self.secret.as_slice()
    }

    pub(crate) fn hash(&self) -> HashAlgorithm {
        self.hash
    }
}

impl fmt::Debug for ExternalPsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalPsk")
            .field("identity", &BsDebug(&self.identity))
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

/// Returned by a callback to refuse the handshake.
///
/// rustls then sends `internal_error`, and the handshake fails with
/// `Error::General("external PSK callback failed")`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PskAborted;

/// Offers an external PSK in each `ClientHello` of a client.
pub trait OffersExternalPsk: fmt::Debug + Send + Sync {
    /// Returns the PSK to offer in a `ClientHello`, or `None` to offer none.
    ///
    /// `hash` is `None` for the first `ClientHello`, and the hash function of the chosen cipher
    /// suite after a `HelloRetryRequest`: then the PSK must have that hash function, or the
    /// handshake fails.
    fn offer(&self, hash: Option<HashAlgorithm>) -> Result<Option<ExternalPsk>, PskAborted>;
}

/// Finds an external PSK for the identities offered by a client, in a server.
pub trait FindsExternalPsk: fmt::Debug + Send + Sync {
    /// Returns the PSK for `identity`, or `None` if there is none.
    ///
    /// This is called for each identity of the client's offer, in order, before the identity is
    /// tried as a ticket, and only when the client offers `psk_dhe_ke`.
    fn find(&self, identity: &[u8]) -> Result<Option<ExternalPsk>, PskAborted>;

    /// Whether to prefer a cipher suite with SHA-256 when choosing one for a TLS1.3 handshake,
    /// as OpenSSL does for a server with a PSK callback.
    fn prefers_sha256(&self) -> bool;
}
