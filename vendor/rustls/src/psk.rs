//! External pre-shared keys (PSKs) for TLS1.2 and TLS1.3.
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

/// A TLS1.2 pre-shared key, for the `ClientKeyExchange` of a PSK cipher suite (RFC 4279, RFC 5487).
///
/// Its identity and secret are zeroized when it is dropped, and `Debug` does not show the secret.
pub struct Tls12Psk {
    identity: Zeroizing<Vec<u8>>,
    secret: Zeroizing<Vec<u8>>,
}

impl Tls12Psk {
    /// Makes a TLS1.2 PSK with `identity` and `secret`.
    pub fn new(identity: Vec<u8>, secret: Vec<u8>) -> Self {
        Self {
            identity: Zeroizing::new(identity),
            secret: Zeroizing::new(secret),
        }
    }

    /// The PSK identity, which the client sends in its `ClientKeyExchange`.
    pub fn identity(&self) -> &[u8] {
        self.identity.as_slice()
    }

    pub(crate) fn secret(&self) -> &[u8] {
        self.secret.as_slice()
    }
}

impl fmt::Debug for Tls12Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12Psk")
            .field("identity", &BsDebug(self.identity.as_slice()))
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

    /// Whether a client offers the TLS1.2 PSK cipher suites, which are then put in its `ClientHello`.
    ///
    /// The default is `false`, which offers none.
    fn offers_tls12(&self) -> bool {
        false
    }

    /// Returns the TLS1.2 PSK for a `ClientKeyExchange`, when the client makes it.
    ///
    /// `hint` is the hint that the server sent, if it sent one. `None` makes the handshake fail
    /// with `handshake_failure`. The default is `None`.
    fn tls12_psk(&self, _hint: Option<&[u8]>) -> Result<Option<Tls12Psk>, PskAborted> {
        Ok(None)
    }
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

    /// Whether a server accepts the TLS1.2 PSK cipher suites, which it then may choose.
    ///
    /// The default is `false`, which accepts none.
    fn accepts_tls12(&self) -> bool {
        false
    }

    /// The hint that a server sends with a TLS1.2 PSK, if it sends one. An empty hint is no hint.
    ///
    /// The default is `None`.
    fn tls12_hint(&self) -> Option<Vec<u8>> {
        None
    }

    /// Returns the TLS1.2 PSK secret for `identity`, or `None` if there is none.
    ///
    /// `None`, or an empty secret, makes the handshake fail with `unknown_psk_identity`. The default
    /// is `None`.
    fn find_tls12(&self, _identity: &[u8]) -> Result<Option<Vec<u8>>, PskAborted> {
        Ok(None)
    }
}
