//! A server that rejects Encrypted Client Hello, and has the right certificate but not its key. Its
//! retry configurations must not count. OpenSSL cannot be such a server, so this uses rustls.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, ClientConnection, EchConfig, EchMode, EchStatus};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, EchConfigListBytes, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig, ServerConnection};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{DigitallySignedStruct, Error, PeerIncompatible, SignatureAlgorithm, SignatureScheme};

use super::client::DEFAULT_GREASE;
use super::store::Store;

/// Checks the signature with the certificate, and nothing else.
#[derive(Debug)]
struct SignatureOnly;

impl ServerCertVerifier for SignatureOnly {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!("TLS 1.3 only")
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &crate::engine::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::RSA_PSS_SHA256]
    }
}

/// Signs with a key, or only claims to.
#[derive(Debug, Clone)]
struct Key {
    real: Arc<dyn SigningKey>,
    honest: bool,
}

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let signer = self.real.choose_scheme(offered)?;
        match self.honest {
            true => Some(signer),
            false => Some(Box::new(Forger(signer.scheme()))),
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.real.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.real.algorithm()
    }
}

#[derive(Debug)]
struct Forger(SignatureScheme);

impl Signer for Forger {
    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(vec![7; 256])
    }

    fn scheme(&self) -> SignatureScheme {
        self.0
    }
}

#[derive(Debug)]
struct One(Arc<CertifiedKey>);

impl ResolvesServerCert for One {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Connect with an offer that the server rejects. Returns the error, and whether rustls calls the
/// server authenticated.
fn reject(honest: bool) -> (Error, bool) {
    let provider = Arc::new(crate::engine::default_provider());
    let certs = CertificateDer::pem_slice_iter(include_bytes!("../../test-ca/rsa/server.cert"))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(include_bytes!("../../test-ca/rsa/server.key")).unwrap();
    let real = provider.key_provider.load_private_key(key).unwrap();
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(One(Arc::new(CertifiedKey::new(
            certs,
            Arc::new(Key { real, honest }),
        )))));

    let mut store = Store::new(std::ptr::null_mut(), None);
    assert!(store.new_config(0xfe0d, 0, b"public.example", DEFAULT_GREASE));
    let config = EchConfig::new(
        EchConfigListBytes::from(store.config_list()),
        crate::engine::hpke_suites(),
    )
    .unwrap();
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SignatureOnly))
        .with_no_client_auth();
    client.ech_mode = Some(EchMode::Enable(config));

    let name = ServerName::try_from("inner.example").unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    for _ in 0..10 {
        let mut bytes = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut bytes).unwrap();
        }
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            server.read_tls(&mut rest).unwrap();
            server.process_new_packets().unwrap();
        }
        let mut bytes = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut bytes).unwrap();
        }
        let mut rest = bytes.as_slice();
        while !rest.is_empty() {
            client.read_tls(&mut rest).unwrap();
            if let Err(error) = client.process_new_packets() {
                assert_eq!(client.ech_status(), EchStatus::Rejected);
                return (error, client.ech_retry_authenticated());
            }
        }
    }
    panic!("a rejected offer fails the handshake");
}

#[test]
#[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
fn only_the_owner_of_the_certificate_is_authenticated() {
    if crate::engine::hpke_suites().is_empty() {
        return;
    }
    let (error, authenticated) = reject(true);
    assert!(
        matches!(
            error,
            Error::PeerIncompatible(PeerIncompatible::ServerRejectedEncryptedClientHello(_))
        ),
        "{error:?}"
    );
    assert!(authenticated);

    let (error, authenticated) = reject(false);
    assert!(matches!(error, Error::InvalidCertificate(_)), "{error:?}");
    assert!(!authenticated);
}
