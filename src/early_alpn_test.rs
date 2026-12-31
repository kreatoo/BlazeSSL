//! Tests of early data that need a server which breaks the rules, or a changed session. The API of
//! OpenSSL cannot make those.

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, ClientConnection, Resumption};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ServerConfig, ServerConnection, StoresServerSessions};
use rustls::{DigitallySignedStruct, Error, HandshakeKind, SignatureScheme};

/// Accepts any certificate: the test is about the protocol, not the names.
#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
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
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

/// The text of the error that vendor/rustls gives for early data with another ALPN protocol.
const EARLY_DATA_ALPN: &str = "early data with another ALPN protocol";

fn server_config(alpn: &[&[u8]], storage: Arc<dyn StoresServerSessions>) -> Arc<ServerConfig> {
    let key = PrivateKeyDer::from_pem_reader(&mut &include_bytes!("../test-ca/rsa/server.key")[..])
        .unwrap();
    let certs = CertificateDer::pem_slice_iter(include_bytes!("../test-ca/rsa/server.cert"))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(crate::engine::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.session_storage = storage;
    config.max_early_data_size = 1024;
    config.early_data_read = true;
    Arc::new(config)
}

fn client_config(alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(crate::engine::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.resumption = Resumption::in_memory_sessions(32);
    config.enable_early_data = true;
    Arc::new(config)
}

/// Moves the bytes both ways until neither side has more, and returns the first error of either.
fn pump(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    loop {
        let mut moved = false;
        let mut buf = Vec::new();
        client.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            moved = true;
            let mut rest = buf.as_slice();
            while !rest.is_empty() {
                server.read_tls(&mut rest).unwrap();
            }
            server.process_new_packets()?;
        }
        let mut buf = Vec::new();
        server.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            moved = true;
            let mut rest = buf.as_slice();
            while !rest.is_empty() {
                client.read_tls(&mut rest).unwrap();
            }
            client.process_new_packets()?;
        }
        if !moved {
            return Ok(());
        }
    }
}

/// What the server's storage does with the bytes of a session before it keeps them.
type Edit = fn(Vec<u8>) -> Vec<u8>;

fn unchanged(value: Vec<u8>) -> Vec<u8> {
    value
}

/// Change the ALPN protocol of a session from "first" to "other", so that the server believes that
/// early data for "other" fits the ticket.
fn other_protocol(mut value: Vec<u8>) -> Vec<u8> {
    let at = value
        .windows(5)
        .position(|bytes| bytes == b"first")
        .expect("the session has its ALPN protocol");
    value[at..at + 5].copy_from_slice(b"other");
    value
}

/// Make a session for "first", and resume it with early data at a server that selects `selected`.
/// Returns what the client makes of it, and whether its early data was accepted.
fn resume_with_early_data(selected: &[u8], edit: Edit) -> (Result<(), Error>, bool) {
    let storage: Arc<dyn StoresServerSessions> = Arc::new(Recording {
        items: Mutex::new(HashMap::new()),
        edit,
    });
    let client = client_config(&[b"first", b"other"]);
    let name = ServerName::try_from("localhost").unwrap();
    let mut c = ClientConnection::new(client.clone(), name.clone()).unwrap();
    let mut s = ServerConnection::new(server_config(&[b"first"], storage.clone())).unwrap();
    pump(&mut c, &mut s).unwrap();
    assert_eq!(c.alpn_protocol(), Some(&b"first"[..]));

    let mut c = ClientConnection::new(client, name).unwrap();
    let mut s = ServerConnection::new(server_config(&[selected], storage)).unwrap();
    let mut early = c.early_data().expect("the client offers early data");
    assert_eq!(early.write(b"early").unwrap(), 5);
    let result = pump(&mut c, &mut s);
    (result, c.is_early_data_accepted())
}

#[test]
#[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
fn early_data_needs_the_protocol_of_the_session() {
    let (result, accepted) = resume_with_early_data(b"first", unchanged);
    result.unwrap();
    assert!(accepted);

    // The server refuses the early data, and the handshake completes.
    let (result, accepted) = resume_with_early_data(b"other", unchanged);
    result.unwrap();
    assert!(!accepted);
}

#[test]
#[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
fn a_client_fails_if_early_data_is_accepted_for_another_protocol() {
    let (result, accepted) = resume_with_early_data(b"other", other_protocol);
    assert!(!accepted);
    assert_eq!(result, Err(Error::General(EARLY_DATA_ALPN.to_string())));
}

/// Session storage that changes what the server puts in it.
#[derive(Debug)]
struct Recording {
    items: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    edit: Edit,
}

impl StoresServerSessions for Recording {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.items.lock().unwrap().insert(key, (self.edit)(value));
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.items.lock().unwrap().get(key).cloned()
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.items.lock().unwrap().remove(key)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

/// Two connections with one client and one server: the second one resumes if the server still has
/// the session. Returns how the second connection's handshake went.
fn resume_twice(edit: Edit) -> HandshakeKind {
    let storage: Arc<dyn StoresServerSessions> = Arc::new(Recording {
        items: Mutex::new(HashMap::new()),
        edit,
    });
    let server = server_config(&[b"a"], storage);
    let client = client_config(&[b"a"]);
    let name = ServerName::try_from("localhost").unwrap();

    let mut c = ClientConnection::new(client.clone(), name.clone()).unwrap();
    let mut s = ServerConnection::new(server.clone()).unwrap();
    pump(&mut c, &mut s).unwrap();

    let mut c = ClientConnection::new(client, name).unwrap();
    let mut s = ServerConnection::new(server).unwrap();
    pump(&mut c, &mut s).unwrap();
    c.handshake_kind().unwrap()
}

#[test]
#[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
fn a_stored_session_resumes() {
    assert_eq!(resume_twice(unchanged), HandshakeKind::Resumed);
}

/// A value from an older build has no early data size at its end. The server refuses it and makes
/// a full handshake, without a panic.
#[test]
#[cfg_attr(miri, ignore = "runs the crypto engine, which Miri does not run")]
fn a_value_without_its_early_data_size_is_refused() {
    assert_eq!(
        resume_twice(|value| value[..value.len() - 4].to_vec()),
        HandshakeKind::Full
    );
}
