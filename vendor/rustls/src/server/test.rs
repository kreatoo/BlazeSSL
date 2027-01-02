use alloc::boxed::Box;
use alloc::vec;

use super::ServerConnectionData;
use crate::common_state::Context;
use crate::enums::{CipherSuite, SignatureScheme};
use crate::msgs::base::PayloadU16;
use crate::msgs::enums::{Compression, NamedGroup};
use crate::msgs::handshake::{
    ClientExtensions, ClientHelloPayload, HandshakeMessagePayload, HandshakePayload, KeyShareEntry,
    Random, ServerNamePayload, SessionId, SupportedProtocolVersions,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::{CommonState, Error, PeerIncompatible, PeerMisbehaved, ProtocolVersion, Side};

#[test]
fn null_compression_required() {
    assert_eq!(
        test_process_client_hello(ClientHelloPayload {
            compression_methods: vec![],
            ..minimal_client_hello()
        }),
        Err(PeerIncompatible::NullCompressionRequired.into()),
    );
}

#[test]
fn server_ignores_sni_with_ip_address() {
    let mut ch = minimal_client_hello();
    ch.extensions.server_name = Some(ServerNamePayload::IpAddress);
    std::println!("{:?}", ch.extensions);
    assert_eq!(test_process_client_hello(ch), Ok(()));
}

#[test]
fn server_ignores_sni_with_illegal_dns_name() {
    let mut ch = minimal_client_hello();
    ch.extensions.server_name = Some(ServerNamePayload::Invalid);
    std::println!("{:?}", ch.extensions);
    assert_eq!(test_process_client_hello(ch), Ok(()));
}

fn test_process_client_hello(hello: ClientHelloPayload) -> Result<(), Error> {
    let m = Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            hello,
        ))),
    };
    super::hs::process_client_hello(
        &m,
        false,
        &mut Context {
            common: &mut CommonState::new(Side::Server),
            data: &mut ServerConnectionData::default(),
            sendable_plaintext: None,
        },
    )
    .map(|_| ())
}

#[macro_rules_attribute::apply(test_for_each_provider)]
mod tests {
    use alloc::vec::Vec;

    use super::super::*;
    use crate::common_state::KxState;
    use crate::crypto::{
        ActiveKeyExchange, CryptoProvider, KeyExchangeAlgorithm, SupportedKxGroup,
    };
    use crate::enums::CertificateType;
    use crate::msgs::codec::{Codec, Reader};
    use crate::msgs::handshake::{
        PresharedKeyBinder, PresharedKeyIdentity, PresharedKeyOffer, PskKeyExchangeModes,
    };
    use crate::msgs::message::HEADER_SIZE;
    use crate::msgs::persist;
    use crate::pki_types::pem::PemObject;
    use crate::pki_types::{CertificateDer, PrivateKeyDer};
    use crate::server::{AlwaysResolvesServerRawPublicKeys, ServerConfig, ServerConnection};
    use crate::sign::CertifiedKey;
    use crate::sync::Arc;
    use crate::tls13::key_schedule::KeyScheduleEarly;
    use crate::{
        CipherSuiteCommon, SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite, version,
    };

    #[cfg(feature = "tls12")]
    #[test]
    fn test_server_rejects_no_extended_master_secret_extension_when_require_ems_or_fips() {
        let provider = super::provider::default_provider();
        let mut config = ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_cert(), server_key())
            .unwrap();

        if config.provider.fips() {
            assert!(config.require_ems);
        } else {
            config.require_ems = true;
        }
        let mut conn = ServerConnection::new(config.into()).unwrap();

        let mut ch = minimal_client_hello();
        ch.extensions
            .extended_master_secret_request
            .take();
        let ch = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ClientHello(ch),
            )),
        };
        conn.read_tls(&mut ch.into_wire_bytes().as_slice())
            .unwrap();

        assert_eq!(
            conn.process_new_packets(),
            Err(Error::PeerIncompatible(
                PeerIncompatible::ExtendedMasterSecretExtensionRequired
            ))
        );
    }

    #[cfg(feature = "tls12")]
    #[test]
    fn server_picks_ffdhe_group_when_clienthello_has_no_ffdhe_group_in_groups_ext() {
        let config = ServerConfig::builder_with_provider(ffdhe_provider().into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_cert(), server_key())
            .unwrap();

        let mut ch = minimal_client_hello();
        ch.cipher_suites
            .push(TLS_DHE_RSA_WITH_AES_128_GCM_SHA256.suite());

        server_chooses_ffdhe_group_for_client_hello(
            ServerConnection::new(config.into()).unwrap(),
            ch,
        );
    }

    #[cfg(feature = "tls12")]
    #[test]
    fn server_picks_ffdhe_group_when_clienthello_has_no_groups_ext() {
        let config = ServerConfig::builder_with_provider(ffdhe_provider().into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_cert(), server_key())
            .unwrap();

        let mut ch = minimal_client_hello();
        ch.cipher_suites
            .push(TLS_DHE_RSA_WITH_AES_128_GCM_SHA256.suite());
        ch.extensions.named_groups.take();

        server_chooses_ffdhe_group_for_client_hello(
            ServerConnection::new(config.into()).unwrap(),
            ch,
        );
    }

    #[cfg(feature = "tls12")]
    #[test]
    fn server_accepts_client_with_no_ecpoints_extension_and_only_ffdhe_cipher_suites() {
        let config = ServerConfig::builder_with_provider(ffdhe_provider().into())
            .with_protocol_versions(&[&version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_cert(), server_key())
            .unwrap();

        let mut ch = minimal_client_hello();
        ch.cipher_suites
            .push(TLS_DHE_RSA_WITH_AES_128_GCM_SHA256.suite());
        ch.extensions.ec_point_formats.take();

        server_chooses_ffdhe_group_for_client_hello(
            ServerConnection::new(config.into()).unwrap(),
            ch,
        );
    }

    fn server_chooses_ffdhe_group_for_client_hello(
        mut conn: ServerConnection,
        client_hello: ClientHelloPayload,
    ) {
        let ch = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ClientHello(client_hello),
            )),
        };
        conn.read_tls(&mut ch.into_wire_bytes().as_slice())
            .unwrap();
        conn.process_new_packets().unwrap();

        let KxState::Start(skxg) = &conn.kx_state else {
            panic!("unexpected kx_state");
        };
        assert_eq!(skxg.name(), FAKE_FFDHE_GROUP.name());
    }

    #[test]
    fn test_server_requiring_rpk_client_rejects_x509_client() {
        let mut ch = minimal_client_hello();
        ch.extensions.client_certificate_types = Some(vec![CertificateType::X509]);
        let ch = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ClientHello(ch),
            )),
        };

        let mut conn = ServerConnection::new(server_config_for_rpk().into()).unwrap();
        conn.read_tls(&mut ch.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            conn.process_new_packets().unwrap_err(),
            PeerIncompatible::IncorrectCertificateTypeExtension.into(),
        );
    }

    #[test]
    fn test_rpk_only_server_rejects_x509_only_client() {
        let mut ch = minimal_client_hello();
        ch.extensions.server_certificate_types = Some(vec![CertificateType::X509]);
        let ch = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ClientHello(ch),
            )),
        };

        let mut conn = ServerConnection::new(server_config_for_rpk().into()).unwrap();
        conn.read_tls(&mut ch.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            conn.process_new_packets().unwrap_err(),
            PeerIncompatible::IncorrectCertificateTypeExtension.into(),
        );
    }

    /// RFC 9846 section 4.2.2 lets the second `ClientHello` remove any PSKs incompatible
    /// with the retried cipher suite, which can leave none to offer, so the server must
    /// tolerate the "pre_shared_key" extension being withdrawn.
    #[test]
    fn second_client_hello_can_withdraw_psk_offer() {
        let provider = CryptoProvider {
            kx_groups: vec![super::provider::kx_group::X25519],
            ..super::provider::default_provider()
        };
        let config = ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_cert(), server_key())
            .unwrap();
        let mut conn = ServerConnection::new(config.into()).unwrap();

        let encode = |hello| {
            Message {
                version: ProtocolVersion::TLSv1_3,
                payload: MessagePayload::handshake(HandshakeMessagePayload(
                    HandshakePayload::ClientHello(hello),
                )),
            }
            .into_wire_bytes()
        };

        let mut first = minimal_client_hello();
        first.extensions.key_shares = Some(vec![]);
        first.extensions.preshared_key_modes = Some(PskKeyExchangeModes {
            psk_dhe: true,
            psk: false,
        });
        first.extensions.preshared_key_offer = Some(PresharedKeyOffer::new(
            PresharedKeyIdentity::new(vec![0u8; 16], 0),
            vec![0u8; 32],
        ));
        conn.read_tls(&mut encode(first).as_slice())
            .unwrap();
        conn.process_new_packets().unwrap();

        let mut second = minimal_client_hello();
        second.extensions.preshared_key_modes = Some(PskKeyExchangeModes {
            psk_dhe: true,
            psk: false,
        });
        conn.read_tls(&mut encode(second).as_slice())
            .unwrap();
        conn.process_new_packets().unwrap();
    }

    #[test]
    fn second_client_hello_cannot_change_cipher_suite() {
        // RFC 9846 section 4.2.4 requires the server to negotiate the same cipher suite it
        // named in its HelloRetryRequest, and section 4.2.2 does not let the client vary its
        // offer, so a second hello that withdraws the retried suite cannot be honoured.
        let provider = CryptoProvider {
            cipher_suites: vec![
                super::provider::cipher_suite::TLS13_AES_128_GCM_SHA256,
                TLS13_AES_128_GCM_SHA256_ALT,
            ],
            ..super::provider::default_provider()
        };
        let config = ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_cert(), server_key())
            .unwrap();
        let mut conn = ServerConnection::new(config.into()).unwrap();

        let encode = |hello| {
            Message {
                version: ProtocolVersion::TLSv1_3,
                payload: MessagePayload::handshake(HandshakeMessagePayload(
                    HandshakePayload::ClientHello(hello),
                )),
            }
            .into_wire_bytes()
        };

        // this hello has no key share for a group we support, so it draws a
        // HelloRetryRequest naming `TLS13_AES_128_GCM_SHA256`.
        let mut first = minimal_client_hello();
        first.cipher_suites = vec![CipherSuite::TLS13_AES_128_GCM_SHA256];
        first.extensions.key_shares = Some(vec![]);
        conn.read_tls(&mut encode(first).as_slice())
            .unwrap();
        conn.process_new_packets().unwrap();

        // the second hello follows the retry, but offers only a different suite. It shares
        // the retried suite's hash, so the transcript stays valid and nothing else objects.
        let mut second = minimal_client_hello();
        second.cipher_suites = vec![TLS13_AES_128_GCM_SHA256_ALT.suite()];
        conn.read_tls(&mut encode(second).as_slice())
            .unwrap();

        assert_eq!(
            conn.process_new_packets().unwrap_err(),
            PeerMisbehaved::CipherSuiteDifferedOnRetry.into(),
        );
    }

    #[test]
    fn early_data_accepted_for_first_psk_identity() {
        let (selected, early_data_accepted) = resume_with_early_data(0);
        assert_eq!(selected, Some(0));
        assert!(early_data_accepted);
    }

    #[test]
    fn early_data_rejected_for_later_psk_identity() {
        // RFC 9846 section 4.3.10: "In order to accept early data, the server MUST have
        // accepted a PSK cipher suite and selected the first key offered in the client's
        // "pre_shared_key" extension." The server may still resume with a later PSK.
        let (selected, early_data_accepted) = resume_with_early_data(1);
        assert_eq!(selected, Some(1));
        assert!(!early_data_accepted);
    }

    /// Offer a resumable PSK at `index` (preceded by unknown identities) along with an
    /// early data request, returning the selected PSK index and whether early data was accepted.
    fn resume_with_early_data(index: usize) -> (Option<u16>, bool) {
        // ensures X25519 is offered irrespective of cfg(feature = "fips"), to match
        // `minimal_client_hello()`
        let provider = CryptoProvider {
            kx_groups: vec![super::provider::kx_group::X25519],
            ..super::provider::default_provider()
        };
        let mut config = ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_cert(), server_key())
            .unwrap();
        config.max_early_data_size = 1024;
        config.early_data_read = true;
        config.recv_max_early_data = 1024;

        let SupportedCipherSuite::Tls13(suite) =
            super::provider::cipher_suite::TLS13_AES_128_GCM_SHA256
        else {
            unreachable!();
        };

        let secret = [0x42u8; 32];
        let ticket = b"resumable ticket";
        let mut session = persist::ServerSessionValue::new(
            None,
            ProtocolVersion::TLSv1_3,
            suite.common.suite,
            &secret,
            None,
            None,
            vec![],
            config.current_time().unwrap(),
            0,
        );
        // the limit of the ticket counts, as in OpenSSL
        session.early_data_size = 1024;
        assert!(
            config
                .session_storage
                .put(ticket.to_vec(), session.get_encoding())
        );

        let binder_len = suite.common.hash_provider.output_len();
        let mut identities = vec![PresharedKeyIdentity::new(b"unknown ticket".to_vec(), 0); index];
        identities.push(PresharedKeyIdentity::new(ticket.to_vec(), 0));
        let binders = vec![PresharedKeyBinder::from(vec![0u8; binder_len]); identities.len()];

        let mut ch = minimal_client_hello();
        ch.cipher_suites = vec![suite.common.suite];
        ch.extensions.preshared_key_modes = Some(PskKeyExchangeModes {
            psk_dhe: true,
            psk: false,
        });
        ch.extensions.early_data_request = Some(());
        ch.extensions.preshared_key_offer = Some(PresharedKeyOffer {
            identities,
            binders,
        });
        let mut hmp = HandshakeMessagePayload(HandshakePayload::ClientHello(ch));

        // compute a genuine binder for the resumable PSK over the final ClientHello
        let key_schedule = KeyScheduleEarly::new(suite, &secret);
        let handshake_hash = suite
            .common
            .hash_provider
            .hash(&hmp.encoding_for_binder_signing());
        let binder = key_schedule.resumption_psk_binder_key_and_sign_verify_data(&handshake_hash);
        let HandshakePayload::ClientHello(ch) = &mut hmp.0 else {
            unreachable!();
        };
        ch.preshared_key_offer
            .as_mut()
            .unwrap()
            .binders[index] = PresharedKeyBinder::from(binder.as_ref().to_vec());

        let ch = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(hmp),
        };
        let mut conn = ServerConnection::new(config.into()).unwrap();
        conn.read_tls(&mut ch.into_wire_bytes().as_slice())
            .unwrap();
        conn.process_new_packets().unwrap();

        let mut flight = vec![];
        conn.write_tls(&mut flight).unwrap();
        let mut r = Reader::init(&flight[HEADER_SIZE..]);
        let HandshakeMessagePayload(HandshakePayload::ServerHello(server_hello)) =
            HandshakeMessagePayload::read(&mut r).unwrap()
        else {
            panic!("expected ServerHello");
        };

        (
            server_hello.extensions.preshared_key,
            conn.early_data().is_some(),
        )
    }

    static TLS13_AES_128_GCM_SHA256_ALT: SupportedCipherSuite =
        SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256_ALT_INNER);

    /// Differs from `TLS13_AES_128_GCM_SHA256` only in its code point: same hash, same everything else.
    static TLS13_AES_128_GCM_SHA256_ALT_INNER: Tls13CipherSuite =
        match &super::provider::cipher_suite::TLS13_AES_128_GCM_SHA256 {
            SupportedCipherSuite::Tls13(provider) => Tls13CipherSuite {
                common: CipherSuiteCommon {
                    suite: CipherSuite::Unknown(0xff14),
                    ..provider.common
                },
                ..**provider
            },
            _ => unreachable!(),
        };

    fn server_config_for_rpk() -> ServerConfig {
        let x25519_provider = CryptoProvider {
            kx_groups: vec![super::provider::kx_group::X25519],
            ..super::provider::default_provider()
        };
        ServerConfig::builder_with_provider(x25519_provider.into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(Arc::new(
                server_certified_key(),
            ))))
    }

    fn server_certified_key() -> CertifiedKey {
        let key = super::provider::default_provider()
            .key_provider
            .load_private_key(server_key())
            .unwrap();
        let public_key_as_cert = vec![CertificateDer::from(
            key.public_key()
                .unwrap()
                .as_ref()
                .to_vec(),
        )];
        CertifiedKey::new(public_key_as_cert, key)
    }

    fn server_key() -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_reader(
            &mut include_bytes!("../../../../test-ca/rsa/end.key").as_slice(),
        )
        .unwrap()
    }

    fn server_cert() -> Vec<CertificateDer<'static>> {
        vec![
            CertificateDer::from_pem_reader(
                &mut include_bytes!("../../../../test-ca/rsa/end.cert").as_slice(),
            )
            .unwrap(),
            CertificateDer::from_pem_reader(
                &mut include_bytes!("../../../../test-ca/rsa/inter.cert").as_slice(),
            )
            .unwrap(),
        ]
    }


    fn ffdhe_provider() -> CryptoProvider {
        CryptoProvider {
            kx_groups: vec![FAKE_FFDHE_GROUP],
            cipher_suites: vec![TLS_DHE_RSA_WITH_AES_128_GCM_SHA256],
            ..super::provider::default_provider()
        }
    }

    static FAKE_FFDHE_GROUP: &'static dyn SupportedKxGroup = &FakeFfdheGroup;

    #[derive(Debug)]
    struct FakeFfdheGroup;

    impl SupportedKxGroup for FakeFfdheGroup {
        fn name(&self) -> NamedGroup {
            NamedGroup::FFDHE2048
        }

        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            Ok(Box::new(ActiveFakeFfdhe))
        }
    }

    #[derive(Debug)]
    struct ActiveFakeFfdhe;

    impl ActiveKeyExchange for ActiveFakeFfdhe {
        #[cfg_attr(coverage_nightly, coverage(off))]
        fn complete(
            self: Box<Self>,
            _peer_pub_key: &[u8],
        ) -> Result<crate::crypto::SharedSecret, Error> {
            todo!()
        }

        fn pub_key(&self) -> &[u8] {
            b"ActiveFakeFfdhe pub key"
        }

        fn group(&self) -> NamedGroup {
            NamedGroup::FFDHE2048
        }
    }

    static TLS_DHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
        SupportedCipherSuite::Tls12(&TLS12_DHE_RSA_WITH_AES_128_GCM_SHA256);

    static TLS12_DHE_RSA_WITH_AES_128_GCM_SHA256: Tls12CipherSuite =
        match &super::provider::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
            SupportedCipherSuite::Tls12(provider) => Tls12CipherSuite {
                common: CipherSuiteCommon {
                    suite: CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
                    ..provider.common
                },
                kx: KeyExchangeAlgorithm::DHE,
                ..**provider
            },
            _ => unreachable!(),
        };

    #[cfg(feature = "std")]
    use core::ops::DerefMut;
    #[cfg(feature = "std")]
    use std::io::{Read, Write};

    #[cfg(feature = "std")]
    use crate::enums::SignatureScheme;
    #[cfg(feature = "std")]
    use crate::pki_types::{ServerName, UnixTime};
    #[cfg(feature = "std")]
    use crate::{ClientConnection, ConnectionCommon, DistinguishedName, Error, SideData};

    // --- The transport parameters of a QUIC server, taken when its ServerHello is made ---

    /// A hook that records its calls, and gives `late` as the parameters, or fails.
    #[cfg(feature = "std")]
    struct LateParams {
        calls: std::sync::Mutex<Vec<(Vec<u8>, crate::enums::CipherSuite)>>,
        fail: bool,
    }

    #[cfg(feature = "std")]
    impl crate::quic::TransportParamsHook for LateParams {
        fn server_hello(
            &self,
            initial: Vec<u8>,
            common: &crate::CommonState,
        ) -> Result<Vec<u8>, crate::enums::AlertDescription> {
            let suite = common.negotiated_cipher_suite().unwrap().suite();
            assert!(common.negotiated_key_exchange_group().is_some());
            assert_eq!(common.quic.params.as_deref(), Some(&b"client"[..]));
            self.calls
                .lock()
                .unwrap()
                .push((initial, suite));
            match self.fail {
                true => Err(crate::enums::AlertDescription::InternalError),
                false => Ok(b"late".to_vec()),
            }
        }
    }

    /// A QUIC client and a QUIC server, with the hook set on the server.
    #[cfg(feature = "std")]
    fn quic_pair(
        hook: Arc<LateParams>,
    ) -> (crate::quic::ClientConnection, crate::quic::ServerConnection) {
        let name = ServerName::try_from("localhost").unwrap();
        let client = crate::quic::ClientConnection::new(
            pha_client_config(false, false),
            crate::quic::Version::V1,
            name,
            b"client".to_vec(),
        )
        .unwrap();
        let mut server = crate::quic::ServerConnection::new(
            pha_server_config(),
            crate::quic::Version::V1,
            Vec::new(),
        )
        .unwrap();
        server.set_transport_params_hook(hook);
        (client, server)
    }

    /// Takes what a QUIC connection writes, with the packet number space of each part.
    #[cfg(feature = "std")]
    fn quic_write<D: SideData>(
        conn: &mut crate::quic::ConnectionCommon<D>,
    ) -> Vec<(crate::quic::Space, Vec<u8>)> {
        use crate::quic::{KeyChange, Space};
        let mut out = Vec::new();
        let mut space = Space::Initial;
        loop {
            let mut data = Vec::new();
            let change = conn.write_hs(&mut data);
            if data.is_empty() && change.is_none() {
                return out;
            }
            if !data.is_empty() {
                out.push((space, data));
            }
            match change {
                Some(KeyChange::Handshake { .. }) => space = Space::Handshake,
                Some(KeyChange::OneRtt { .. }) => space = Space::ApplicationData,
                None => {}
            }
        }
    }

    /// Gives what was written to a QUIC connection.
    #[cfg(feature = "std")]
    fn quic_read<D: SideData>(
        conn: &mut crate::quic::ConnectionCommon<D>,
        flight: &[(crate::quic::Space, Vec<u8>)],
    ) -> Result<(), Error> {
        for (space, data) in flight {
            conn.read_hs_in_space(data, *space)?;
        }
        Ok(())
    }

    #[test]
    #[cfg(feature = "std")]
    fn quic_server_takes_its_parameters_at_the_server_hello() {
        let hook = Arc::new(LateParams {
            calls: Default::default(),
            fail: false,
        });
        let (mut client, mut server) = quic_pair(hook.clone());

        let hello = quic_write(&mut *client);
        quic_read(&mut *server, &hello).unwrap();

        // The hook ran once, for the ServerHello, with the negotiated suite.
        let calls = hook.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0.first(), Some(&2), "a ServerHello");
        assert_eq!(
            Some(calls[0].1),
            server
                .negotiated_cipher_suite()
                .map(|suite| suite.suite())
        );

        // The hook has the ServerHello, and the rest comes from the connection.
        quic_read(&mut *client, &[(crate::quic::Space::Initial, calls[0].0.clone())]).unwrap();
        let flight = quic_write(&mut *server);
        quic_read(&mut *client, &flight).unwrap();
        let finished = quic_write(&mut *client);
        quic_read(&mut *server, &finished).unwrap();

        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
        assert_eq!(client.quic_transport_parameters(), Some(&b"late"[..]));
        assert_eq!(server.quic_transport_parameters(), Some(&b"client"[..]));
        assert_eq!(hook.calls.lock().unwrap().len(), 1);
    }

    #[test]
    #[cfg(feature = "std")]
    fn quic_server_hook_failure_fails_the_handshake() {
        let hook = Arc::new(LateParams {
            calls: Default::default(),
            fail: true,
        });
        let (mut client, mut server) = quic_pair(hook.clone());

        let hello = quic_write(&mut *client);
        assert!(quic_read(&mut *server, &hello).is_err());
        assert_eq!(
            server.alert(),
            Some(crate::enums::AlertDescription::InternalError)
        );
        assert_eq!(hook.calls.lock().unwrap().len(), 1);
    }

    // --- Post-handshake client authentication (RFC 8446 section 4.6.2) ---

    /// Judges a client's answer by accepting it. `mandatory` makes a missing certificate an error.
    #[cfg(feature = "std")]
    #[derive(Debug)]
    #[cfg(feature = "std")]
    struct PhaClientVerifier {
        mandatory: bool,
    }

    #[cfg(feature = "std")]
    impl crate::verify::ClientCertVerifier for PhaClientVerifier {
        fn client_auth_mandatory(&self) -> bool {
            self.mandatory
        }

        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _now: UnixTime,
        ) -> Result<crate::verify::ClientCertVerified, Error> {
            Ok(crate::verify::ClientCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &crate::verify::DigitallySignedStruct,
        ) -> Result<crate::verify::HandshakeSignatureValid, Error> {
            Ok(crate::verify::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &crate::verify::DigitallySignedStruct,
        ) -> Result<crate::verify::HandshakeSignatureValid, Error> {
            Ok(crate::verify::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            pha_schemes()
        }
    }

    /// Accepts the server's certificate, which these tests do not check.
    #[cfg(feature = "std")]
    #[derive(Debug)]
    #[cfg(feature = "std")]
    struct PhaServerVerifier;

    #[cfg(feature = "std")]
    impl crate::verify::ServerCertVerifier for PhaServerVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<crate::verify::ServerCertVerified, Error> {
            Ok(crate::verify::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &crate::verify::DigitallySignedStruct,
        ) -> Result<crate::verify::HandshakeSignatureValid, Error> {
            Ok(crate::verify::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &crate::verify::DigitallySignedStruct,
        ) -> Result<crate::verify::HandshakeSignatureValid, Error> {
            Ok(crate::verify::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            pha_schemes()
        }
    }

    #[cfg(feature = "std")]
    fn pha_schemes() -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
        ]
    }

    /// A client that offers post-handshake authentication, with or without a certificate.
    #[cfg(feature = "std")]
    fn pha_client_config(offer: bool, with_cert: bool) -> Arc<crate::ClientConfig> {
        let builder = crate::ClientConfig::builder_with_provider(
            super::provider::default_provider().into(),
        )
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PhaServerVerifier));
        let mut config = match with_cert {
            true => builder
                .with_client_auth_cert(server_cert(), server_key())
                .unwrap(),
            false => builder.with_no_client_auth(),
        };
        config.post_handshake_auth = offer;
        Arc::new(config)
    }

    #[cfg(feature = "std")]
    fn pha_server_config() -> Arc<ServerConfig> {
        let config = ServerConfig::builder_with_provider(super::provider::default_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_cert(), server_key())
            .unwrap();
        Arc::new(config)
    }

    #[cfg(feature = "std")]
    fn pha_pair(offer: bool, with_cert: bool) -> (ClientConnection, ServerConnection) {
        let name = ServerName::try_from("localhost").unwrap();
        let client = ClientConnection::new(pha_client_config(offer, with_cert), name).unwrap();
        let server = ServerConnection::new(pha_server_config()).unwrap();
        (client, server)
    }

    /// Takes the bytes that a connection writes.
    #[cfg(feature = "std")]
    fn pha_take<C, D>(conn: &mut C) -> Vec<u8>
    where
        C: DerefMut<Target = ConnectionCommon<D>>,
        D: SideData,
    {
        let mut out = Vec::new();
        while conn.wants_write() {
            if conn.write_tls(&mut out).unwrap() == 0 {
                break;
            }
        }
        out
    }

    /// Gives bytes to a connection, and processes them.
    #[cfg(feature = "std")]
    fn pha_feed<C, D>(conn: &mut C, mut bytes: &[u8]) -> Result<(), Error>
    where
        C: DerefMut<Target = ConnectionCommon<D>>,
        D: SideData,
    {
        while !bytes.is_empty() {
            conn.read_tls(&mut bytes).unwrap();
            conn.process_new_packets()?;
        }
        Ok(())
    }

    /// Moves bytes both ways until neither side writes more.
    #[cfg(feature = "std")]
    fn pha_exchange(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
        loop {
            let to_server = pha_take(client);
            let to_client = pha_take(server);
            if to_server.is_empty() && to_client.is_empty() {
                return Ok(());
            }
            pha_feed(server, &to_server)?;
            pha_feed(client, &to_client)?;
        }
    }

    #[cfg(feature = "std")]
    fn pha_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        pha_exchange(client, server).unwrap();
        assert!(!client.core.common_state.is_handshaking());
        assert!(!server.core.common_state.is_handshaking());
    }

    #[cfg(feature = "std")]
    fn pha_request(server: &mut ServerConnection, mandatory: bool, tickets: usize) -> Result<(), Error> {
        server.request_client_auth(crate::server::ClientAuthRequest {
            keep_peer_certificates: false,
            verifier: Arc::new(PhaClientVerifier { mandatory }),
            tickets,
        })
    }

    /// The records of some bytes, each as a slice. A record is a five byte header and its body.
    #[cfg(feature = "std")]
    fn pha_records(bytes: &[u8]) -> Vec<&[u8]> {
        let mut records = Vec::new();
        let mut rest = bytes;
        while rest.len() >= 5 {
            let len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
            let (record, tail) = rest.split_at(5 + len);
            records.push(record);
            rest = tail;
        }
        records
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_request_and_answer() {
        let (mut client, mut server) = pha_pair(true, true);
        pha_handshake(&mut client, &mut server);
        assert!(server.offers_post_handshake_auth());

        pha_request(&mut server, false, 0).unwrap();
        assert!(server.core.common_state.client_auth_pending());
        pha_exchange(&mut client, &mut server).unwrap();

        assert!(!server.core.common_state.client_auth_pending());
        assert_eq!(server.core.common_state.post_handshake_auths(), 1);
        assert_eq!(client.core.common_state.post_handshake_auths(), 1);
        assert_eq!(
            server
                .core
                .common_state
                .peer_certificates
                .as_ref()
                .map(|chain| chain.len()),
            Some(2)
        );

        // The connection still carries application data.
        client.writer().write_all(b"hello").unwrap();
        pha_exchange(&mut client, &mut server).unwrap();
        let mut buf = [0u8; 5];
        server.reader().read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_two_requests_in_a_row() {
        let (mut client, mut server) = pha_pair(true, true);
        pha_handshake(&mut client, &mut server);

        for expected in 1..=2 {
            pha_request(&mut server, false, 0).unwrap();
            pha_exchange(&mut client, &mut server).unwrap();
            assert_eq!(server.core.common_state.post_handshake_auths(), expected);
            assert_eq!(client.core.common_state.post_handshake_auths(), expected);
        }
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_no_certificate_with_optional_verifier() {
        let (mut client, mut server) = pha_pair(true, false);
        pha_handshake(&mut client, &mut server);

        pha_request(&mut server, false, 0).unwrap();
        pha_exchange(&mut client, &mut server).unwrap();

        assert_eq!(server.core.common_state.post_handshake_auths(), 1);
        assert!(server.core.common_state.peer_certificates.is_none());
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_no_certificate_with_mandatory_verifier_fails() {
        let (mut client, mut server) = pha_pair(true, false);
        pha_handshake(&mut client, &mut server);

        pha_request(&mut server, true, 0).unwrap();
        assert!(pha_exchange(&mut client, &mut server).is_err());
        assert_eq!(server.core.common_state.post_handshake_auths(), 0);
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_data_between_request_and_answer_is_accepted() {
        let (mut client, mut server) = pha_pair(true, true);
        pha_handshake(&mut client, &mut server);

        pha_request(&mut server, false, 0).unwrap();
        let request = pha_take(&mut server);

        // The client writes data before it reads the request, so the data comes before its answer.
        client.writer().write_all(b"early").unwrap();
        let data = pha_take(&mut client);
        pha_feed(&mut client, &request).unwrap();
        let answer = pha_take(&mut client);

        let mut bytes = data;
        bytes.extend_from_slice(&answer);
        pha_feed(&mut server, &bytes).unwrap();

        assert_eq!(server.core.common_state.post_handshake_auths(), 1);
        let mut buf = [0u8; 5];
        server.reader().read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"early");
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_data_between_certificate_and_finished_is_refused() {
        let (mut client, mut server) = pha_pair(true, true);
        pha_handshake(&mut client, &mut server);

        pha_request(&mut server, false, 0).unwrap();
        let request = pha_take(&mut server);

        // Each message of the answer is its own record, so that the data can go between them.
        client.core.common_state.set_message_trace(true);
        pha_feed(&mut client, &request).unwrap();
        let answer = pha_take(&mut client);
        let records = pha_records(&answer);
        assert!(records.len() >= 3);

        pha_feed(&mut server, records[0]).unwrap();
        client.writer().write_all(b"late").unwrap();
        let data = pha_take(&mut client);
        assert!(pha_feed(&mut server, &data).is_err());
        assert_eq!(server.core.common_state.post_handshake_auths(), 0);
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_key_update_between_request_and_answer() {
        let (mut client, mut server) = pha_pair(true, true);
        pha_handshake(&mut client, &mut server);

        pha_request(&mut server, false, 0).unwrap();
        let request = pha_take(&mut server);

        // The client updates its keys before it reads the request, and the server updates its own
        // keys after the request. The answer must still verify.
        client.refresh_traffic_keys().unwrap();
        let client_update = pha_take(&mut client);
        server.refresh_traffic_keys().unwrap();
        let server_update = pha_take(&mut server);

        pha_feed(&mut server, &client_update).unwrap();
        let mut to_client = request;
        to_client.extend_from_slice(&server_update);
        pha_feed(&mut client, &to_client).unwrap();
        let answer = pha_take(&mut client);
        pha_feed(&mut server, &answer).unwrap();

        assert_eq!(server.core.common_state.post_handshake_auths(), 1);
        assert_eq!(client.core.common_state.post_handshake_auths(), 1);
        pha_exchange(&mut client, &mut server).unwrap();
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_client_without_extension_is_not_asked() {
        let (mut client, mut server) = pha_pair(false, true);
        pha_handshake(&mut client, &mut server);

        assert!(!server.offers_post_handshake_auth());
        assert!(matches!(
            pha_request(&mut server, false, 0),
            Err(Error::General(_))
        ));
        assert!(!server.core.common_state.client_auth_pending());
        assert!(pha_take(&mut server).is_empty());
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_request_during_handshake_fails() {
        let (_client, mut server) = pha_pair(true, true);
        assert!(matches!(
            pha_request(&mut server, false, 0),
            Err(Error::HandshakeNotComplete)
        ));
        assert!(pha_take(&mut server).is_empty());
    }

    #[cfg(feature = "std")]
    #[test]
    #[cfg(feature = "std")]
    fn pha_data_inside_a_handshake_message_is_refused() {
        let (mut client, mut server) = pha_pair(true, true);
        pha_handshake(&mut client, &mut server);
        // As if the first part of a handshake message had come.
        server.core.common_state.aligned_handshake = false;
        assert!(matches!(
            pha_request(&mut server, true, 0),
            Err(Error::General(_))
        ));
        assert!(pha_take(&mut server).is_empty());
        client.writer().write_all(b"data").unwrap();
        let data = pha_take(&mut client);
        assert!(matches!(
            pha_feed(&mut server, &data),
            Err(Error::PeerMisbehaved(_))
        ));
    }

    #[test]
    #[cfg(feature = "std")]
    fn pha_second_request_while_pending_fails() {
        let (mut client, mut server) = pha_pair(true, true);
        pha_handshake(&mut client, &mut server);

        pha_request(&mut server, false, 0).unwrap();
        let before = pha_take(&mut server);
        assert!(matches!(
            pha_request(&mut server, false, 0),
            Err(Error::General(_))
        ));
        assert!(pha_take(&mut server).is_empty());
        assert!(server.core.common_state.client_auth_pending());
        assert!(!before.is_empty());
    }

}

fn minimal_client_hello() -> ClientHelloPayload {
    ClientHelloPayload {
        client_version: ProtocolVersion::TLSv1_3,
        random: Random::from([0u8; 32]),
        session_id: SessionId::empty(),
        cipher_suites: vec![
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        ],
        compression_methods: vec![Compression::Null],
        extensions: Box::new(ClientExtensions {
            signature_schemes: Some(vec![SignatureScheme::RSA_PSS_SHA256]),
            named_groups: Some(vec![NamedGroup::X25519, NamedGroup::secp256r1]),
            supported_versions: Some(SupportedProtocolVersions {
                tls12: true,
                tls13: true,
            }),
            key_shares: Some(vec![KeyShareEntry {
                group: NamedGroup::X25519,
                payload: PayloadU16::new(vec![0xab; 32]),
            }]),
            extended_master_secret_request: Some(()),
            ..ClientExtensions::default()
        }),
    }
}
