//! The client hello as it was sent, for what rustls does not show of it, and for the
//! `SSL_client_hello_*` functions.

use core::ops::Range;

/// The parts of a client hello. They stay at the same address as long as this exists.
#[derive(Debug)]
pub struct ClientHello {
    message: Box<[u8]>,
    random: Range<usize>,
    session_id: Range<usize>,
    ciphers: Range<usize>,
    compression_methods: Range<usize>,
    /// In the order in which they were sent.
    extensions: Vec<(u16, Range<usize>)>,
}

impl ClientHello {
    /// Read the client hello at the start of `records`, which rustls has already accepted.
    pub fn parse(records: &[u8]) -> Option<Self> {
        let mut message = Vec::new();
        let mut rest = Reader(records);
        // handshake records, whose payloads may split the message anywhere
        while let (Some(22), Some(_version), Some(payload)) =
            (rest.u8(), rest.u16(), rest.vector16())
        {
            message.extend_from_slice(payload);
        }

        let message = message.into_boxed_slice();
        let start = message.as_ptr() as usize;
        let range = |part: &[u8]| {
            let from = part.as_ptr() as usize - start;
            from..from + part.len()
        };

        let mut reader = Reader(&message);
        if reader.u8()? != 1 {
            return None;
        }
        let len = reader.take(3)?;
        let len = usize::from(len[0]) << 16 | usize::from(len[1]) << 8 | usize::from(len[2]);
        let mut body = Reader(reader.take(len)?);
        body.u16()?; // version
        let random = range(body.take(32)?);
        let session_id = range(body.vector8()?);
        let ciphers = range(body.vector16()?);
        let compression_methods = range(body.vector8()?);
        let mut extensions = Vec::new();
        let mut rest = Reader(body.vector16().unwrap_or_default());
        while let (Some(typ), Some(data)) = (rest.u16(), rest.vector16()) {
            extensions.push((typ, range(data)));
        }

        Some(Self {
            random,
            session_id,
            ciphers,
            compression_methods,
            extensions,
            message,
        })
    }

    pub fn legacy_version(&self) -> u16 {
        u16::from_be_bytes([self.message[4], self.message[5]])
    }

    pub fn random(&self) -> &[u8] {
        &self.message[self.random.clone()]
    }

    pub fn session_id(&self) -> &[u8] {
        &self.message[self.session_id.clone()]
    }

    pub fn ciphers(&self) -> &[u8] {
        &self.message[self.ciphers.clone()]
    }

    pub fn compression_methods(&self) -> &[u8] {
        &self.message[self.compression_methods.clone()]
    }

    pub fn extensions(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.extensions
            .iter()
            .map(|(typ, data)| (*typ, &self.message[data.clone()]))
    }

    /// The extensions that the application may ask for. OpenSSL leaves out those it does not know.
    pub fn known_extensions(&self, for_quic: bool) -> impl Iterator<Item = (u16, &[u8])> {
        self.extensions()
            .filter(move |(typ, _)| KNOWN.contains(typ) || (for_quic && *typ == QUIC_PARAMETERS))
    }
}

const QUIC_PARAMETERS: u16 = 57;

/// The extensions in OpenSSL's `ext_defs`.
const KNOWN: &[u16] = &[
    0,
    1,
    5,
    10,
    11,
    12,
    13,
    14,
    16,
    18,
    19,
    20,
    21,
    22,
    23,
    27,
    35,
    41,
    42,
    43,
    44,
    45,
    47,
    49,
    50,
    51,
    13172,
    0xfde8,
    0xff01,
    // Encrypted Client Hello
    #[cfg(ossl_abi = "4")]
    0xfe0d,
];

/// What OpenSSL looks at in a client hello, and rustls does not show.
#[derive(Debug, Default, PartialEq)]
pub struct HelloInfo {
    pub ciphers: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    /// The legacy_version field, which OpenSSL keeps as the client version.
    pub legacy_version: u16,
    /// `supported_versions` lists TLS1.3.
    pub offers_tls13: bool,
    /// The groups the client sent a key share for.
    pub key_shares: Vec<u16>,
    /// The client asked for a stapled OCSP response.
    pub wants_ocsp: bool,
    /// The first host name of the SNI extension, as the client sent it.
    pub server_name: Option<Vec<u8>>,
    /// The client's QUIC transport parameters.
    pub quic_params: Option<Vec<u8>>,
}

impl HelloInfo {
    pub fn new(hello: &ClientHello) -> Self {
        Self::read(hello).unwrap_or_default()
    }

    /// This fails if an extension that we look at is malformed.
    fn read(hello: &ClientHello) -> Option<Self> {
        let mut out = Self {
            ciphers: Reader(hello.ciphers()).all_u16(),
            legacy_version: hello.legacy_version(),
            ..Self::default()
        };
        for (typ, data) in hello.extensions() {
            let mut data = Reader(data);
            match typ {
                // server_name: the first host_name, whatever it holds
                0 => out.server_name = host_name(data),
                // status_request, of type ocsp
                5 => out.wants_ocsp = data.u8() == Some(1),
                // signature_algorithms
                13 => out.signature_algorithms = Reader(data.vector16()?).all_u16(),
                // quic_transport_parameters
                QUIC_PARAMETERS => out.quic_params = Some(data.0.to_vec()),
                // supported_versions
                43 => {
                    let mut versions = Reader(data.vector8()?);
                    while let Some(version) = versions.u16() {
                        out.offers_tls13 |= version == 0x0304;
                    }
                }
                // key_share
                51 => {
                    let mut shares = Reader(data.vector16()?);
                    while let (Some(group), Some(_key)) = (shares.u16(), shares.vector16()) {
                        out.key_shares.push(group);
                    }
                }
                _ => {}
            }
        }
        Some(out)
    }
}

/// The first host_name of a server_name extension. OpenSSL keeps any bytes,
/// so they are not checked.
fn host_name(mut data: Reader<'_>) -> Option<Vec<u8>> {
    let mut names = Reader(data.vector16()?);
    while let Some(kind) = names.u8() {
        let name = names.vector16()?;
        if kind == 0 {
            return Some(name.to_vec());
        }
    }
    None
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.0.len() {
            return None;
        }
        let (taken, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn all_u16(mut self) -> Vec<u16> {
        core::iter::from_fn(|| self.u16()).collect()
    }

    fn vector8(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()?;
        self.take(len.into())
    }

    fn vector16(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(len.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_client_hello_split_over_records() {
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        let extensions: &[u8] = &[
            0, 5, 0, 5, 1, 0, 0, 0, 0, // status_request
            0, 43, 0, 5, 4, 3, 4, 3, 3, // supported_versions
            0, 51, 0, 7, 0, 5, 0, 29, 0, 1, 9, // key_share
            0, 57, 0, 3, 4, 1, 7, // quic_transport_parameters
        ];
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut message = vec![1, 0, 0, body.len() as u8];
        message.extend(body);

        let mut records = Vec::new();
        for part in message.chunks(7) {
            records.extend([22, 3, 1, 0, part.len() as u8]);
            records.extend(part);
        }
        let hello = ClientHello::parse(&records).unwrap();
        let expected = HelloInfo {
            offers_tls13: true,
            key_shares: vec![29],
            wants_ocsp: true,
            server_name: None,
            quic_params: Some(vec![4, 1, 7]),
            ciphers: vec![0x1301],
            signature_algorithms: vec![],
            legacy_version: 0x0303,
        };
        assert_eq!(HelloInfo::new(&hello), expected);
        assert_eq!(hello.legacy_version(), 0x0303);
        assert_eq!(hello.random(), [0; 32]);
        assert_eq!(hello.session_id(), []);
        assert_eq!(hello.ciphers(), [0x13, 0x01]);
        assert_eq!(hello.compression_methods(), [0]);
        let types = |for_quic| -> Vec<u16> {
            let known = hello.known_extensions(for_quic);
            known.map(|(typ, _)| typ).collect()
        };
        assert_eq!(types(true), [5, 43, 51, 57]);
        assert_eq!(types(false), [5, 43, 51]);

        assert!(ClientHello::parse(&records[..30]).is_none());
    }
}
