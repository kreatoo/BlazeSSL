//! Certificate compression, RFC 8879, with the algorithms that BlazeSSL has.
//!
//! BlazeSSL decompresses brotli, zlib and zstd. It compresses with zlib only. brotli has no encoder
//! here, so `brotli-decompressor` is the only brotli code, and a server sends a brotli message only
//! when the application made it. zstd is also decompressed only: the `ruzstd` crate decodes it, and
//! no maintained pure Rust encoder exists. Asking to compress with brotli or zstd is "unsupported".
//!
//! This file has the preference lists and the rules that OpenSSL applies to them, the compressors and
//! decompressors, and the limits. rustls runs the handshake and takes these through `ServerConfig` and
//! `ClientConfig`. The functions that the application calls are in `entry/cert_comp.rs`.

use core::ffi::{c_int, c_long};

use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};
use rustls::compress::{
    self, CertCompressor, CertDecompressor, CompressionFailed, CompressionLevel,
    DecompressionFailed,
};
use rustls::{CertificateCompressionAlgorithm, ClientConfig, ServerConfig};

use crate::sign::{ChainInputs, KeySetItem};

/// The algorithm numbers of RFC 8879, which OpenSSL calls `TLSEXT_comp_cert_zlib` and so on.
pub const ZLIB: u16 = 1;
pub const BROTLI: u16 = 2;
pub const ZSTD: u16 = 3;

/// OpenSSL's default order: brotli, zlib, zstd. OpenSSL leaves out the ones that it was built
/// without, and this build has all three.
pub const DEFAULT_PREFS: [u16; 3] = [BROTLI, ZLIB, ZSTD];

/// The preferences of a new context. OpenSSL before 3.2 has no certificate compression, so it has
/// none by default. From 3.2 on, it is the default list above.
pub fn default_prefs() -> Vec<u16> {
    // safety: `OpenSSL_version_num` has no arguments and reads a constant.
    if unsafe { openssl_sys::OpenSSL_version_num() } >= 0x3020_0000 {
        DEFAULT_PREFS.to_vec()
    } else {
        Vec::new()
    }
}

/// `SSL_OP_NO_TX_CERTIFICATE_COMPRESSION`: do not send compressed certificates.
pub const SSL_OP_NO_TX_CERTIFICATE_COMPRESSION: u64 = 1 << 32;
/// `SSL_OP_NO_RX_CERTIFICATE_COMPRESSION`: do not offer to receive compressed certificates.
pub const SSL_OP_NO_RX_CERTIFICATE_COMPRESSION: u64 = 1 << 33;

/// Whether this build has the algorithm `alg`, which must not be 0. OpenSSL's `ossl_comp_has_alg`.
pub fn has_alg(alg: c_int) -> bool {
    (c_int::from(ZLIB)..=c_int::from(ZSTD)).contains(&alg)
}

/// `SSL_CTX_set1_cert_comp_preference` and `SSL_set1_cert_comp_preference`, as OpenSSL's
/// `ssl_set_cert_comp_pref` does it. No algorithms clear the list. Algorithms that this build does
/// not have are ignored. A repeated one refuses the list. A list with no algorithm that we have
/// changes nothing. Returns 1 when the list was set, and 0 when it was not.
pub fn set_prefs(prefs: &mut Vec<u16>, algs: impl IntoIterator<Item = c_int>) -> c_int {
    let mut algs = algs.into_iter().peekable();
    if algs.peek().is_none() {
        prefs.clear();
        return 1;
    }
    let mut chosen: Vec<u16> = Vec::new();
    for alg in algs {
        if !has_alg(alg) {
            continue;
        }
        // `has_alg` says it is 1 to 3.
        let alg = alg as u16;
        if chosen.contains(&alg) {
            return 0;
        }
        chosen.push(alg);
    }
    if chosen.is_empty() {
        return 0;
    }
    *prefs = chosen;
    1
}

/// The decompressor for `alg`, which is also used for the trace.
pub fn decompressor(alg: u16) -> Option<&'static dyn CertDecompressor> {
    match alg {
        BROTLI => Some(BROTLI_DECOMPRESSOR),
        ZSTD => Some(ZSTD_DECOMPRESSOR),
        _ => compress::default_cert_decompressors()
            .iter()
            .copied()
            .find(|decompressor| u16::from(decompressor.algorithm()) == alg),
    }
}

/// The compressor for `alg`. Only zlib has one.
pub fn compressor(alg: u16) -> Option<&'static dyn CertCompressor> {
    compress::default_cert_compressors()
        .iter()
        .copied()
        .find(|compressor| u16::from(compressor.algorithm()) == alg)
}

/// The decompressors that a connection accepts and offers, in the order of the preferences. None
/// with `SSL_OP_NO_RX_CERTIFICATE_COMPRESSION`, which OpenSSL also leaves out of its offer.
pub fn accepted(prefs: &[u16], options: u64) -> Vec<&'static dyn CertDecompressor> {
    if options & SSL_OP_NO_RX_CERTIFICATE_COMPRESSION != 0 {
        return Vec::new();
    }
    prefs.iter().filter_map(|alg| decompressor(*alg)).collect()
}

/// The compressors that a client may compress its own certificate with, in the order of the
/// preferences. None with `SSL_OP_NO_TX_CERTIFICATE_COMPRESSION`.
pub fn sendable(prefs: &[u16], options: u64) -> Vec<&'static dyn CertCompressor> {
    if options & SSL_OP_NO_TX_CERTIFICATE_COMPRESSION != 0 {
        return Vec::new();
    }
    prefs.iter().filter_map(|alg| compressor(*alg)).collect()
}

/// The algorithms that a server may send, in the order of the preferences: the ones it compresses
/// with, and brotli and zstd, which it sends only ready-made. None with
/// `SSL_OP_NO_TX_CERTIFICATE_COMPRESSION`.
pub fn server_sendable(prefs: &[u16], options: u64) -> Vec<&'static dyn CertCompressor> {
    if options & SSL_OP_NO_TX_CERTIFICATE_COMPRESSION != 0 {
        return Vec::new();
    }
    prefs
        .iter()
        .filter_map(|alg| compressor(*alg).or_else(|| send_only(*alg)))
        .collect()
}

/// The largest uncompressed certificate message that a connection accepts from the peer, which is
/// OpenSSL's `max_cert_list`. A negative value means no limit, as in `verifier.rs`.
pub fn limit(max_cert_list: c_long) -> usize {
    usize::try_from(max_cert_list).unwrap_or(usize::MAX)
}

/// Set the certificate compression of a client connection.
pub fn configure_client(
    config: &mut ClientConfig,
    prefs: &[u16],
    options: u64,
    max_cert_list: c_long,
) {
    config.cert_decompressors = accepted(prefs, options);
    config.cert_compressors = sendable(prefs, options);
    config.max_uncompressed_cert_len = limit(max_cert_list);
}

/// Set the certificate compression of a server connection.
pub fn configure_server(
    config: &mut ServerConfig,
    prefs: &[u16],
    options: u64,
    max_cert_list: c_long,
) {
    config.cert_decompressors = accepted(prefs, options);
    config.cert_compressors = server_sendable(prefs, options);
    config.max_uncompressed_cert_len = limit(max_cert_list);
}

/// The uncompressed message that `compressed` holds, or `None` if it does not decode to exactly
/// `uncompressed_len` bytes. The caller has checked that `uncompressed_len` is at most 0xFFFFFF.
pub fn expand(alg: u16, uncompressed_len: usize, compressed: &[u8]) -> Option<Vec<u8>> {
    let decompressor = decompressor(alg)?;
    let mut out = vec![0u8; uncompressed_len];
    decompressor.decompress(compressed, &mut out).ok()?;
    Some(out)
}

/// `CertificateCompressionAlgorithm` for an algorithm number that we have.
pub fn algorithm(alg: u16) -> CertificateCompressionAlgorithm {
    CertificateCompressionAlgorithm::from(alg)
}

/// Compress the keys of a server, as `SSL_compress_certs` does: one message for each compressor and
/// each key that has a certificate. Returns how many messages were kept, which OpenSSL counts too.
pub fn compress_keys<'a>(
    items: impl Iterator<Item = &'a mut KeySetItem>,
    compressors: &[&dyn CertCompressor],
    inputs: &ChainInputs,
) -> Result<usize, CompressionFailed> {
    let mut kept = 0;
    for item in items {
        let Some(chain) = item.compression_chain(inputs) else {
            continue;
        };
        for compressor in compressors {
            let made = compress::PrecompressedCertificate::compress_chain(*compressor, &chain)?;
            kept += usize::from(item.replace_precompressed(made));
        }
    }
    Ok(kept)
}

/// A compressor that refuses to compress. A server lists the algorithms that it sends ready-made
/// messages for with one, so that it can send them. It never compresses with them.
#[derive(Debug)]
struct SendOnly(CertificateCompressionAlgorithm);

impl CertCompressor for SendOnly {
    fn compress(
        &self,
        _input: Vec<u8>,
        _level: CompressionLevel,
    ) -> Result<Vec<u8>, CompressionFailed> {
        Err(CompressionFailed)
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        self.0
    }
}

const BROTLI_SEND_ONLY: &dyn CertCompressor = &SendOnly(CertificateCompressionAlgorithm::Brotli);
const ZSTD_SEND_ONLY: &dyn CertCompressor = &SendOnly(CertificateCompressionAlgorithm::Zstd);

fn send_only(alg: u16) -> Option<&'static dyn CertCompressor> {
    match alg {
        BROTLI => Some(BROTLI_SEND_ONLY),
        ZSTD => Some(ZSTD_SEND_ONLY),
        _ => None,
    }
}

/// brotli, decoded strictly as rustls's own decompressor does it, through `brotli-decompressor`.
#[derive(Debug)]
struct BrotliDecompressor;

const BROTLI_DECOMPRESSOR: &dyn CertDecompressor = &BrotliDecompressor;

/// The largest window that a brotli stream may declare: 2^22, which is brotli's default. The
/// decoder allocates the window, so a larger one is refused before that.
const MAX_BROTLI_WINDOW_BITS: u32 = 22;

/// The window of a brotli stream, from the start of the stream (RFC 7932, section 9.1). `None` for the
/// large-window form, which RFC 7932 does not have, and for an empty stream.
fn brotli_window_bits(input: &[u8]) -> Option<u32> {
    let bit = |index: usize| -> Option<u32> {
        input
            .get(index / 8)
            .map(|byte| u32::from((byte >> (index % 8)) & 1))
    };
    let field = |start: usize, count: usize| -> Option<u32> {
        (0..count).try_fold(0, |value, k| Some(value | (bit(start + k)? << k)))
    };
    if bit(0)? == 0 {
        return Some(16);
    }
    match field(1, 3)? {
        0 => match field(4, 3)? {
            0 => Some(17),
            1 => None,
            m => Some(8 + m),
        },
        n => Some(17 + n),
    }
}

impl CertDecompressor for BrotliDecompressor {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        match brotli_window_bits(input) {
            Some(bits) if bits <= MAX_BROTLI_WINDOW_BITS => {}
            _ => return Err(DecompressionFailed),
        }
        let mut state = BrotliState::new_strict(
            StandardAlloc::default(),
            StandardAlloc::default(),
            StandardAlloc::default(),
        );
        let (mut available_in, mut input_offset) = (input.len(), 0);
        let (mut available_out, mut output_offset, mut total_out) = (output.len(), 0, 0);

        match BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            input,
            &mut available_out,
            &mut output_offset,
            output,
            &mut total_out,
            &mut state,
        ) {
            BrotliResult::ResultSuccess if available_out == 0 && available_in == 0 => Ok(()),
            _ => Err(DecompressionFailed),
        }
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}

/// The zstd decompressor. Only decompression: see the module comment.
#[derive(Debug)]
struct ZstdDecompressor;

const ZSTD_DECOMPRESSOR: &dyn CertDecompressor = &ZstdDecompressor;

impl CertDecompressor for ZstdDecompressor {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        let mut decoder = ruzstd::decoding::FrameDecoder::new();
        // A frame whose window is larger than twice the output, plus zstd's minimum of 1 KiB, is
        // refused before its window is allocated. The output is fixed in size too.
        let expected = output.len();
        decoder.set_max_window_size((expected as u64).saturating_mul(2).saturating_add(1024));
        match decoder.decode_all(input, output) {
            Ok(written) if written == expected => Ok(()),
            _ => Err(DecompressionFailed),
        }
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefs(algs: &[c_int]) -> (c_int, Vec<u16>) {
        let mut current = DEFAULT_PREFS.to_vec();
        let result = set_prefs(&mut current, algs.iter().copied());
        (result, current)
    }

    #[test]
    fn no_algorithms_clear_the_list() {
        let (result, list) = prefs(&[]);
        assert_eq!((result, list), (1, vec![]));
    }

    #[test]
    fn known_algorithms_are_kept_in_order() {
        assert_eq!(prefs(&[3, 1]), (1, vec![ZSTD, ZLIB]));
    }

    #[test]
    fn unknown_algorithms_are_ignored() {
        assert_eq!(prefs(&[0, 4, -1, 1]), (1, vec![ZLIB]));
    }

    #[test]
    fn a_repeated_algorithm_refuses_the_list() {
        assert_eq!(prefs(&[1, 2, 1]), (0, DEFAULT_PREFS.to_vec()));
    }

    #[test]
    fn a_list_with_nothing_known_changes_nothing() {
        assert_eq!(prefs(&[0, 9]), (0, DEFAULT_PREFS.to_vec()));
    }

    #[test]
    fn options_take_away_one_direction() {
        assert!(accepted(&DEFAULT_PREFS, SSL_OP_NO_RX_CERTIFICATE_COMPRESSION).is_empty());
        assert!(sendable(&DEFAULT_PREFS, SSL_OP_NO_TX_CERTIFICATE_COMPRESSION).is_empty());
        assert!(server_sendable(&DEFAULT_PREFS, SSL_OP_NO_TX_CERTIFICATE_COMPRESSION).is_empty());
        assert_eq!(
            accepted(&DEFAULT_PREFS, SSL_OP_NO_TX_CERTIFICATE_COMPRESSION).len(),
            3
        );
        assert_eq!(sendable(&DEFAULT_PREFS, 0).len(), 1);
    }

    #[test]
    fn only_zlib_is_compressed_but_brotli_and_zstd_are_sent_ready_made() {
        assert!(compressor(BROTLI).is_none());
        assert!(compressor(ZSTD).is_none());
        assert_eq!(sendable(&[BROTLI, ZSTD], 0).len(), 0);
        assert_eq!(server_sendable(&[BROTLI, ZSTD], 0).len(), 2);
        assert!(decompressor(BROTLI).is_some());
        assert!(decompressor(ZSTD).is_some());
    }

    /// Packs bits, least significant first, as brotli reads them.
    fn pack(bits: &[bool]) -> Vec<u8> {
        let mut out = vec![0u8; bits.len().div_ceil(8)];
        for (index, bit) in bits.iter().enumerate() {
            if *bit {
                out[index / 8] |= 1 << (index % 8);
            }
        }
        out
    }

    fn push(bits: &mut Vec<bool>, value: u64, count: u32) {
        for k in 0..count {
            bits.push((value >> k) & 1 == 1);
        }
    }

    /// A brotli stream of one stored meta-block of `data`, with the window `wbits` (RFC 7932, 9.1).
    fn stored(wbits: u32, data: &[u8]) -> Vec<u8> {
        let mut bits = Vec::new();
        match wbits {
            16 => push(&mut bits, 0, 1),
            17 => {
                push(&mut bits, 1, 1);
                push(&mut bits, 0, 3);
                push(&mut bits, 0, 3);
            }
            18..=24 => {
                push(&mut bits, 1, 1);
                push(&mut bits, u64::from(wbits - 17), 3);
            }
            _ => {
                push(&mut bits, 1, 1);
                push(&mut bits, 0, 3);
                push(&mut bits, u64::from(wbits - 8), 3);
            }
        }
        push(&mut bits, 0, 1); // ISLAST
        push(&mut bits, 0, 2); // MNIBBLES: 4
        push(&mut bits, (data.len() - 1) as u64, 16); // MLEN - 1
        push(&mut bits, 1, 1); // ISUNCOMPRESSED
        let mut out = pack(&bits);
        out.extend_from_slice(data);
        out.push(0x03); // ISLAST and ISLASTEMPTY
        out
    }

    #[test]
    fn brotli_windows_up_to_the_default_are_read_from_the_header() {
        for wbits in [10, 15, 16, 17, 18, 22] {
            assert_eq!(
                expand(BROTLI, 5, &stored(wbits, b"hello")).as_deref(),
                Some(&b"hello"[..]),
                "window {wbits}"
            );
        }
        // Larger windows would make the decoder allocate more than the default needs.
        for wbits in [23, 24] {
            assert_eq!(
                expand(BROTLI, 5, &stored(wbits, b"hello")),
                None,
                "window {wbits}"
            );
        }
        // The large-window form is refused: its first bits are 1, 000, 001.
        assert_eq!(expand(BROTLI, 5, &[0x11, 0x00, 0x00, 0x00]), None);
        assert_eq!(brotli_window_bits(&[]), None);
    }

    /// Every truncation and every single-byte change of a stream, with each length that it could be
    /// given. A result is either an error or exactly the declared length: nothing may panic.
    #[test]
    fn mutated_and_truncated_streams_never_panic_and_have_the_declared_length() {
        let streams = [
            (ZLIB, ZLIB_HELLO.to_vec()),
            (BROTLI, stored(22, b"hello")),
            (ZSTD, ZSTD_HELLO.to_vec()),
        ];
        let check = |alg: u16, declared: usize, input: &[u8]| {
            if let Some(out) = expand(alg, declared, input) {
                assert_eq!(out.len(), declared);
            }
        };
        for (alg, stream) in &streams {
            for cut in 0..=stream.len() {
                for declared in 0..=7 {
                    check(*alg, declared, &stream[..cut]);
                }
            }
            for index in 0..stream.len() {
                for change in [0x01u8, 0x10, 0x80, 0xff] {
                    let mut mutated = stream.clone();
                    mutated[index] ^= change;
                    for declared in 0..=7 {
                        check(*alg, declared, &mutated);
                    }
                }
            }
        }
    }

    #[test]
    fn zstd_skips_a_trailing_skippable_frame_and_refuses_trailing_garbage() {
        // A skippable frame of no content, as zstd's one-shot decoder skips it.
        let mut skippable = ZSTD_HELLO.to_vec();
        skippable.extend_from_slice(&[0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0]);
        assert_eq!(expand(ZSTD, 5, &skippable).as_deref(), Some(&b"hello"[..]));
        let mut garbage = ZSTD_HELLO.to_vec();
        garbage.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(expand(ZSTD, 5, &garbage), None);
    }

    #[test]
    fn a_negative_limit_is_no_limit() {
        assert_eq!(limit(-1), usize::MAX);
        assert_eq!(limit(100 * 1024), 100 * 1024);
    }

    /// A zstd frame with one raw block, `hello`.
    const ZSTD_HELLO: &[u8] = &[
        0x28, 0xb5, 0x2f, 0xfd, // magic
        0x20, // single segment, so the content size is one byte
        0x05, // content size
        0x29, 0x00, 0x00, // last block, raw, 5 bytes
        b'h', b'e', b'l', b'l', b'o',
    ];

    #[test]
    fn zstd_decodes_a_frame_of_the_declared_size() {
        let mut out = [0u8; 5];
        assert!(ZstdDecompressor.decompress(ZSTD_HELLO, &mut out).is_ok());
        assert_eq!(&out, b"hello");
    }

    #[test]
    fn zstd_refuses_a_wrong_output_size() {
        assert!(ZstdDecompressor
            .decompress(ZSTD_HELLO, &mut [0u8; 4])
            .is_err());
        assert!(ZstdDecompressor
            .decompress(ZSTD_HELLO, &mut [0u8; 6])
            .is_err());
    }

    #[test]
    fn zstd_refuses_truncated_input() {
        let mut out = [0u8; 5];
        assert!(ZstdDecompressor
            .decompress(&ZSTD_HELLO[..ZSTD_HELLO.len() - 2], &mut out)
            .is_err());
    }

    #[test]
    fn zstd_refuses_more_output_than_declared() {
        // A raw block of 5 bytes, then an RLE block of 1000 bytes, against a declared size of 5.
        let bomb: &[u8] = &[
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x05, //
            0x28, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o', //
            0x43, 0x1f, 0x00, b'x', //
        ];
        let mut out = [0u8; 5];
        assert!(ZstdDecompressor.decompress(bomb, &mut out).is_err());
    }

    /// A brotli stream of one uncompressed meta-block, `hello`, and then the empty last one (RFC 7932,
    /// section 9.2). The header is WBITS 16, then the length, then the flag that says it is stored.
    const BROTLI_HELLO: &[u8] = &[0x40, 0x00, 0x10, b'h', b'e', b'l', b'l', b'o', 0x03];

    #[test]
    fn brotli_decodes_a_stored_stream_of_the_declared_size() {
        assert_eq!(
            expand(BROTLI, 5, BROTLI_HELLO).as_deref(),
            Some(&b"hello"[..])
        );
        assert_eq!(expand(BROTLI, 6, BROTLI_HELLO), None);
        assert_eq!(expand(BROTLI, 4, BROTLI_HELLO), None);
        assert_eq!(
            expand(BROTLI, 5, &BROTLI_HELLO[..BROTLI_HELLO.len() - 1]),
            None
        );
    }

    /// `zlib.compress(b"hello")`.
    const ZLIB_HELLO: &[u8] = &[
        0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x06, 0x2c, 0x02, 0x15,
    ];

    #[test]
    fn expand_checks_the_length() {
        assert_eq!(expand(ZLIB, 5, ZLIB_HELLO).as_deref(), Some(&b"hello"[..]));
        assert_eq!(expand(ZLIB, 6, ZLIB_HELLO), None);
        assert_eq!(expand(ZLIB, 4, ZLIB_HELLO), None);
        assert_eq!(expand(4, 5, ZLIB_HELLO), None);
    }
}
