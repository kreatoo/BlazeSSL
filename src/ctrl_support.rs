//! Group and signature algorithm lists, and OCSP stapling callbacks.
//!
//! What the `SSL_OP_` options do here. All of them are stored and read back.
//!
//! | Option | |
//! |---|---|
//! | `NO_TLSv1_2`, `NO_TLSv1_3` | honoured |
//! | `NO_SSLv3`, `NO_TLSv1`, `NO_TLSv1_1`, `NO_SSLv2` | honoured: never spoken |
//! | `NO_TICKET` | honoured |
//! | `CIPHER_SERVER_PREFERENCE` | honoured for groups, algorithms and cipher suites |
//! | `IGNORE_UNEXPECTED_EOF` | for the connection code |
//! | `NO_COMPRESSION`, `NO_RENEGOTIATION` | honoured: rustls has neither |
//! | `NO_TX_`, `NO_RX_CERTIFICATE_COMPRESSION` | honoured: not built in |
//! | `LEGACY_SERVER_CONNECT`, `ALLOW_UNSAFE_LEGACY_RENEGOTIATION` | harmless: no renegotiation |
//! | `ALLOW_CLIENT_RENEGOTIATION`, `NO_SESSION_RESUMPTION_ON_RENEGOTIATION` | harmless: same |
//! | `NO_EXTENDED_MASTER_SECRET`, `NO_ENCRYPT_THEN_MAC` | harmless: stays on, or AEAD only |
//! | `ALLOW_NO_DHE_KEX`, `PREFER_NO_DHE_KEX` | harmless: resumption always does key exchange |
//! | `ENABLE_MIDDLEBOX_COMPAT` | harmless: rustls is always compatible |
//! | `PRIORITIZE_CHACHA` | harmless: a preference only |
//! | `ENABLE_KTLS`, `ENABLE_KTLS_TX_ZEROCOPY_SENDFILE` | harmless: an optimisation |
//! | `SAFARI_ECDHE_ECDSA_BUG`, `TLS_ROLLBACK_BUG`, `CRYPTOPRO_TLSEXT_BUG` | harmless |
//! | `DONT_INSERT_EMPTY_FRAGMENTS`, `DISABLE_TLSEXT_CA_NAMES` | harmless |
//! | `LEGACY_EC_POINT_FORMATS` | harmless |
//! | `COOKIE_EXCHANGE`, `NO_QUERY_MTU`, `CISCO_ANYCONNECT` | harmless: DTLS only |
//! | `NO_ANTI_REPLAY` | cannot (early data) |
//! | `CLEANSE_PLAINTEXT` | cannot: rustls does not erase its buffers |
//! | `GREASE`, `ECH_GREASE`, `ECH_TRIALDECRYPT`, `ECH_IGNORE_CID` | cannot |
//! | `ECH_GREASE_RETRY_CONFIG` | cannot |
//!
//! The setters return the option bits and cannot report failure.

use core::ffi::CStr;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use rustls::crypto::SupportedKxGroup;
use rustls::{NamedGroup, SignatureScheme};

use crate::callbacks::SslCallbackContext;
use crate::engine;
use crate::error::Error;

/// The OpenSSL default signature algorithms, in OpenSSL's order, restricted to
/// those our signer and verifier support.
pub fn default_sigalgs() -> Vec<SignatureScheme> {
    vec![
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
        SignatureScheme::ED25519,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
    ]
}

/// How OpenSSL's `DEFAULT` group list maps onto the groups rustls has.
pub fn default_group_list() -> &'static str {
    #[cfg(ossl_abi = "4")]
    {
        "?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072"
    }
    #[cfg(not(ossl_abi = "4"))]
    {
        "?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072"
    }
}

/// The default group list, parsed, including which groups get a predicted key share.
pub fn default_parsed_groups() -> ParsedGroups {
    // The default string is ours, and only mentions optional unknown groups.
    parse_group_list(default_group_list()).unwrap_or_else(|_| {
        let groups: Vec<_> = [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
        .into_iter()
        .filter_map(engine::group)
        .collect();
        ParsedGroups {
            tuples: vec![0; groups.len()],
            groups,
            shares: Vec::new(),
        }
    })
}

/// The result of parsing a group list.
pub struct ParsedGroups {
    pub groups: Vec<&'static dyn SupportedKxGroup>,
    /// The `/`-separated tuple of each group in `groups`. A server prefers any group of
    /// an earlier tuple to every group of a later one.
    pub tuples: Vec<usize>,
    /// Indices into `groups` for which the client should send a key share.
    /// Empty means OpenSSL's legacy default: only the first group.
    pub shares: Vec<usize>,
}

/// The groups that an engine may have, by their names in OpenSSL.
fn group_by_name(name: &str) -> Option<NamedGroup> {
    Some(match name.to_ascii_lowercase().as_str() {
        "x25519" => NamedGroup::X25519,
        "secp256r1" | "p-256" | "prime256v1" => NamedGroup::secp256r1,
        "secp384r1" | "p-384" => NamedGroup::secp384r1,
        "secp521r1" | "p-521" => NamedGroup::secp521r1,
        "x25519mlkem768" => NamedGroup::X25519MLKEM768,
        "secp256r1mlkem768" => NamedGroup::secp256r1MLKEM768,
        "secp384r1mlkem1024" => NamedGroup::secp384r1MLKEM1024,
        "mlkem512" => NamedGroup::MLKEM512,
        "mlkem768" => NamedGroup::MLKEM768,
        "mlkem1024" => NamedGroup::MLKEM1024,
        _ => return None,
    })
}

/// Names OpenSSL knows, of groups that no engine for rustls has.
fn is_openssl_known_unsupported_group(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "x448"
            | "ffdhe2048"
            | "ffdhe3072"
            | "ffdhe4096"
            | "ffdhe6144"
            | "ffdhe8192"
            | "brainpoolp256r1"
            | "brainpoolp384r1"
            | "brainpoolp512r1"
            | "brainpoolp256r1tls13"
            | "brainpoolp384r1tls13"
            | "brainpoolp512r1tls13"
            | "curvesm2"
            | "curvesm2mlkem768"
            | "secp256k1"
            | "secp224r1"
            | "secp224k1"
            | "secp192r1"
            | "secp192k1"
            | "secp160r1"
            | "secp160r2"
            | "secp160k1"
            | "sect163k1"
            | "sect163r1"
            | "sect163r2"
            | "sect193r1"
            | "sect193r2"
            | "sect233k1"
            | "sect233r1"
            | "sect239k1"
            | "sect283k1"
            | "sect283r1"
            | "sect409k1"
            | "sect409r1"
            | "sect571k1"
            | "sect571r1"
            | "gc256a"
            | "gc256b"
            | "gc256c"
            | "gc256d"
            | "gc512a"
            | "gc512b"
            | "gc512c"
    )
}

/// Map an OpenSSL group NID to a group. `Ok(None)` is a group OpenSSL has and we
/// do not. OpenSSL has no NIDs for the ML-KEM groups here.
fn group_from_nid_if_known(
    nid: core::ffi::c_int,
) -> Result<Option<&'static dyn SupportedKxGroup>, Error> {
    use openssl_sys::{NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1, NID_X25519};
    /// X448 and the FFDHE groups.
    const UNSUPPORTED: [core::ffi::c_int; 6] = [1035, 1126, 1127, 1128, 1129, 1130];
    let name = match nid {
        n if n == NID_X9_62_prime256v1 => NamedGroup::secp256r1,
        n if n == NID_secp384r1 => NamedGroup::secp384r1,
        n if n == NID_secp521r1 => NamedGroup::secp521r1,
        n if n == NID_X25519 => NamedGroup::X25519,
        n if UNSUPPORTED.contains(&n) => return Ok(None),
        _ => return Err(Error::not_supported("SSL_CTRL_SET_GROUPS group NID")),
    };
    Ok(engine::group(name))
}

/// The group of a `SSL_CTX_set_tmp_ecdh` key.
pub fn group_from_nid(nid: core::ffi::c_int) -> Result<&'static dyn SupportedKxGroup, Error> {
    group_from_nid_if_known(nid)?
        .ok_or_else(|| Error::not_supported("group not supported by rustls"))
}

/// Parse a group list, including 3.5's `?`, `*`, `/`, `-` and `DEFAULT` forms.
///
/// Groups which OpenSSL has and rustls does not are left out, as long as some group
/// remains: the list in use then allows nothing the application did not ask for.
pub fn parse_group_list(input: &str) -> Result<ParsedGroups, Error> {
    let mut out = Vec::new();
    let mut tuple = 0;
    let mut left_out = false;
    // As in OpenSSL, a list may come out empty: "", "?unknown" or "-x25519". No handshake
    // needing a group then succeeds.
    if !input.trim().is_empty() {
        parse_group_list_into(input, &mut out, &mut tuple, &mut left_out, false)?;
    }
    if out.is_empty() && left_out {
        return Err(Error::not_supported("no group in the list is supported"));
    }
    if out.iter().filter(|entry| entry.share).count() > MAX_KEY_SHARES {
        return Err(Error::bad_data("too many key shares requested"));
    }
    Ok(ParsedGroups {
        shares: out
            .iter()
            .enumerate()
            .filter_map(|(i, entry)| entry.share.then_some(i))
            .collect(),
        tuples: out.iter().map(|entry| entry.tuple).collect(),
        groups: out.into_iter().map(|entry| entry.group).collect(),
    })
}

/// `OPENSSL_CLIENT_MAX_KEY_SHARES`
const MAX_KEY_SHARES: usize = 4;

struct GroupEntry {
    group: &'static dyn SupportedKxGroup,
    share: bool,
    tuple: usize,
}

/// `tuple` is the one being filled. As in OpenSSL, the first tuple of an expanded
/// `DEFAULT` joins it, and the last one stays open.
fn parse_group_list_into(
    input: &str,
    out: &mut Vec<GroupEntry>,
    tuple: &mut usize,
    left_out: &mut bool,
    in_default: bool,
) -> Result<(), Error> {
    for (i, list) in split_conf_list(input.trim(), '/')?.into_iter().enumerate() {
        if i > 0 {
            *tuple += 1;
        }
        for elem in split_conf_list(list, ':')? {
            parse_group_elem(elem, out, tuple, left_out, in_default)?;
        }
    }
    Ok(())
}

/// CONF_parse_list equivalent: splits on `sep`, trimming whitespace, and
/// rejects empty elements (including leading/trailing separators).
fn split_conf_list(s: &str, sep: char) -> Result<Vec<&str>, Error> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let bytes = s.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == sep as u8 {
            let piece = s[start..i].trim();
            if piece.is_empty() {
                return Err(Error::bad_data("empty list element"));
            }
            out.push(piece);
            start = i + 1;
        }
    }
    let piece = s[start..].trim();
    if piece.is_empty() {
        return Err(Error::bad_data("empty list element"));
    }
    out.push(piece);
    Ok(out)
}

fn parse_group_elem(
    elem: &str,
    out: &mut Vec<GroupEntry>,
    tuple: &mut usize,
    left_out: &mut bool,
    in_default: bool,
) -> Result<(), Error> {
    let mut rest = elem;
    let mut star = false;
    let mut ignore = false;
    let mut remove = false;

    loop {
        let Some(first) = rest.chars().next() else {
            return Err(Error::bad_data("prefix without group name"));
        };
        match first {
            '*' => {
                if star {
                    return Err(Error::bad_data("duplicate * prefix"));
                }
                star = true;
                rest = &rest[1..];
            }
            '?' => {
                if ignore {
                    return Err(Error::bad_data("duplicate ? prefix"));
                }
                ignore = true;
                rest = &rest[1..];
            }
            '-' => {
                if remove {
                    return Err(Error::bad_data("duplicate - prefix"));
                }
                remove = true;
                rest = &rest[1..];
            }
            'D' | 'd' => {
                // Only treat as DEFAULT if the entire remaining element matches.
                let lower = rest.to_ascii_lowercase();
                let expansion = match lower.as_str() {
                    "default" => Some(default_group_list()),
                    "default_suite_b" => Some("?secp256r1:?secp384r1"),
                    _ => None,
                };
                if let Some(expansion) = expansion {
                    if ignore || remove {
                        return Err(Error::bad_data("prefix not allowed on DEFAULT"));
                    }
                    let before = out.len();
                    parse_group_list_into(expansion, out, tuple, left_out, true)?;
                    if star {
                        // `*DEFAULT` makes the first group a key share if it was not
                        // already marked by the default list.
                        if let Some(first) = out.get_mut(before) {
                            first.share = true;
                        }
                    }
                    return Ok(());
                }
                break;
            }
            _ => break,
        }
    }

    if rest.is_empty() {
        return Err(Error::bad_data("prefix without group name"));
    }
    if rest.len() > 63 {
        return Err(Error::bad_data("group name too long"));
    }

    let name = group_by_name(rest);
    let Some(group) = name.and_then(engine::group) else {
        // Unknown names are mistakes, unless marked optional.
        let known = name.is_some() || is_openssl_known_unsupported_group(rest);
        // `DEFAULT` names some groups we lack, which the application did not ask for.
        *left_out |= known && !remove && !in_default;
        return if known || ignore || in_default {
            Ok(())
        } else {
            Err(Error::bad_data("unknown group"))
        };
    };

    if remove {
        out.retain(|entry| entry.group.name() != group.name());
        return Ok(());
    }

    // 3.5 ignores duplicates (including their key share prediction).
    if out.iter().any(|entry| entry.group.name() == group.name()) {
        return Ok(());
    }
    out.push(GroupEntry {
        group,
        share: star,
        tuple: *tuple,
    });
    Ok(())
}

/// Parse `SSL_CTX_set1_groups`'s NID array.  OpenSSL rejects duplicates and
/// empty lists here. All the groups form one tuple.
pub fn parse_group_nids(nids: &[core::ffi::c_int]) -> Result<ParsedGroups, Error> {
    let mut groups: Vec<&'static dyn SupportedKxGroup> = Vec::new();
    for (i, nid) in nids.iter().enumerate() {
        if nids[..i].contains(nid) {
            return Err(Error::bad_data("duplicate group"));
        }
        if let Some(group) = group_from_nid_if_known(*nid)? {
            groups.push(group);
        }
    }
    if groups.is_empty() {
        return Err(Error::bad_data("no usable group"));
    }
    Ok(ParsedGroups {
        tuples: vec![0; groups.len()],
        shares: Vec::new(),
        groups,
    })
}

/// A `KeyShareSelector` that uses a fixed bitmask of positions.
#[derive(Debug)]
struct FixedKeyShares(u64);

impl rustls::client::KeyShareSelector for FixedKeyShares {
    fn select_key_shares(
        &self,
        hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        if let Some(hint) = hint {
            return rustls::client::KeyShareSelection::new().with(hint);
        }
        if self.0 == 0 {
            // No explicit `*`: OpenSSL sends one key share for the first group.
            return rustls::client::KeyShareSelection::new().with(0);
        }
        let mut selection = rustls::client::KeyShareSelection::new();
        for (index, _) in supported.iter().enumerate() {
            if index < 64 && (self.0 & (1u64 << index)) != 0 {
                selection.insert(index);
            }
        }
        selection
    }
}

/// Return a static selector for the share positions.
pub fn key_share_selector(shares: &[usize]) -> &'static dyn rustls::client::KeyShareSelector {
    let mut mask = 0u64;
    for index in shares {
        if *index < 64 {
            mask |= 1u64 << *index;
        }
    }
    static CACHE: OnceLock<Mutex<HashMap<u64, &'static dyn rustls::client::KeyShareSelector>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(selector) = cache.get(&mask) {
        return *selector;
    }
    let selector: &'static dyn rustls::client::KeyShareSelector =
        Box::leak(Box::new(FixedKeyShares(mask)));
    cache.insert(mask, selector);
    selector
}

/// OpenSSL's digest NID for a signature scheme. 0 (`NID_undef`) for Ed25519.
pub fn sigalg_digest_nid(scheme: SignatureScheme) -> core::ffi::c_int {
    const SHA1: core::ffi::c_int = 64;
    const SHA256: core::ffi::c_int = 672;
    const SHA384: core::ffi::c_int = 673;
    const SHA512: core::ffi::c_int = 674;
    match scheme {
        SignatureScheme::RSA_PKCS1_SHA1 | SignatureScheme::ECDSA_SHA1_Legacy => SHA1,
        SignatureScheme::RSA_PKCS1_SHA256
        | SignatureScheme::ECDSA_NISTP256_SHA256
        | SignatureScheme::RSA_PSS_SHA256 => SHA256,
        SignatureScheme::RSA_PKCS1_SHA384
        | SignatureScheme::ECDSA_NISTP384_SHA384
        | SignatureScheme::RSA_PSS_SHA384 => SHA384,
        SignatureScheme::RSA_PKCS1_SHA512
        | SignatureScheme::ECDSA_NISTP521_SHA512
        | SignatureScheme::RSA_PSS_SHA512 => SHA512,
        _ => 0,
    }
}

/// The IANA name OpenSSL stores for a signature scheme.
pub fn sigalg_name(scheme: SignatureScheme) -> &'static CStr {
    match scheme {
        SignatureScheme::RSA_PKCS1_SHA1 => c"rsa_pkcs1_sha1",
        SignatureScheme::ECDSA_SHA1_Legacy => c"ecdsa_sha1",
        SignatureScheme::RSA_PKCS1_SHA256 => c"rsa_pkcs1_sha256",
        SignatureScheme::ECDSA_NISTP256_SHA256 => c"ecdsa_secp256r1_sha256",
        SignatureScheme::RSA_PKCS1_SHA384 => c"rsa_pkcs1_sha384",
        SignatureScheme::ECDSA_NISTP384_SHA384 => c"ecdsa_secp384r1_sha384",
        SignatureScheme::RSA_PKCS1_SHA512 => c"rsa_pkcs1_sha512",
        SignatureScheme::ECDSA_NISTP521_SHA512 => c"ecdsa_secp521r1_sha512",
        SignatureScheme::RSA_PSS_SHA256 => c"rsa_pss_rsae_sha256",
        SignatureScheme::RSA_PSS_SHA384 => c"rsa_pss_rsae_sha384",
        SignatureScheme::RSA_PSS_SHA512 => c"rsa_pss_rsae_sha512",
        SignatureScheme::ED25519 => c"ed25519",
        SignatureScheme::ED448 => c"ed448",
        _ => c"unknown",
    }
}

/// Whether our signer/verifier can actually do this scheme.
fn is_supported_sigalg(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::RSA_PKCS1_SHA256
            | SignatureScheme::RSA_PKCS1_SHA384
            | SignatureScheme::RSA_PKCS1_SHA512
            | SignatureScheme::RSA_PSS_SHA256
            | SignatureScheme::RSA_PSS_SHA384
            | SignatureScheme::RSA_PSS_SHA512
            | SignatureScheme::ECDSA_NISTP256_SHA256
            | SignatureScheme::ECDSA_NISTP384_SHA384
            | SignatureScheme::ECDSA_NISTP521_SHA512
            | SignatureScheme::ED25519
    )
}

fn sigalg_by_iana_name(name: &str) -> Option<SignatureScheme> {
    let lower = name.to_ascii_lowercase();
    Some(match lower.as_str() {
        "ecdsa_secp256r1_sha256" | "ecdsa+sha256" => SignatureScheme::ECDSA_NISTP256_SHA256,
        "ecdsa_secp384r1_sha384" | "ecdsa+sha384" => SignatureScheme::ECDSA_NISTP384_SHA384,
        "ecdsa_secp521r1_sha512" | "ecdsa+sha512" => SignatureScheme::ECDSA_NISTP521_SHA512,
        "ed25519" => SignatureScheme::ED25519,
        "ed448" => SignatureScheme::ED448,
        "rsa_pss_rsae_sha256" | "pss+sha256" => SignatureScheme::RSA_PSS_SHA256,
        "rsa_pss_rsae_sha384" | "pss+sha384" => SignatureScheme::RSA_PSS_SHA384,
        "rsa_pss_rsae_sha512" | "pss+sha512" => SignatureScheme::RSA_PSS_SHA512,
        "rsa_pkcs1_sha256" | "rsa+sha256" => SignatureScheme::RSA_PKCS1_SHA256,
        "rsa_pkcs1_sha384" | "rsa+sha384" => SignatureScheme::RSA_PKCS1_SHA384,
        "rsa_pkcs1_sha512" | "rsa+sha512" => SignatureScheme::RSA_PKCS1_SHA512,
        "rsa_pkcs1_sha1" | "rsa+sha1" => SignatureScheme::RSA_PKCS1_SHA1,
        "ecdsa_sha1" | "ecdsa+sha1" => SignatureScheme::ECDSA_SHA1_Legacy,
        _ => return None,
    })
}

/// Names OpenSSL has in its sigalg table, even when we cannot do them.
fn sigalg_is_openssl_known(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "ed448"
            | "rsa_pss_pss_sha256"
            | "rsa_pss_pss_sha384"
            | "rsa_pss_pss_sha512"
            | "dsa_sha1"
            | "dsa_sha256"
            | "dsa_sha384"
            | "dsa_sha512"
            | "rsa_pkcs1_sha1"
            | "rsa_pkcs1_sha224"
            | "ecdsa_sha1"
            | "ecdsa_sha224"
            | "ecdsa_brainpoolp256r1tls13_sha256"
            | "ecdsa_brainpoolp384r1tls13_sha384"
            | "ecdsa_brainpoolp512r1tls13_sha512"
            | "ecdsa_brainpoolp256r1_sha256"
            | "ecdsa_brainpoolp384r1_sha384"
            | "ecdsa_brainpoolp512r1_sha512"
            | "gost2012_256"
            | "gost2012_512"
            | "gost2001_gost94"
            | "gostr34102012_256"
            | "gostr34102012_512"
            | "mldsa44"
            | "mldsa65"
            | "mldsa87"
            | "rsa+sha1"
            | "rsa+sha224"
            | "ecdsa+sha1"
            | "ecdsa+sha224"
            | "dsa+sha1"
            | "dsa+sha224"
            | "dsa+sha256"
            | "dsa+sha384"
            | "dsa+sha512"
    )
}

/// Spell the `pubkey+digest` form, which OpenSSL reads loosely, the way our tables do.
/// Anything else is returned unchanged.
fn canonical_sigalg_name(name: &str) -> String {
    let Some((left, right)) = name.split_once('+') else {
        return name.to_string();
    };
    let (mut key, mut digest) = (None, None);
    for part in [left, right] {
        match part.to_ascii_uppercase().as_str() {
            "RSA" => key = Some("rsa"),
            "RSA-PSS" | "PSS" => key = Some("pss"),
            "DSA" => key = Some("dsa"),
            "ECDSA" => key = Some("ecdsa"),
            // object names, so the case matters
            _ => {
                digest = ["sha1", "sha224", "sha256", "sha384", "sha512"]
                    .into_iter()
                    .find(|d| part == *d || part == d.to_ascii_uppercase())
            }
        }
    }
    match (key, digest) {
        (Some(key), Some(digest)) => format!("{key}+{digest}"),
        _ => "unknown".to_string(),
    }
}

/// Parse OpenSSL's colon-separated signature algorithm list.
///
/// As for groups, algorithms which OpenSSL has and we do not (SHA-1, Ed448, ML-DSA, ...)
/// are left out, as long as some algorithm remains.
pub fn parse_sigalg_list(input: &str) -> Result<Vec<SignatureScheme>, Error> {
    let mut out: Vec<SignatureScheme> = Vec::new();
    for elem in split_conf_list(input.trim(), ':')? {
        let (ignore_unknown, name) = match elem.strip_prefix('?') {
            Some(rest) => (true, rest),
            None => (false, elem),
        };
        let name = canonical_sigalg_name(name);
        let name = name.as_str();
        match sigalg_by_iana_name(name) {
            Some(scheme) => {
                if is_supported_sigalg(scheme) && !out.contains(&scheme) {
                    out.push(scheme);
                }
            }
            None if ignore_unknown || sigalg_is_openssl_known(name) => {}
            None => return Err(Error::bad_data("unknown signature algorithm")),
        }
    }
    if out.is_empty() {
        return Err(Error::not_supported(
            "no signature algorithm in the list is supported",
        ));
    }
    Ok(out)
}

/// Parse `SSL_CTX_set1_sigalgs`'s array of (digest NID, key type NID) pairs.
pub fn parse_sigalg_nids(nids: &[core::ffi::c_int]) -> Result<Vec<SignatureScheme>, Error> {
    if nids.is_empty() || nids.len() % 2 != 0 {
        return Err(Error::bad_data("bad sigalgs length"));
    }
    let mut out = Vec::new();
    for pair in nids.chunks(2) {
        let (md, pk) = (pair[0], pair[1]);
        let scheme = match (md, pk) {
            (672, 6) => SignatureScheme::RSA_PKCS1_SHA256,
            (673, 6) => SignatureScheme::RSA_PKCS1_SHA384,
            (674, 6) => SignatureScheme::RSA_PKCS1_SHA512,
            (672, 912) => SignatureScheme::RSA_PSS_SHA256,
            (673, 912) => SignatureScheme::RSA_PSS_SHA384,
            (674, 912) => SignatureScheme::RSA_PSS_SHA512,
            (672, 408) => SignatureScheme::ECDSA_NISTP256_SHA256,
            (673, 408) => SignatureScheme::ECDSA_NISTP384_SHA384,
            (674, 408) => SignatureScheme::ECDSA_NISTP521_SHA512,
            // SHA-1 and SHA-224 with RSA, DSA or ECDSA, and Ed25519 by its key NID.
            (0, 1087) => SignatureScheme::ED25519,
            (64 | 675, 6 | 912 | 408 | 116) | (672..=674, 116) => continue,
            _ => {
                return Err(Error::not_supported(
                    "SSL_CTX_set1_sigalgs digest or key type",
                ))
            }
        };
        if !out.contains(&scheme) {
            out.push(scheme);
        }
    }
    if out.is_empty() {
        return Err(Error::not_supported("no usable signature algorithm"));
    }
    Ok(out)
}

/// `SSL_CTX_set_tlsext_status_cb` callback shape.
pub type StatusCb = Option<
    unsafe extern "C" fn(ssl: *mut crate::Ssl, arg: *mut core::ffi::c_void) -> core::ffi::c_int,
>;

/// `SSL_R_CLIENTHELLO_TLSEXT`, OpenSSL's reason when the server's status callback fails.
pub const CLIENTHELLO_TLSEXT: core::ffi::c_int = 226;

const SSL_TLSEXT_ERR_OK: core::ffi::c_int = 0;
const SSL_TLSEXT_ERR_NOACK: core::ffi::c_int = 3;

/// The OCSP stapling callback of one connection, and its argument.
#[derive(Clone, Copy, Debug)]
pub struct StatusCallback {
    pub cb: StatusCb,
    pub arg: *mut core::ffi::c_void,
}

// The application's pointers, which OpenSSL also uses from any thread.
unsafe impl Send for StatusCallback {}
unsafe impl Sync for StatusCallback {}

impl StatusCallback {
    /// Ask a server's callback for the OCSP response to staple to `end_entity`.
    ///
    /// No borrow of the `SSL` may be held. An error means the handshake must fail.
    pub fn staple(&self, end_entity: &[u8]) -> Result<Option<Vec<u8>>, ()> {
        let Some(cb) = self.cb else {
            return Ok(None);
        };
        let ptr = SslCallbackContext::ssl_ptr();
        let ssl = crate::ffi::clone_arc(ptr).ok_or(())?;
        {
            let mut ssl = ssl.get_mut();
            // As OpenSSL does, so that `SSL_get_certificate` names the certificate to staple.
            ssl.auth_keys.select_current_cert(end_entity);
            ssl.ocsp_resp.clear();
        }
        match unsafe { cb(ptr, self.arg) } {
            SSL_TLSEXT_ERR_OK => {
                let response = ssl.get().ocsp_resp.to_vec();
                Ok((!response.is_empty()).then_some(response))
            }
            SSL_TLSEXT_ERR_NOACK => Ok(None),
            _ => {
                ssl.get_mut().status_failed = true;
                Err(())
            }
        }
    }

    /// Give a client, which asked for it, the stapled response (empty for none).
    ///
    /// Returns what the callback said: positive to accept, zero for a bad response and
    /// negative for an internal error.
    pub fn check(&self, response: &[u8]) -> core::ffi::c_int {
        let ptr = SslCallbackContext::ssl_ptr();
        let Some(ssl) = crate::ffi::clone_arc(ptr) else {
            return -1;
        };
        if !ssl.get_mut().ocsp_resp.copy_from(response) {
            return -1;
        }
        match self.cb {
            Some(cb) => unsafe { cb(ptr, self.arg) },
            None => 1,
        }
    }
}

/// Owns an OpenSSL-allocated byte buffer (for `SSL_set_tlsext_status_ocsp_resp`).
pub struct OwnedOsslBuf {
    ptr: *mut core::ffi::c_uchar,
    len: usize,
}

impl Default for OwnedOsslBuf {
    fn default() -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            len: 0,
        }
    }
}

impl OwnedOsslBuf {
    pub fn clear(&mut self) {
        if !self.ptr.is_null() {
            unsafe { openssl_sys::OPENSSL_free(self.ptr as *mut core::ffi::c_void) };
        }
        self.ptr = core::ptr::null_mut();
        self.len = 0;
    }

    pub fn take_raw(&mut self, ptr: *mut core::ffi::c_uchar, len: usize) {
        self.clear();
        self.ptr = ptr;
        self.len = len;
    }

    pub fn get(&self) -> (*mut core::ffi::c_uchar, usize) {
        (self.ptr, self.len)
    }

    pub fn to_vec(&self) -> Vec<u8> {
        if self.ptr.is_null() {
            return Vec::new();
        }
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }.to_vec()
    }

    pub fn copy_from(&mut self, data: &[u8]) -> bool {
        self.clear();
        if data.is_empty() {
            return true;
        }
        let ptr = unsafe { openssl_sys::CRYPTO_malloc(data.len(), c"ctrl_support.rs".as_ptr(), 0) }
            as *mut u8;
        if ptr.is_null() {
            return false;
        }
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len()) };
        self.take_raw(ptr, data.len());
        true
    }
}

impl Drop for OwnedOsslBuf {
    fn drop(&mut self) {
        self.clear();
    }
}

/// The groups our engine implements, as OpenSSL names them and in its order (by
/// IANA number), for `SSL_CTX_get0_implemented_groups`.
pub fn implemented_group_names(all: bool, tls13: bool) -> Vec<&'static CStr> {
    /// The group, its name, its other name, and whether it needs TLS1.3.
    const NAMES: [(NamedGroup, &CStr, Option<&CStr>, bool); 10] = [
        (NamedGroup::secp256r1, c"secp256r1", Some(c"P-256"), false),
        (NamedGroup::secp384r1, c"secp384r1", Some(c"P-384"), false),
        (NamedGroup::secp521r1, c"secp521r1", Some(c"P-521"), false),
        (NamedGroup::X25519, c"x25519", None, false),
        (NamedGroup::MLKEM512, c"MLKEM512", None, true),
        (NamedGroup::MLKEM768, c"MLKEM768", None, true),
        (NamedGroup::MLKEM1024, c"MLKEM1024", None, true),
        (
            NamedGroup::secp256r1MLKEM768,
            c"SecP256r1MLKEM768",
            None,
            true,
        ),
        (NamedGroup::X25519MLKEM768, c"X25519MLKEM768", None, true),
        (
            NamedGroup::secp384r1MLKEM1024,
            c"SecP384r1MLKEM1024",
            None,
            true,
        ),
    ];
    NAMES
        .into_iter()
        .filter(|(group, _, _, needs_tls13)| {
            (tls13 || !needs_tls13) && engine::group(*group).is_some()
        })
        .flat_map(|(_, name, other, _)| [Some(name), other.filter(|_| all)])
        .flatten()
        .collect()
}

/// What OpenSSL looks at in a client hello, and rustls does not show.
#[derive(Debug, Default, PartialEq)]
pub struct HelloInfo {
    /// `supported_versions` lists TLS1.3.
    pub offers_tls13: bool,
    /// The groups the client sent a key share for.
    pub key_shares: Vec<u16>,
    /// The client asked for a stapled OCSP response.
    pub wants_ocsp: bool,
}

impl HelloInfo {
    /// Read the client hello at the start of `records`, which rustls has already accepted.
    pub fn parse(records: &[u8]) -> Self {
        let mut message = Vec::new();
        let mut rest = Reader(records);
        // handshake records, whose payloads may split the message anywhere
        while let (Some(22), Some(_version), Some(payload)) =
            (rest.u8(), rest.u16(), rest.vector16())
        {
            message.extend_from_slice(payload);
        }
        Self::parse_message(&message).unwrap_or_default()
    }

    fn parse_message(message: &[u8]) -> Option<Self> {
        let mut message = Reader(message);
        if message.u8()? != 1 {
            return None;
        }
        let len = message.take(3)?;
        let len = usize::from(len[0]) << 16 | usize::from(len[1]) << 8 | usize::from(len[2]);
        let mut body = Reader(message.take(len)?);
        body.take(2 + 32)?; // version and random
        body.vector8()?; // session id
        body.vector16()?; // cipher suites
        body.vector8()?; // compression methods

        let mut out = Self::default();
        let mut extensions = Reader(body.vector16()?);
        while let (Some(typ), Some(data)) = (extensions.u16(), extensions.vector16()) {
            let mut data = Reader(data);
            match typ {
                // status_request, of type ocsp
                5 => out.wants_ocsp = data.u8() == Some(1),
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
mod hello_tests {
    use super::HelloInfo;

    #[test]
    fn reads_a_client_hello_split_over_records() {
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        let extensions: &[u8] = &[
            0, 5, 0, 5, 1, 0, 0, 0, 0, // status_request
            0, 43, 0, 5, 4, 3, 4, 3, 3, // supported_versions
            0, 51, 0, 7, 0, 5, 0, 29, 0, 1, 9, // key_share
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
        let expected = HelloInfo {
            offers_tls13: true,
            key_shares: vec![29],
            wants_ocsp: true,
        };
        assert_eq!(HelloInfo::parse(&records), expected);
        assert_eq!(HelloInfo::parse(&records[..30]), HelloInfo::default());
    }
}
