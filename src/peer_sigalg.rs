//! Which signature schemes may sign a handshake with a key, for TLS 1.2 and TLS 1.3. This is the
//! check that OpenSSL's `tls12_check_peer_sigalg` (ssl/t1_lib.c) makes before the signature is
//! verified. Our verifier applies it to every peer signature, whether the key is in a certificate or
//! is a raw public key. The schemes are named by their TLS code points.

use crate::evp_pkey::EvpPkey;

/// The kinds of public key that can sign a handshake, as OpenSSL tells them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// rsaEncryption.
    Rsa,
    /// id-RSASSA-PSS: only the RSA-PSS schemes for certificates of that kind.
    RsaPss,
    /// An EC key, with its TLS group id (23, 24 or 25), or 0 for another curve.
    Ec(u16),
    Ed25519,
    /// DSA and every other kind: no scheme may use it.
    Other,
}

/// The kind of key of an `EvpPkey`.
pub fn kind_of(key: &EvpPkey) -> KeyKind {
    if key.is_rsa_pss() {
        return KeyKind::RsaPss;
    }
    match key.algorithm() {
        rustls::SignatureAlgorithm::RSA => KeyKind::Rsa,
        rustls::SignatureAlgorithm::ECDSA => KeyKind::Ec(key.curve().unwrap_or(0)),
        rustls::SignatureAlgorithm::ED25519 => KeyKind::Ed25519,
        _ => KeyKind::Other,
    }
}

/// What a code point signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    /// RSASSA-PKCS1-v1_5.
    Pkcs1,
    /// RSA-PSS for an RSA key (rsa_pss_rsae_*).
    PssRsae,
    /// RSA-PSS for an RSA-PSS key (rsa_pss_pss_*).
    PssPss,
    /// ECDSA, with the group it needs, or `None` when the code point does not name one.
    Ecdsa(Option<u16>),
    Ed25519,
    Dsa,
    /// A code point that this library does not know.
    Unknown,
}

/// The family of a code point, and whether its hash is SHA-1 or SHA-224.
fn classify(code: u16) -> (Family, Option<u8>) {
    match code {
        0x0201 => (Family::Pkcs1, Some(1)),
        0x0202 => (Family::Dsa, Some(1)),
        0x0203 => (Family::Ecdsa(None), Some(1)),
        0x0301 => (Family::Pkcs1, Some(224)),
        0x0302 => (Family::Dsa, Some(224)),
        0x0303 => (Family::Ecdsa(None), Some(224)),
        0x0401 | 0x0501 | 0x0601 => (Family::Pkcs1, None),
        0x0402 | 0x0502 | 0x0602 => (Family::Dsa, None),
        0x0403 => (Family::Ecdsa(Some(23)), None),
        0x0503 => (Family::Ecdsa(Some(24)), None),
        0x0603 => (Family::Ecdsa(Some(25)), None),
        0x0804..=0x0806 => (Family::PssRsae, None),
        0x0807 => (Family::Ed25519, None),
        0x0809..=0x080b => (Family::PssPss, None),
        _ => (Family::Unknown, None),
    }
}

/// Whether the scheme with this code point may sign a handshake, with a key of this kind. TLS 1.3
/// refuses PKCS#1 v1.5, DSA and SHA-1 or SHA-224, and an RSA key signs with RSA-PSS only there, as
/// OpenSSL converts it. An RSA-PSS key signs with rsa_pss_pss_* only, and a plain RSA key never with
/// rsa_pss_pss_*. An ECDSA scheme needs an EC key, and in TLS 1.3 the key's own curve.
pub fn scheme_fits_key(tls13: bool, code: u16, key: KeyKind) -> bool {
    let (family, weak_hash) = classify(code);
    if tls13 && (weak_hash.is_some() || matches!(family, Family::Pkcs1 | Family::Dsa)) {
        return false;
    }
    match (family, key) {
        (Family::Pkcs1 | Family::PssRsae, KeyKind::Rsa) => true,
        (Family::PssPss, KeyKind::RsaPss) => true,
        (Family::Ecdsa(wanted), KeyKind::Ec(have)) => match (tls13, wanted) {
            (true, Some(wanted)) => wanted == have,
            _ => true,
        },
        (Family::Ed25519, KeyKind::Ed25519) => true,
        _ => false,
    }
}

/// Whether the scheme's hash is SHA-1, which OpenSSL lets through a list that does not name it, unless
/// the connection is strict.
pub fn is_sha1(code: u16) -> bool {
    classify(code).1 == Some(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::evp_scheme;
    use rustls::SignatureScheme;
    use std::ffi::c_int;

    use openssl_sys::{
        EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_id, EVP_PKEY_CTX_set_ec_paramgen_curve_nid,
        EVP_PKEY_CTX_set_rsa_keygen_bits, EVP_PKEY_keygen, EVP_PKEY_keygen_init,
    };
    use std::ptr;

    extern "C" {
        fn ERR_peek_error() -> std::ffi::c_ulong;
        fn ERR_clear_error();
    }

    /// A key of the given type, made by OpenSSL. `bits` is the RSA size, or the NID of the curve.
    unsafe fn keygen(id: c_int, bits: c_int) -> *mut openssl_sys::EVP_PKEY {
        let ctx = EVP_PKEY_CTX_new_id(id, ptr::null_mut());
        assert!(!ctx.is_null());
        assert_eq!(EVP_PKEY_keygen_init(ctx), 1);
        if id == openssl_sys::EVP_PKEY_RSA {
            assert_eq!(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits), 1);
        } else {
            assert_eq!(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, bits), 1);
        }
        let mut key = ptr::null_mut();
        assert_eq!(EVP_PKEY_keygen(ctx, &mut key), 1);
        EVP_PKEY_CTX_free(ctx);
        key
    }

    const RSA_PKCS1_SHA256: u16 = 0x0401;
    const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    const RSA_PSS_PSS_SHA256: u16 = 0x0809;
    const ECDSA_P256_SHA256: u16 = 0x0403;
    const ECDSA_P384_SHA384: u16 = 0x0503;
    const ECDSA_SHA1: u16 = 0x0203;

    /// A key from OpenSSL, owned by the returned value.
    fn generated(pointer: *mut openssl_sys::EVP_PKEY) -> EvpPkey {
        assert!(!pointer.is_null(), "key generation");
        EvpPkey::from_donated(pointer)
    }

    /// The DER length of the element that starts at `at`, and the offset of its content.
    fn element(der: &[u8], at: usize) -> (usize, usize) {
        let first = der[at + 1];
        if first < 0x80 {
            (2 + usize::from(first), 2)
        } else {
            let width = usize::from(first & 0x7f);
            let mut len = 0usize;
            for byte in &der[at + 2..at + 2 + width] {
                len = (len << 8) | usize::from(*byte);
            }
            (2 + width + len, 2 + width)
        }
    }

    /// A DER element with a short or long length.
    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 128 {
            out.push(content.len() as u8);
        } else {
            let length = content.len().to_be_bytes();
            let skip = length.iter().take_while(|byte| **byte == 0).count();
            out.push(0x80 | (length.len() - skip) as u8);
            out.extend_from_slice(&length[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    /// The same public key under id-RSASSA-PSS with no parameters, as a SubjectPublicKeyInfo.
    fn rsa_pss_spki(rsa_spki: &[u8]) -> Vec<u8> {
        let (_, outer) = element(rsa_spki, 0);
        let (algorithm, _) = element(rsa_spki, outer);
        let key_at = outer + algorithm;
        let (key, _) = element(rsa_spki, key_at);
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
        let mut body = der(0x30, &der(0x06, &oid));
        body.extend_from_slice(&rsa_spki[key_at..key_at + key]);
        der(0x30, &body)
    }

    #[test]
    fn tls13_refuses_pkcs1_sha1_and_dsa() {
        assert!(!scheme_fits_key(true, RSA_PKCS1_SHA256, KeyKind::Rsa));
        assert!(!scheme_fits_key(true, 0x0201, KeyKind::Rsa));
        assert!(!scheme_fits_key(true, 0x0301, KeyKind::Rsa));
        assert!(!scheme_fits_key(true, 0x0402, KeyKind::Other));
        assert!(!scheme_fits_key(true, ECDSA_SHA1, KeyKind::Ec(23)));
        assert!(scheme_fits_key(false, RSA_PKCS1_SHA256, KeyKind::Rsa));
        assert!(scheme_fits_key(false, ECDSA_SHA1, KeyKind::Ec(23)));
    }

    #[test]
    fn only_rsa_schemes_for_an_rsa_key() {
        // An RSA key never signs with an ECDSA scheme, whatever the library would do with it.
        assert!(!scheme_fits_key(true, ECDSA_P256_SHA256, KeyKind::Rsa));
        assert!(!scheme_fits_key(false, ECDSA_P256_SHA256, KeyKind::Rsa));
        assert!(!scheme_fits_key(false, RSA_PKCS1_SHA256, KeyKind::Ec(23)));
        assert!(!scheme_fits_key(
            false,
            RSA_PSS_RSAE_SHA256,
            KeyKind::Ec(23)
        ));
        assert!(!scheme_fits_key(false, RSA_PKCS1_SHA256, KeyKind::Ed25519));
    }

    #[test]
    fn pss_schemes_match_the_key_kind() {
        // rsa_pss_pss_* is only for an RSA-PSS key, and rsa_pss_rsae_* is not for one.
        assert!(!scheme_fits_key(true, RSA_PSS_PSS_SHA256, KeyKind::Rsa));
        assert!(!scheme_fits_key(false, RSA_PSS_PSS_SHA256, KeyKind::Rsa));
        assert!(!scheme_fits_key(true, RSA_PSS_RSAE_SHA256, KeyKind::RsaPss));
        assert!(!scheme_fits_key(false, RSA_PKCS1_SHA256, KeyKind::RsaPss));
        assert!(scheme_fits_key(true, RSA_PSS_PSS_SHA256, KeyKind::RsaPss));
        assert!(scheme_fits_key(true, RSA_PSS_RSAE_SHA256, KeyKind::Rsa));
        assert!(scheme_fits_key(false, RSA_PSS_RSAE_SHA256, KeyKind::Rsa));
    }

    #[test]
    fn tls13_ecdsa_needs_the_keys_curve() {
        assert!(scheme_fits_key(true, ECDSA_P256_SHA256, KeyKind::Ec(23)));
        assert!(!scheme_fits_key(true, ECDSA_P256_SHA256, KeyKind::Ec(24)));
        assert!(!scheme_fits_key(true, ECDSA_P384_SHA384, KeyKind::Ec(23)));
        assert!(scheme_fits_key(false, ECDSA_P384_SHA384, KeyKind::Ec(23)));
    }

    #[test]
    fn unknown_code_points_and_other_keys_are_refused() {
        assert!(!scheme_fits_key(false, 0x0808, KeyKind::Ed25519));
        assert!(!scheme_fits_key(false, 0x7777, KeyKind::Rsa));
        assert!(!scheme_fits_key(false, RSA_PKCS1_SHA256, KeyKind::Other));
    }

    /// The decision with real keys: a real signature by each key, and what the key kind says of it.
    #[test]
    #[cfg_attr(miri, ignore = "calls libcrypto, which Miri does not run")]
    fn real_keys_and_signatures() {
        // SAFETY: the context and the key come from OpenSSL here, and each is checked as it is made.
        let rsa = generated(unsafe { keygen(openssl_sys::EVP_PKEY_RSA, 2048) });
        let ec = generated(unsafe {
            keygen(openssl_sys::EVP_PKEY_EC, openssl_sys::NID_X9_62_prime256v1)
        });
        let rsa_spki = rsa.subject_public_key_info();
        let pss = EvpPkey::from_public_key_info(&rsa_pss_spki(&rsa_spki))
            .expect("an RSA-PSS key from the RSA key's bits");
        let rsa_public = EvpPkey::from_public_key_info(&rsa_spki).unwrap();
        let ec_public = EvpPkey::from_public_key_info(&ec.subject_public_key_info()).unwrap();
        assert_eq!(kind_of(&rsa_public), KeyKind::Rsa);
        assert_eq!(kind_of(&pss), KeyKind::RsaPss);
        assert_eq!(kind_of(&ec_public), KeyKind::Ec(23));

        let message = b"a handshake to sign";
        let pkcs1 = rsa
            .sign(
                evp_scheme(SignatureScheme::RSA_PKCS1_SHA256)
                    .unwrap()
                    .as_ref(),
                message,
            )
            .unwrap();
        let pss_rsae = rsa
            .sign(
                evp_scheme(SignatureScheme::RSA_PSS_SHA256)
                    .unwrap()
                    .as_ref(),
                message,
            )
            .unwrap();
        let ec_sig = ec
            .sign(
                evp_scheme(SignatureScheme::ECDSA_NISTP256_SHA256)
                    .unwrap()
                    .as_ref(),
                message,
            )
            .unwrap();

        // The library verifies a PKCS#1 signature under the ECDSA label. The scheme check refuses
        // that before the signature is checked.
        let ecdsa_label = evp_scheme(SignatureScheme::ECDSA_NISTP256_SHA256).unwrap();
        assert!(rsa_public.verify(ecdsa_label.as_ref(), message, &pkcs1));
        assert!(!scheme_fits_key(
            false,
            ECDSA_P256_SHA256,
            kind_of(&rsa_public)
        ));
        // A valid PKCS#1 signature is accepted in TLS 1.2 and refused in TLS 1.3.
        assert!(rsa_public.verify(
            evp_scheme(SignatureScheme::RSA_PKCS1_SHA256)
                .unwrap()
                .as_ref(),
            message,
            &pkcs1
        ));
        assert!(!scheme_fits_key(
            true,
            RSA_PKCS1_SHA256,
            kind_of(&rsa_public)
        ));
        assert!(scheme_fits_key(
            false,
            RSA_PKCS1_SHA256,
            kind_of(&rsa_public)
        ));
        // A plain RSA key does not take rsa_pss_pss_*, and an RSA-PSS key does not take rsa_pss_rsae_*.
        assert!(!scheme_fits_key(
            true,
            RSA_PSS_PSS_SHA256,
            kind_of(&rsa_public)
        ));
        assert!(!scheme_fits_key(true, RSA_PSS_RSAE_SHA256, kind_of(&pss)));
        assert!(scheme_fits_key(
            true,
            RSA_PSS_RSAE_SHA256,
            kind_of(&rsa_public)
        ));
        assert!(!pss_rsae.is_empty() && !ec_sig.is_empty());
        assert!(scheme_fits_key(
            true,
            ECDSA_P256_SHA256,
            kind_of(&ec_public)
        ));
        assert!(!scheme_fits_key(
            true,
            ECDSA_P256_SHA256,
            kind_of(&rsa_public)
        ));
        assert!(is_sha1(ECDSA_SHA1));
        assert!(!is_sha1(RSA_PKCS1_SHA256));
        // SAFETY: no pointers.
        unsafe { ERR_clear_error() };
        assert_eq!(unsafe { ERR_peek_error() }, 0);
    }
}
