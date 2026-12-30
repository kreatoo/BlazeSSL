use core::ffi::{c_int, CStr};
use openssl_sys::{
    NID_X9_62_id_ecPublicKey, NID_X9_62_prime256v1, NID_rsaEncryption, NID_rsassaPss,
    NID_secp384r1, NID_secp521r1, NID_ED25519, NID_ED448, NID_X25519, NID_X448,
};

use rustls::crypto::kx::NamedGroup;
use rustls::crypto::SignatureScheme;
use rustls::error::AlertDescription;

use crate::ctrl_support::is_rsa_pss_pss;

pub fn alert_desc_to_long_string(value: c_int) -> &'static CStr {
    match AlertDescription::from(value as u8) {
        AlertDescription::CloseNotify => c"close notify",
        AlertDescription::UnexpectedMessage => c"unexpected message",
        AlertDescription::BadRecordMac => c"bad record mac",
        AlertDescription::DecryptionFailed => c"decryption failed",
        AlertDescription::RecordOverflow => c"record overflow",
        AlertDescription::DecompressionFailure => c"decompression failure",
        AlertDescription::HandshakeFailure => c"handshake failure",
        AlertDescription::NoCertificate => c"no certificate",
        AlertDescription::BadCertificate => c"bad certificate",
        AlertDescription::UnsupportedCertificate => c"unsupported certificate",
        AlertDescription::CertificateRevoked => c"certificate revoked",
        AlertDescription::CertificateExpired => c"certificate expired",
        AlertDescription::CertificateUnknown => c"certificate unknown",
        AlertDescription::IllegalParameter => c"illegal parameter",
        AlertDescription::UnknownCa => c"unknown CA",
        AlertDescription::AccessDenied => c"access denied",
        AlertDescription::DecodeError => c"decode error",
        AlertDescription::DecryptError => c"decrypt error",
        AlertDescription::ExportRestriction => c"export restriction",
        AlertDescription::ProtocolVersion => c"protocol version",
        AlertDescription::InsufficientSecurity => c"insufficient security",
        AlertDescription::InternalError => c"internal error",
        AlertDescription::UserCanceled => c"user canceled",
        AlertDescription::NoRenegotiation => c"no renegotiation",
        AlertDescription::UnsupportedExtension => c"unsupported extension",
        AlertDescription::CertificateUnobtainable => c"certificate unobtainable",
        AlertDescription::UnrecognizedName => c"unrecognized name",
        AlertDescription::BadCertificateStatusResponse => c"bad certificate status response",
        AlertDescription::BadCertificateHashValue => c"bad certificate hash value",
        AlertDescription::UnknownPskIdentity => c"unknown PSK identity",
        AlertDescription::NoApplicationProtocol => c"no application protocol",
        #[cfg(ossl_abi = "4")]
        AlertDescription::EncryptedClientHelloRequired => c"ECH required",
        // these are not supported by openssl:
        // AlertDescription::InappropriateFallback => c"inappropriate fallback",
        // AlertDescription::MissingExtension => c"missing extension",
        // AlertDescription::CertificateRequired => c"certificate required",
        _ => c"unknown",
    }
}

pub fn alert_desc_to_short_string(value: c_int) -> &'static CStr {
    match AlertDescription::from(value as u8) {
        AlertDescription::CloseNotify => c"CN",
        AlertDescription::UnexpectedMessage => c"UM",
        AlertDescription::BadRecordMac => c"BM",
        AlertDescription::DecryptionFailed => c"DC",
        AlertDescription::RecordOverflow => c"RO",
        AlertDescription::DecompressionFailure => c"DF",
        AlertDescription::HandshakeFailure => c"HF",
        AlertDescription::NoCertificate => c"NC",
        AlertDescription::BadCertificate => c"BC",
        AlertDescription::UnsupportedCertificate => c"UC",
        AlertDescription::CertificateRevoked => c"CR",
        AlertDescription::CertificateExpired => c"CE",
        AlertDescription::CertificateUnknown => c"CU",
        AlertDescription::IllegalParameter => c"IP",
        AlertDescription::UnknownCa => c"CA",
        AlertDescription::AccessDenied => c"AD",
        AlertDescription::DecodeError => c"DE",
        AlertDescription::DecryptError => c"CY",
        AlertDescription::ExportRestriction => c"ER",
        AlertDescription::ProtocolVersion => c"PV",
        AlertDescription::InsufficientSecurity => c"IS",
        AlertDescription::InternalError => c"IE",
        AlertDescription::UserCanceled => c"US",
        AlertDescription::NoRenegotiation => c"NR",
        AlertDescription::UnsupportedExtension => c"UE",
        AlertDescription::CertificateUnobtainable => c"CO",
        AlertDescription::UnrecognizedName => c"UN",
        AlertDescription::BadCertificateStatusResponse => c"BR",
        AlertDescription::BadCertificateHashValue => c"BH",
        AlertDescription::UnknownPskIdentity => c"UP",
        // these are not supported by openssl:
        // AlertDescription::NoApplicationProtocol => c"no application protocol",
        // AlertDescription::InappropriateFallback => c"inappropriate fallback",
        // AlertDescription::MissingExtension => c"missing extension",
        // AlertDescription::CertificateRequired => c"certificate required",
        #[cfg(ossl_abi = "4")]
        AlertDescription::EncryptedClientHelloRequired => c"RR",
        _ => c"UK",
    }
}

pub fn alert_level_to_short_string(value: u8) -> &'static CStr {
    match value {
        1 => c"W",
        2 => c"F",
        _ => c"U",
    }
}

pub fn alert_level_to_long_string(value: u8) -> &'static CStr {
    match value {
        1 => c"warning",
        2 => c"fatal",
        _ => c"unknown",
    }
}

pub fn sig_scheme_to_type_nid(scheme: SignatureScheme) -> Option<c_int> {
    match scheme {
        _ if is_rsa_pss_pss(scheme) => Some(NID_rsassaPss),
        SignatureScheme::RSA_PKCS1_SHA256
        | SignatureScheme::RSA_PKCS1_SHA384
        | SignatureScheme::RSA_PKCS1_SHA512 => Some(NID_rsaEncryption),
        SignatureScheme::RSA_PSS_SHA256
        | SignatureScheme::RSA_PSS_SHA384
        | SignatureScheme::RSA_PSS_SHA512 => Some(NID_rsassaPss),
        SignatureScheme::ECDSA_NISTP256_SHA256
        | SignatureScheme::ECDSA_NISTP384_SHA384
        | SignatureScheme::ECDSA_NISTP521_SHA512 => Some(NID_X9_62_id_ecPublicKey),
        SignatureScheme::ED25519 => Some(NID_ED25519),
        SignatureScheme::ED448 => Some(NID_ED448),
        // Omitted: SHA1 legacy schemes.
        _ => None,
    }
}

pub fn named_group_to_tls_name(id: NamedGroup) -> Option<&'static CStr> {
    Some(match id {
        NamedGroup::secp256r1 => c"secp256r1",
        NamedGroup::secp384r1 => c"secp384r1",
        NamedGroup::secp521r1 => c"secp521r1",
        NamedGroup::X25519 => c"x25519",
        NamedGroup::X448 => c"x448",
        NamedGroup::FFDHE2048 => c"ffdhe2048",
        NamedGroup::FFDHE3072 => c"ffdhe3072",
        NamedGroup::FFDHE4096 => c"ffdhe4096",
        NamedGroup::FFDHE6144 => c"ffdhe6144",
        NamedGroup::FFDHE8192 => c"ffdhe8192",
        NamedGroup::MLKEM512 => c"MLKEM512",
        NamedGroup::MLKEM768 => c"MLKEM768",
        NamedGroup::MLKEM1024 => c"MLKEM1024",
        NamedGroup::X25519MLKEM768 => c"X25519MLKEM768",
        NamedGroup::secp256r1MLKEM768 => c"SecP256r1MLKEM768",
        _ => return None,
    })
}

pub fn named_group_to_nid(group: NamedGroup) -> Option<c_int> {
    // See TLSEXT_nid_unknown from tls1.h - openssl-sys does not
    // have a constant for this to import.
    const TLSEXT_NID_UNKNOWN: c_int = 0x1000000;
    // See NID_ffhdhe* from obj_mac.h - openssl-sys does not have
    // constants for these to import.
    const NID_FFDHE2048: c_int = 1126;
    const NID_FFDHE3072: c_int = 1127;
    const NID_FFDHE4096: c_int = 1128;
    const NID_FFDHE6144: c_int = 1129;
    const NID_FFDHE8192: c_int = 1130;
    match group {
        NamedGroup::secp256r1 => Some(NID_X9_62_prime256v1),
        NamedGroup::secp384r1 => Some(NID_secp384r1),
        NamedGroup::secp521r1 => Some(NID_secp521r1),
        NamedGroup::X25519 => Some(NID_X25519),
        NamedGroup::X448 => Some(NID_X448),
        NamedGroup::FFDHE2048 => Some(NID_FFDHE2048),
        NamedGroup::FFDHE3072 => Some(NID_FFDHE3072),
        NamedGroup::FFDHE4096 => Some(NID_FFDHE4096),
        NamedGroup::FFDHE6144 => Some(NID_FFDHE6144),
        NamedGroup::FFDHE8192 => Some(NID_FFDHE8192),
        other => Some(TLSEXT_NID_UNKNOWN | u16::from(other) as c_int),
    }
}

pub(super) const NID_AUTH_ANY: c_int = 1064;
pub(super) const NID_AUTH_ECDSA: c_int = 1047;
pub(super) const NID_AUTH_RSA: c_int = 1046;

pub(super) const NID_KX_ANY: c_int = 1063;
pub(super) const NID_KX_ECDHE: c_int = 1038;
