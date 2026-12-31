//! `SSL_extension_supported`: whether OpenSSL handles an extension type itself. The table is
//! OpenSSL's, and depends on the version of libcrypto, which is read at run time.

use super::*;

/// The types that OpenSSL 3.0 handles itself. OpenSSL 3.5 and 3.6 add three more, 4.0 adds two,
/// and 4.1 leaves out `padding`.
const BASE: [u32; 24] = [
    16,     // application_layer_protocol_negotiation
    11,     // ec_point_formats
    10,     // supported_groups
    51,     // key_share
    13172,  // next_proto_neg
    21,     // padding
    0xff01, // renegotiate
    1,      // max_fragment_length
    0,      // server_name
    35,     // session_ticket
    13,     // signature_algorithms
    12,     // srp
    5,      // status_request
    18,     // signed_certificate_timestamp
    14,     // use_srtp
    22,     // encrypt_then_mac
    43,     // supported_versions
    23,     // extended_master_secret
    45,     // psk_kex_modes
    44,     // cookie
    42,     // early_data
    47,     // certificate_authorities
    41,     // psk
    49,     // post_handshake_auth
];

/// Added in OpenSSL 3.5.
const SINCE_3_5: [u32; 3] = [
    19, // client_cert_type
    20, // server_cert_type
    27, // compress_certificate
];

/// Added in OpenSSL 4.0.
const SINCE_4_0: [u32; 2] = [
    0xfe0d, // ech
    0xfd00, // outer_extensions
];

/// Whether the types that OpenSSL with this version of libcrypto handles itself include `ext`.
fn handled_by_openssl(ext: u32, version: u64) -> bool {
    if BASE.contains(&ext) {
        // OpenSSL 4.1 no longer handles `padding`.
        return version < 0x4010_0000 || ext != 21;
    }
    (version >= 0x3050_0000 && SINCE_3_5.contains(&ext))
        || (version >= 0x4000_0000 && SINCE_4_0.contains(&ext))
}

entry! {
    pub fn _SSL_extension_supported(ext_type: c_uint) -> c_int {
        let version = unsafe { openssl_sys::OpenSSL_version_num() };
        c_int::from(handled_by_openssl(ext_type, version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_add_and_remove_types() {
        assert!(!handled_by_openssl(19, 0x3000_0000));
        assert!(handled_by_openssl(19, 0x3050_0000));
        assert!(!handled_by_openssl(0xfe0d, 0x3050_0000));
        assert!(handled_by_openssl(0xfe0d, 0x4000_0000));
        assert!(handled_by_openssl(21, 0x4000_0000));
        assert!(!handled_by_openssl(21, 0x4010_0000));
        assert!(!handled_by_openssl(1234, 0x4010_0000));
    }
}
