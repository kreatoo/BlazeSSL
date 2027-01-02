//! The error queue, and the codes and texts that OpenSSL reports.
//!
//! [`Error`] is what a failed function puts on the OpenSSL error queue. It holds a library, a reason and an
//! optional text. Each reason is a code of libssl, a text from rustls, or an alert. [`load_strings`] gives
//! the texts of the codes to libcrypto.

use core::ffi::{c_int, c_long, c_ulong};
use core::ptr;
use std::ffi::{CStr, CString};

use crate::libcrypto::err;
use crate::libcrypto::types::{ERR_RFLAGS_OFFSET, ERR_RFLAG_FATAL};
#[cfg(not(miri))]
use crate::libcrypto::{self, err::ReasonText};
use rustls::pki_types::pem;
use rustls::{AlertDescription, InvalidMessage, PeerIncompatible, PeerMisbehaved};

// See openssl/err.h for the source of these magic numbers.

#[derive(Copy, Clone, Debug)]
#[repr(i32)]
enum Lib {
    /// This is `ERR_LIB_SSL`.
    Ssl = 20,

    /// This is `ERR_LIB_USER`.
    User = 128,
}

// The reason codes of `sslerr.h` that we report.
pub const NO_SUITABLE_KEY_SHARE: c_int = 101;
pub const INCONSISTENT_EXTMS: c_int = 104;
pub const BAD_KEY_SHARE: c_int = 108;
pub const BAD_EXTENSION: c_int = 110;
pub const DATA_LENGTH_TOO_LONG: c_int = 146;
pub const BAD_PSK: c_int = 219;
pub const PSK_IDENTITY_NOT_FOUND: c_int = 223;
pub const MISSING_SIGALGS_EXTENSION: c_int = 112;
pub const NO_SUITABLE_SIGNATURE_ALGORITHM: c_int = 118;
pub const PACKET_LENGTH_TOO_LONG: c_int = 198;
pub const NO_SHARED_SIGNATURE_ALGORITHMS: c_int = 376;
/// `SSL_R_BAD_RECORD_TYPE`, from `abi/ssl-reasons-3.txt`.
pub const BAD_RECORD_TYPE: c_int = 443;
pub const TOO_MANY_KEY_UPDATES: c_int = 132;
pub const INVALID_KEY_UPDATE_TYPE: c_int = 120;
pub const STILL_IN_INIT: c_int = 121;
pub const BAD_WRITE_RETRY: c_int = 127;
pub const CERTIFICATE_VERIFY_FAILED: c_int = 134;
pub const CONNECTION_TYPE_NOT_SET: c_int = 144;
pub const ENCRYPTED_LENGTH_TOO_LONG: c_int = 150;
pub const EXCESSIVE_MESSAGE_SIZE: c_int = 152;
pub const BAD_DECOMPRESSION: c_int = 107;
pub const BAD_COMPRESSION_ALGORITHM: c_int = 326;
pub const HTTPS_PROXY_REQUEST: c_int = 155;
pub const HTTP_REQUEST: c_int = 156;
pub const LENGTH_MISMATCH: c_int = 159;
pub const NO_CERTIFICATE_ASSIGNED: c_int = 177;
pub const NO_CIPHERS_AVAILABLE: c_int = 181;
/// `SSL_R_ECH_REQUIRED`: the server rejected our Encrypted Client Hello.
pub const ECH_REQUIRED: c_int = 424;
pub const NO_SUITABLE_GROUPS: c_int = 295;
/// `ERR_R_INTERNAL_ERROR` with its flags, which OpenSSL raises for a refused first message.
pub const ERR_R_INTERNAL_ERROR: c_int = 0x000C_0103;
pub const NO_PRIVATE_KEY_ASSIGNED: c_int = 190;
pub const NO_PROTOCOLS_AVAILABLE: c_int = 191;
pub const NO_SHARED_CIPHER: c_int = 193;
pub const PEER_DID_NOT_RETURN_A_CERTIFICATE: c_int = 199;
pub const PROTOCOL_IS_SHUTDOWN: c_int = 207;
pub const READ_BIO_NOT_SET: c_int = 211;
pub const CALLBACK_FAILED: c_int = 234;
pub const NO_APPLICATION_PROTOCOL: c_int = 235;
pub const UNEXPECTED_MESSAGE: c_int = 244;
pub const UNEXPECTED_RECORD: c_int = 245;
pub const UNKNOWN_CERTIFICATE_TYPE: c_int = 247;
pub const BINDER_DOES_NOT_VERIFY: c_int = 253;
pub const UNSUPPORTED_PROTOCOL: c_int = 258;
pub const WRONG_CIPHER_RETURNED: c_int = 261;
pub const WRONG_SSL_VERSION: c_int = 266;
pub const NOT_SERVER: c_int = 284;
pub const EXTENSION_NOT_RECEIVED: c_int = 279;
pub const INVALID_CONFIG: c_int = 283;
pub const REQUEST_PENDING: c_int = 285;
pub const REQUEST_SENT: c_int = 286;
pub const WRONG_VERSION_NUMBER: c_int = 267;
pub const X509_LIB: c_int = 268;
pub const BAD_LENGTH: c_int = 271;
/// `SSL_R_INCONSISTENT_EARLY_DATA_SNI`, from `abi/ssl-reasons-3.txt`.
pub const INCONSISTENT_EARLY_DATA_SNI: c_int = 231;
/// `SSL_R_INCONSISTENT_EARLY_DATA_ALPN`, from `abi/ssl-reasons-3.txt`.
pub const INCONSISTENT_EARLY_DATA_ALPN: c_int = 222;
/// `SSL_R_BAD_EARLY_DATA`, from `abi/ssl-reasons-3.txt`.
pub const BAD_EARLY_DATA: c_int = 233;
/// `SSL_R_TOO_MUCH_EARLY_DATA`, from `abi/ssl-reasons-3.txt`.
pub const TOO_MUCH_EARLY_DATA: c_int = 164;
pub const UNINITIALIZED: c_int = 276;
pub const INVALID_MAX_FRAGMENT_LENGTH: c_int = 232;
pub const DECRYPTION_FAILED_OR_BAD_RECORD_MAC: c_int = 281;
pub const APPLICATION_DATA_AFTER_CLOSE_NOTIFY: c_int = 291;
pub const UNEXPECTED_EOF_WHILE_READING: c_int = 294;
#[cfg(not(miri))]
pub const RECORD_LAYER_FAILURE: c_int = 313;
pub const WRONG_SIGNATURE_TYPE: c_int = 370;
pub const WRONG_CURVE: c_int = 378;
pub const CERT_CB_ERROR: c_int = 377;
pub const COPY_PARAMETERS_FAILED: c_int = 296;
pub const EE_KEY_TOO_SMALL: c_int = 399;
pub const MISSING_PARAMETERS: c_int = 290;
pub const NOT_REPLACING_CERTIFICATE: c_int = 289;
pub const PRIVATE_KEY_MISMATCH: c_int = 288;
pub const BAD_VALUE: c_int = 384;
pub const UNKNOWN_CMD_NAME: c_int = 386;
pub const SHUTDOWN_WHILE_IN_INIT: c_int = 407;
pub const TOO_MANY_WARN_ALERTS: c_int = 409;
pub const MISSING_QUIC_TLS_FUNCTIONS: c_int = 423;
/// `ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED`
pub const SHOULD_NOT_HAVE_BEEN_CALLED: c_int = (ERR_RFLAG_FATAL as c_int) | ERR_RFLAG_COMMON | 257;
/// `ERR_R_PASSED_INVALID_ARGUMENT`
pub const PASSED_INVALID_ARGUMENT: c_int = ERR_RFLAG_COMMON | 262;
pub const BAD_SSL_FILETYPE: c_int = 124;
pub const TLS_ILLEGAL_EXPORTER_LABEL: c_int = 367;

/// `ERR_LIB_*`
pub const LIB_SYS: c_int = 2;
pub const LIB_BUF: c_int = 7;
pub const LIB_PEM: c_int = 9;
pub const LIB_ASN1: c_int = 13;
pub const LIB_EVP: c_int = 6;

/// The reason code `ERR_R_*_LIB`: something in this other library failed.
pub const fn from_lib(lib: c_int) -> c_int {
    lib | ERR_RFLAG_COMMON
}

/// The library and reason of an error on the queue.
pub fn lib_and_reason(code: c_ulong) -> (c_int, c_int) {
    ((code >> 23 & 0xff) as c_int, (code & 0x7f_ffff) as c_int)
}

/// This one is not specific to TLS, see `Reason`.
pub const INTERNAL_ERROR: c_int = (ERR_RFLAG_FATAL as c_int) | ERR_RFLAG_COMMON | 259;

pub(crate) const ERR_RFLAG_COMMON: i32 = 0x2i32 << ERR_RFLAGS_OFFSET;

/// Give libcrypto the text of our reason codes, which it has for its own libraries only.
#[cfg(not(miri))]
pub fn load_strings() {
    const fn reason(code: c_ulong, text: &'static CStr) -> ReasonText {
        ReasonText {
            code: (Lib::Ssl as c_ulong) << 23 | code,
            text: text.as_ptr(),
        }
    }
    const END: ReasonText = ReasonText {
        code: 0,
        text: ptr::null(),
    };
    static REASONS: &[ReasonText] = include!(concat!(env!("OUT_DIR"), "/reasons.rs"));

    err::load_strings(REASONS);
}

#[derive(Copy, Clone, Debug, PartialEq)]
enum Reason {
    PassedNullParameter,
    InternalError,
    OperationFailed,
    Unsupported,
    /// One of the reason codes above.
    Ssl(c_int),
    /// libcrypto has put an error on the queue, which says it all.
    Queued,
    Alert(AlertDescription),
}

impl From<Reason> for c_int {
    fn from(r: Reason) -> Self {
        use Reason::*;
        match r {
            // see `err.h.in` for magic numbers.
            PassedNullParameter => (ERR_RFLAG_FATAL as Self) | ERR_RFLAG_COMMON | 258,
            InternalError => (ERR_RFLAG_FATAL as Self) | ERR_RFLAG_COMMON | 259,
            OperationFailed => (ERR_RFLAG_FATAL as Self) | ERR_RFLAG_COMMON | 263,
            Unsupported => ERR_RFLAG_COMMON | 268,
            Ssl(reason) => reason,
            // never put on the queue
            Queued => 0,
            Alert(alert) => 1000 + u8::from(alert) as Self,
        }
    }
}

/// An error on the OpenSSL error queue, and the value that a failed function returns.
#[derive(Debug)]
pub struct Error {
    lib: Lib,
    reason: Reason,
    string: Option<String>,
}

impl Error {
    pub fn unexpected_panic() -> Self {
        Self {
            lib: Lib::Ssl,
            reason: Reason::InternalError,
            string: None,
        }
    }

    pub fn null_pointer() -> Self {
        Self {
            lib: Lib::Ssl,
            reason: Reason::PassedNullParameter,
            string: None,
        }
    }

    pub fn not_supported(hint: &str) -> Self {
        Self {
            lib: Lib::Ssl,
            reason: Reason::Unsupported,
            string: Some(hint.to_string()),
        }
    }

    pub fn bad_data(hint: &str) -> Self {
        Self {
            lib: Lib::Ssl,
            reason: Reason::OperationFailed,
            string: Some(hint.to_string()),
        }
    }

    /// The text that says what failed, for the errors that have one.
    pub(crate) fn hint(&self) -> Option<&str> {
        self.string.as_deref()
    }

    /// An error that is on the queue already.
    pub fn queued() -> Self {
        Self {
            lib: Lib::Ssl,
            reason: Reason::Queued,
            string: None,
        }
    }

    /// An error that has a reason code of its own.
    pub fn ssl(reason: c_int) -> Self {
        Self {
            lib: Lib::Ssl,
            reason: Reason::Ssl(reason),
            string: None,
        }
    }

    pub fn ssl_with_text(reason: c_int, text: String) -> Self {
        Self {
            string: Some(text),
            ..Self::ssl(reason)
        }
    }

    pub fn from_alert(alert: AlertDescription) -> Self {
        Self {
            lib: Lib::Ssl,
            reason: Reason::Alert(alert),
            string: Some(format!("SSL alert number {}", u8::from(alert))),
        }
    }

    pub fn from_rustls(err: rustls::Error) -> Self {
        match err {
            rustls::Error::AlertReceived(alert) => Self::from_alert(alert),
            // A callback refused, and put its own error on the queue already.
            // The verifier refuses a signature algorithm that we did not offer, or that the callback
            // refused. OpenSSL gives the same reason for both.
            rustls::Error::General(ref text) if text == crate::verifier::UNOFFERED_SCHEME => {
                Self::ssl(WRONG_SIGNATURE_TYPE)
            }
            rustls::Error::General(ref text)
                if [
                    crate::psk::REFUSED,
                    crate::psk::NO_PSK,
                    crate::psk::UNKNOWN_IDENTITY,
                ]
                .contains(&text.as_str()) =>
            {
                Self::queued()
            }
            // Lengths that rustls checks: OpenSSL's reasons for them, not a generic one.
            rustls::Error::General(ref text)
                if text == "PSK identity is too long"
                    || text == "PSK identity hint is too long" =>
            {
                Self::ssl(DATA_LENGTH_TOO_LONG)
            }
            rustls::Error::General(ref text) if text == "PSK is too long" => {
                Self::ssl(INTERNAL_ERROR)
            }
            // The CT check put its reasons on the queue already, as OpenSSL's `ssl_validate_ct` does.
            rustls::Error::General(ref text) if text == crate::verifier::CT_FAILED => {
                Self::queued()
            }
            // A raw public key that libcrypto could not check. OpenSSL reports it as a failed certificate
            // verification, which is what it reason it puts on the queue.
            rustls::Error::Other(_) => Self::ssl(CERTIFICATE_VERIFY_FAILED),
            // The ALPN check of early data, which vendor/rustls makes as OpenSSL's `final_early_data`.
            rustls::Error::General(ref text)
                if text == crate::client_session::EARLY_DATA_ALPN_TEXT =>
            {
                Self::ssl(BAD_EARLY_DATA)
            }
            _ => Self {
                lib: Lib::Ssl,
                reason: Reason::Ssl(reason_for(&err)),
                string: Some(err.to_string()),
            },
        }
    }

    /// The alert to send when we refuse a client because of this error.
    pub fn alert(&self) -> AlertDescription {
        match self.reason {
            Reason::Ssl(
                NO_SHARED_CIPHER | NO_SUITABLE_SIGNATURE_ALGORITHM | NO_SHARED_SIGNATURE_ALGORITHMS,
            ) => AlertDescription::HandshakeFailure,
            Reason::Ssl(NO_SUITABLE_KEY_SHARE) => AlertDescription::HandshakeFailure,
            Reason::Ssl(NO_PROTOCOLS_AVAILABLE) => AlertDescription::ProtocolVersion,
            _ => AlertDescription::InternalError,
        }
    }

    pub fn from_pem(err: pem::Error) -> Self {
        Self {
            lib: Lib::User,
            reason: Reason::OperationFailed,
            string: Some(err.to_string()),
        }
    }

    /// For files that cannot be read.
    pub fn from_io(err: std::io::Error) -> Self {
        Self {
            lib: Lib::User,
            reason: Reason::OperationFailed,
            string: Some(err.to_string()),
        }
    }

    /// Add this error to the openssl error stack.
    pub fn raise(self) -> Self {
        if self.reason == Reason::Queued {
            return self;
        }
        log::error!("raising {self:?}");
        let text = match (&self.string, self.reason) {
            (Some(text), _) => Some(text.clone()),
            // these have a text of their own
            (None, Reason::Ssl(_)) => None,
            (None, reason) => Some(format!("{reason:?}")),
        };
        let text = text.and_then(|text| CString::new(text).ok());
        add_to_queue(self.lib, self.reason.into(), text.as_deref());

        // OpenSSL 3.2 has these
        #[cfg(not(miri))]
        if libcrypto::version() >= 0x3020_0000 {
            for reason in self.followed_by() {
                add_to_queue(Lib::Ssl, *reason, None);
            }
        }
        self
    }

    /// The reason codes that OpenSSL adds after this one.
    #[cfg(not(miri))]
    fn followed_by(&self) -> &'static [c_int] {
        match self.reason {
            Reason::Ssl(DECRYPTION_FAILED_OR_BAD_RECORD_MAC) => &[RECORD_LAYER_FAILURE],
            Reason::Ssl(READ_BIO_NOT_SET) => &[RECORD_LAYER_FAILURE, RECORD_LAYER_FAILURE],
            _ => &[],
        }
    }
}

fn add_to_queue(lib: Lib, reason: c_int, text: Option<&CStr>) {
    err::push(lib as c_int, reason, text);
}

/// Find the reason code that OpenSSL would give, or the nearest one.
fn reason_for(err: &rustls::Error) -> c_int {
    use rustls::Error as Tls;
    match err {
        Tls::InvalidCertificate(_) => CERTIFICATE_VERIFY_FAILED,
        Tls::NoCertificatesPresented => PEER_DID_NOT_RETURN_A_CERTIFICATE,
        Tls::NoApplicationProtocol => NO_APPLICATION_PROTOCOL,
        Tls::DecryptError => DECRYPTION_FAILED_OR_BAD_RECORD_MAC,
        Tls::PeerSentOversizedRecord => ENCRYPTED_LENGTH_TOO_LONG,
        Tls::InappropriateMessage { .. } | Tls::InappropriateHandshakeMessage { .. } => {
            UNEXPECTED_MESSAGE
        }
        Tls::InvalidMessage(invalid) => match invalid {
            InvalidMessage::UnknownProtocolVersion => WRONG_VERSION_NUMBER,
            InvalidMessage::InvalidContentType => UNEXPECTED_RECORD,
            InvalidMessage::UnexpectedMessage(_) => UNEXPECTED_MESSAGE,
            InvalidMessage::MessageTooLarge => ENCRYPTED_LENGTH_TOO_LONG,
            // OpenSSL reports a certificate list that is over max_cert_list this way.
            InvalidMessage::CertificatePayloadTooLarge
            | InvalidMessage::HandshakePayloadTooLarge => EXCESSIVE_MESSAGE_SIZE,
            InvalidMessage::DuplicateExtension(_) => BAD_EXTENSION,
            _ => LENGTH_MISMATCH,
        },
        Tls::PeerIncompatible(incompatible) => match incompatible {
            PeerIncompatible::NoCipherSuitesInCommon => NO_SHARED_CIPHER,
            PeerIncompatible::ServerDoesNotSupportTls12Or13
            | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
            | PeerIncompatible::SupportedVersionsExtensionRequired
            | PeerIncompatible::Tls12NotOffered
            | PeerIncompatible::Tls12NotOfferedOrEnabled => UNSUPPORTED_PROTOCOL,
            PeerIncompatible::NoKxGroupsInCommon | PeerIncompatible::KeyShareExtensionRequired => {
                NO_SUITABLE_KEY_SHARE
            }
            PeerIncompatible::NoCertificateRequestSignatureSchemesInCommon
            | PeerIncompatible::NoSignatureSchemesInCommon => NO_SUITABLE_SIGNATURE_ALGORITHM,
            PeerIncompatible::SignatureAlgorithmsExtensionRequired => MISSING_SIGALGS_EXTENSION,
            PeerIncompatible::ServerRejectedEncryptedClientHello(_) => ECH_REQUIRED,
            PeerIncompatible::ExtendedMasterSecretExtensionRequired => INCONSISTENT_EXTMS,
            _ => BAD_EXTENSION,
        },
        Tls::PeerMisbehaved(misbehaved) => match misbehaved {
            PeerMisbehaved::SelectedUnofferedCipherSuite
            | PeerMisbehaved::SelectedUnusableCipherSuiteForVersion
            | PeerMisbehaved::SelectedDifferentCipherSuiteAfterRetry => WRONG_CIPHER_RETURNED,
            PeerMisbehaved::SignedKxWithWrongAlgorithm
            | PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme => WRONG_SIGNATURE_TYPE,
            PeerMisbehaved::SignedHandshakeWithUnofferedCurve => WRONG_CURVE,
            PeerMisbehaved::TooManyWarningAlertsReceived => TOO_MANY_WARN_ALERTS,
            PeerMisbehaved::TooManyKeyUpdateRequests => TOO_MANY_KEY_UPDATES,
            PeerMisbehaved::IncorrectBinder => BINDER_DOES_NOT_VERIFY,
            PeerMisbehaved::TooMuchEarlyDataReceived => TOO_MUCH_EARLY_DATA,
            PeerMisbehaved::InvalidKeyShare => BAD_KEY_SHARE,
            PeerMisbehaved::MissingKeyShare => NO_SUITABLE_KEY_SHARE,
            PeerMisbehaved::SelectedUnofferedCertCompression => BAD_COMPRESSION_ALGORITHM,
            PeerMisbehaved::InvalidCertCompression => BAD_DECOMPRESSION,
            PeerMisbehaved::CertCompressionTooLarge => EXCESSIVE_MESSAGE_SIZE,
            _ => BAD_EXTENSION,
        },
        _ => INTERNAL_ERROR,
    }
}

/// Whether an error on the queue is an `errno` value. This is `ERR_GET_LIB(code) == ERR_LIB_SYS`.
pub fn is_system_error(code: c_ulong) -> bool {
    const ERR_SYSTEM_FLAG: c_ulong = 0x8000_0000;
    const ERR_LIB_SYS: c_ulong = 2;
    code & ERR_SYSTEM_FLAG != 0 || (code >> 23) & 0xff == ERR_LIB_SYS
}

// These conversions determine how errors are reported from entry point
// functions.

impl<T> From<Error> for *const T {
    fn from(_: Error) -> Self {
        ptr::null()
    }
}

impl<T> From<Error> for *mut T {
    fn from(_: Error) -> Self {
        ptr::null_mut()
    }
}

impl From<Error> for c_int {
    fn from(_: Error) -> Self {
        // for typical OpenSSL functions (return 0 on error)
        0
    }
}

impl From<Error> for usize {
    fn from(_: Error) -> Self {
        // ditto
        0
    }
}

impl From<Error> for isize {
    fn from(_: Error) -> Self {
        // for generated unimplemented stubs
        0
    }
}

impl From<Error> for MysteriouslyOppositeReturnValue {
    fn from(_: Error) -> Self {
        // for a small subset of OpenSSL functions (return 1 on error)
        Self::Error
    }
}

impl From<Error> for c_long {
    fn from(_: Error) -> Self {
        // ditto
        0
    }
}

impl From<Error> for u64 {
    fn from(_: Error) -> Self {
        // for options functions (return 0 on error)
        0
    }
}

impl From<Error> for u32 {
    fn from(_: Error) -> Self {
        // for `SSL_CIPHER_get_id`
        0
    }
}

impl From<Error> for u16 {
    fn from(_: Error) -> Self {
        // for `SSL_CIPHER_get_protocol_id`
        0
    }
}

impl From<Error> for u8 {
    fn from(_: Error) -> Self {
        // for `SSL_SESSION_get_max_fragment_length`, which cannot fail
        0
    }
}

impl From<Error> for () {
    fn from(_: Error) {
        // for void functions (return early on error)
    }
}

impl From<Error> for crate::entry::SSL_verify_cb {
    fn from(_: Error) -> Self {
        None
    }
}

#[macro_export]
macro_rules! ffi_panic_boundary {
    ( $($tt:tt)* ) => {
        match ::std::panic::catch_unwind(
            ::std::panic::AssertUnwindSafe(|| {
                $($tt)*
        })) {
            Ok(ret) => ret,
            Err(_) => return $crate::error::Error::unexpected_panic()
                .raise()
                .into(),
        }
    }
}

pub(crate) use ffi_panic_boundary;

/// An entry point that yields this type marks it as one where
/// `0` is returned on success, `1` on error.
///
/// That is opposite to other OpenSSL functions which return 1 on success.
///
/// It has the same representation as `c_int`.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MysteriouslyOppositeReturnValue {
    Success = 0,
    Error = 1,
}
