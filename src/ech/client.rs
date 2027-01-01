//! The client half of Encrypted Client Hello (ECH). rustls does the protocol: the outer and inner
//! hellos, the acceptance check and the retry configurations. This module chooses the mode, keeps
//! what the application set, and gives the status that OpenSSL's `SSL_ech_get1_status` gives.
//!
//! A connection that has a configuration offers ECH with it, and never falls back to a clear
//! hello. If no configuration can be used, the connection fails before anything is sent.

#[cfg(ossl_abi = "4")]
use core::ffi::{c_char, c_int, c_uint, c_void};
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rustls::client::{EchConfig, EchGreaseConfig, EchMode, EchStatus};
use rustls::crypto::hpke::{Hpke, HpkeSuite};
use rustls::pki_types::{DnsName, EchConfigListBytes};

use super::store::Store;
use crate::error::Error;
use crate::libcrypto::types::Suite;
use crate::not_thread_safe::NotThreadSafe;
use crate::Ssl;

/// `SSL_OP_ECH_GREASE`, which is bit 37 of the options.
pub const OP_ECH_GREASE: u64 = 1 << 37;

/// `SSL_OP_ECH_IGNORE_CID`, which is bit 39 of the options.
pub const OP_ECH_IGNORE_CID: u64 = 1 << 39;

/// The GREASE suite that OpenSSL uses when none is set: X25519, HKDF-SHA256 and AES-128-GCM.
pub const DEFAULT_GREASE: Suite = Suite {
    kem: 0x0020,
    kdf: 0x0001,
    aead: 0x0001,
};

/// The codes of `SSL_ech_get1_status`, from `include/openssl/ech.h`.
pub const STATUS_GREASE_ECH: c_int = 3;
pub const STATUS_GREASE: c_int = 2;
pub const STATUS_SUCCESS: c_int = 1;
pub const STATUS_FAILED: c_int = 0;
pub const STATUS_BAD_NAME: c_int = -102;
pub const STATUS_NOT_TRIED: c_int = -101;
pub const STATUS_NOT_CONFIGURED: c_int = -103;
pub const STATUS_FAILED_ECH: c_int = -105;
pub const STATUS_FAILED_ECH_BAD_NAME: c_int = -106;

/// The type of `SSL_ech_cb_func`. The first argument is the `SSL` pointer, which the callback
/// gets as the application sees it.
pub type Callback = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_uint;

/// The ECH settings of an `SSL_CTX` (copied into each `SSL` made from it), or of an `SSL`.
#[derive(Clone, Default)]
pub struct Settings {
    /// The configurations that connections offer.
    pub store: Option<Store>,
    /// The suite of GREASE that the application chose, from `SSL_ech_set1_grease_suite`.
    pub grease_suite: Option<Suite>,
    /// The outer server name that the application chose. The public name is used when it is None.
    pub outer_name: Option<String>,
    /// The outer ALPN list that the application chose.
    pub outer_alpn: Option<Vec<Vec<u8>>>,
    /// The callback that `SSL_ech_set_callback` sets. See `tell_application`.
    pub callback: Option<Callback>,
    /// The last connection that offered ECH or GREASE.
    pub attempt: Option<Attempt>,
    /// Set by the server's rejection of the offer, see `EchConfig::with_rejection_flag`.
    pub fallback: Option<Arc<AtomicBool>>,
}

/// What a connection offered, and what the server answered.
#[derive(Clone)]
pub struct Attempt {
    /// Whether the offer used a configuration, rather than GREASE.
    pub real: bool,
    /// The inner server name: the name that the application set.
    pub inner_name: Option<String>,
    /// The outer server name: the public name of the configuration, or the one that was set.
    pub outer_name: Option<String>,
    /// rustls's status, once the server has answered.
    pub status: Option<EchStatus>,
    /// The retry configurations that the server sent, as an encoded ECHConfigList.
    pub retry: Option<Vec<u8>>,
    /// Whether the server is authenticated, up to its `Finished`. Until then, anyone may have sent
    /// the retry configurations, for example with a copy of the certificate.
    pub authenticated: bool,
    /// Whether the application's callback was called.
    pub told: bool,
}

/// The mode that a new connection uses.
pub enum Plan {
    None,
    Enable(EchConfig),
    Grease(EchGreaseConfig),
}

/// The HPKE suite of the crypto engine that matches `suite`, if the engine has it.
pub fn engine_suite(suite: Suite) -> Option<&'static dyn Hpke> {
    crate::engine::hpke_suites().iter().copied().find(|hpke| {
        let HpkeSuite { kem, sym } = hpke.suite();
        u16::from(kem) == suite.kem
            && u16::from(sym.kdf_id) == suite.kdf
            && u16::from(sym.aead_id) == suite.aead
    })
}

impl Settings {
    /// Whether the application asked for GREASE, with the option or with a suite.
    pub fn grease_requested(&self, options: u64) -> bool {
        options & OP_ECH_GREASE != 0 || self.grease_suite.is_some()
    }

    /// The mode for a new connection, as OpenSSL chooses it in `tls_construct_client_hello`.
    /// A configuration that no engine suite matches is an error: OpenSSL fails the handshake too.
    pub fn plan(&self, options: u64) -> Result<Plan, Error> {
        if let Some(store) = &self.store {
            if store.entries.is_empty() {
                return Err(Error::not_supported("ECH: the store has no ECHConfig"));
            }
            let list = EchConfigListBytes::from(store.config_list());
            let mut config = EchConfig::new(list, crate::engine::hpke_suites()).map_err(|_| {
                Error::not_supported("ECH: no ECHConfig has a suite that the crypto engine has")
            })?;
            if let Some(name) = &self.outer_name {
                let dns = DnsName::try_from(name.clone()).map_err(|_| {
                    Error::not_supported("ECH: the outer server name is not a DNS name")
                })?;
                config = config.with_outer_name(dns);
            }
            if let Some(protocols) = &self.outer_alpn {
                config = config.with_outer_alpn(protocols.clone());
            }
            if options & OP_ECH_IGNORE_CID != 0 {
                config = config.with_random_config_id();
            }
            return Ok(Plan::Enable(config));
        }
        if !self.grease_requested(options) {
            return Ok(Plan::None);
        }
        let suite = self.grease_suite.unwrap_or(DEFAULT_GREASE);
        match engine_suite(suite) {
            Some(hpke) => {
                let (public, _private) = hpke.generate_key_pair().map_err(Error::from_rustls)?;
                Ok(Plan::Grease(EchGreaseConfig::new(hpke, public)))
            }
            None if self.grease_suite.is_some() => Err(Error::not_supported(
                "ECH GREASE: the crypto engine lacks the HPKE suite",
            )),
            // The option alone is ignored when the engine has no HPKE, and nothing is sent.
            None => Ok(Plan::None),
        }
    }

    /// Record a connection that is about to offer `mode`.
    pub fn begin(&mut self, mode: Option<&EchMode>, inner_name: Option<String>) {
        self.attempt = match mode {
            Some(EchMode::Enable(config)) => Some(Attempt {
                real: true,
                inner_name,
                outer_name: Some(config.outer_name().to_string()),
                status: None,
                retry: None,
                authenticated: false,
                told: false,
            }),
            Some(EchMode::Grease(_)) => Some(Attempt {
                real: false,
                inner_name: None,
                outer_name: None,
                status: None,
                retry: None,
                authenticated: false,
                told: false,
            }),
            None => None,
        };
    }

    /// `SSL_clear`: the result of the last connection goes. The store stays, as in
    /// OpenSSL: without it, the next connection would send the inner name in clear.
    pub fn clear_connection(&mut self) {
        self.attempt = None;
        self.fallback = None;
    }

    /// Keep what the connection learnt from rustls.
    pub fn observe(&mut self, status: EchStatus, retry: Option<&[u8]>, authenticated: bool) {
        let Some(attempt) = self.attempt.as_mut() else {
            return;
        };
        attempt.status = Some(status);
        attempt.authenticated = authenticated;
        if let Some(retry) = retry {
            attempt.retry = Some(retry.to_vec());
        }
    }

    /// The status that OpenSSL reports, with the names of the attempt, in `SSL_ech_get1_status`.
    /// `verify_ok` says whether the certificate was verified. `can_grease` says whether GREASE can be
    /// sent, which is when the engine has the default suite.
    pub fn report(&self, options: u64, verify_ok: bool, can_grease: bool) -> Report {
        let none = |code: c_int| Report {
            code,
            inner: None,
            outer: None,
            queued_error: false,
        };
        if let Some(attempt) = self.attempt.as_ref().filter(|a| a.real) {
            // The inner name is reported once the server has answered: accepted, or rejected and
            // fallen back. Before that, OpenSSL has no former inner name, and reports none.
            let inner = match attempt.status {
                Some(EchStatus::Accepted | EchStatus::Rejected) => attempt.inner_name.clone(),
                _ => None,
            };
            let names = |code, queued| Report {
                code,
                inner: inner.clone(),
                outer: attempt.outer_name.clone(),
                queued_error: queued,
            };
            // A rejection is answered only when the certificate was checked, and the check passed, as in
            // OpenSSL's `retry_configs_ok` (ssl/statem/statem_clnt.c:3436). The status follows the verify result
            // (ssl/ech/ech_ssl_apis.c:237-240).
            return match attempt.status {
                Some(EchStatus::Accepted) if verify_ok => names(STATUS_SUCCESS, false),
                Some(EchStatus::Accepted) => names(STATUS_BAD_NAME, false),
                Some(EchStatus::Rejected) => {
                    match (&attempt.retry, verify_ok && attempt.authenticated) {
                        (Some(_), true) => names(STATUS_FAILED_ECH, false),
                        (Some(_), false) => names(STATUS_FAILED_ECH_BAD_NAME, false),
                        (None, _) => names(STATUS_FAILED, true),
                    }
                }
                // Offered and not answered, or a status that is not an answer: OpenSSL's failure.
                _ => names(STATUS_FAILED, true),
            };
        }
        // A GREASE offer that was written: OpenSSL then reports whether the server answered with retry
        // configurations. Before the offer, a suite that the application chose gives GREASE.
        if let Some(attempt) = self.attempt.as_ref().filter(|a| !a.real) {
            return match attempt.retry {
                Some(_) => none(STATUS_GREASE_ECH),
                None => none(STATUS_GREASE),
            };
        }
        if self.grease_suite.is_some() {
            return none(STATUS_GREASE);
        }
        if options & OP_ECH_GREASE != 0 && self.store.is_none() && can_grease {
            return none(STATUS_GREASE);
        }
        if self.store.is_none() {
            return none(STATUS_NOT_CONFIGURED);
        }
        none(STATUS_NOT_TRIED)
    }

    /// The retry configurations that `SSL_ech_get1_retry_config` gives: the ones kept, when the
    /// handshake has been verified as OpenSSL requires. `Err` is OpenSSL's refusal.
    pub fn retry_configs(&self, verify_ok: bool) -> Result<Option<Vec<u8>>, ()> {
        let Some(attempt) = self.attempt.as_ref() else {
            return Ok(None);
        };
        let Some(retry) = attempt.retry.as_ref() else {
            return Ok(None);
        };
        let usable = match (attempt.real, attempt.status) {
            (true, Some(EchStatus::Rejected)) => attempt.authenticated && verify_ok,
            // OpenSSL does not look at the certificate after GREASE. But anyone could have sent these.
            (false, _) => attempt.authenticated && verify_ok,
            _ => false,
        };
        if usable {
            Ok(Some(retry.clone()))
        } else {
            Err(())
        }
    }
}

/// What `report` gives back: the code, the names, and whether OpenSSL puts an error on the queue.
pub struct Report {
    pub code: c_int,
    pub inner: Option<String>,
    pub outer: Option<String>,
    pub queued_error: bool,
}

/// The mode of a connection that is about to start, and whether it must use TLS 1.3 only. A
/// configuration needs TLS 1.3, so a connection without it fails here, and OpenSSL's status for it
/// is a failure, which `begin` records.
pub fn connection_mode(ssl: &mut Ssl, has_tls13: bool) -> Result<(Option<EchMode>, bool), Error> {
    // The result of an earlier connection does not count for this one, also if this one fails below.
    ssl.ech.attempt = None;
    ssl.ech.fallback = None;
    let plan = ssl.ech.plan(ssl.raw_options)?;
    if ssl.quic.is_some() && !matches!(plan, Plan::None) {
        return Err(Error::not_supported("ECH on QUIC"));
    }
    match plan {
        Plan::None => Ok((None, false)),
        Plan::Grease(config) => Ok((Some(EchMode::Grease(config)), false)),
        Plan::Enable(config) => {
            let flag = Arc::new(AtomicBool::new(false));
            let config = config.with_rejection_flag(flag.clone());
            ssl.ech.fallback = Some(flag);
            if !has_tls13 {
                let inner = ssl
                    .sni_server_name
                    .as_ref()
                    .map(|n| n.to_str().into_owned());
                ssl.ech.begin(Some(&EchMode::Enable(config)), inner);
                return Err(Error::not_supported("ECH needs TLS 1.3, which is disabled"));
            }
            Ok((Some(EchMode::Enable(config)), true))
        }
    }
}

/// The outer name of the attempt, as a C string.
fn outer_name_of(ssl: &Ssl) -> Option<CString> {
    ssl.ech
        .attempt
        .as_ref()
        .and_then(|a| a.outer_name.clone())
        .and_then(|n| CString::new(n).ok())
}

/// The name that the server's certificate must have, when the server rejected the offer: the outer
/// name, whatever names the application set. OpenSSL sets it with `SSL_set1_dnsname`. It counts for
/// this check only, so that the next connection of the `SSL` has the names of the application again.
pub fn name_after_rejection(ssl: &Ssl) -> Option<CString> {
    let flag = ssl.ech.fallback.as_ref()?;
    // There is always an outer name. If not, no certificate may pass.
    flag.load(Ordering::Relaxed)
        .then(|| outer_name_of(ssl).unwrap_or_else(|| c"ech.invalid".to_owned()))
}

/// Keep what the connection learnt from rustls, after each call that moved the handshake.
pub fn observe(ssl: &mut Ssl, conn: &rustls::Connection) {
    let rustls::Connection::Client(client) = conn else {
        return;
    };
    let status = client.ech_status();
    ssl.ech.observe(
        status,
        client.ech_retry_configs(),
        client.ech_retry_authenticated(),
    );
    // A rejected offer falls back to the outer name for the server name, as OpenSSL does.
    if status == EchStatus::Rejected {
        if let Some(name) = outer_name_of(ssl) {
            if ssl.server_name.as_deref() != Some(name.as_c_str()) {
                ssl.server_name = Some(name);
            }
        }
    }
}

/// Call the application's callback, once, when the server has accepted the offer. OpenSSL does this
/// before it goes on with the handshake. False if the callback refuses, which fails the handshake.
pub fn tell_application(ssl: &NotThreadSafe<Ssl>) -> bool {
    let (callback, text, pointer) = {
        let mut inner = ssl.get_mut();
        let pointer = inner.pointer.cast::<c_void>();
        let configs = inner.ech.store.as_ref().map_or(0, |s| s.entries.len());
        let Some(callback) = inner.ech.callback else {
            return true;
        };
        let Some(attempt) = inner.ech.attempt.as_mut() else {
            return true;
        };
        if !attempt.real || attempt.told || attempt.status != Some(EchStatus::Accepted) {
            return true;
        }
        attempt.told = true;
        // For logs only: OpenSSL says that applications must not read it.
        let text = format!(
            "ech_attempted=1\nech_attempted_type=0xfe0d\nech_done=1\nech_grease=0\nech_backend=0\n\
             ech_success=1\n{configs} ECHConfig values loaded\n"
        );
        (callback, text, pointer)
    };
    let Ok(text) = CString::new(text) else {
        return false;
    };
    // SAFETY: the callback is the application's, and the text lives for the call. Nothing is borrowed.
    unsafe { callback(pointer, text.as_ptr()) == 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_codes_are_openssls() {
        assert_eq!(
            (
                STATUS_GREASE_ECH,
                STATUS_GREASE,
                STATUS_SUCCESS,
                STATUS_FAILED
            ),
            (3, 2, 1, 0)
        );
        assert_eq!(
            (STATUS_NOT_TRIED, STATUS_NOT_CONFIGURED, STATUS_FAILED_ECH),
            (-101, -103, -105)
        );
        assert_eq!(STATUS_BAD_NAME, -102);
        assert_eq!(STATUS_FAILED_ECH_BAD_NAME, -106);
    }

    #[test]
    fn without_settings_there_is_no_status_but_not_configured() {
        let settings = Settings::default();
        assert_eq!(settings.report(0, true, true).code, STATUS_NOT_CONFIGURED);
        assert_eq!(
            settings.report(OP_ECH_GREASE, true, true).code,
            STATUS_GREASE
        );
        assert_eq!(
            settings.report(OP_ECH_GREASE, true, false).code,
            STATUS_NOT_CONFIGURED
        );
    }

    #[test]
    fn a_rejection_without_retry_configurations_is_a_failure() {
        let mut settings = Settings {
            store: Some(Store::new(std::ptr::null_mut(), None)),
            ..Settings::default()
        };
        settings.begin(None, Some("inner.example".to_string()));
        assert_eq!(settings.report(0, true, true).code, STATUS_NOT_TRIED);
        settings.attempt = Some(Attempt {
            real: true,
            inner_name: Some("inner.example".to_string()),
            outer_name: Some("public.example".to_string()),
            status: Some(EchStatus::Rejected),
            retry: None,
            authenticated: false,
            told: false,
        });
        let report = settings.report(0, true, true);
        assert_eq!(report.code, STATUS_FAILED);
        assert!(report.queued_error);
        assert_eq!(report.outer.as_deref(), Some("public.example"));
        assert_eq!(
            settings
                .attempt
                .as_ref()
                .and_then(|a| a.outer_name.as_deref()),
            Some("public.example")
        );
    }

    #[test]
    fn retry_configurations_need_an_authenticated_server() {
        let attempt = Attempt {
            real: true,
            inner_name: None,
            outer_name: None,
            status: Some(EchStatus::Rejected),
            retry: Some(vec![0, 0]),
            authenticated: true,
            told: false,
        };
        let with = |attempt: Attempt| Settings {
            attempt: Some(attempt),
            ..Settings::default()
        };
        let good = with(attempt.clone());
        assert_eq!(good.retry_configs(true), Ok(Some(vec![0, 0])));
        assert_eq!(good.report(0, true, true).code, STATUS_FAILED_ECH);
        // The certificate did not pass.
        assert_eq!(good.retry_configs(false), Err(()));
        assert_eq!(good.report(0, false, true).code, STATUS_FAILED_ECH_BAD_NAME);
        // The handshake did not get to the end, for an offer and for GREASE.
        for real in [true, false] {
            let other = with(Attempt {
                real,
                ..attempt.clone()
            });
            assert_eq!(other.retry_configs(false), Err(()));
            let early = with(Attempt {
                real,
                authenticated: false,
                ..attempt.clone()
            });
            assert_eq!(early.retry_configs(true), Err(()));
        }
    }

    #[test]
    fn the_default_grease_suite_is_x25519_hkdf_sha256_aes_128() {
        assert_eq!(
            DEFAULT_GREASE,
            Suite {
                kem: 0x20,
                kdf: 1,
                aead: 1
            }
        );
    }
}
