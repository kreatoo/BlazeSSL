//! The `SSL_CONF_*` functions: named commands that change the settings of an `SSL_CTX` or `SSL`.
//!
//! [`SslConfigCtx`] holds the state of one `SSL_CONF_CTX`. A command name, such as a cipher list or a protocol
//! version, sets one setting. A command that names a file reads it as `SSL_CTX_use_certificate_chain_file` does.
use std::ffi::CString;
use std::os::raw::{c_int, c_uint};
use std::sync::Arc;

use rustls::ProtocolVersion;

use crate::entry::ciphers;
use crate::error::{Error, BAD_VALUE, UNKNOWN_CMD_NAME};
use crate::libcrypto::files::{self, FILETYPE_PEM};
use crate::not_thread_safe::{NotThreadSafe, Shared};
use crate::{Ssl, SslContext, VerifyMode};

fn c_path(path: &str) -> Result<CString, Error> {
    CString::new(path).map_err(|_| Error::bad_data("path contains a zero byte"))
}

#[derive(Default)]
pub(super) struct SslConfigCtx {
    prefix: String,
    flags: Flags,
    state: State,
}

impl SslConfigCtx {
    pub(super) fn new() -> Self {
        Self {
            prefix: "-".to_owned(), // OpenSSL default.
            flags: Flags::default(),
            state: State::default(),
        }
    }

    pub(super) fn cmd(&mut self, cmd: &str, value: Option<&str>) -> c_int {
        let Some(command) = self.supported_command(cmd) else {
            if self.flags.is_show_errors() {
                Error::ssl_with_text(UNKNOWN_CMD_NAME, format!("cmd={cmd}")).raise();
            }
            return -2; // "A return value of -2 means option is not recognised."
        };

        let result = match (value, command.value_type) {
            (None, value_type) if value_type != ValueType::None => {
                ActionResult::ValueRequired.into()
            }
            _ => match (command.action)(self, value) {
                Err(err) => err.into(),
                Ok(action_result) => action_result.into(),
            },
        };
        if result <= 0 && self.flags.is_show_errors() {
            let value = value.unwrap_or("<EMPTY>");
            Error::ssl_with_text(BAD_VALUE, format!("cmd={cmd}, value={value}")).raise();
        }
        result
    }

    pub(super) fn cmd_value_type(&self, cmd: &str) -> ValueType {
        self.supported_command(cmd)
            .map(|c| c.value_type)
            .unwrap_or(ValueType::Unknown)
    }

    pub(super) fn set_flags(&mut self, flags: u32) -> Flags {
        self.flags.0 |= flags;
        self.flags
    }

    pub(super) fn clear_flags(&mut self, flags: u32) -> Flags {
        self.flags.0 &= !flags;
        self.flags
    }

    pub(super) fn set_prefix(&mut self, prefix: &str) {
        // Note: allows setting the prefix to "" explicitly, overriding the default "-".
        prefix.clone_into(&mut self.prefix)
    }

    pub(super) fn apply_to_ctx(&mut self, ctx: Arc<Shared<SslContext>>) {
        self.state = ctx.into()
    }

    pub(super) fn apply_to_ssl(&mut self, ssl: Arc<NotThreadSafe<Ssl>>) {
        self.state = ssl.into()
    }

    pub(super) fn validation_only(&mut self) {
        self.state = State::Validating
    }

    pub(super) fn finish(&mut self) -> bool {
        // NOTE(XXX): only CA names and, SSL_CONF_FLAG_REQUIRE_PRIVATE are handled here, and both
        //  are NYI for this shim. For other cmds, the CTX (if set) is mutated along the way.
        true
    }

    fn min_protocol(&mut self, proto: Option<&str>) -> Result<ActionResult, Error> {
        let Some(ver) = Self::parse_protocol_version(proto) else {
            return Err(Error::bad_data("unrecognized protocol version"));
        };

        Ok(match &self.state {
            // For some reason the upstream returns 0 in this case.
            State::Validating => return Err(Error::bad_data("no ctx/ssl")),
            State::ApplyingToCtx(ctx) => {
                ctx.get_mut().set_min_protocol_version(ver);
                ActionResult::Applied
            }
            State::ApplyingToSsl(ssl) => {
                ssl.get_mut().set_min_protocol_version(ver);
                ActionResult::Applied
            }
        })
    }

    fn max_protocol(&mut self, proto: Option<&str>) -> Result<ActionResult, Error> {
        let Some(ver) = Self::parse_protocol_version(proto) else {
            return Err(Error::bad_data("unrecognized protocol version"));
        };

        Ok(match &self.state {
            // For some reason the upstream returns 0 in this case.
            State::Validating => return Err(Error::bad_data("no ctx/ssl")),
            State::ApplyingToCtx(ctx) => {
                ctx.get_mut().set_max_protocol_version(ver);
                ActionResult::Applied
            }
            State::ApplyingToSsl(ssl) => {
                ssl.get_mut().set_max_protocol_version(ver);
                ActionResult::Applied
            }
        })
    }

    fn cipher_string(&mut self, list: Option<&str>) -> Result<ActionResult, Error> {
        let list = list.unwrap_or_default().as_bytes();
        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                ciphers::set_ctx_cipher_list(ctx, list).map_err(Error::raise)?
            }
            State::ApplyingToSsl(ssl) => {
                ciphers::set_ssl_cipher_list(ssl, list).map_err(Error::raise)?
            }
        }
        Ok(ActionResult::Applied)
    }

    fn ciphersuites(&mut self, list: Option<&str>) -> Result<ActionResult, Error> {
        let list = list.unwrap_or_default().as_bytes();
        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                ciphers::set_ctx_ciphersuites(ctx, list).map_err(Error::raise)?
            }
            State::ApplyingToSsl(ssl) => {
                ciphers::set_ssl_ciphersuites(ssl, list).map_err(Error::raise)?
            }
        }
        Ok(ActionResult::Applied)
    }

    fn verify_mode(&mut self, raw_mode: Option<&str>) -> Result<ActionResult, Error> {
        // If there's a SSL_CTX or SSL set then we want to mutate the existing verify_mode.
        let mut verify_mode = match &self.state {
            State::Validating => VerifyMode::default(),
            State::ApplyingToSsl(ssl) => ssl.get().verify_mode,
            State::ApplyingToCtx(ctx) => ctx.get().verify_mode,
        };

        let Some(raw_mode) = raw_mode else {
            return Ok(ActionResult::ValueRequired);
        };

        if !self.flags.is_server() && !self.flags.is_client() {
            return Err(Error::bad_data("neither a client or a server"));
        }

        // "The value argument is a comma separated list of flags to set."
        let mode_parts = raw_mode.split(',').collect::<Vec<&str>>();
        for part in mode_parts {
            match (part, self.flags.is_server()) {
                // "Peer enables peer verification: for clients only."
                ("Peer", false) => verify_mode.0 |= VerifyMode::PEER,
                // "Request requests but does not require a certificate from the client.  Servers only."
                ("Request", true) => verify_mode.0 |= VerifyMode::PEER,
                // "Require requests and requires a certificate from the client: an error occurs if the
                // client does not present a certificate. Servers only."
                ("Require", true) => {
                    verify_mode.0 |= VerifyMode::PEER | VerifyMode::FAIL_IF_NO_PEER_CERT
                }
                // We do not implement Once, RequestPostHandshake and RequiresPostHandshake,
                // but don't error if provided.
                ("Once" | "RequestPostHandshake" | "RequirePostHandshake", _) => {}
                _ => return Err(Error::bad_data("unrecognized verify mode")),
            }
        }

        Ok(match &self.state {
            // OpenSSL returns "2" for this case...
            State::Validating => ActionResult::Applied,
            State::ApplyingToCtx(ctx) => {
                ctx.get_mut().set_verify(verify_mode);
                ActionResult::Applied
            }
            State::ApplyingToSsl(ssl) => {
                ssl.get_mut().set_verify(verify_mode);
                ActionResult::Applied
            }
        })
    }

    fn certificate(&mut self, path: Option<&str>) -> Result<ActionResult, Error> {
        let Some(path) = path else {
            return Ok(ActionResult::ValueRequired);
        };
        let path = c_path(path)?;

        // As `SSL_CTX_use_certificate_chain_file` and `SSL_use_certificate_chain_file`.
        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                let password = ctx.get().password;
                let chain = files::certificate_chain(&path, password)?;
                ctx.get_mut().stage_certificate_full_chain(chain)?;
            }
            State::ApplyingToSsl(ssl) => {
                let password = ssl.get().password;
                let chain = files::certificate_chain(&path, password)?;
                ssl.get_mut().stage_certificate_full_chain(chain)?;
            }
        }
        Ok(ActionResult::Applied)
    }

    fn private_key(&mut self, path: Option<&str>) -> Result<ActionResult, Error> {
        let Some(path) = path else {
            return Ok(ActionResult::ValueRequired);
        };
        let path = c_path(path)?;

        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                let password = ctx.get().password;
                let key = files::private_key(&path, FILETYPE_PEM, password)?;
                ctx.get_mut().commit_private_key(key)?;
            }
            State::ApplyingToSsl(ssl) => {
                let password = ssl.get().password;
                let key = files::private_key(&path, FILETYPE_PEM, password)?;
                ssl.get_mut().commit_private_key(key)?;
            }
        }
        Ok(ActionResult::Applied)
    }

    fn verify_ca_path(&mut self, path: Option<&str>) -> Result<ActionResult, Error> {
        let Some(path) = path else {
            return Ok(ActionResult::ValueRequired);
        };

        match &self.state {
            State::Validating => Ok(ActionResult::Applied),
            State::ApplyingToCtx(ctx) => {
                let path = c_path(path)?;
                match ctx.get_mut().configured_verify_store().load_path(&path) {
                    true => Ok(ActionResult::Applied),
                    false => Err(Error::bad_data("VerifyCAPath")),
                }
            }
            State::ApplyingToSsl(_) => {
                // NYI: would require setting a constructed `RootCertStore` on the `Ssl` instance.
                Err(Error::not_supported(
                    "VerifyCAPath with SSL structure not supported",
                ))
            }
        }
    }

    fn verify_ca_file(&mut self, path: Option<&str>) -> Result<ActionResult, Error> {
        let Some(path) = path else {
            return Ok(ActionResult::ValueRequired);
        };

        match &self.state {
            State::Validating => Ok(ActionResult::Applied),
            State::ApplyingToCtx(ctx) => {
                let path = c_path(path)?;
                match ctx.get_mut().configured_verify_store().load_file(&path) {
                    true => Ok(ActionResult::Applied),
                    false => Err(Error::bad_data("VerifyCAFile")),
                }
            }
            State::ApplyingToSsl(_) => {
                // NYI: would require setting a constructed `RootCertStore` on the `Ssl` instance.
                Err(Error::not_supported(
                    "VerifyCAFile with SSL structure not supported",
                ))
            }
        }
    }

    fn no_tickets(&mut self, path: Option<&str>) -> Result<ActionResult, Error> {
        debug_assert!(path.is_none());

        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                ctx.get_mut().set_options(crate::SSL_OP_NO_TICKET);
            }
            State::ApplyingToSsl(ssl) => {
                ssl.get_mut().set_options(crate::SSL_OP_NO_TICKET);
            }
        };

        // OpenSSL's implementation returns 1 (NotApplied) even when applying (???)
        Ok(ActionResult::NotApplied)
    }

    fn options(&mut self, opts: Option<&str>) -> Result<ActionResult, Error> {
        let Some(opts) = opts else {
            return Ok(ActionResult::ValueRequired);
        };

        for name in opts.split(',').map(str::trim) {
            let (name, on) = match name.as_bytes().first() {
                Some(b'+') => (&name[1..], true),
                Some(b'-') => (&name[1..], false),
                _ => (name, true),
            };
            let option = OPTIONS
                .iter()
                .find(|option| option.name.eq_ignore_ascii_case(name))
                .filter(|option| match option.server_only {
                    true => self.flags.is_server(),
                    false => self.flags.is_server() || self.flags.is_client(),
                })
                .ok_or_else(|| Error::bad_data("unrecognized option"))?;
            self.set_option(option, on != option.inverted);
        }

        Ok(ActionResult::Applied)
    }

    fn set_option(&self, option: &NamedOption, on: bool) {
        let apply = |options: &mut u64, cert_flags: &mut u32| match (option.value, on) {
            (OptionValue::Option(bits), true) => *options |= bits,
            (OptionValue::Option(bits), false) => *options &= !bits,
            (OptionValue::CertFlag(bits), true) => *cert_flags |= bits,
            (OptionValue::CertFlag(bits), false) => *cert_flags &= !bits,
        };
        match &self.state {
            State::ApplyingToCtx(ctx) => {
                let ctx = &mut *ctx.get_mut();
                apply(&mut ctx.raw_options, &mut ctx.cert_flags)
            }
            State::ApplyingToSsl(ssl) => {
                let ssl = &mut *ssl.get_mut();
                apply(&mut ssl.raw_options, &mut ssl.cert_flags)
            }
            State::Validating => {}
        }
    }

    fn parse_protocol_version(proto: Option<&str>) -> Option<u16> {
        Some(match proto {
            Some("None") => 0,
            Some("TLSv1.2") => u16::from(ProtocolVersion::TLSv1_2),
            Some("TLSv1.3") => u16::from(ProtocolVersion::TLSv1_3),
            _ => return None,
        })
    }

    fn supported_command(&self, cmd_name: &str) -> Option<&Command> {
        SUPPORTED_COMMANDS.iter().find(|cmd| {
            // If the cctx flags don't permit the cmd, skip it.
            if !cmd.permitted(self) {
                return false;
            }

            // cmd line flag options are matched case-sensitively, honouring the prefix.
            if self.flags.is_cmdline() {
                if let Some(cli_cmd) = cmd.name_cmdline {
                    if cmd_name == format!("{}{cli_cmd}", self.prefix) {
                        return true;
                    }
                }
            }

            // cmd file options are matched **case-insensitively**. The prefix is only considered
            // if it's non-default.
            if self.flags.is_file() {
                if let Some(file_cmd) = cmd.name_file {
                    if match self.prefix.as_str() {
                        // Default prefix - ignore in comparison.
                        "-" => cmd_name.eq_ignore_ascii_case(file_cmd),
                        // Custom prefix, use in comparison.
                        prefix => cmd_name.eq_ignore_ascii_case(&format!("{prefix}{file_cmd}")),
                    } {
                        return true;
                    }
                }
            }

            false
        })
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(i32)]
pub(super) enum ValueType {
    /// The option is unrecognized.
    Unknown = 0x0,
    /// The option value is a string without any specific structure.
    String = 0x1,
    /// The option value is a filename.
    File = 0x2,
    /// The option value is a directory name.
    Dir = 0x3,
    /// The option value is not used.
    None = 0x4,
}

impl From<ValueType> for c_int {
    fn from(value: ValueType) -> Self {
        value as Self
    }
}

/// Describes how option calls on a `SslConfigCtx` should be handled.
///
/// If no `SslContext` or `Ssl` is set, the command is validated but not applied.
/// Otherwise, commands mutate the `SslContext` or `Ssl` as appropriate.
#[derive(Default)]
enum State {
    /// Command values are validated, but not applied to a [`Ssl`] or [`SslContext`]
    #[default]
    Validating,
    /// Commands are applied to a [`SslContext`]
    ApplyingToCtx(Arc<Shared<SslContext>>),
    /// Commands are applied to a [`Ssl`]
    ApplyingToSsl(Arc<NotThreadSafe<Ssl>>),
}

impl From<Arc<Shared<SslContext>>> for State {
    fn from(ctx: Arc<Shared<SslContext>>) -> Self {
        Self::ApplyingToCtx(ctx)
    }
}

impl From<Arc<NotThreadSafe<Ssl>>> for State {
    fn from(ssl: Arc<NotThreadSafe<Ssl>>) -> Self {
        Self::ApplyingToSsl(ssl)
    }
}

/// A command that can be applied to a [`SslConfigCtx`] based on the context and command flags.
struct Command {
    /// Name of the command when used by a [`SslConfigCtx`] with [`Flags::FILE`] set.
    name_file: Option<&'static str>,
    /// Name of the command when used by a [`SslConfigCtx`] with [`Flags::CMDLINE`] set.
    name_cmdline: Option<&'static str>,
    /// Flags that must be set on the [`SslConfigCtx`] for the command to be permitted.
    flags: Flags,
    /// Type of value expected by the [`CommandAction`].
    value_type: ValueType,
    /// Function that updates the [`SslConfigCtx`] based on the command value.
    action: CommandAction,
}

impl Command {
    /// Returns true if the command is permitted based on the context flags.
    fn permitted(&self, cctx: &SslConfigCtx) -> bool {
        // Matched to the logic from OpenSSL `static ssl_conf_cmd_allowed`.
        if self.flags.is_server() && !cctx.flags.is_server() {
            return false;
        }

        if self.flags.is_client() && !cctx.flags.is_client() {
            return false;
        }

        if self.flags.is_certificate() && !cctx.flags.is_certificate() {
            return false;
        }

        true
    }
}

/// A fn that can update `SslConfigCtx` after parsing `value`.
type CommandAction = fn(&mut SslConfigCtx, value: Option<&str>) -> Result<ActionResult, Error>;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(i32)]
enum ActionResult {
    /// The action required a value but was provided NULL.
    ValueRequired = -3,
    /// The action value was recognized, but not applied.
    ///
    /// For example, if no `SSL_CTX` has been set a [`CommandAction`] may return `NotApplied` after
    /// validating the command value.
    NotApplied = 1,
    /// The action value was recognized and applied.
    Applied = 2,
}

impl From<ActionResult> for c_int {
    fn from(value: ActionResult) -> Self {
        value as Self
    }
}

#[derive(Default, Debug, Copy, Clone, Eq, PartialEq)]
pub(super) struct Flags(c_uint);

impl Flags {
    const ANY: c_uint = 0x0;

    // See openssl/ssl.h
    const CMDLINE: c_uint = 0x1;
    const FILE: c_uint = 0x2;
    const CLIENT: c_uint = 0x4;
    const SERVER: c_uint = 0x8;
    const SHOW_ERRORS: c_uint = 0x10;
    const CERTIFICATE: c_uint = 0x20;
    #[allow(dead_code)] // TODO(XXX): Remove once REQUIRE_PRIVATE is used.
    const REQUIRE_PRIVATE: c_uint = 0x40;

    fn is_cmdline(&self) -> bool {
        self.0 & Self::CMDLINE == Self::CMDLINE
    }

    fn is_file(&self) -> bool {
        self.0 & Self::FILE == Self::FILE
    }

    fn is_client(&self) -> bool {
        self.0 & Self::CLIENT == Self::CLIENT
    }

    fn is_server(&self) -> bool {
        self.0 & Self::SERVER == Self::SERVER
    }

    fn is_certificate(&self) -> bool {
        self.0 & Self::CERTIFICATE == Self::CERTIFICATE
    }

    #[allow(dead_code)] // TODO(XXX): Remove once REQUIRE_PRIVATE is used.
    fn is_require_private(&self) -> bool {
        self.0 & Self::REQUIRE_PRIVATE == Self::REQUIRE_PRIVATE
    }

    fn is_show_errors(&self) -> bool {
        self.0 & Self::SHOW_ERRORS == Self::SHOW_ERRORS
    }
}

impl From<Flags> for c_uint {
    fn from(flags: Flags) -> Self {
        flags.0
    }
}

#[derive(Clone, Copy)]
enum OptionValue {
    /// Bits for `SSL_set_options`.
    Option(u64),
    /// Bits for `SSL_set_cert_flags`.
    CertFlag(u32),
}

/// A name that the "Options" command accepts.
struct NamedOption {
    name: &'static str,
    value: OptionValue,
    /// The name turns the bits off.
    inverted: bool,
    server_only: bool,
}

const fn option(name: &'static str, bits: u64) -> NamedOption {
    NamedOption {
        name,
        value: OptionValue::Option(bits),
        inverted: false,
        server_only: false,
    }
}

const fn inverted(name: &'static str, bits: u64) -> NamedOption {
    NamedOption {
        inverted: true,
        ..option(name, bits)
    }
}

const fn server(name: &'static str, bits: u64) -> NamedOption {
    NamedOption {
        server_only: true,
        ..option(name, bits)
    }
}

/// `SSL_OP_ALL`
const ALL_BUGS: u64 = 1 << 31 | 1 << 11 | 1 << 6 | 1 << 4;
/// `SSL_CERT_FLAG_TLS_STRICT`
pub(crate) const CERT_FLAG_TLS_STRICT: u32 = 1;

/// `ssl_option_list` in OpenSSL's `ssl_conf.c`.
const OPTIONS: &[NamedOption] = &[
    inverted("SessionTicket", crate::SSL_OP_NO_TICKET),
    inverted("EmptyFragments", 1 << 11),
    option("Bugs", ALL_BUGS),
    inverted("Compression", 1 << 17),
    server("ServerPreference", crate::SSL_OP_CIPHER_SERVER_PREFERENCE),
    server("NoResumptionOnRenegotiation", 1 << 16),
    // these two have no bits any more
    server("DHSingle", 0),
    server("ECDHSingle", 0),
    option("UnsafeLegacyRenegotiation", 1 << 18),
    option("UnsafeLegacyServerConnect", 1 << 2),
    option("ClientRenegotiation", 1 << 8),
    inverted("EncryptThenMac", 1 << 19),
    option("NoRenegotiation", 1 << 30),
    option("AllowNoDHEKEX", 1 << 10),
    option("PreferNoDHEKEX", 1 << 35),
    option("PrioritizeChaCha", 1 << 21),
    option("MiddleboxCompat", 1 << 20),
    inverted("AntiReplay", 1 << 24),
    inverted("ExtendedMasterSecret", 1),
    inverted("CANames", 1 << 9),
    option("KTLS", 1 << 3),
    NamedOption {
        value: OptionValue::CertFlag(CERT_FLAG_TLS_STRICT),
        ..option("StrictCertCheck", 0)
    },
    inverted("TxCertificateCompression", 1 << 32),
    inverted("RxCertificateCompression", 1 << 33),
    option("KTLSTxZerocopySendfile", 1 << 34),
    option("IgnoreUnexpectedEOF", 1 << 7),
    #[cfg(ossl_abi = "4")]
    option("LegacyECPointFormats", 1 << 36),
];

/// All the [`Command`]s that are supported by [`SslConfigCtx`].
const SUPPORTED_COMMANDS: &[Command] = &[
    Command {
        name_file: Some("MinProtocol"),
        name_cmdline: Some("min_protocol"),
        flags: Flags(Flags::ANY),
        value_type: ValueType::String,
        action: SslConfigCtx::min_protocol,
    },
    Command {
        name_file: Some("MaxProtocol"),
        name_cmdline: Some("max_protocol"),
        flags: Flags(Flags::ANY),
        value_type: ValueType::String,
        action: SslConfigCtx::max_protocol,
    },
    Command {
        name_file: Some("VerifyMode"),
        name_cmdline: None,
        flags: Flags(Flags::ANY),
        value_type: ValueType::String,
        action: SslConfigCtx::verify_mode,
    },
    Command {
        name_file: Some("Certificate"),
        name_cmdline: Some("cert"),
        flags: Flags(Flags::CERTIFICATE),
        value_type: ValueType::File,
        action: SslConfigCtx::certificate,
    },
    Command {
        name_file: Some("PrivateKey"),
        name_cmdline: Some("key"),
        flags: Flags(Flags::CERTIFICATE),
        value_type: ValueType::File,
        action: SslConfigCtx::private_key,
    },
    Command {
        name_file: Some("VerifyCAPath"),
        name_cmdline: Some("verifyCApath"),
        flags: Flags(Flags::CERTIFICATE),
        value_type: ValueType::Dir,
        action: SslConfigCtx::verify_ca_path,
    },
    Command {
        name_file: Some("VerifyCAFile"),
        name_cmdline: Some("verifyCAfile"),
        flags: Flags(Flags::CERTIFICATE),
        value_type: ValueType::File,
        action: SslConfigCtx::verify_ca_file,
    },
    Command {
        name_file: None,
        name_cmdline: Some("no_ticket"),
        flags: Flags(Flags::ANY),
        value_type: ValueType::None,
        action: SslConfigCtx::no_tickets,
    },
    Command {
        name_file: Some("CipherString"),
        name_cmdline: Some("cipher"),
        flags: Flags(Flags::ANY),
        value_type: ValueType::String,
        action: SslConfigCtx::cipher_string,
    },
    Command {
        name_file: Some("Ciphersuites"),
        name_cmdline: Some("ciphersuites"),
        flags: Flags(Flags::ANY),
        value_type: ValueType::String,
        action: SslConfigCtx::ciphersuites,
    },
    Command {
        name_file: Some("Options"),
        name_cmdline: None,
        flags: Flags(Flags::ANY),
        value_type: ValueType::String,
        action: SslConfigCtx::options,
    },
    // Some commands that would be reasonable to implement in the future:
    //  - ClientCAFile/ClientCAPath
    //  - Groups/-groups
    //  - SignatureAlgorithms/-sigalgs
    //  - RequestCAFile
];
