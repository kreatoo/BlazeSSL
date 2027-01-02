//! The `SSL_CONF_*` functions: named commands that change the settings of an `SSL_CTX` or `SSL`.
//!
//! [`SslConfigCtx`] holds the state of one `SSL_CONF_CTX`. A command name, such as a cipher list or a
//! protocol version, sets one setting. A command that names a file reads it as
//! `SSL_CTX_use_certificate_chain_file` does. The commands are those of `ssl/ssl_conf.c` in OpenSSL 3.0
//! to 4.1. Each release has the commands and names that it had, as the libcrypto that is loaded says.

use std::ffi::{CStr, CString};
use std::os::raw::{c_int, c_long, c_uint, c_ulong};
use std::sync::Arc;

use crate::ctrl_support;
use crate::entry::{ca_lists, ciphers, ctrl, padding};
use crate::error::{Error, BAD_VALUE, ERR_RFLAG_COMMON, UNKNOWN_CMD_NAME};
use crate::libcrypto;
use crate::libcrypto::files::{self, Password, FILETYPE_PEM};
use crate::libcrypto::x509::{OwnedX509NameStack, OwnedX509Store};
use crate::not_thread_safe::{NotThreadSafe, Shared};
use crate::{Ssl, SslContext, VerifyMode};

fn c_path(path: &str) -> Result<CString, Error> {
    CString::new(path).map_err(|_| Error::bad_data("path contains a zero byte"))
}

/// Loads a file, a directory or a store into `store`. Returns whether it worked.
fn load_into(store: &OwnedX509Store, source: Source, path: &CStr) -> bool {
    match source {
        Source::File => store.load_file(path),
        Source::Dir => store.load_path(path),
        Source::Store => store.load_store(path),
    }
}

/// The libcrypto versions that add commands, names and behavior. They are `OpenSSL_version_num` values.
pub(crate) const OPENSSL_3_5: c_ulong = 0x3050_0000;
const OPENSSL_3_6: c_ulong = 0x3060_0000;
pub(crate) const OPENSSL_4_0: c_ulong = 0x4000_0000;
pub(crate) const OPENSSL_4_1: c_ulong = 0x4010_0000;

/// `ERR_R_PASSED_INVALID_ARGUMENT` from `err.h`.
const ERR_R_PASSED_INVALID_ARGUMENT: c_int = 262;

/// `SSL_OP_*` bits of `ssl.h`, for the commands and names below.
const SSL_OP_NO_SSLV3: u64 = 1 << 25;
const SSL_OP_NO_TLSV1: u64 = 1 << 26;
const SSL_OP_NO_TLSV1_2: u64 = 1 << 27;
const SSL_OP_NO_TLSV1_1: u64 = 1 << 28;
const SSL_OP_NO_TLSV1_3: u64 = 1 << 29;
const SSL_OP_NO_SSL_MASK: u64 =
    SSL_OP_NO_SSLV3 | SSL_OP_NO_TLSV1 | SSL_OP_NO_TLSV1_1 | SSL_OP_NO_TLSV1_2 | SSL_OP_NO_TLSV1_3;
const SSL_OP_NO_TICKET: u64 = 1 << 14;
const SSL_OP_NO_COMPRESSION: u64 = 1 << 17;
const SSL_OP_CIPHER_SERVER_PREFERENCE: u64 = 1 << 22;
/// `SSL_OP_TLSEXT_PADDING`, which has no bit from OpenSSL 4.1.
const SSL_OP_TLSEXT_PADDING: u64 = 1 << 4;
/// `SSL_OP_ALL`. See [`named_bits`] for OpenSSL 4.1.
const ALL_BUGS: u64 = 1 << 31 | 1 << 11 | 1 << 6 | SSL_OP_TLSEXT_PADDING;
/// `SSL_CERT_FLAG_TLS_STRICT`.
pub(crate) const CERT_FLAG_TLS_STRICT: u32 = 1;

/// `SSL_VERIFY_*` bits of `ssl.h`, for the verify mode.
const VERIFY_PEER: i32 = 0x01;
const VERIFY_FAIL_IF_NO_PEER_CERT: i32 = 0x02;
const VERIFY_CLIENT_ONCE: i32 = 0x04;
const VERIFY_POST_HANDSHAKE: i32 = 0x08;

#[derive(Default)]
pub(super) struct SslConfigCtx {
    prefix: String,
    flags: Flags,
    state: State,
    /// The CA names that the `RequestCA*` and `ClientCA*` commands add. `finish` gives them to the
    /// context or SSL, and drops them when there is none.
    canames: Option<OwnedX509NameStack>,
    /// The file of the last `Certificate` command that applied. `finish` reads the key from it when
    /// `SSL_CONF_FLAG_REQUIRE_PRIVATE` is set and the context has no key.
    cert_file: Option<String>,
}

impl SslConfigCtx {
    pub(super) fn new() -> Self {
        Self {
            prefix: "-".to_owned(), // OpenSSL default.
            ..Self::default()
        }
    }

    pub(super) fn cmd(&mut self, cmd: &str, value: Option<&str>) -> c_int {
        let Some(command) = self.supported_command(cmd) else {
            if self.flags.is_show_errors() {
                Error::ssl_with_text(UNKNOWN_CMD_NAME, format!("cmd={cmd}")).raise();
            }
            return -2; // "A return value of -2 means option is not recognised."
        };
        let action = command.action;
        if let Action::Switch(option) = action {
            // A switch takes no value, and its result is 1, as in OpenSSL.
            self.set_option(option.value, !option.inverted);
            return 1;
        }
        let Some(value) = value else {
            // A command that takes a value gets none: -3, as in OpenSSL.
            return self.report(cmd, None, -3);
        };
        match self.run(action, value) {
            Ok(()) => 2,
            Err(_) => self.report(cmd, Some(value), 0),
        }
    }

    /// The result of a failed command. With `SSL_CONF_FLAG_SHOW_ERRORS`, the error is raised.
    fn report(&self, cmd: &str, value: Option<&str>, result: c_int) -> c_int {
        if self.flags.is_show_errors() {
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
        let mut flags = flags;
        // From OpenSSL 4.0, a file and a command line are not both set.
        if libcrypto::version() >= OPENSSL_4_0 {
            if self.flags.is_cmdline() {
                flags &= !Flags::FILE;
            }
            if self.flags.is_file() {
                flags &= !Flags::CMDLINE;
            }
        }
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

    /// `SSL_CONF_CTX_finish`: the key of a certificate that has none comes from its file, and the CA
    /// names go to the context or SSL. Returns false when a key cannot be read.
    pub(super) fn finish(&mut self) -> bool {
        let mut ok = true;
        if let Some(path) = self.cert_file.take() {
            if self.flags.is_require_private() && self.key_missing() {
                ok = self.private_key(&path).is_ok();
            }
        }
        if let Some(names) = self.canames.take() {
            match &self.state {
                State::Validating => drop(names),
                State::ApplyingToCtx(ctx) => {
                    ctx.get_mut().ca_names = Some(names);
                }
                State::ApplyingToSsl(ssl) => {
                    ssl.get_mut().ca_names = Some(names);
                }
            }
        }
        ok
    }

    /// Runs the action of a command that is not a switch, with its value.
    fn run(&mut self, action: Action, value: &str) -> Result<(), Error> {
        match action {
            // `cmd` runs the switches.
            Action::Switch(_) => Ok(()),
            Action::MinProtocol => self.protocol_bound(value, Bound::Min),
            Action::MaxProtocol => self.protocol_bound(value, Bound::Max),
            Action::Protocol => self.named_list(value, PROTOCOLS),
            Action::Options => self.named_list(value, OPTIONS),
            Action::VerifyMode => self.named_list(value, VERIFY_MODES),
            Action::SignatureAlgorithms => self.sigalgs(value, false),
            Action::ClientSignatureAlgorithms => self.sigalgs(value, true),
            Action::Groups => self.groups(value),
            Action::EcdhParameters => self.ecdh_parameters(value),
            Action::CipherString => self.cipher_string(value),
            Action::Ciphersuites => self.ciphersuites(value),
            Action::Certificate => self.certificate(value),
            Action::PrivateKey => self.private_key(value),
            Action::ServerInfoFile => self.server_info_file(value),
            Action::DhParameters => self.dh_parameters(value),
            Action::RecordPadding => self.record_padding(value),
            Action::NumTickets => self.num_tickets(value),
            Action::Store(scope, source) => self.store(value, scope, source),
            Action::CaNames(source) => self.ca_names(value, source),
        }
    }

    fn protocol_bound(&self, value: &str, bound: Bound) -> Result<(), Error> {
        // As OpenSSL's `min_max_proto`, which needs a context or an SSL.
        if matches!(self.state, State::Validating) {
            return Err(Error::bad_data("no ctx/ssl"));
        }
        let Some(version) = protocol_from_string(value) else {
            return Err(Error::bad_data("unrecognized protocol version"));
        };
        match ctrl::tls_version_bound(version) {
            // A DTLS version on a TLS method is accepted, and has no effect.
            Some(false) => return Ok(()),
            None => return Err(Error::bad_data("protocol version not allowed")),
            Some(true) => {}
        }
        let version = u16::try_from(version).map_err(|_| Error::bad_data("protocol version"))?;
        match (&self.state, bound) {
            (State::ApplyingToCtx(ctx), Bound::Min) => {
                ctx.get_mut().set_min_protocol_version(version)
            }
            (State::ApplyingToCtx(ctx), Bound::Max) => {
                ctx.get_mut().set_max_protocol_version(version)
            }
            (State::ApplyingToSsl(ssl), Bound::Min) => {
                ssl.get_mut().set_min_protocol_version(version)
            }
            (State::ApplyingToSsl(ssl), Bound::Max) => {
                ssl.get_mut().set_max_protocol_version(version)
            }
            (State::Validating, _) => {}
        }
        Ok(())
    }

    /// `CONF_parse_list` with `ssl_set_option_list`: each comma-separated name, with an optional `+` or
    /// `-`, sets the option, flag or mode that it names. The list stops at the first name that fails.
    fn named_list(&self, value: &str, table: &[NamedOption]) -> Result<(), Error> {
        for element in value.split(',') {
            let element = element.trim();
            let (name, on) = match element.as_bytes().first() {
                Some(b'+') => (&element[1..], true),
                Some(b'-') => (&element[1..], false),
                _ => (element, true),
            };
            let option = table
                .iter()
                .find(|option| {
                    option.name.eq_ignore_ascii_case(name)
                        && self.permits(option.side, option.since)
                })
                .ok_or_else(|| Error::bad_data("unrecognized option"))?;
            self.set_option(option.value, on != option.inverted);
        }
        Ok(())
    }

    /// Whether a name for `side` is known in this context, in the libcrypto that is loaded.
    fn permits(&self, side: Side, since: c_ulong) -> bool {
        let sides = match side {
            Side::Either => self.flags.is_server() || self.flags.is_client(),
            Side::Server => self.flags.is_server(),
            Side::Client => self.flags.is_client(),
        };
        sides && libcrypto::version() >= since
    }

    fn sigalgs(&self, list: &str, client: bool) -> Result<(), Error> {
        // From 3.5 to 4.0, OpenSSL refuses every list without a context, with no error.
        let version = libcrypto::version();
        let refuses = (OPENSSL_3_5..OPENSSL_4_0).contains(&version);
        if refuses && matches!(self.state, State::Validating) {
            return Err(Error::queued());
        }
        // The syntax is checked without a context, as `SSL_CTX_set1_sigalgs_list(NULL, ...)` does.
        // OpenSSL gives no error for a name it does not know, so none is raised here.
        let Ok(parsed) = ctrl_support::parse_sigalg_list(list) else {
            return Err(Error::queued());
        };
        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                let mut c = ctx.get_mut();
                if client {
                    c.client_sigalgs = Some(parsed);
                } else {
                    c.sigalgs = Some(parsed);
                }
            }
            State::ApplyingToSsl(ssl) => {
                let mut s = ssl.get_mut();
                if client {
                    s.client_sigalgs = Some(parsed);
                } else {
                    s.sigalgs = Some(parsed);
                }
            }
        }
        Ok(())
    }

    fn groups(&self, text: &str) -> Result<(), Error> {
        // Without a context, OpenSSL 3.5 and later give 0 and queue nothing. OpenSSL 3.0 to 3.4
        // crash here, so there is nothing to match.
        if matches!(self.state, State::Validating) {
            return Err(Error::queued());
        }
        let parsed = match ctrl_support::parse_group_list(text) {
            Ok(parsed) => parsed,
            Err(err) => return Err(group_list_error(err)),
        };
        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                let mut c = ctx.get_mut();
                c.groups = parsed.groups;
                c.group_tuples = parsed.tuples;
                c.group_shares = parsed.shares;
            }
            State::ApplyingToSsl(ssl) => {
                let mut s = ssl.get_mut();
                s.groups = parsed.groups;
                s.group_tuples = parsed.tuples;
                s.group_shares = parsed.shares;
            }
        }
        Ok(())
    }

    /// `ECDHParameters`: one group, which is the same as `Groups`.
    fn ecdh_parameters(&self, value: &str) -> Result<(), Error> {
        // OpenSSL 1.0.2 names an automatic choice. It is accepted here, and ignored.
        if self.flags.is_file()
            && (value.eq_ignore_ascii_case("+automatic") || value.eq_ignore_ascii_case("automatic"))
        {
            return Ok(());
        }
        if self.flags.is_cmdline() && value == "auto" {
            return Ok(());
        }
        if value.contains(':') {
            return Err(Error::bad_data("ECDHParameters takes one group"));
        }
        if matches!(self.state, State::Validating) {
            // OpenSSL checks nothing here without a context.
            return Ok(());
        }
        self.groups(value)
    }

    fn cipher_string(&self, list: &str) -> Result<(), Error> {
        match &self.state {
            State::Validating => Ok(()),
            State::ApplyingToCtx(ctx) => {
                ciphers::set_ctx_cipher_list(ctx, list.as_bytes()).map_err(Error::raise)
            }
            State::ApplyingToSsl(ssl) => {
                ciphers::set_ssl_cipher_list(ssl, list.as_bytes()).map_err(Error::raise)
            }
        }
    }

    fn ciphersuites(&self, list: &str) -> Result<(), Error> {
        match &self.state {
            State::Validating => Ok(()),
            State::ApplyingToCtx(ctx) => {
                ciphers::set_ctx_ciphersuites(ctx, list.as_bytes()).map_err(Error::raise)
            }
            State::ApplyingToSsl(ssl) => {
                ciphers::set_ssl_ciphersuites(ssl, list.as_bytes()).map_err(Error::raise)
            }
        }
    }

    fn certificate(&mut self, path: &str) -> Result<(), Error> {
        let cpath = c_path(path)?;
        // As `SSL_CTX_use_certificate_chain_file` and `SSL_use_certificate_chain_file`, which raise
        // the error of a file that does not load.
        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                let password = ctx.get().password;
                files::certificate_chain(&cpath, password)
                    .and_then(|chain| ctx.get_mut().stage_certificate_full_chain(chain))
                    .map_err(Error::raise)?;
            }
            State::ApplyingToSsl(ssl) => {
                let password = ssl.get().password;
                files::certificate_chain(&cpath, password)
                    .and_then(|chain| ssl.get_mut().stage_certificate_full_chain(chain))
                    .map_err(Error::raise)?;
            }
        }
        if !matches!(self.state, State::Validating) {
            self.cert_file = Some(path.to_owned());
        }
        Ok(())
    }

    /// `PrivateKey`, as `SSL_CTX_use_PrivateKey_file` and `SSL_use_PrivateKey_file`, which raise the
    /// error of a key that does not load.
    fn private_key(&self, path: &str) -> Result<(), Error> {
        let path = c_path(path)?;
        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                let password = ctx.get().password;
                files::private_key(&path, FILETYPE_PEM, password)
                    .and_then(|key| ctx.get_mut().commit_private_key(key))
                    .map_err(Error::raise)?;
            }
            State::ApplyingToSsl(ssl) => {
                let password = ssl.get().password;
                files::private_key(&path, FILETYPE_PEM, password)
                    .and_then(|key| ssl.get_mut().commit_private_key(key))
                    .map_err(Error::raise)?;
            }
        }
        Ok(())
    }

    /// Whether the context or SSL has no private key for its certificate.
    fn key_missing(&self) -> bool {
        match &self.state {
            State::Validating => false,
            State::ApplyingToCtx(ctx) => ctx.get().get_privatekey().is_null(),
            State::ApplyingToSsl(ssl) => ssl.get().get_privatekey().is_null(),
        }
    }

    /// `ServerInfoFile`. A file that cannot be opened gives the errors of OpenSSL, which raises them.
    /// Otherwise a context cannot use the file, as `SSL_CTX_use_serverinfo_file` is not supported.
    /// An SSL has no use for it, and the command has no effect there.
    fn server_info_file(&self, path: &str) -> Result<(), Error> {
        match &self.state {
            State::Validating | State::ApplyingToSsl(_) => Ok(()),
            State::ApplyingToCtx(_) => {
                if std::fs::File::open(path).is_err() {
                    let cpath = c_path(path)?;
                    let err = files::certificate(&cpath, FILETYPE_PEM, Password::default())
                        .err()
                        .unwrap_or_else(Error::queued);
                    return Err(err.raise());
                }
                Err(Error::not_supported("SSL_CTX_use_serverinfo_file").raise())
            }
        }
    }

    /// `DHParameters`. Finite-field cipher suites do not exist here, so the parameters have no effect,
    /// and the file is only checked to be readable. A file that cannot be opened gives the errors of
    /// the open, which OpenSSL queues without raising an error of its own.
    fn dh_parameters(&self, path: &str) -> Result<(), Error> {
        if matches!(self.state, State::Validating) || std::fs::File::open(path).is_ok() {
            return Ok(());
        }
        let cpath = c_path(path)?;
        // The error of the open is on the queue already, and this is not raised again.
        let _ = files::certificate(&cpath, FILETYPE_PEM, Password::default());
        Err(Error::queued())
    }

    fn record_padding(&self, value: &str) -> Result<(), Error> {
        // From OpenSSL 3.5 the value is `N` or `N,M`, and `M` is the handshake size.
        let sizes = match libcrypto::version() >= OPENSSL_3_5 {
            true => padding_sizes(value),
            false => usize::try_from(atoi(value)).ok().map(|size| (size, size)),
        };
        let Some((app, handshake)) = sizes else {
            return Err(Error::bad_data("record padding"));
        };
        let set = match &self.state {
            State::Validating => 0,
            State::ApplyingToCtx(ctx) => padding::set_ctx_block_padding(ctx, app, handshake),
            State::ApplyingToSsl(ssl) => padding::set_ssl_block_padding(ssl, app, handshake),
        };
        match set {
            0 => Err(Error::bad_data("record padding")),
            _ => Ok(()),
        }
    }

    fn num_tickets(&self, value: &str) -> Result<(), Error> {
        let count = match libcrypto::version() >= OPENSSL_4_1 {
            true => strtoul(value, false)
                .filter(|&(_, end)| end == value.len())
                .and_then(|(count, _)| i64::try_from(count).ok()),
            false => Some(i64::from(atoi(value))),
        };
        let count = count
            .and_then(|count| usize::try_from(count).ok())
            .filter(|&count| count <= i32::MAX as usize);
        let Some(count) = count else {
            return Err(Error::bad_data("num_tickets"));
        };
        match &self.state {
            // OpenSSL gives 0 without a context or SSL.
            State::Validating => Err(Error::bad_data("no ctx/ssl")),
            State::ApplyingToCtx(ctx) => {
                ctx.get_mut().set_num_tickets(count);
                Ok(())
            }
            State::ApplyingToSsl(ssl) => {
                ssl.get_mut().set_num_tickets(count);
                Ok(())
            }
        }
    }

    /// Loads a store of CA certificates into the context or the SSL: the one for verification, or the
    /// one for chains. An SSL keeps its own store, as OpenSSL's SSL does.
    fn store(&self, value: &str, scope: Scope, source: Source) -> Result<(), Error> {
        if matches!(self.state, State::Validating) {
            return Ok(());
        }
        let path = c_path(value)?;
        let loaded = match &self.state {
            State::Validating => true,
            State::ApplyingToCtx(ctx) => {
                let mut c = ctx.get_mut();
                let store = match scope {
                    Scope::Verify => c.configured_verify_store(),
                    Scope::Chain => c.configured_chain_store(),
                };
                load_into(store, source, &path)
            }
            State::ApplyingToSsl(ssl) => {
                let mut s = ssl.get_mut();
                let store = match scope {
                    Scope::Verify => s.configured_verify_store(),
                    Scope::Chain => s.configured_chain_store(),
                };
                load_into(store, source, &path)
            }
        };
        match loaded {
            true => Ok(()),
            false => Err(Error::bad_data("CA store")),
        }
    }

    /// Adds the subjects of the certificates in a file, directory or store to the CA names. The names
    /// are given to the context or SSL by `finish`, and they are added in every state, as OpenSSL does.
    fn ca_names(&mut self, value: &str, source: Source) -> Result<(), Error> {
        let path = c_path(value)?;
        let names = self.canames.get_or_insert_with(OwnedX509NameStack::empty);
        let added = match source {
            Source::File => {
                ca_lists::_SSL_add_file_cert_subjects_to_stack(names.pointer(), path.as_ptr())
            }
            Source::Dir => {
                ca_lists::_SSL_add_dir_cert_subjects_to_stack(names.pointer(), path.as_ptr())
            }
            Source::Store => {
                ca_lists::_SSL_add_store_cert_subjects_to_stack(names.pointer(), path.as_ptr())
            }
        };
        match added {
            0 => Err(Error::queued()),
            _ => Ok(()),
        }
    }

    fn set_option(&self, value: OptionValue, on: bool) {
        match &self.state {
            State::Validating => {}
            State::ApplyingToCtx(ctx) => {
                let ctx = &mut *ctx.get_mut();
                apply_option(
                    value,
                    on,
                    &mut ctx.raw_options,
                    &mut ctx.cert_flags,
                    &mut ctx.verify_mode,
                );
            }
            State::ApplyingToSsl(ssl) => {
                let ssl = &mut *ssl.get_mut();
                apply_option(
                    value,
                    on,
                    &mut ssl.raw_options,
                    &mut ssl.cert_flags,
                    &mut ssl.verify_mode,
                );
            }
        }
    }

    fn supported_command(&self, cmd_name: &str) -> Option<&'static Command> {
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

/// The error of a group list that does not parse. OpenSSL before 3.5 raise
/// `ERR_R_PASSED_INVALID_ARGUMENT` for a name they do not know. From 3.5 an unknown name gives no
/// error. Other errors keep their own reason.
fn group_list_error(err: Error) -> Error {
    if err.hint() != Some("unknown group") {
        return err.raise();
    }
    match libcrypto::version() >= OPENSSL_3_5 {
        true => Error::queued(),
        false => Error::ssl(ERR_R_PASSED_INVALID_ARGUMENT | ERR_RFLAG_COMMON).raise(),
    }
}

/// The protocol version of a name, as `protocol_from_string` in OpenSSL gives it. None for a name
/// that is not one. DTLS 1.3 is named from OpenSSL 4.1.
fn protocol_from_string(name: &str) -> Option<c_long> {
    Some(match name {
        "None" => 0,
        "SSLv3" => 0x0300,
        "TLSv1" => 0x0301,
        "TLSv1.1" => 0x0302,
        "TLSv1.2" => 0x0303,
        "TLSv1.3" => 0x0304,
        "DTLSv1" => 0xfeff,
        "DTLSv1.2" => 0xfefd,
        "DTLSv1.3" if libcrypto::version() >= OPENSSL_4_1 => 0xfefc,
        _ => return None,
    })
}

/// Whether a byte is a space, as the C `isspace` takes it.
fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `atoi`: the decimal number at the start of `text`, after spaces and an optional sign. Zero when
/// there is none. As in C, a number too large for an `int` wraps.
fn atoi(text: &str) -> i32 {
    let bytes = text.as_bytes();
    let mut i = 0;
    while bytes.get(i).is_some_and(|&b| is_c_space(b)) {
        i += 1;
    }
    let negative = match bytes.get(i).copied() {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let mut value: i64 = 0;
    while let Some(&byte) = bytes.get(i) {
        if !byte.is_ascii_digit() {
            break;
        }
        value = value
            .saturating_mul(10)
            .saturating_add(i64::from(byte - b'0'));
        i += 1;
    }
    let value = if negative { -value } else { value };
    value as i32
}

/// `OPENSSL_strtoul` without an end pointer, for the start of `text`. It skips spaces and an optional
/// plus sign, and reads digits in base 10, or in base 0 where `0x` is hexadecimal and `0` is octal. It
/// returns the number and the index where it ends. None when there is no digit, when the text starts
/// with `-`, or when the number is too large.
fn strtoul(text: &str, base0: bool) -> Option<(u64, usize)> {
    let bytes = text.as_bytes();
    if bytes.first() == Some(&b'-') {
        return None;
    }
    let mut start = 0;
    while bytes.get(start).is_some_and(|&b| is_c_space(b)) {
        start += 1;
    }
    if bytes.get(start) == Some(&b'+') {
        start += 1;
    }
    let first = bytes.get(start).copied();
    let second = bytes.get(start + 1).copied();
    let (radix, digits_from): (u32, usize) = match (base0, first, second) {
        (true, Some(b'0'), Some(b'x' | b'X'))
            if bytes.get(start + 2).is_some_and(u8::is_ascii_hexdigit) =>
        {
            (16, start + 2)
        }
        (true, Some(b'0'), _) => (8, start),
        _ => (10, start),
    };
    let digits = bytes[digits_from..]
        .iter()
        .take_while(|&&b| char::from(b).is_digit(radix))
        .count();
    if digits == 0 {
        return None;
    }
    let end = digits_from + digits;
    let value = u64::from_str_radix(&text[digits_from..end], radix).ok()?;
    Some((value, end))
}

/// The block sizes of `RecordPadding` from OpenSSL 3.5: `N`, or `N,M` where `M` is the handshake size.
/// None when a size is not a number, or when the comma has nothing after it.
fn padding_sizes(value: &str) -> Option<(usize, usize)> {
    let (block, handshake) = match value.split_once(',') {
        Some((block, handshake)) if !handshake.is_empty() => (block, Some(handshake)),
        Some(_) => return None,
        None => (value, None),
    };
    let block = strtoul(block, true)?.0;
    let handshake = match handshake {
        Some(text) => strtoul(text, true)?.0,
        None => block,
    };
    Some((
        usize::try_from(block).ok()?,
        usize::try_from(handshake).ok()?,
    ))
}

/// Applies an option, flag or verify bit to the fields of a context or SSL.
fn apply_option(
    value: OptionValue,
    on: bool,
    options: &mut u64,
    cert_flags: &mut u32,
    verify: &mut VerifyMode,
) {
    match (value, on) {
        (OptionValue::Option(bits), true) => *options |= named_bits(bits),
        (OptionValue::Option(bits), false) => *options &= !named_bits(bits),
        (OptionValue::CertFlag(bits), true) => *cert_flags |= bits,
        (OptionValue::CertFlag(bits), false) => *cert_flags &= !bits,
        (OptionValue::Verify(bits), true) => verify.0 |= bits,
        (OptionValue::Verify(bits), false) => verify.0 &= !bits,
    }
}

/// The bits that a name stands for in this release.
fn named_bits(bits: u64) -> u64 {
    match libcrypto::version() >= OPENSSL_4_1 {
        true => bits & !SSL_OP_TLSEXT_PADDING,
        false => bits,
    }
}

/// The states of a configuration context, as the commands need them.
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

/// Which bound `MinProtocol` and `MaxProtocol` set.
#[derive(Clone, Copy)]
enum Bound {
    Min,
    Max,
}

/// Which store a `Verify*` or `Chain*` command loads into.
#[derive(Clone, Copy)]
enum Scope {
    Verify,
    Chain,
}

/// Where a file, directory or store command reads from.
#[derive(Clone, Copy)]
enum Source {
    File,
    Dir,
    Store,
}

/// What a command does. Each variant is one of the `cmd_*` functions of OpenSSL.
#[derive(Clone, Copy)]
enum Action {
    /// Sets bits of the options, or of the certificate flags. It takes no value.
    Switch(NamedOption),
    MinProtocol,
    MaxProtocol,
    Protocol,
    Options,
    VerifyMode,
    SignatureAlgorithms,
    ClientSignatureAlgorithms,
    Groups,
    EcdhParameters,
    CipherString,
    Ciphersuites,
    Certificate,
    PrivateKey,
    ServerInfoFile,
    DhParameters,
    RecordPadding,
    NumTickets,
    Store(Scope, Source),
    CaNames(Source),
}

/// A command that can be applied to a [`SslConfigCtx`], as `ssl_conf_cmds` has it.
#[derive(Clone, Copy)]
struct Command {
    /// Name of the command when used by a [`SslConfigCtx`] with [`Flags::FILE`] set.
    name_file: Option<&'static str>,
    /// Name of the command when used by a [`SslConfigCtx`] with [`Flags::CMDLINE`] set.
    name_cmdline: Option<&'static str>,
    /// Flags that must be set on the [`SslConfigCtx`] for the command to be permitted.
    flags: Flags,
    /// Type of value the command takes.
    value_type: ValueType,
    /// The first libcrypto version with the command, as `OpenSSL_version_num` gives it. 0 for all.
    since: c_ulong,
    action: Action,
}

impl Command {
    /// Returns true if the command is permitted based on the context flags and the libcrypto version.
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

        libcrypto::version() >= self.since
    }
}

/// The commands that OpenSSL's `ssl_conf_cmds` has, with their flags. A command with no name for files
/// has no file name. A switch has no file name.
const fn command(
    name_file: Option<&'static str>,
    name_cmdline: Option<&'static str>,
    flags: c_uint,
    value_type: ValueType,
    action: Action,
) -> Command {
    Command {
        name_file,
        name_cmdline,
        flags: Flags(flags),
        value_type,
        since: 0,
        action,
    }
}

/// A switch: a command line name that sets option bits and takes no value.
const fn switch(name: &'static str, flags: c_uint, option: NamedOption) -> Command {
    command(
        None,
        Some(name),
        flags,
        ValueType::None,
        Action::Switch(option),
    )
}

/// The command, as it exists from `since`.
const fn added(since: c_ulong, command: Command) -> Command {
    Command { since, ..command }
}

/// The value type of a command, from `ssl.h`.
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
    /// The option value is the URI of a store.
    Store = 0x5,
}

impl From<ValueType> for c_int {
    fn from(value: ValueType) -> Self {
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

/// What a name sets: option bits, certificate flags, or verify mode bits.
#[derive(Clone, Copy)]
enum OptionValue {
    /// Bits for `SSL_set_options`.
    Option(u64),
    /// Bits for `SSL_set_cert_flags`.
    CertFlag(u32),
    /// Bits for the verify mode.
    Verify(i32),
}

/// Which kind of context a name is known in.
#[derive(Clone, Copy)]
enum Side {
    Either,
    Server,
    Client,
}

/// A name that a list command accepts, or a switch.
#[derive(Clone, Copy)]
struct NamedOption {
    name: &'static str,
    value: OptionValue,
    /// The name turns the bits off.
    inverted: bool,
    side: Side,
    /// The first libcrypto version with the name, as `OpenSSL_version_num` gives it. 0 for all.
    since: c_ulong,
}

const fn option(name: &'static str, bits: u64) -> NamedOption {
    NamedOption {
        name,
        value: OptionValue::Option(bits),
        inverted: false,
        side: Side::Either,
        since: 0,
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
        side: Side::Server,
        ..option(name, bits)
    }
}

const fn cert_flag(name: &'static str, flag: u32) -> NamedOption {
    NamedOption {
        value: OptionValue::CertFlag(flag),
        ..option(name, 0)
    }
}

const fn verify(name: &'static str, side: Side, bits: i32) -> NamedOption {
    NamedOption {
        name,
        value: OptionValue::Verify(bits),
        inverted: false,
        side,
        since: 0,
    }
}

const fn added_option(since: c_ulong, option: NamedOption) -> NamedOption {
    NamedOption { since, ..option }
}

/// `ssl_option_list` in OpenSSL's `ssl_conf.c`. Each name is from the release that added it.
const OPTIONS: &[NamedOption] = &[
    inverted("SessionTicket", SSL_OP_NO_TICKET),
    inverted("EmptyFragments", 1 << 11),
    option("Bugs", ALL_BUGS),
    inverted("Compression", SSL_OP_NO_COMPRESSION),
    server("ServerPreference", SSL_OP_CIPHER_SERVER_PREFERENCE),
    server("NoResumptionOnRenegotiation", 1 << 16),
    // These two have no bits any more.
    server("DHSingle", 0),
    server("ECDHSingle", 0),
    option("UnsafeLegacyRenegotiation", 1 << 18),
    option("UnsafeLegacyServerConnect", 1 << 2),
    option("ClientRenegotiation", 1 << 8),
    inverted("EncryptThenMac", 1 << 19),
    option("NoRenegotiation", 1 << 30),
    option("AllowNoDHEKEX", 1 << 10),
    added_option(OPENSSL_3_5, option("PreferNoDHEKEX", 1 << 35)),
    option("PrioritizeChaCha", 1 << 21),
    option("MiddleboxCompat", 1 << 20),
    inverted("AntiReplay", 1 << 24),
    inverted("ExtendedMasterSecret", 1),
    inverted("CANames", 1 << 9),
    option("KTLS", 1 << 3),
    added_option(
        OPENSSL_3_5,
        cert_flag("StrictCertCheck", CERT_FLAG_TLS_STRICT),
    ),
    added_option(OPENSSL_3_5, inverted("TxCertificateCompression", 1 << 32)),
    added_option(OPENSSL_3_5, inverted("RxCertificateCompression", 1 << 33)),
    added_option(OPENSSL_3_5, option("KTLSTxZerocopySendfile", 1 << 34)),
    added_option(OPENSSL_3_5, option("IgnoreUnexpectedEOF", 1 << 7)),
    added_option(OPENSSL_3_6, option("LegacyECPointFormats", 1 << 36)),
];

/// `ssl_protocol_list` in OpenSSL's `cmd_Protocol`. Each name turns its protocol off, and `+` or `-`
/// changes that.
const PROTOCOLS: &[NamedOption] = &[
    inverted("ALL", SSL_OP_NO_SSL_MASK),
    inverted("SSLv2", 0),
    inverted("SSLv3", SSL_OP_NO_SSLV3),
    inverted("TLSv1", SSL_OP_NO_TLSV1),
    inverted("TLSv1.1", SSL_OP_NO_TLSV1_1),
    inverted("TLSv1.2", SSL_OP_NO_TLSV1_2),
    inverted("TLSv1.3", SSL_OP_NO_TLSV1_3),
    inverted("DTLSv1", SSL_OP_NO_TLSV1),
    inverted("DTLSv1.2", SSL_OP_NO_TLSV1_2),
    added_option(OPENSSL_4_1, inverted("DTLSv1.3", SSL_OP_NO_TLSV1_3)),
];

/// `ssl_vfy_list` in OpenSSL's `cmd_VerifyMode`: the client names are for clients, and the rest for
/// servers.
const VERIFY_MODES: &[NamedOption] = &[
    verify("Peer", Side::Client, VERIFY_PEER),
    verify("Request", Side::Server, VERIFY_PEER),
    verify(
        "Require",
        Side::Server,
        VERIFY_PEER | VERIFY_FAIL_IF_NO_PEER_CERT,
    ),
    verify("Once", Side::Server, VERIFY_PEER | VERIFY_CLIENT_ONCE),
    verify(
        "RequestPostHandshake",
        Side::Server,
        VERIFY_PEER | VERIFY_POST_HANDSHAKE,
    ),
    verify(
        "RequirePostHandshake",
        Side::Server,
        VERIFY_PEER | VERIFY_POST_HANDSHAKE | VERIFY_FAIL_IF_NO_PEER_CERT,
    ),
];

/// All the [`Command`]s that are supported by [`SslConfigCtx`], in the order of OpenSSL's table.
const SUPPORTED_COMMANDS: &[Command] = &[
    // The switches. These exist on the command line only.
    switch("no_ssl3", Flags::ANY, option("", SSL_OP_NO_SSLV3)),
    switch("no_tls1", Flags::ANY, option("", SSL_OP_NO_TLSV1)),
    switch("no_tls1_1", Flags::ANY, option("", SSL_OP_NO_TLSV1_1)),
    switch("no_tls1_2", Flags::ANY, option("", SSL_OP_NO_TLSV1_2)),
    switch("no_tls1_3", Flags::ANY, option("", SSL_OP_NO_TLSV1_3)),
    switch("bugs", Flags::ANY, option("", ALL_BUGS)),
    switch("no_comp", Flags::ANY, option("", SSL_OP_NO_COMPRESSION)),
    switch("comp", Flags::ANY, inverted("", SSL_OP_NO_COMPRESSION)),
    switch("ecdh_single", Flags::SERVER, option("", 0)),
    switch("no_ticket", Flags::ANY, option("", SSL_OP_NO_TICKET)),
    switch(
        "serverpref",
        Flags::SERVER,
        option("", SSL_OP_CIPHER_SERVER_PREFERENCE),
    ),
    switch("legacy_renegotiation", Flags::ANY, option("", 1 << 18)),
    switch("client_renegotiation", Flags::SERVER, option("", 1 << 8)),
    switch("legacy_server_connect", Flags::CLIENT, option("", 1 << 2)),
    switch("no_renegotiation", Flags::ANY, option("", 1 << 30)),
    switch("no_resumption_on_reneg", Flags::SERVER, option("", 1 << 16)),
    switch(
        "no_legacy_server_connect",
        Flags::CLIENT,
        inverted("", 1 << 2),
    ),
    switch("allow_no_dhe_kex", Flags::ANY, option("", 1 << 10)),
    switch("prioritize_chacha", Flags::SERVER, option("", 1 << 21)),
    switch("strict", Flags::ANY, cert_flag("", CERT_FLAG_TLS_STRICT)),
    switch("no_middlebox", Flags::ANY, inverted("", 1 << 20)),
    switch("anti_replay", Flags::SERVER, inverted("", 1 << 24)),
    switch("no_anti_replay", Flags::SERVER, option("", 1 << 24)),
    switch("no_etm", Flags::ANY, option("", 1 << 19)),
    added(
        OPENSSL_3_5,
        switch("no_tx_cert_comp", Flags::ANY, option("", 1 << 32)),
    ),
    added(
        OPENSSL_3_5,
        switch("tx_cert_comp", Flags::ANY, inverted("", 1 << 32)),
    ),
    added(
        OPENSSL_3_5,
        switch("no_rx_cert_comp", Flags::ANY, option("", 1 << 33)),
    ),
    added(
        OPENSSL_3_5,
        switch("rx_cert_comp", Flags::ANY, inverted("", 1 << 33)),
    ),
    added(
        OPENSSL_3_5,
        switch("prefer_no_dhe_kex", Flags::ANY, option("", 1 << 35)),
    ),
    added(OPENSSL_3_5, switch("no_ems", Flags::ANY, option("", 1))),
    added(
        OPENSSL_3_6,
        switch("legacy_ec_point_formats", Flags::ANY, option("", 1 << 36)),
    ),
    // The commands that take a value.
    command(
        Some("SignatureAlgorithms"),
        Some("sigalgs"),
        Flags::ANY,
        ValueType::String,
        Action::SignatureAlgorithms,
    ),
    command(
        Some("ClientSignatureAlgorithms"),
        Some("client_sigalgs"),
        Flags::ANY,
        ValueType::String,
        Action::ClientSignatureAlgorithms,
    ),
    command(
        Some("Curves"),
        Some("curves"),
        Flags::ANY,
        ValueType::String,
        Action::Groups,
    ),
    command(
        Some("Groups"),
        Some("groups"),
        Flags::ANY,
        ValueType::String,
        Action::Groups,
    ),
    command(
        Some("ECDHParameters"),
        Some("named_curve"),
        Flags::SERVER,
        ValueType::String,
        Action::EcdhParameters,
    ),
    command(
        Some("CipherString"),
        Some("cipher"),
        Flags::ANY,
        ValueType::String,
        Action::CipherString,
    ),
    command(
        Some("Ciphersuites"),
        Some("ciphersuites"),
        Flags::ANY,
        ValueType::String,
        Action::Ciphersuites,
    ),
    command(
        Some("Protocol"),
        None,
        Flags::ANY,
        ValueType::String,
        Action::Protocol,
    ),
    command(
        Some("MinProtocol"),
        Some("min_protocol"),
        Flags::ANY,
        ValueType::String,
        Action::MinProtocol,
    ),
    command(
        Some("MaxProtocol"),
        Some("max_protocol"),
        Flags::ANY,
        ValueType::String,
        Action::MaxProtocol,
    ),
    command(
        Some("Options"),
        None,
        Flags::ANY,
        ValueType::String,
        Action::Options,
    ),
    command(
        Some("VerifyMode"),
        None,
        Flags::ANY,
        ValueType::String,
        Action::VerifyMode,
    ),
    command(
        Some("Certificate"),
        Some("cert"),
        Flags::CERTIFICATE,
        ValueType::File,
        Action::Certificate,
    ),
    command(
        Some("PrivateKey"),
        Some("key"),
        Flags::CERTIFICATE,
        ValueType::File,
        Action::PrivateKey,
    ),
    command(
        Some("ServerInfoFile"),
        None,
        Flags::SERVER | Flags::CERTIFICATE,
        ValueType::File,
        Action::ServerInfoFile,
    ),
    command(
        Some("ChainCAPath"),
        Some("chainCApath"),
        Flags::CERTIFICATE,
        ValueType::Dir,
        Action::Store(Scope::Chain, Source::Dir),
    ),
    command(
        Some("ChainCAFile"),
        Some("chainCAfile"),
        Flags::CERTIFICATE,
        ValueType::File,
        Action::Store(Scope::Chain, Source::File),
    ),
    command(
        Some("ChainCAStore"),
        Some("chainCAstore"),
        Flags::CERTIFICATE,
        ValueType::Store,
        Action::Store(Scope::Chain, Source::Store),
    ),
    command(
        Some("VerifyCAPath"),
        Some("verifyCApath"),
        Flags::CERTIFICATE,
        ValueType::Dir,
        Action::Store(Scope::Verify, Source::Dir),
    ),
    command(
        Some("VerifyCAFile"),
        Some("verifyCAfile"),
        Flags::CERTIFICATE,
        ValueType::File,
        Action::Store(Scope::Verify, Source::File),
    ),
    command(
        Some("VerifyCAStore"),
        Some("verifyCAstore"),
        Flags::CERTIFICATE,
        ValueType::Store,
        Action::Store(Scope::Verify, Source::Store),
    ),
    command(
        Some("RequestCAFile"),
        Some("requestCAFile"),
        Flags::CERTIFICATE,
        ValueType::File,
        Action::CaNames(Source::File),
    ),
    command(
        Some("ClientCAFile"),
        None,
        Flags::SERVER | Flags::CERTIFICATE,
        ValueType::File,
        Action::CaNames(Source::File),
    ),
    command(
        Some("RequestCAPath"),
        None,
        Flags::CERTIFICATE,
        ValueType::Dir,
        Action::CaNames(Source::Dir),
    ),
    command(
        Some("ClientCAPath"),
        None,
        Flags::SERVER | Flags::CERTIFICATE,
        ValueType::Dir,
        Action::CaNames(Source::Dir),
    ),
    command(
        Some("RequestCAStore"),
        Some("requestCAStore"),
        Flags::CERTIFICATE,
        ValueType::Store,
        Action::CaNames(Source::Store),
    ),
    command(
        Some("ClientCAStore"),
        None,
        Flags::SERVER | Flags::CERTIFICATE,
        ValueType::Store,
        Action::CaNames(Source::Store),
    ),
    command(
        Some("DHParameters"),
        Some("dhparam"),
        Flags::SERVER | Flags::CERTIFICATE,
        ValueType::File,
        Action::DhParameters,
    ),
    command(
        Some("RecordPadding"),
        Some("record_padding"),
        Flags::ANY,
        ValueType::String,
        Action::RecordPadding,
    ),
    command(
        Some("NumTickets"),
        Some("num_tickets"),
        Flags::SERVER,
        ValueType::String,
        Action::NumTickets,
    ),
];
