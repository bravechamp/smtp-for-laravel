use std::error::Error as StdError;
use std::fmt;

use laravel_queue::queue::delivery::Refused;
use lettre::transport::smtp::Error as LettreError;

use crate::config::SMTPS_PORT;
use crate::{Encryption, SmtpMailer};

/// A configuration problem, found when a mailer is created.
///
/// The mailer is created on its first send, so the send fails with this error. A queued email
/// then retries, and fails the same way, until the configuration is fixed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// `MAIL_ENCRYPTION` is not one of the values [`Encryption`](crate::Encryption) reads.
    UnknownEncryption(String),
    /// `MAIL_SCHEME` is not `smtp` or `smtps`.
    UnknownScheme(String),
    /// `MAIL_PORT` is not a number from 1 to 65535, or the port set in code is 0.
    InvalidPort(String),
    /// `MAIL_TIMEOUT` is not a number of seconds above 0, or the timeout set in code is zero.
    InvalidTimeout(String),
    /// A password is set without a username.
    PasswordWithoutUsername,
    /// The host is empty.
    EmptyHost,
    /// The EHLO domain is empty or contains spaces or control characters.
    InvalidEhloDomain(String),
    /// The TLS settings for the host could not be built, such as a host that is not a valid name
    /// to check a certificate against. Only a mailer that uses TLS or STARTTLS can have it.
    Tls(String),
    /// A mailer that uses the `smtp` driver has settings of another type.
    InvalidMailerSettings(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEncryption(value) => write!(
                f,
                "`{value}` is not a mail encryption; use `tls`, `ssl`, `smtps`, `starttls` or \
                 `none`, or leave `MAIL_ENCRYPTION` out for the automatic rule"
            ),
            Self::UnknownScheme(value) => write!(
                f,
                "`{value}` is not a mail scheme; `MAIL_SCHEME` is `smtp` or `smtps`"
            ),
            Self::InvalidPort(value) => write!(
                f,
                "`{value}` is not a port; `MAIL_PORT` must be a number from 1 to 65535"
            ),
            Self::InvalidTimeout(value) => write!(
                f,
                "`{value}` is not a timeout; `MAIL_TIMEOUT` must be a number of seconds above 0"
            ),
            Self::PasswordWithoutUsername => {
                f.write_str("the SMTP mailer has a password but no username; set `MAIL_USERNAME`")
            }
            Self::EmptyHost => f.write_str("the SMTP mailer has no host; set `MAIL_HOST`"),
            Self::InvalidEhloDomain(value) => write!(
                f,
                "`{value}` can't be used as the EHLO domain: it must be a host name or an address \
                 without spaces"
            ),
            Self::Tls(reason) => {
                write!(f, "the SMTP mailer's TLS settings are not valid: {reason}")
            }
            Self::InvalidMailerSettings(name) => write!(
                f,
                "mailer `{name}` uses the `smtp` driver, but its settings aren't `SmtpMailer`"
            ),
        }
    }
}

impl StdError for ConfigError {}

/// What went wrong with an SMTP send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SmtpErrorKind {
    /// The server answered with a 5xx reply. Sending again will not help, so a queued email
    /// fails without another attempt.
    Permanent,
    /// The server answered with a 4xx reply. A queued email retries.
    Transient,
    /// The send did not finish within the timeout. A queued email retries. When the timeout cut
    /// the send off after the server had taken the message, the retry can deliver the email a
    /// second time, with the same `Message-ID`.
    Timeout,
    /// The server's certificate was not accepted, or the TLS handshake or the STARTTLS upgrade
    /// failed. A queued email retries.
    Tls,
    /// The connection could not be made or broke. A queued email retries.
    Connection,
    /// The server or the client broke the SMTP protocol, or the server lacks a feature the
    /// message needs. A queued email retries.
    Protocol,
    /// The message has no address the server could be given, such as no recipients or an address
    /// that is not valid. The error carries Laravel's `Refused`, so a queued email fails without
    /// another attempt.
    Message,
}

/// An SMTP send that failed.
///
/// The transport returns it inside a [`laravel::Error`]. Find it with
/// [`downcast_ref`](laravel::Error::downcast_ref):
///
/// ```
/// use smtp_for_laravel::{SmtpError, SmtpErrorKind};
///
/// fn server_said_no(error: &laravel::Error) -> bool {
///     error
///         .downcast_ref::<SmtpError>()
///         .is_some_and(|error| error.kind() == SmtpErrorKind::Permanent)
/// }
/// ```
///
/// The message quotes the server's reply and never contains the password. When the server
/// answered with a 5xx reply ([`SmtpErrorKind::Permanent`]), or the message has no usable address
/// ([`SmtpErrorKind::Message`]), the error also carries Laravel's `Refused`, so a queued email is
/// not retried.
#[derive(Debug)]
pub struct SmtpError {
    kind: SmtpErrorKind,
    code: Option<u16>,
    message: String,
    refusal: Option<Refused>,
}

impl SmtpError {
    /// What went wrong.
    #[must_use]
    pub const fn kind(&self) -> SmtpErrorKind {
        self.kind
    }

    /// The server's reply code, when the server answered with a 4xx or 5xx reply.
    #[must_use]
    pub const fn code(&self) -> Option<u16> {
        self.code
    }

    /// Whether a queued email with this error fails without another attempt.
    #[must_use]
    pub const fn is_refused(&self) -> bool {
        self.refusal.is_some()
    }
}

impl fmt::Display for SmtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for SmtpError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.refusal
            .as_ref()
            .map(|refusal| refusal as &(dyn StdError + 'static))
    }
}

/// The only place that builds a `Refused`.
///
/// The `delivery` module is `#[doc(hidden)]` upstream: Laravel's own transports use it, but it is
/// not promised to be stable, and the `laravel-rust` facade doesn't re-export it, so this crate
/// reaches it through `laravel-rust-queue`. The tests prove that `delivery::refused` still
/// recognises what this builds, so a release that changes it is seen at once.
fn build(kind: SmtpErrorKind, code: Option<u16>, message: String, refuse: bool) -> SmtpError {
    let refusal = refuse.then(|| Refused(message.clone()));

    SmtpError {
        kind,
        code,
        message,
        refusal,
    }
}

/// An error for a message the server can't be given, which sending again can't fix.
pub(crate) fn invalid_message(reason: impl fmt::Display) -> laravel::Error {
    laravel::Error::new(
        500,
        build(
            SmtpErrorKind::Message,
            None,
            format!("the email can't be sent over SMTP: {reason}"),
            true,
        ),
    )
}

/// The error for a send that took longer than the mailer's timeout.
pub(crate) fn timed_out(mailer: &SmtpMailer) -> laravel::Error {
    let message = format!(
        "the SMTP server {}:{} didn't finish the send within {} seconds",
        mailer.host,
        mailer.port,
        mailer.timeout.as_secs_f64()
    );

    laravel::Error::new(500, build(SmtpErrorKind::Timeout, None, message, false))
}

/// The single place that decides whether an SMTP failure is final.
///
/// A 5xx reply is final: the error carries `Refused`. A 4xx reply, a timeout, a connection
/// failure and a TLS failure are not: a queued email retries.
///
/// lettre reports a failed certificate check as a connection error whose source is a rustls
/// error, so a TLS failure is also found by what its chain of causes says.
pub(crate) fn classify(error: &LettreError, mailer: &SmtpMailer) -> laravel::Error {
    let (kind, what) = if error.is_permanent() {
        (SmtpErrorKind::Permanent, "refused the email")
    } else if error.is_transient() {
        (SmtpErrorKind::Transient, "deferred the email")
    } else if error.is_timeout() {
        (SmtpErrorKind::Timeout, "didn't answer in time")
    } else if error.is_tls() || tls_failure(error) {
        (SmtpErrorKind::Tls, "failed the TLS handshake")
    } else if error.is_client() || error.is_response() {
        (SmtpErrorKind::Protocol, "broke the SMTP protocol")
    } else {
        (SmtpErrorKind::Connection, "couldn't be reached")
    };
    let code = error
        .status()
        .and_then(|code| code.to_string().parse::<u16>().ok());
    let mut message = format!(
        "the SMTP server {}:{} {what}: {error}",
        mailer.host, mailer.port
    );
    if kind == SmtpErrorKind::Tls {
        message.push_str(
            ". The server's certificate was not accepted or the TLS handshake failed; \
             certificates are checked against the public web roots",
        );
        if mailer.encryption == Encryption::ImplicitTls && mailer.port != SMTPS_PORT {
            message.push_str(
                ". Port 587 normally wants `MAIL_ENCRYPTION=starttls`, not TLS from the first byte",
            );
        }
    }
    if chain_text(error).contains("starttls is not supported") {
        message.push_str(
            ". The server does not offer STARTTLS. For a trusted local test server such as \
             Mailpit under another host name, set `MAIL_ENCRYPTION=none`",
        );
    }
    let refuse = kind == SmtpErrorKind::Permanent;

    laravel::Error::new(500, build(kind, code, redact(message, mailer), refuse))
}

/// What an error and its causes say, in lower case.
fn chain_text(error: &LettreError) -> String {
    let mut text = error.to_string().to_lowercase();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(" | ");
        text.push_str(&cause.to_string().to_lowercase());
        source = cause.source();
    }

    text
}

/// Whether an error chain says that a certificate was not accepted or a TLS handshake failed.
fn tls_failure(error: &LettreError) -> bool {
    const SIGNS: [&str; 8] = [
        "certificate",
        "handshake",
        "corrupt message",
        "invalid content type",
        "fatal alert",
        "tls error",
        "rustls",
        "unknownissuer",
    ];
    let text = chain_text(error);

    SIGNS.iter().any(|sign| text.contains(sign))
}

/// Replaces the password in `message`, in case a server repeats it in a reply.
fn redact(message: String, mailer: &SmtpMailer) -> String {
    match mailer.password.as_deref() {
        Some(password) if !password.is_empty() => message.replace(password, "[redacted]"),
        _ => message,
    }
}
