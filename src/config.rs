use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use laravel::config::Env;
use laravel::config::mail::MailerConfig;

use crate::ConfigError;

/// The name of the mail driver, and of the mailer the service provider adds.
pub const DRIVER: &str = "smtp";

const DEFAULT_HOST: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 587;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// The longest lettre waits for the TCP connection, whatever the timeout.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The port that speaks TLS from the first byte.
pub(crate) const SMTPS_PORT: u16 = 465;

/// How a mailer protects its connection to the SMTP server.
///
/// The default, [`Auto`](Self::Auto), chooses from the host and the port, and never sends a
/// password across the network in clear. [`resolve`](Self::resolve) shows what each choice means
/// for a host and port.
///
/// The values of `MAIL_ENCRYPTION`, in any letter case, are:
///
/// | Value | Variant | Meaning |
/// | --- | --- | --- |
/// | unset, empty, `null`, `auto` | [`Auto`](Self::Auto) | the automatic rule |
/// | `tls` | [`Tls`](Self::Tls) | encrypted: TLS from the first byte on port 465, required STARTTLS on every other port |
/// | `ssl`, `smtps` | [`ImplicitTls`](Self::ImplicitTls) | TLS from the first byte, on any port |
/// | `starttls` | [`StartTls`](Self::StartTls) | required STARTTLS, on any port |
/// | `none` | [`None`](Self::None) | plain text |
///
/// `MAIL_SCHEME` (`smtps` or `smtp`) is read as well, as in Laravel 11 for PHP, when
/// `MAIL_ENCRYPTION` doesn't decide: `smtps` is `ImplicitTls` and `smtp` is `Auto`.
///
/// ```
/// use smtp_for_laravel::{Encryption, Security};
///
/// assert_eq!(Encryption::Auto.resolve("smtp.example.com", 587), Security::StartTlsRequired);
/// assert_eq!(Encryption::Auto.resolve("smtp.example.com", 465), Security::Tls);
/// assert_eq!(Encryption::Auto.resolve("localhost", 1025), Security::StartTlsIfOffered);
/// assert_eq!(Encryption::Tls.resolve("localhost", 1025), Security::StartTlsRequired);
/// assert_eq!("none".parse::<Encryption>().unwrap(), Encryption::None);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Encryption {
    /// Port 465 uses TLS from the first byte. A loopback host uses STARTTLS when the server
    /// offers it. Every other host requires STARTTLS.
    #[default]
    Auto,
    /// Encryption is required, chosen by the port (`MAIL_ENCRYPTION=tls`): TLS from the first
    /// byte on port 465, required STARTTLS on every other port, loopback hosts included. This is
    /// what `tls` means in Laravel for PHP in practice.
    Tls,
    /// TLS from the first byte, on any port (`MAIL_ENCRYPTION=ssl` or `smtps`).
    ImplicitTls,
    /// STARTTLS is required, whatever the host and port (`MAIL_ENCRYPTION=starttls`). A server
    /// that doesn't offer it gets no credentials and no message.
    StartTls,
    /// No encryption at all (`MAIL_ENCRYPTION=none`). Credentials and messages cross the network
    /// in clear.
    None,
}

/// What a connection does, once [`Encryption`], host and port are known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Security {
    /// TLS from the first byte.
    Tls,
    /// STARTTLS is required: the connection fails, before any credentials are sent, when the
    /// server doesn't offer it.
    StartTlsRequired,
    /// STARTTLS when the server offers it, plain text otherwise. Only chosen for loopback hosts.
    StartTlsIfOffered,
    /// Plain text.
    Plaintext,
}

impl Encryption {
    /// What a connection to `host` on `port` does with this setting.
    ///
    /// This is the one place that decides it. [`Auto`](Self::Auto) uses TLS on port 465, STARTTLS
    /// when offered on a loopback host (`localhost`, `127.0.0.0/8`, `::1`), and required STARTTLS
    /// on every other host. [`Tls`](Self::Tls) uses TLS on port 465 and required STARTTLS on
    /// every other port. The other settings are followed whatever the host and port.
    ///
    /// ```
    /// use smtp_for_laravel::{Encryption, Security};
    ///
    /// assert_eq!(Encryption::None.resolve("smtp.example.com", 587), Security::Plaintext);
    /// assert_eq!(Encryption::ImplicitTls.resolve("smtp.example.com", 587), Security::Tls);
    /// assert_eq!(Encryption::Tls.resolve("smtp.example.com", 465), Security::Tls);
    /// ```
    #[must_use]
    pub fn resolve(self, host: &str, port: u16) -> Security {
        match self {
            Self::ImplicitTls => Security::Tls,
            Self::None => Security::Plaintext,
            Self::Tls | Self::Auto if port == SMTPS_PORT => Security::Tls,
            Self::Auto if is_loopback(host) => Security::StartTlsIfOffered,
            Self::Tls | Self::StartTls | Self::Auto => Security::StartTlsRequired,
        }
    }
}

impl FromStr for Encryption {
    type Err = ConfigError;

    /// Reads a `MAIL_ENCRYPTION` value, in any letter case: `tls`, `ssl`, `smtps`, `starttls`,
    /// `none`, and `auto`, `null` or nothing for the automatic rule.
    fn from_str(value: &str) -> Result<Self, ConfigError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "null" => Ok(Self::Auto),
            "tls" => Ok(Self::Tls),
            "ssl" | "smtps" => Ok(Self::ImplicitTls),
            "starttls" => Ok(Self::StartTls),
            "none" => Ok(Self::None),
            _ => Err(ConfigError::UnknownEncryption(value.trim().to_owned())),
        }
    }
}

/// Reads a `MAIL_SCHEME` value: `smtps` is TLS from the first byte, `smtp` the automatic rule.
fn scheme(value: &str) -> Result<Encryption, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "smtps" => Ok(Encryption::ImplicitTls),
        "smtp" => Ok(Encryption::Auto),
        _ => Err(ConfigError::UnknownScheme(value.trim().to_owned())),
    }
}

/// Whether `host` is the machine itself: `localhost`, an address in `127.0.0.0/8`, or `::1`.
fn is_loopback(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }

    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(address)) => {
            address.is_loopback() || address.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Ok(address) => address.is_loopback(),
        Err(_) => false,
    }
}

/// The settings of one SMTP mailer.
///
/// The [service provider](crate::SmtpServiceProvider) reads the `smtp` mailer's settings from the
/// environment with [`from_env`](Self::from_env), using the variable names of Laravel for PHP:
///
/// | Setting | Variable | Default |
/// | --- | --- | --- |
/// | host | `MAIL_HOST` | `127.0.0.1` |
/// | port | `MAIL_PORT` | `587` |
/// | username | `MAIL_USERNAME` | none |
/// | password | `MAIL_PASSWORD` | none |
/// | encryption | `MAIL_ENCRYPTION`, `MAIL_SCHEME` | automatic, see [`Encryption`] |
/// | timeout | `MAIL_TIMEOUT`, in seconds, for the whole send | 120 seconds |
/// | EHLO domain | `MAIL_EHLO_DOMAIN`, else the host of `APP_URL` | the machine's host name |
///
/// An empty variable counts as not set. A value that can't be used (a port that is not a number
/// or is 0, a timeout that is not a positive number, an unknown encryption) makes the first send
/// fail with a [`ConfigError`] that names the variable.
///
/// The EHLO domain falls back to the host of `APP_URL` only when that host has a dot, is not an
/// IP address and is not `localhost`; otherwise the client gives the machine's host name.
///
/// The timeout is the longest one send may take, from connecting to the server's last reply.
/// lettre's own connect timeout is the smaller of the timeout and 30 seconds. When a send is cut
/// off after the server has taken the message but before its reply arrived, the email may be
/// delivered, and the queue's retry sends it again, with the same `Message-ID`. Keep the timeout
/// longer than your slowest server needs.
///
/// Add more mailers in code, each with its own settings:
///
/// ```
/// use laravel::config::mail::Mail;
/// use smtp_for_laravel::SmtpMailer;
///
/// let mut mail = Mail::default();
/// mail.add_mailer(
///     "bulk",
///     SmtpMailer::new("smtp.example.com").port(587).credentials("user", "secret"),
/// );
/// ```
///
/// The `Debug` output never shows the password.
#[derive(Clone)]
#[non_exhaustive]
pub struct SmtpMailer {
    /// The host to connect to.
    pub host: String,
    /// The port to connect to.
    pub port: u16,
    /// The username, if the mailer logs in.
    pub username: Option<String>,
    /// The password. It is never shown in `Debug` output or in errors.
    pub password: Option<String>,
    /// How the connection is protected.
    pub encryption: Encryption,
    /// How long one send may take.
    pub timeout: Duration,
    /// The name given in `EHLO`, or `None` for the machine's host name.
    pub ehlo_domain: Option<String>,
    /// The first environment value that couldn't be used. The mailer fails with it when it is
    /// first used, so a typo never silently picks another rule.
    invalid: Option<ConfigError>,
}

impl Default for SmtpMailer {
    fn default() -> Self {
        Self::new(DEFAULT_HOST)
    }
}

impl SmtpMailer {
    /// A mailer for `host` on port 587, without credentials, with [automatic
    /// encryption](Encryption::Auto) and a 120 second timeout.
    #[must_use]
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: DEFAULT_PORT,
            username: None,
            password: None,
            encryption: Encryption::Auto,
            timeout: DEFAULT_TIMEOUT,
            ehlo_domain: None,
            invalid: None,
        }
    }

    /// Reads the settings from the environment, starting from the defaults. Empty values count as
    /// not set. A value that can't be used makes the mailer fail with a [`ConfigError`] when it
    /// is first used; the first such value is the one reported.
    #[must_use]
    pub fn from_env(env: &Env) -> Self {
        let mut mailer =
            Self::new(text(env, "MAIL_HOST").unwrap_or_else(|| DEFAULT_HOST.to_owned()));
        let mut invalid: Vec<ConfigError> = Vec::new();

        if let Some(value) = text(env, "MAIL_PORT") {
            match value.parse::<u16>() {
                Ok(port) if port != 0 => mailer.port = port,
                _ => invalid.push(ConfigError::InvalidPort(value)),
            }
        }
        mailer.username = text(env, "MAIL_USERNAME");
        // A password is taken as it is: spaces at either end can be part of it.
        mailer.password = env
            .get::<String>("MAIL_PASSWORD")
            .filter(|password| !password.is_empty());

        // `MAIL_ENCRYPTION` wins when it decides something. `MAIL_SCHEME` is the fallback.
        let encryption = text(env, "MAIL_ENCRYPTION").map(|value| value.parse::<Encryption>());
        let by_scheme = text(env, "MAIL_SCHEME").map(|value| scheme(&value));
        for result in [&encryption, &by_scheme] {
            if let Some(Err(error)) = result {
                invalid.push(error.clone());
            }
        }
        mailer.encryption = match (encryption, by_scheme) {
            (Some(Ok(encryption)), _) if encryption != Encryption::Auto => encryption,
            (_, Some(Ok(encryption))) => encryption,
            _ => Encryption::Auto,
        };

        if let Some(value) = text(env, "MAIL_TIMEOUT") {
            match value
                .parse::<f64>()
                .ok()
                .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
                .filter(|timeout| !timeout.is_zero())
            {
                Some(timeout) => mailer.timeout = timeout,
                None => invalid.push(ConfigError::InvalidTimeout(value)),
            }
        }
        mailer.ehlo_domain = text(env, "MAIL_EHLO_DOMAIN")
            .or_else(|| text(env, "APP_URL").and_then(|url| app_url_host(&url)));
        mailer.invalid = invalid.into_iter().next();

        mailer
    }

    /// Connects to this host.
    #[must_use]
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    /// Connects to this port.
    #[must_use]
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        if matches!(self.invalid, Some(ConfigError::InvalidPort(_))) {
            self.invalid = None;
        }
        self
    }

    /// Logs in with this username and password.
    #[must_use]
    pub fn credentials(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    /// Sets how the connection is protected.
    #[must_use]
    pub fn encryption(mut self, encryption: Encryption) -> Self {
        self.encryption = encryption;
        if matches!(
            self.invalid,
            Some(ConfigError::UnknownEncryption(_) | ConfigError::UnknownScheme(_))
        ) {
            self.invalid = None;
        }
        self
    }

    /// Sets how long one send may take, from connecting to the server's last reply. See the
    /// [type's documentation](Self) for what a cut-off send can mean.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        if matches!(self.invalid, Some(ConfigError::InvalidTimeout(_))) {
            self.invalid = None;
        }
        self
    }

    /// Sets the name the client gives in `EHLO`. The default is the machine's host name.
    #[must_use]
    pub fn ehlo_domain(mut self, domain: impl Into<String>) -> Self {
        self.ehlo_domain = Some(domain.into());
        self
    }

    /// What this mailer's connection does, from its encryption, host and port.
    #[must_use]
    pub fn security(&self) -> Security {
        self.encryption.resolve(&self.host, self.port)
    }

    pub(crate) const fn invalid(&self) -> Option<&ConfigError> {
        self.invalid.as_ref()
    }
}

impl fmt::Debug for SmtpMailer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpMailer")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("encryption", &self.encryption)
            .field("timeout", &self.timeout)
            .field("ehlo_domain", &self.ehlo_domain)
            .field("invalid", &self.invalid)
            .finish()
    }
}

impl From<SmtpMailer> for MailerConfig {
    fn from(mailer: SmtpMailer) -> Self {
        MailerConfig::custom(DRIVER).settings(mailer).into()
    }
}

/// The host of `APP_URL`, when it can name this machine to a mail server: it has a dot, is not
/// an IP address and is not a loopback name.
fn app_url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let host = authority
        .split(':')
        .next()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let valid = host.contains('.')
        && !host.starts_with('.')
        && !host.contains("..")
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && host.parse::<IpAddr>().is_err()
        && !is_loopback(&host)
        && !host.ends_with(".localhost");

    valid.then_some(host)
}

/// A variable's trimmed value, or `None` when it is unset or empty.
fn text(env: &Env, key: &str) -> Option<String> {
    env.get::<String>(key)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}
