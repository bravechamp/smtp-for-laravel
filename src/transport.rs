use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::RwLock;

use laravel::mail::{Address, Email, SentMessage, Transport};
use lettre::address::Envelope;
use lettre::transport::smtp::AsyncSmtpTransportBuilder;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

use crate::config::CONNECT_TIMEOUT;
use crate::error::{classify, invalid_message, timed_out};
use crate::{ConfigError, Security, SmtpMailer};

/// Sends Laravel email through an SMTP server, with [lettre](https://docs.rs/lettre).
///
/// The service provider registers it as the `smtp` mail driver, so applications rarely create
/// one themselves. One transport keeps one connection pool, and Laravel creates it on the
/// mailer's first send.
///
/// The envelope sender is the email's sender. The envelope recipients are the `To`, `Cc` and
/// `Bcc` addresses, each once, with internationalized domains in their ASCII form. The message is
/// [`Email::to_mime`], which has no `Bcc` header.
///
/// The mailer's timeout is the longest one send may take, from connecting to the server's last
/// reply. lettre's async client only times out the TCP connection, so the transport enforces the
/// rest itself. A send that is cut short, by the timeout or because Laravel drops it, leaves its
/// connection in an unknown state, so the transport starts a new connection pool instead of
/// reusing that connection.
///
/// A cut-off send can mean a duplicate: when the timeout ends the send after the server took the
/// message but before its final reply arrived, the queue's retry sends the email again, with the
/// same `Message-ID`.
///
/// When a send future is dropped after the Tokio runtime has stopped, the transport leaves its
/// pool as it is, because lettre can't close connections without a runtime. If the dropped send
/// held a connection of lettre's pool at that moment, lettre's own drop code panics; the
/// transport can't prevent that. Laravel finishes or cancels sends before it stops the runtime.
///
/// The transport reports [`SentMessage::default`]: SMTP returns no message ID. The `Message-ID`
/// header is the email's ID at the sender's domain, which Laravel sets.
pub struct SmtpTransport {
    builder: AsyncSmtpTransportBuilder,
    client: RwLock<Pool>,
    mailer: SmtpMailer,
}

impl SmtpTransport {
    /// A transport for one mailer, without contacting the server.
    ///
    /// Call it inside a Tokio runtime, as Laravel's mailer factory does: the connection pool
    /// starts a background task, and outside a runtime this panics.
    ///
    /// # Errors
    ///
    /// Fails when the settings can't be used: an unknown `MAIL_ENCRYPTION` or `MAIL_SCHEME`, a
    /// port or timeout that is not valid (including `port(0)` and a zero timeout), a password
    /// without a username, an empty host, or an EHLO domain with spaces.
    pub fn new(mailer: SmtpMailer) -> Result<Self, ConfigError> {
        if let Some(error) = mailer.invalid() {
            return Err(error.clone());
        }
        if mailer.host.trim().is_empty() {
            return Err(ConfigError::EmptyHost);
        }
        if mailer.port == 0 {
            return Err(ConfigError::InvalidPort("0".to_owned()));
        }
        if mailer.timeout.is_zero() {
            return Err(ConfigError::InvalidTimeout("0".to_owned()));
        }
        if mailer.password.is_some() && mailer.username.is_none() {
            return Err(ConfigError::PasswordWithoutUsername);
        }

        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&mailer.host)
            .port(mailer.port)
            .timeout(Some(mailer.timeout.min(CONNECT_TIMEOUT)));
        if let Some(domain) = mailer.ehlo_domain.as_deref() {
            builder = builder.hello_name(client_id(domain)?);
        }
        if let Some(username) = mailer.username.as_deref() {
            builder = builder.credentials(Credentials::new(
                username.to_owned(),
                mailer.password.clone().unwrap_or_default(),
            ));
        }
        let parameters = || {
            TlsParameters::new(mailer.host.clone())
                .map_err(|error| ConfigError::Tls(error.to_string()))
        };
        builder = match mailer.security() {
            Security::Tls => builder.tls(Tls::Wrapper(parameters()?)),
            Security::StartTlsRequired => builder.tls(Tls::Required(parameters()?)),
            Security::StartTlsIfOffered => builder.tls(Tls::Opportunistic(parameters()?)),
            Security::Plaintext => builder.tls(Tls::None),
        };

        Ok(Self {
            client: RwLock::new(Pool::new(builder.clone().build())),
            builder,
            mailer,
        })
    }

    /// The pool to send with. The pool is cheap to clone: clones share their connections.
    fn client(&self) -> AsyncSmtpTransport<Tokio1Executor> {
        self.client
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .client()
    }

    /// Replaces the pool, so no connection that may be out of step is used again.
    fn start_new_pool(&self) {
        *self
            .client
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Pool::new(self.builder.clone().build());
    }

    /// The settings this transport was made from.
    #[must_use]
    pub const fn mailer(&self) -> &SmtpMailer {
        &self.mailer
    }
}

/// A connection pool that can be dropped anywhere.
///
/// lettre's pool spawns a task when it is dropped, to close its connections, and that panics
/// outside a Tokio runtime. Laravel drops its services after the runtime has stopped, at the end
/// of every console command and at server shutdown. There, the pool is left as it is: the process
/// is ending, and the operating system closes the connections.
struct Pool(Option<AsyncSmtpTransport<Tokio1Executor>>);

impl Pool {
    const fn new(client: AsyncSmtpTransport<Tokio1Executor>) -> Self {
        Self(Some(client))
    }

    fn client(&self) -> AsyncSmtpTransport<Tokio1Executor> {
        self.0
            .clone()
            .expect("the pool is only taken when it is dropped")
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        if let Some(client) = self.0.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                drop(client);
            } else {
                std::mem::forget(client);
            }
        }
    }
}

impl fmt::Debug for SmtpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpTransport")
            .field("mailer", &self.mailer)
            .finish_non_exhaustive()
    }
}

impl Transport for SmtpTransport {
    async fn send(&self, email: &Email) -> laravel::Result<SentMessage> {
        let envelope = envelope(email)?;
        let message = email.to_mime().await?;

        // Unless the send ends by itself below, this starts a new pool when it is dropped.
        let unfinished = NewPoolUnlessFinished(Some(self));
        let sent = tokio::time::timeout(
            self.mailer.timeout,
            self.client().send_raw(&envelope, &message),
        )
        .await;
        match sent {
            Ok(result) => {
                unfinished.finish();
                result.map_err(|error| classify(&error, &self.mailer))?;
            }
            Err(_) => return Err(timed_out(&self.mailer)),
        }

        Ok(SentMessage::default())
    }
}

/// Starts a new pool when it is dropped before [`finish`](Self::finish), which is what happens
/// when a send is cut short.
struct NewPoolUnlessFinished<'a>(Option<&'a SmtpTransport>);

impl NewPoolUnlessFinished<'_> {
    fn finish(mut self) {
        self.0 = None;
    }
}

impl Drop for NewPoolUnlessFinished<'_> {
    fn drop(&mut self) {
        // Without a runtime the process is ending, and a new pool can't even be dropped later.
        if let Some(transport) = self.0
            && tokio::runtime::Handle::try_current().is_ok()
        {
            transport.start_new_pool();
        }
    }
}

/// The SMTP envelope of an email: its sender, and its `To`, `Cc` and `Bcc` recipients once each.
fn envelope(email: &Email) -> laravel::Result<Envelope> {
    let sender = address(email.from())?;
    let mut seen = HashSet::new();
    let mut recipients = Vec::new();
    for recipient in email.to().iter().chain(email.cc()).chain(email.bcc()) {
        let recipient = address(recipient)?;
        if seen.insert(recipient.to_string().to_lowercase()) {
            recipients.push(recipient);
        }
    }

    Envelope::new(Some(sender), recipients).map_err(|_| invalid_message("it has no recipients"))
}

/// An address for the envelope, with an internationalized domain in its ASCII form.
fn address(address: &Address) -> laravel::Result<lettre::Address> {
    let invalid = |reason: &dyn fmt::Display| {
        invalid_message(format!(
            "`{}` is not an address ({reason})",
            address.email()
        ))
    };
    let (user, domain) = address
        .email()
        .rsplit_once('@')
        .ok_or_else(|| invalid(&"it has no `@`"))?;
    // The envelope takes the ASCII form of an internationalized domain, as `xn--bcher-kva.de`.
    let domain = idna::domain_to_ascii(domain).map_err(|error| invalid(&error))?;

    lettre::Address::from_str(&format!("{user}@{domain}")).map_err(|error| invalid(&error))
}

/// The name for `EHLO`: an address literal for an IP address, a domain otherwise.
fn client_id(domain: &str) -> Result<ClientId, ConfigError> {
    let domain = domain.trim();
    if domain.is_empty() || domain.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::InvalidEhloDomain(domain.to_owned()));
    }
    let bare = domain.trim_start_matches('[').trim_end_matches(']');
    if let Ok(address) = bare.parse::<Ipv4Addr>() {
        return Ok(ClientId::Ipv4(address));
    }
    if let Ok(address) = bare.parse::<Ipv6Addr>() {
        return Ok(ClientId::Ipv6(address));
    }

    Ok(ClientId::Domain(domain.to_owned()))
}
