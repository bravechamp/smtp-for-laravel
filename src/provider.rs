use laravel::config::mail::{CustomMailer, MailerConfig};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::mail::{Drivers, MailerDefinition};

use crate::{ConfigError, DRIVER, SmtpMailer, SmtpTransport};

/// Registers the `smtp` mail driver and a mailer named `smtp`.
///
/// ```no_run
/// use std::process::ExitCode;
///
/// use laravel::Application;
/// use smtp_for_laravel::SmtpServiceProvider;
///
/// fn main() -> ExitCode {
///     Application::configure()
///         .with_providers(|providers| {
///             providers.add(SmtpServiceProvider);
///         })
///         .run()
/// }
/// ```
///
/// The provider:
///
/// - adds a mailer named `smtp` that uses the `smtp` driver, with the settings
///   [`SmtpMailer::from_env`] reads, so `MAIL_MAILER=smtp` sends all email through SMTP. It
///   doesn't change the default mailer itself;
/// - registers the driver, so more mailers can be added with
///   [`Mail::add_mailer`](laravel::config::mail::Mail::add_mailer) and an [`SmtpMailer`].
///
/// Laravel creates a mailer's transport on its first send, so settings that can't be used, such
/// as an unknown `MAIL_ENCRYPTION`, fail that send with a [`ConfigError`] and are not found at
/// start-up.
#[derive(Debug, Clone, Copy, Default)]
pub struct SmtpServiceProvider;

impl ServiceProvider for SmtpServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.mail.add_mailer(DRIVER, SmtpMailer::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        register(app.mail());
    }
}

/// Registers only the `smtp` mail driver, for an application that configures its mailers itself.
pub fn register(drivers: &mut Drivers) {
    drivers.extend(DRIVER, async |_app, definition| {
        let mailer =
            mailer_settings(&definition).map_err(|error| laravel::Error::new(500, error))?;

        SmtpTransport::new(mailer).map_err(|error| laravel::Error::new(500, error))
    });
}

/// The mailer's settings, or the defaults for a mailer configured without them.
fn mailer_settings(definition: &MailerDefinition) -> Result<SmtpMailer, ConfigError> {
    if let MailerConfig::Custom(CustomMailer { settings: None, .. }) = definition.config() {
        return Ok(SmtpMailer::default());
    }

    definition
        .settings::<SmtpMailer>()
        .cloned()
        .map_err(|_| ConfigError::InvalidMailerSettings(definition.name().to_owned()))
}
