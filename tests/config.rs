//! The settings: the encryption rule, the environment, and the password.

#![allow(
    clippy::struct_excessive_bools,
    clippy::too_many_lines,
    clippy::format_push_string,
    clippy::single_match_else,
    clippy::assert_is_empty,
    clippy::type_complexity,
    clippy::async_yields_async,
    clippy::items_after_statements
)]

use std::time::Duration;

use laravel::config::Env;
use laravel::config::mail::{Mail, MailerConfig};
use laravel_queue::queue::delivery;
use smtp_for_laravel::{ConfigError, Encryption, Security, SmtpMailer, SmtpTransport};

// 9. The encryption rule, as a table.
#[test]
fn the_encryption_rule_for_every_host_and_port() {
    use Encryption::{Auto, ImplicitTls, None as Off, StartTls, Tls};
    use Security::{Plaintext, StartTlsIfOffered, StartTlsRequired, Tls as Wrapped};

    #[rustfmt::skip]
    let table: &[(Encryption, &str, u16, Security)] = &[
        // Automatic: port 465 is TLS from the first byte, whatever the host.
        (Auto, "smtp.example.com", 465, Wrapped),
        (Auto, "localhost", 465, Wrapped),
        (Auto, "127.0.0.1", 465, Wrapped),
        // Automatic: a loopback host uses STARTTLS when offered.
        (Auto, "localhost", 1025, StartTlsIfOffered),
        (Auto, "LOCALHOST", 25, StartTlsIfOffered),
        (Auto, "localhost.", 25, StartTlsIfOffered),
        (Auto, "127.0.0.1", 587, StartTlsIfOffered),
        (Auto, "127.1.2.3", 587, StartTlsIfOffered),
        (Auto, "127.255.255.254", 25, StartTlsIfOffered),
        (Auto, "::1", 587, StartTlsIfOffered),
        (Auto, "[::1]", 587, StartTlsIfOffered),
        (Auto, "::ffff:127.0.0.1", 587, StartTlsIfOffered),
        // Automatic: every other host requires STARTTLS.
        (Auto, "smtp.example.com", 587, StartTlsRequired),
        (Auto, "smtp.example.com", 25, StartTlsRequired),
        (Auto, "smtp.example.com", 2525, StartTlsRequired),
        (Auto, "10.0.0.5", 587, StartTlsRequired),
        (Auto, "192.168.1.10", 25, StartTlsRequired),
        (Auto, "128.0.0.1", 25, StartTlsRequired),
        (Auto, "126.255.255.255", 25, StartTlsRequired),
        (Auto, "2001:db8::1", 587, StartTlsRequired),
        (Auto, "::2", 587, StartTlsRequired),
        (Auto, "localhost.example.com", 587, StartTlsRequired),
        (Auto, "notlocalhost", 587, StartTlsRequired),
        (Auto, "127.0.0.1.example.com", 587, StartTlsRequired),
        (Auto, "", 587, StartTlsRequired),
        // `tls` is encryption by port: TLS on 465, required STARTTLS everywhere else.
        (Tls, "smtp.example.com", 465, Wrapped),
        (Tls, "localhost", 465, Wrapped),
        (Tls, "smtp.example.com", 587, StartTlsRequired),
        (Tls, "smtp.example.com", 25, StartTlsRequired),
        (Tls, "localhost", 1025, StartTlsRequired),
        (Tls, "127.0.0.1", 587, StartTlsRequired),
        // `ssl` and `smtps` are TLS from the first byte on any port.
        (ImplicitTls, "smtp.example.com", 587, Wrapped),
        (ImplicitTls, "smtp.example.com", 465, Wrapped),
        (ImplicitTls, "localhost", 1025, Wrapped),
        // `starttls` is required STARTTLS on any port.
        (StartTls, "smtp.example.com", 465, StartTlsRequired),
        (StartTls, "smtp.example.com", 587, StartTlsRequired),
        (StartTls, "localhost", 1025, StartTlsRequired),
        // `none` is plain text everywhere.
        (Off, "smtp.example.com", 587, Plaintext),
        (Off, "smtp.example.com", 465, Plaintext),
        (Off, "localhost", 1025, Plaintext),
    ];

    for (encryption, host, port, expected) in table {
        assert_eq!(
            encryption.resolve(host, *port),
            *expected,
            "{encryption:?} for `{host}` on port {port}"
        );
    }
}

#[test]
fn the_encryption_values_and_the_unknown_ones() {
    for (text, expected) in [
        ("tls", Encryption::Tls),
        ("TLS", Encryption::Tls),
        ("ssl", Encryption::ImplicitTls),
        ("SSL", Encryption::ImplicitTls),
        ("smtps", Encryption::ImplicitTls),
        ("Smtps", Encryption::ImplicitTls),
        ("starttls", Encryption::StartTls),
        (" StartTLS ", Encryption::StartTls),
        ("none", Encryption::None),
        ("NONE", Encryption::None),
        ("auto", Encryption::Auto),
        ("null", Encryption::Auto),
        ("", Encryption::Auto),
    ] {
        assert_eq!(text.parse::<Encryption>(), Ok(expected), "`{text}`");
    }

    for text in ["bogus", "start-tls", "tls1.3", "yes", "0", "false"] {
        let error = text.parse::<Encryption>().unwrap_err();
        assert_eq!(error, ConfigError::UnknownEncryption(text.to_owned()));
        let message = error.to_string();
        assert!(message.contains(&format!("`{text}`")), "{message}");
        assert!(
            message.contains("starttls") && message.contains("none") && message.contains("smtps"),
            "{message}"
        );
    }
}

fn mailer_from(vars: &[(&str, &str)]) -> SmtpMailer {
    SmtpMailer::from_env(&Env::from_iter(vars.iter().copied()))
}

#[test]
fn from_env_reads_the_encryption_values_and_mail_scheme() {
    // (variables, the encryption the mailer ends up with)
    let cases: &[(&[(&str, &str)], Encryption)] = &[
        (&[], Encryption::Auto),
        (&[("MAIL_ENCRYPTION", "null")], Encryption::Auto),
        (&[("MAIL_ENCRYPTION", "auto")], Encryption::Auto),
        (&[("MAIL_ENCRYPTION", "")], Encryption::Auto),
        (&[("MAIL_ENCRYPTION", "tls")], Encryption::Tls),
        (&[("MAIL_ENCRYPTION", "ssl")], Encryption::ImplicitTls),
        (&[("MAIL_ENCRYPTION", "smtps")], Encryption::ImplicitTls),
        (&[("MAIL_ENCRYPTION", "starttls")], Encryption::StartTls),
        (&[("MAIL_ENCRYPTION", "none")], Encryption::None),
        (&[("MAIL_SCHEME", "smtps")], Encryption::ImplicitTls),
        (&[("MAIL_SCHEME", "SMTPS")], Encryption::ImplicitTls),
        (&[("MAIL_SCHEME", "smtp")], Encryption::Auto),
        // `MAIL_ENCRYPTION` wins when it decides something.
        (
            &[("MAIL_ENCRYPTION", "starttls"), ("MAIL_SCHEME", "smtps")],
            Encryption::StartTls,
        ),
        (
            &[("MAIL_ENCRYPTION", "none"), ("MAIL_SCHEME", "smtps")],
            Encryption::None,
        ),
        // `null` and `auto` decide nothing, so the scheme does.
        (
            &[("MAIL_ENCRYPTION", "null"), ("MAIL_SCHEME", "smtps")],
            Encryption::ImplicitTls,
        ),
    ];

    for (vars, expected) in cases {
        let mailer = mailer_from(vars);
        assert_eq!(mailer.encryption, *expected, "{vars:?}");
    }
}

#[tokio::test]
async fn an_unknown_encryption_or_scheme_makes_the_transport_fail_to_start() {
    let error = SmtpTransport::new(mailer_from(&[("MAIL_ENCRYPTION", "bogus")])).unwrap_err();
    assert_eq!(error, ConfigError::UnknownEncryption("bogus".into()));

    let error = SmtpTransport::new(mailer_from(&[("MAIL_SCHEME", "https")])).unwrap_err();
    assert_eq!(error, ConfigError::UnknownScheme("https".into()));
    assert!(error.to_string().contains("MAIL_SCHEME"));

    // A bad scheme is an error even when `MAIL_ENCRYPTION` is fine.
    let error = SmtpTransport::new(mailer_from(&[
        ("MAIL_ENCRYPTION", "starttls"),
        ("MAIL_SCHEME", "https"),
    ]))
    .unwrap_err();
    assert_eq!(error, ConfigError::UnknownScheme("https".into()));
}

// 10. `SmtpMailer::from_env`.
#[test]
fn from_env_without_variables_uses_the_defaults() {
    let mailer = mailer_from(&[]);

    assert_eq!(mailer.host, "127.0.0.1");
    assert_eq!(mailer.port, 587);
    assert_eq!(mailer.username, None);
    assert_eq!(mailer.password, None);
    assert_eq!(mailer.encryption, Encryption::Auto);
    assert_eq!(mailer.timeout, Duration::from_secs(120));
    assert_eq!(mailer.ehlo_domain, None);
    assert_eq!(
        mailer.security(),
        Security::StartTlsIfOffered,
        "127.0.0.1 is a loopback host"
    );
}

#[test]
fn from_env_reads_every_variable() {
    let mailer = mailer_from(&[
        ("MAIL_HOST", "smtp.example.com"),
        ("MAIL_PORT", "2525"),
        ("MAIL_USERNAME", "relay-user"),
        ("MAIL_PASSWORD", "relay-pass"),
        ("MAIL_ENCRYPTION", "ssl"),
        ("MAIL_TIMEOUT", "12.5"),
        ("MAIL_EHLO_DOMAIN", "mail.acme.test"),
    ]);

    assert_eq!(mailer.host, "smtp.example.com");
    assert_eq!(mailer.port, 2525);
    assert_eq!(mailer.username.as_deref(), Some("relay-user"));
    assert_eq!(mailer.password.as_deref(), Some("relay-pass"));
    assert_eq!(mailer.encryption, Encryption::ImplicitTls);
    assert_eq!(mailer.timeout, Duration::from_millis(12_500));
    assert_eq!(mailer.ehlo_domain.as_deref(), Some("mail.acme.test"));
    assert_eq!(mailer.security(), Security::Tls);
}

#[test]
fn from_env_treats_empty_values_as_not_set() {
    let mailer = mailer_from(&[
        ("MAIL_HOST", ""),
        ("MAIL_PORT", ""),
        ("MAIL_USERNAME", "   "),
        ("MAIL_PASSWORD", ""),
        ("MAIL_ENCRYPTION", ""),
        ("MAIL_SCHEME", ""),
        ("MAIL_TIMEOUT", ""),
        ("MAIL_EHLO_DOMAIN", " "),
    ]);

    assert_eq!(mailer.host, "127.0.0.1");
    assert_eq!(mailer.port, 587);
    assert_eq!(mailer.username, None);
    assert_eq!(mailer.password, None);
    assert_eq!(mailer.encryption, Encryption::Auto);
    assert_eq!(mailer.timeout, Duration::from_secs(120));
    assert_eq!(mailer.ehlo_domain, None);
}

#[tokio::test]
async fn a_port_or_timeout_that_makes_no_sense_fails_the_transport_and_names_the_variable() {
    for (variable, value, expected) in [
        ("MAIL_PORT", "0", ConfigError::InvalidPort("0".to_owned())),
        (
            "MAIL_PORT",
            "99999",
            ConfigError::InvalidPort("99999".to_owned()),
        ),
        (
            "MAIL_PORT",
            "smtp",
            ConfigError::InvalidPort("smtp".to_owned()),
        ),
        ("MAIL_PORT", "-1", ConfigError::InvalidPort("-1".to_owned())),
        (
            "MAIL_TIMEOUT",
            "0",
            ConfigError::InvalidTimeout("0".to_owned()),
        ),
        (
            "MAIL_TIMEOUT",
            "-5",
            ConfigError::InvalidTimeout("-5".to_owned()),
        ),
        (
            "MAIL_TIMEOUT",
            "soon",
            ConfigError::InvalidTimeout("soon".to_owned()),
        ),
        (
            "MAIL_TIMEOUT",
            "NaN",
            ConfigError::InvalidTimeout("NaN".to_owned()),
        ),
    ] {
        let error = SmtpTransport::new(mailer_from(&[(variable, value)])).unwrap_err();
        assert_eq!(error, expected, "{variable}={value}");
        let message = error.to_string();
        assert!(message.contains(variable), "{message}");
        assert!(message.contains(&format!("`{value}`")), "{message}");
    }

    // The first value that can't be used is the one reported.
    let error =
        SmtpTransport::new(mailer_from(&[("MAIL_PORT", "x"), ("MAIL_TIMEOUT", "y")])).unwrap_err();
    assert_eq!(error, ConfigError::InvalidPort("x".into()));

    // Settings made in code are checked too, and a setter replaces a bad environment value.
    assert_eq!(
        SmtpTransport::new(SmtpMailer::new("smtp.example.com").port(0)).unwrap_err(),
        ConfigError::InvalidPort("0".into())
    );
    assert_eq!(
        SmtpTransport::new(SmtpMailer::new("smtp.example.com").timeout(Duration::ZERO))
            .unwrap_err(),
        ConfigError::InvalidTimeout("0".into())
    );
    assert!(SmtpTransport::new(mailer_from(&[("MAIL_PORT", "x")]).port(2525)).is_ok());
    assert!(
        SmtpTransport::new(mailer_from(&[("MAIL_TIMEOUT", "x")]).timeout(Duration::from_secs(5)))
            .is_ok()
    );
    assert!(
        SmtpTransport::new(
            mailer_from(&[("MAIL_ENCRYPTION", "bogus")]).encryption(Encryption::None)
        )
        .is_ok()
    );
}

#[test]
fn from_env_accepts_whole_and_fractional_timeouts() {
    assert_eq!(
        mailer_from(&[("MAIL_TIMEOUT", "5")]).timeout,
        Duration::from_secs(5)
    );
    assert_eq!(
        mailer_from(&[("MAIL_TIMEOUT", "0.5")]).timeout,
        Duration::from_millis(500)
    );
}

// The EHLO name.
#[test]
fn the_ehlo_domain_comes_from_mail_ehlo_domain_then_the_host_of_app_url() {
    // (variables, the EHLO domain)
    let cases: &[(&[(&str, &str)], Option<&str>)] = &[
        (&[], None),
        (
            &[("APP_URL", "https://mail.acme.test")],
            Some("mail.acme.test"),
        ),
        (
            &[("APP_URL", "https://Mail.Acme.Test/")],
            Some("mail.acme.test"),
        ),
        (
            &[("APP_URL", "https://app.acme.test:8443/path?x=1#top")],
            Some("app.acme.test"),
        ),
        (
            &[("APP_URL", "http://user:pass@acme.test/x")],
            Some("acme.test"),
        ),
        (&[("APP_URL", "acme.test")], Some("acme.test")),
        (&[("APP_URL", "https://acme.test.")], Some("acme.test")),
        // The explicit setting wins.
        (
            &[
                ("APP_URL", "https://app.acme.test"),
                ("MAIL_EHLO_DOMAIN", "mail.acme.test"),
            ],
            Some("mail.acme.test"),
        ),
        // A host that can't name this machine to a mail server is not used.
        (&[("APP_URL", "http://localhost")], None),
        (&[("APP_URL", "http://localhost:8000")], None),
        (&[("APP_URL", "http://127.0.0.1:8000")], None),
        (&[("APP_URL", "http://10.1.2.3")], None),
        (&[("APP_URL", "http://[::1]:8000")], None),
        (&[("APP_URL", "http://acme")], None),
        (&[("APP_URL", "http://foo.localhost")], None),
        (&[("APP_URL", "")], None),
        (&[("APP_URL", "https://")], None),
        (&[("APP_URL", "https://bad host.test")], None),
        (&[("APP_URL", "https://..test")], None),
    ];

    for (vars, expected) in cases {
        let mailer = mailer_from(vars);
        assert_eq!(mailer.ehlo_domain.as_deref(), *expected, "{vars:?}");
    }
}

#[test]
fn a_password_keeps_its_spaces_and_the_username_loses_its_padding() {
    let mailer = mailer_from(&[("MAIL_USERNAME", " user "), ("MAIL_PASSWORD", "pa ss")]);

    assert_eq!(mailer.username.as_deref(), Some("user"));
    assert_eq!(mailer.password.as_deref(), Some("pa ss"));
}

#[tokio::test]
async fn a_password_without_a_username_is_a_config_error() {
    let mailer = SmtpMailer::new("smtp.example.com").credentials("u", "p");
    assert!(SmtpTransport::new(mailer).is_ok());

    let mailer = SmtpMailer::from_env(&Env::from_iter([("MAIL_PASSWORD", "p")]));
    assert_eq!(
        SmtpTransport::new(mailer).unwrap_err(),
        ConfigError::PasswordWithoutUsername
    );
}

#[tokio::test]
async fn an_empty_host_or_a_bad_ehlo_domain_is_a_config_error() {
    assert_eq!(
        SmtpTransport::new(SmtpMailer::new("  ")).unwrap_err(),
        ConfigError::EmptyHost
    );

    let error =
        SmtpTransport::new(SmtpMailer::new("smtp.example.com").ehlo_domain("not a domain\r\nQUIT"))
            .unwrap_err();
    assert!(
        matches!(error, ConfigError::InvalidEhloDomain(_)),
        "{error:?}"
    );
}

// 11. Debug never shows the password.
#[tokio::test]
async fn debug_output_never_contains_the_password() {
    let password = "hunter2-correct-horse";
    let mailer = SmtpMailer::new("smtp.example.com").credentials("relay-user", password);
    let from_env = SmtpMailer::from_env(&Env::from_iter([
        ("MAIL_USERNAME", "u"),
        ("MAIL_PASSWORD", password),
    ]));
    let config: MailerConfig = mailer.clone().into();
    let mut mail = Mail::default();
    mail.add_mailer("relay", mailer.clone());
    let transport = SmtpTransport::new(mailer.clone()).unwrap();

    for text in [
        format!("{mailer:?}"),
        format!("{mailer:#?}"),
        format!("{from_env:?}"),
        format!("{config:?}"),
        format!("{config:#?}"),
        format!("{mail:?}"),
        format!("{transport:?}"),
        format!("{transport:#?}"),
    ] {
        assert!(!text.contains(password), "the password is in: {text}");
    }
    let text = format!("{mailer:?}");
    assert!(text.contains("[redacted]"), "{text}");
    assert!(
        text.contains("relay-user") && text.contains("smtp.example.com"),
        "{text}"
    );
}

#[test]
fn a_mailer_converts_into_a_custom_mailer_config_for_the_smtp_driver() {
    let config: MailerConfig = SmtpMailer::new("smtp.example.com").into();

    assert_eq!(config.driver(), "smtp");
    assert!(matches!(config, MailerConfig::Custom(_)));
}

// The Refused path, which the crate reaches through `laravel-rust-queue`.
#[test]
fn the_refusal_the_crate_builds_is_the_one_laravel_looks_for() {
    // `laravel::queue::delivery` is not reachable through the `laravel-rust` facade, so this test
    // is what notices a release that changes `Refused` or `refused`.
    let refused = delivery::Refused("550 no".into());
    assert!(delivery::refused(&laravel::Error::new(500, refused)));

    let other = laravel::Error::msg("451 try later");
    assert!(!delivery::refused(&other));
}

/// Laravel drops its services after the Tokio runtime has stopped, at the end of every console
/// command. lettre's pool spawns a task when dropped, which panics there unless the transport
/// guards it.
#[test]
fn a_transport_can_be_dropped_after_the_runtime_has_stopped() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let transport = runtime
        .block_on(async { SmtpTransport::new(SmtpMailer::new("smtp.example.com")) })
        .unwrap();
    drop(runtime);

    drop(transport);
}
