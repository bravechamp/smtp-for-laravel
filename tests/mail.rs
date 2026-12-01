//! The `smtp` mail driver, against an SMTP server in the test process.
//!
//! Every test goes through the framework: an application, the provider, and `mail::to(..).send(..)`.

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

mod common;

use std::time::Duration;

use common::{Behavior, Server, app, app_for};
use laravel::config::mail::MailerConfig;
use laravel::mail::{self, Address, Attachment, Message};
use laravel_queue::queue::delivery;
use smtp_for_laravel::{Encryption, SmtpError, SmtpErrorKind, SmtpMailer};

fn smtp_error(error: &laravel::Error) -> &SmtpError {
    error
        .downcast_ref::<SmtpError>()
        .unwrap_or_else(|| panic!("an SmtpError, got {error:?}"))
}

fn hello() -> Message {
    Message::new()
        .subject("Welcome to Acme")
        .text("Thanks for signing up.")
}

// 1. A message arrives.
#[laravel::test]
async fn a_message_arrives_with_its_envelope_and_bodies() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        let sent = mail::to("jane@example.com")
            .send(
                Message::new()
                    .subject("Welcome to Acme")
                    .html("<p>Thanks for signing up.</p>")
                    .text("Thanks for signing up."),
            )
            .await
            .unwrap();

        assert_eq!(sent.id(), None, "SMTP returns no message ID");
    })
    .await;

    let messages = server.messages();
    assert_eq!(messages.len(), 1);
    let message = &messages[0];
    assert_eq!(message.from, "hello@acme.test");
    assert_eq!(message.recipients, ["jane@example.com"]);
    assert_eq!(
        message.header("Subject").as_deref(),
        Some("Welcome to Acme")
    );
    assert_eq!(
        message.header("From").as_deref(),
        Some(r#""Acme" <hello@acme.test>"#)
    );
    assert_eq!(message.header("To").as_deref(), Some("<jane@example.com>"));
    assert!(
        message
            .header("Message-ID")
            .unwrap()
            .ends_with("@acme.test>")
    );
    assert!(message.header("Date").is_some());
    let text = message.text();
    assert!(text.contains("multipart/alternative"), "{text}");
    assert!(text.contains("Content-Type: text/plain"), "{text}");
    assert!(text.contains("Content-Type: text/html"), "{text}");
    assert!(text.contains("Thanks for signing up."), "{text}");
    assert!(text.contains("<p>Thanks for signing up.</p>"), "{text}");
}

// 2. Bcc is in the envelope and not in the headers. A duplicate address is sent once.
#[laravel::test]
async fn bcc_is_in_the_envelope_only_and_a_duplicate_is_sent_once() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        mail::to(vec![
            Address::new("jane@example.com"),
            Address::new("john@example.com"),
        ])
        .cc(vec![
            Address::new("Jane@Example.com"),
            Address::new("cc@example.com"),
        ])
        .bcc(vec![
            Address::new("secret@example.com"),
            Address::new("JOHN@example.com"),
        ])
        .send(hello())
        .await
        .unwrap();
    })
    .await;

    let message = &server.messages()[0];
    assert_eq!(
        message.recipients,
        [
            "jane@example.com",
            "john@example.com",
            "cc@example.com",
            "secret@example.com"
        ],
        "each address once, in the order to, cc, bcc"
    );
    assert!(message.header("Bcc").is_none());
    assert!(
        !message.text().contains("secret@example.com"),
        "the Bcc address is not in the message"
    );
    assert_eq!(
        message.header("To").as_deref(),
        Some("<jane@example.com>, <john@example.com>")
    );
    assert_eq!(
        message.header("Cc").as_deref(),
        Some("<Jane@example.com>, <cc@example.com>")
    );
}

// 3. An attachment and an inline image arrive.
#[laravel::test]
async fn an_attachment_and_an_inline_image_arrive() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        mail::to("jane@example.com")
            .send(
                Message::new()
                    .subject("Your invoice")
                    .html(r#"<img src="cid:logo"> Your invoice is attached."#)
                    .text("Your invoice is attached.")
                    .attach(Attachment::from_bytes(b"%PDF-1.4".to_vec(), "invoice.pdf"))
                    .embed("logo", Attachment::from_bytes(b"png".to_vec(), "logo.png")),
            )
            .await
            .unwrap();
    })
    .await;

    let text = server.messages()[0].text();
    assert!(text.contains("multipart/mixed"), "{text}");
    assert!(text.contains("multipart/related"), "{text}");
    assert!(text.contains("multipart/alternative"), "{text}");
    assert!(text.contains("invoice.pdf"), "{text}");
    assert!(text.contains("application/pdf"), "{text}");
    assert!(
        text.contains("JVBERi0xLjQ="),
        "the PDF's bytes, in base64: {text}"
    );
    assert!(text.contains("Content-ID: <logo>"), "{text}");
    assert!(
        text.contains("cG5n"),
        "the image's bytes, in base64: {text}"
    );
}

// 4. A custom header arrives.
#[laravel::test]
async fn a_custom_header_arrives() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        mail::to("jane@example.com")
            .send(
                hello()
                    .header("List-Unsubscribe", "<https://acme.test/unsubscribe>")
                    .header("List-Unsubscribe-Post", "List-Unsubscribe=One-Click"),
            )
            .await
            .unwrap();
    })
    .await;

    let message = &server.messages()[0];
    assert_eq!(
        message.header("List-Unsubscribe").as_deref(),
        Some("<https://acme.test/unsubscribe>")
    );
    assert_eq!(
        message.header("List-Unsubscribe-Post").as_deref(),
        Some("List-Unsubscribe=One-Click")
    );
}

// 5. With a username and password the client authenticates. Without, it does not try.
#[laravel::test]
async fn the_client_authenticates_only_when_it_has_credentials() {
    let with = Server::start().await;
    let app = app_for(
        &with,
        &[
            ("MAIL_USERNAME", "relay-user"),
            ("MAIL_PASSWORD", "s3cret pass"),
            ("MAIL_ENCRYPTION", "none"),
        ],
    );
    app.scope(async || {
        mail::to("jane@example.com").send(hello()).await.unwrap();
    })
    .await;
    assert_eq!(
        with.logins(),
        [["PLAIN", "relay-user", "s3cret pass"]],
        "the server saw the credentials once"
    );
    assert_eq!(with.messages().len(), 1);

    let without = Server::start().await;
    let app = app_for(&without, &[]);
    app.scope(async || {
        mail::to("jane@example.com").send(hello()).await.unwrap();
    })
    .await;
    assert!(
        without
            .commands()
            .iter()
            .all(|command| !command.to_ascii_uppercase().starts_with("AUTH")),
        "the server offered AUTH and the client did not use it: {:?}",
        without.commands()
    );
    assert_eq!(without.messages().len(), 1);
}

#[laravel::test]
async fn a_loopback_server_that_offers_no_starttls_still_gets_credentials_in_clear() {
    // The automatic rule: a loopback host uses STARTTLS when offered and plain text otherwise.
    let server = Server::start().await;
    let app = app_for(&server, &[("MAIL_USERNAME", "u"), ("MAIL_PASSWORD", "p")]);
    app.scope(async || {
        mail::to("jane@example.com").send(hello()).await.unwrap();
    })
    .await;

    assert_eq!(server.logins(), [["PLAIN", "u", "p"]]);
}

// 6. A 5xx reply is refused for good, a 4xx reply is retried.
#[laravel::test]
async fn a_5xx_reply_is_refused_and_a_4xx_reply_is_not() {
    let server = Server::with(Behavior {
        rcpt_replies: vec![
            (
                "bad@".into(),
                "550 5.1.1 <bad@example.com> no such user here".into(),
            ),
            ("slow@".into(), "451 4.3.0 try again later".into()),
        ],
        ..Behavior::default()
    })
    .await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        let error = mail::to("bad@example.com").send(hello()).await.unwrap_err();
        assert!(delivery::refused(&error), "a 550 is refused: {error:?}");
        let smtp = smtp_error(&error);
        assert_eq!(smtp.kind(), SmtpErrorKind::Permanent);
        assert_eq!(smtp.code(), Some(550));
        assert!(smtp.is_refused());
        let message = error.to_string();
        assert!(message.contains("550"), "{message}");
        assert!(
            message.contains("no such user here"),
            "the message quotes the reply: {message}"
        );
        assert!(message.contains("127.0.0.1"), "{message}");

        let error = mail::to("slow@example.com")
            .send(hello())
            .await
            .unwrap_err();
        assert!(!delivery::refused(&error), "a 451 is retried: {error:?}");
        let smtp = smtp_error(&error);
        assert_eq!(smtp.kind(), SmtpErrorKind::Transient);
        assert_eq!(smtp.code(), Some(451));
        assert!(!smtp.is_refused());
        assert!(error.to_string().contains("try again later"));
    })
    .await;
    assert!(server.messages().is_empty());
}

#[laravel::test]
async fn the_reply_class_decides_at_every_step_of_the_dialogue() {
    // (what the server changes, whether the send is refused for good)
    let cases: Vec<(&str, Behavior, bool)> = vec![
        (
            "5xx at MAIL FROM",
            Behavior {
                mail_reply: "553 5.1.8 sender not allowed".into(),
                ..Behavior::default()
            },
            true,
        ),
        (
            "4xx at MAIL FROM",
            Behavior {
                mail_reply: "452 4.3.1 out of storage".into(),
                ..Behavior::default()
            },
            false,
        ),
        (
            "5xx after DATA",
            Behavior {
                data_reply: "554 5.7.1 message looks like spam".into(),
                ..Behavior::default()
            },
            true,
        ),
        (
            "4xx after DATA",
            Behavior {
                data_reply: "421 4.7.0 too many messages".into(),
                ..Behavior::default()
            },
            false,
        ),
        (
            "5xx at AUTH",
            Behavior {
                auth_reply: "535 5.7.8 bad credentials".into(),
                ..Behavior::default()
            },
            true,
        ),
        (
            "4xx at AUTH",
            Behavior {
                auth_reply: "454 4.7.0 temporary authentication failure".into(),
                ..Behavior::default()
            },
            false,
        ),
        (
            "421 as greeting",
            Behavior {
                greeting: "421 4.3.2 service shutting down".into(),
                ..Behavior::default()
            },
            false,
        ),
        (
            "554 as greeting",
            Behavior {
                greeting: "554 5.3.2 no SMTP service here".into(),
                ..Behavior::default()
            },
            true,
        ),
    ];

    for (label, behavior, refused) in cases {
        let server = Server::with(behavior).await;
        let app = app_for(
            &server,
            &[
                ("MAIL_USERNAME", "u"),
                ("MAIL_PASSWORD", "p"),
                ("MAIL_ENCRYPTION", "none"),
            ],
        );
        app.scope(async || {
            let error = mail::to("jane@example.com")
                .send(hello())
                .await
                .unwrap_err();
            assert_eq!(delivery::refused(&error), refused, "{label}: {error:?}");
        })
        .await;
    }
}

// 7. Server down.
#[laravel::test]
async fn a_server_that_is_down_is_an_error_that_is_retried() {
    let port = Server::closed_port().await.to_string();
    let app = app(&[
        ("MAIL_MAILER", "smtp"),
        ("MAIL_HOST", "127.0.0.1"),
        ("MAIL_PORT", &port),
        ("MAIL_TIMEOUT", "5"),
    ]);

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        assert!(!delivery::refused(&error), "{error:?}");
        let smtp = smtp_error(&error);
        assert_eq!(smtp.kind(), SmtpErrorKind::Connection);
        assert_eq!(smtp.code(), None);
        assert!(
            error.to_string().contains(&format!("127.0.0.1:{port}")),
            "{error}"
        );
    })
    .await;
}

#[laravel::test]
async fn a_server_that_never_answers_times_out_and_is_retried() {
    let server = Server::with(Behavior {
        silent: true,
        ..Behavior::default()
    })
    .await;
    let app = app_for(&server, &[("MAIL_TIMEOUT", "1")]);

    app.scope(async || {
        let started = std::time::Instant::now();
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the timeout applies"
        );
        assert!(!delivery::refused(&error), "{error:?}");
        assert_eq!(
            smtp_error(&error).kind(),
            SmtpErrorKind::Timeout,
            "{error:?}"
        );
    })
    .await;
}

// 8. STARTTLS required, but not offered: nothing is sent.
#[laravel::test]
async fn required_starttls_against_a_server_without_it_sends_no_credentials() {
    let server = Server::start().await;
    let app = app_for(
        &server,
        &[
            ("MAIL_ENCRYPTION", "starttls"),
            ("MAIL_USERNAME", "relay-user"),
            ("MAIL_PASSWORD", "very-secret-password"),
        ],
    );

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        assert!(!delivery::refused(&error), "{error:?}");
        assert!(!error.to_string().contains("very-secret-password"));
    })
    .await;

    let commands = server.commands();
    assert!(
        commands.iter().all(|command| {
            let upper = command.to_ascii_uppercase();
            !upper.starts_with("AUTH")
                && !upper.starts_with("MAIL")
                && !upper.starts_with("RCPT")
                && !upper.starts_with("DATA")
        }),
        "only EHLO and QUIT may have been sent: {commands:?}"
    );
    assert!(server.logins().is_empty());
    assert!(
        !server.received("very-secret-password"),
        "the password never reached the server"
    );
    assert!(
        !server.received("relay-user"),
        "the username never reached the server"
    );
    assert!(server.messages().is_empty());
}

#[laravel::test]
async fn a_failed_starttls_handshake_sends_no_credentials_and_is_retried() {
    let server = Server::with(Behavior {
        advertise_starttls: true,
        ..Behavior::default()
    })
    .await;
    let app = app_for(
        &server,
        &[
            ("MAIL_ENCRYPTION", "starttls"),
            ("MAIL_USERNAME", "relay-user"),
            ("MAIL_PASSWORD", "very-secret-password"),
        ],
    );

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        assert!(!delivery::refused(&error), "{error:?}");
        assert!(
            matches!(
                smtp_error(&error).kind(),
                SmtpErrorKind::Tls | SmtpErrorKind::Protocol | SmtpErrorKind::Connection
            ),
            "{error:?}"
        );
    })
    .await;

    assert!(
        server
            .commands()
            .iter()
            .any(|command| command.eq_ignore_ascii_case("STARTTLS"))
    );
    assert!(!server.received("very-secret-password"));
    assert!(server.logins().is_empty());
    assert!(server.messages().is_empty());
}

#[laravel::test]
async fn tls_from_the_first_byte_against_a_plain_text_server_fails_and_sends_nothing() {
    let server = Server::start().await;
    let app = app_for(
        &server,
        &[
            ("MAIL_ENCRYPTION", "ssl"),
            ("MAIL_USERNAME", "relay-user"),
            ("MAIL_PASSWORD", "very-secret-password"),
            ("MAIL_TIMEOUT", "3"),
        ],
    );

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        assert!(!delivery::refused(&error), "{error:?}");
    })
    .await;

    assert!(!server.received("very-secret-password"));
    assert!(server.messages().is_empty());
}

// 12. A second mailer with its own settings sends to its own server.
#[laravel::test]
async fn a_second_mailer_sends_to_its_own_server() {
    let main = Server::start().await;
    let bulk = Server::start().await;
    let bulk_port = bulk.port;
    let app = laravel::Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .replace_env(laravel::config::Env::from_iter([
            ("MAIL_MAILER", "smtp".to_owned()),
            ("MAIL_HOST", "127.0.0.1".to_owned()),
            ("MAIL_PORT", main.port.to_string()),
        ]))
        .with_providers(|providers| {
            providers.add(smtp_for_laravel::SmtpServiceProvider);
        })
        .with_config(move |config, _| {
            config.mail.from = Address::new("hello@acme.test");
            config.mail.add_mailer(
                "bulk",
                SmtpMailer::new("127.0.0.1")
                    .port(bulk_port)
                    .credentials("bulk-user", "bulk-pass")
                    .encryption(Encryption::None),
            );
        })
        .create();

    app.scope(async || {
        mail::mailer("bulk")
            .to("bulk@example.com")
            .send(hello())
            .await
            .unwrap();
        mail::to("main@example.com").send(hello()).await.unwrap();
    })
    .await;

    assert_eq!(bulk.messages().len(), 1);
    assert_eq!(bulk.messages()[0].recipients, ["bulk@example.com"]);
    assert_eq!(bulk.logins(), [["PLAIN", "bulk-user", "bulk-pass"]]);
    assert_eq!(main.messages().len(), 1);
    assert_eq!(main.messages()[0].recipients, ["main@example.com"]);
    assert!(
        main.logins().is_empty(),
        "the main mailer has no credentials"
    );
}

// 13. Inside a failover mailer a failing SMTP mailer lets the next mailer send.
#[laravel::test]
async fn a_failover_mailer_moves_on_from_a_failing_smtp_mailer() {
    let refusing = Server::with(Behavior {
        rcpt_replies: vec![("@".into(), "550 5.7.1 relay denied".into())],
        ..Behavior::default()
    })
    .await;
    let working = Server::start().await;
    let down = Server::closed_port().await;
    let (refusing_port, working_port) = (refusing.port, working.port);
    let app = laravel::Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .replace_env(laravel::config::Env::from_iter([(
            "MAIL_MAILER",
            "failover_smtp",
        )]))
        .with_providers(|providers| {
            providers.add(smtp_for_laravel::SmtpServiceProvider);
        })
        .with_config(move |config, _| {
            config.mail.from = Address::new("hello@acme.test");
            config.mail.add_mailer(
                "down",
                SmtpMailer::new("127.0.0.1")
                    .port(down)
                    .timeout(Duration::from_secs(5)),
            );
            config
                .mail
                .add_mailer("refusing", SmtpMailer::new("127.0.0.1").port(refusing_port));
            config
                .mail
                .add_mailer("working", SmtpMailer::new("127.0.0.1").port(working_port));
            config.mail.add_mailer(
                "failover_smtp",
                MailerConfig::failover(["down", "refusing", "working"]),
            );
        })
        .create();

    app.scope(async || {
        mail::to("jane@example.com").send(hello()).await.unwrap();
    })
    .await;

    assert!(refusing.messages().is_empty());
    assert_eq!(working.messages().len(), 1);
    assert_eq!(working.messages()[0].recipients, ["jane@example.com"]);
}

#[laravel::test]
async fn a_failover_mailer_with_only_failing_smtp_mailers_returns_the_last_error() {
    let first = Server::with(Behavior {
        data_reply: "451 4.3.0 later".into(),
        ..Behavior::default()
    })
    .await;
    let second = Server::with(Behavior {
        data_reply: "554 5.7.1 rejected".into(),
        ..Behavior::default()
    })
    .await;
    let (first_port, second_port) = (first.port, second.port);
    let app = laravel::Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .replace_env(laravel::config::Env::from_iter([("MAIL_MAILER", "both")]))
        .with_providers(|providers| {
            providers.add(smtp_for_laravel::SmtpServiceProvider);
        })
        .with_config(move |config, _| {
            config.mail.from = Address::new("hello@acme.test");
            config
                .mail
                .add_mailer("first", SmtpMailer::new("127.0.0.1").port(first_port));
            config
                .mail
                .add_mailer("second", SmtpMailer::new("127.0.0.1").port(second_port));
            config
                .mail
                .add_mailer("both", MailerConfig::failover(["first", "second"]));
        })
        .create();

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        assert_eq!(smtp_error(&error).code(), Some(554));
        assert!(delivery::refused(&error));
    })
    .await;
}

// 14. MAIL_MAILER=smtp with the provider registered starts; the provider leaves the default alone.
#[laravel::test]
async fn the_provider_adds_the_smtp_mailer_and_leaves_the_default_alone() {
    let app = app(&[("MAIL_HOST", "smtp.example.com")]);
    app.scope(async || {
        let mail = &laravel::config().mail;
        assert_eq!(
            mail.default, "log",
            "the provider does not change the default mailer"
        );
        let smtp = mail.mailers.get("smtp").expect("the smtp mailer exists");
        assert_eq!(smtp.driver(), "smtp");
        assert!(matches!(smtp, MailerConfig::Custom(_)));
        assert!(
            mail.mailers.contains_key("log"),
            "the built-in mailers are still there"
        );
    })
    .await;

    let app = app_for(&Server::start().await, &[]);
    app.scope(async || {
        assert_eq!(laravel::config().mail.default, "smtp");
    })
    .await;
}

#[laravel::test]
async fn an_unknown_encryption_fails_the_first_send_with_a_clear_message() {
    let server = Server::start().await;
    let app = app_for(&server, &[("MAIL_ENCRYPTION", "bogus")]);

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("`bogus` is not a mail encryption"),
            "{message}"
        );
        assert!(
            message.contains("starttls") && message.contains("smtps"),
            "{message}"
        );
        assert!(!delivery::refused(&error));
    })
    .await;

    assert_eq!(
        server.connections(),
        0,
        "no connection was made, and nothing fell back to another rule"
    );
}

#[laravel::test]
async fn a_password_without_a_username_fails_the_first_send() {
    let server = Server::start().await;
    let app = app_for(&server, &[("MAIL_PASSWORD", "pw-without-user")]);

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("MAIL_USERNAME"), "{message}");
        assert!(!message.contains("pw-without-user"));
    })
    .await;

    assert_eq!(server.connections(), 0);
}

// The password is not in any error text or Debug output.
#[laravel::test]
async fn a_server_that_repeats_the_password_does_not_get_it_into_the_error() {
    let password = "hunter2-correct-horse";
    let server = Server::with(Behavior {
        auth_reply: format!("535 5.7.8 login failed for relay-user with password {password}"),
        ..Behavior::default()
    })
    .await;
    let app = app_for(
        &server,
        &[
            ("MAIL_USERNAME", "relay-user"),
            ("MAIL_PASSWORD", password),
            ("MAIL_ENCRYPTION", "none"),
        ],
    );

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        for text in [
            error.to_string(),
            format!("{error:#}"),
            format!("{error:?}"),
            format!("{:?}", smtp_error(&error)),
        ] {
            assert!(!text.contains(password), "the password leaked: {text}");
            assert!(
                text.contains("login failed"),
                "the rest of the reply is kept: {text}"
            );
        }
    })
    .await;
}

// What the framework's MIME does with unusual content.
#[laravel::test]
async fn non_ascii_content_goes_out_as_seven_bit_text() {
    // The server does not offer 8BITMIME, so lettre would refuse a message with non-ASCII bytes.
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        mail::to(Address::new("jane@example.com").with_name("Jane Doe-Müller"))
            .send(
                Message::new()
                    .subject("Grüße aus Köln, café 日本語")
                    .text("Hallo Jörg,\nschöne Grüße. 日本語のテキスト. €5")
                    .html("<p>Hallo Jörg, schöne Grüße</p>"),
            )
            .await
            .unwrap();
    })
    .await;

    let message = &server.messages()[0];
    assert!(
        message.data.is_ascii(),
        "the message is 7-bit clean: {}",
        message.text()
    );
    assert!(!message.mail_parameters.contains("BODY=8BITMIME"));
    assert!(
        message
            .header("Subject")
            .unwrap()
            .to_ascii_lowercase()
            .starts_with("=?utf-8?")
    );
}

#[laravel::test]
async fn very_long_lines_are_wrapped_below_the_smtp_limit() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);
    let long_word = "x".repeat(5000);
    let long_html = format!("<p>{}</p>", "word ".repeat(1500));

    app.scope(async || {
        mail::to("jane@example.com")
            .send(
                hello()
                    .text(long_word.clone())
                    .html(long_html.clone())
                    .header("X-Long", "y".repeat(2000)),
            )
            .await
            .unwrap();
    })
    .await;

    let text = server.messages()[0].text();
    let longest = text.split("\r\n").map(str::len).max().unwrap();
    assert!(
        longest <= 998,
        "the longest line is {longest} bytes (RFC 5322 allows 998)"
    );
}

#[laravel::test]
async fn a_line_that_starts_with_a_dot_survives_dot_stuffing() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        mail::to("jane@example.com")
            .send(hello().text("first\n.\n.hidden\n..two\nlast line"))
            .await
            .unwrap();
    })
    .await;

    let messages = server.messages();
    assert_eq!(messages.len(), 1);
    let text = messages[0].text();
    assert!(
        text.contains("last line"),
        "the message was not cut at a lone dot: {text}"
    );
    let body = text.replace("\r\n", "\n");
    assert!(
        body.contains("first\n.\n.hidden\n..two\nlast line"),
        "{text}"
    );
}

#[laravel::test]
async fn an_internationalized_domain_is_sent_in_ascii_form_in_the_envelope() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        mail::to("jane@bücher.example").send(hello()).await.unwrap();
    })
    .await;

    let message = &server.messages()[0];
    assert_eq!(message.recipients, ["jane@xn--bcher-kva.example"]);
    println!("To header for an IDN recipient: {:?}", message.header("To"));
    assert!(message.data.is_ascii(), "{}", message.text());
}

#[laravel::test]
async fn an_email_without_recipients_is_refused_before_any_connection() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        let error = mail::to(Vec::<Address>::new())
            .send(hello())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("no recipients"), "{error}");
    })
    .await;

    assert_eq!(server.connections(), 0);
}

#[laravel::test]
async fn several_emails_reuse_one_connection() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        for _ in 0..3 {
            mail::to("jane@example.com").send(hello()).await.unwrap();
            // The pool takes a connection back in a task of its own, so give it a moment.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;

    assert_eq!(server.messages().len(), 3);
    assert_eq!(
        server.connections(),
        1,
        "one pool per mailer, so the connection is reused"
    );
}

#[laravel::test]
async fn the_ehlo_name_can_be_set() {
    let server = Server::start().await;
    let app = app_for(&server, &[("MAIL_EHLO_DOMAIN", "mail.acme.test")]);

    app.scope(async || {
        mail::to("jane@example.com").send(hello()).await.unwrap();
    })
    .await;

    assert!(
        server
            .commands()
            .iter()
            .any(|command| command == "EHLO mail.acme.test"),
        "{:?}",
        server.commands()
    );
}

#[laravel::test]
async fn the_message_id_and_the_idempotent_id_are_the_emails_id_and_stay_unique() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        mail::to("jane@example.com").send(hello()).await.unwrap();
        mail::to("jane@example.com").send(hello()).await.unwrap();
    })
    .await;

    let ids: Vec<String> = server
        .messages()
        .iter()
        .map(|message| message.header("Message-ID").unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert!(
        ids.iter()
            .all(|id| id.starts_with('<') && id.ends_with("@acme.test>"))
    );
}

#[laravel::test]
async fn tags_are_not_sent() {
    let server = Server::start().await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        mail::to("jane@example.com")
            .send(hello().tag("campaign", "welcome-tag-value"))
            .await
            .unwrap();
    })
    .await;

    assert!(!server.messages()[0].text().contains("welcome-tag-value"));
}

// Encryption values, as Laravel for PHP writes them.
#[laravel::test]
async fn tls_on_a_loopback_port_requires_starttls_and_sends_no_credentials() {
    // `tls` is encryption by port: only port 465 is TLS from the first byte. Here the server is
    // on a free port, and offers no STARTTLS, so nothing may be sent.
    let server = Server::start().await;
    let app = app_for(
        &server,
        &[
            ("MAIL_ENCRYPTION", "TLS"),
            ("MAIL_USERNAME", "relay-user"),
            ("MAIL_PASSWORD", "very-secret-password"),
        ],
    );

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        assert!(!delivery::refused(&error), "{error:?}");
        assert!(error.to_string().contains("STARTTLS"), "{error}");
    })
    .await;

    assert!(server.logins().is_empty());
    assert!(!server.received("very-secret-password"));
    assert!(server.messages().is_empty());
}

#[laravel::test]
async fn ssl_smtps_and_the_smtps_scheme_start_tls_from_the_first_byte() {
    for vars in [
        [("MAIL_ENCRYPTION", "ssl")],
        [("MAIL_ENCRYPTION", "SMTPS")],
        [("MAIL_SCHEME", "smtps")],
    ] {
        let server = Server::start().await;
        let app = app_for(&server, &[vars[0], ("MAIL_TIMEOUT", "3")]);

        app.scope(async || {
            let error = mail::to("jane@example.com")
                .send(hello())
                .await
                .unwrap_err();
            assert!(!delivery::refused(&error), "{vars:?}: {error:?}");
            let smtp = smtp_error(&error);
            assert_eq!(smtp.kind(), SmtpErrorKind::Tls, "{vars:?}: {error}");
        })
        .await;

        assert!(server.messages().is_empty(), "{vars:?}");
        assert!(
            server
                .commands()
                .iter()
                .all(|command| !command.contains("EHLO") && !command.contains("AUTH")),
            "the client sent a TLS hello, not SMTP commands"
        );
    }
}

#[laravel::test]
async fn null_auto_and_the_smtp_scheme_are_the_automatic_rule() {
    for vars in [
        [("MAIL_ENCRYPTION", "null")],
        [("MAIL_ENCRYPTION", "auto")],
        [("MAIL_ENCRYPTION", "")],
        [("MAIL_SCHEME", "smtp")],
    ] {
        let server = Server::start().await;
        let app = app_for(
            &server,
            &[vars[0], ("MAIL_USERNAME", "u"), ("MAIL_PASSWORD", "p")],
        );

        app.scope(async || {
            mail::to("jane@example.com").send(hello()).await.unwrap();
        })
        .await;

        assert_eq!(server.messages().len(), 1, "{vars:?}");
        assert_eq!(server.logins(), [["PLAIN", "u", "p"]], "{vars:?}");
    }
}

#[laravel::test]
async fn a_failed_tls_handshake_says_so_and_names_the_trust_roots() {
    let server = Server::start().await;
    let app = app_for(
        &server,
        &[("MAIL_ENCRYPTION", "ssl"), ("MAIL_TIMEOUT", "3")],
    );

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        let smtp = smtp_error(&error);
        assert_eq!(smtp.kind(), SmtpErrorKind::Tls, "{error}");
        let message = error.to_string();
        assert!(
            message.contains("certificate was not accepted or the TLS handshake failed"),
            "{message}"
        );
        assert!(message.contains("public web roots"), "{message}");
        // TLS from the first byte on a port that is not 465 is probably a mistake.
        assert!(message.contains("`MAIL_ENCRYPTION=starttls`"), "{message}");
    })
    .await;
}

#[laravel::test]
async fn a_missing_starttls_suggests_none_for_a_local_test_server() {
    let server = Server::start().await;
    let app = app_for(&server, &[("MAIL_ENCRYPTION", "starttls")]);

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("does not offer STARTTLS"), "{message}");
        assert!(message.contains("Mailpit"), "{message}");
        assert!(message.contains("MAIL_ENCRYPTION=none"), "{message}");
        assert!(!message.contains("public web roots"), "{message}");
    })
    .await;
}

// Settings that make no sense fail the first send.
#[laravel::test]
async fn a_bad_port_or_timeout_fails_the_first_send_and_names_the_variable() {
    for (variable, value) in [
        ("MAIL_PORT", "0"),
        ("MAIL_PORT", "smtp"),
        ("MAIL_PORT", "70000"),
        ("MAIL_TIMEOUT", "0"),
        ("MAIL_TIMEOUT", "-3"),
        ("MAIL_TIMEOUT", "soon"),
    ] {
        let server = Server::start().await;
        let port = server.port.to_string();
        let mut vars = vec![("MAIL_MAILER", "smtp"), ("MAIL_HOST", "127.0.0.1")];
        if variable != "MAIL_PORT" {
            vars.push(("MAIL_PORT", port.as_str()));
        }
        vars.push((variable, value));
        let app = app(&vars);

        app.scope(async || {
            let error = mail::to("jane@example.com")
                .send(hello())
                .await
                .unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains(variable), "{message}");
            assert!(message.contains(&format!("`{value}`")), "{message}");
            assert!(!delivery::refused(&error));
        })
        .await;

        assert_eq!(server.connections(), 0, "{variable}={value}");
    }
}

#[laravel::test]
async fn the_ehlo_name_falls_back_to_the_host_of_app_url() {
    let server = Server::start().await;
    let app = app_for(
        &server,
        &[("APP_URL", "https://app.acme.test:8443/dashboard")],
    );
    app.scope(async || {
        mail::to("jane@example.com").send(hello()).await.unwrap();
    })
    .await;
    assert!(
        server
            .commands()
            .iter()
            .any(|command| command == "EHLO app.acme.test"),
        "{:?}",
        server.commands()
    );

    // `MAIL_EHLO_DOMAIN` wins over `APP_URL`.
    let server = Server::start().await;
    let app = app_for(
        &server,
        &[
            ("APP_URL", "https://app.acme.test"),
            ("MAIL_EHLO_DOMAIN", "mail.acme.test"),
        ],
    );
    app.scope(async || {
        mail::to("jane@example.com").send(hello()).await.unwrap();
    })
    .await;
    assert!(
        server
            .commands()
            .iter()
            .any(|command| command == "EHLO mail.acme.test")
    );

    // A loopback `APP_URL` is not used: the client gives the machine's own name.
    let server = Server::start().await;
    let app = app_for(&server, &[("APP_URL", "http://localhost:8000")]);
    app.scope(async || {
        mail::to("jane@example.com").send(hello()).await.unwrap();
    })
    .await;
    let ehlo = server
        .commands()
        .into_iter()
        .find(|command| command.starts_with("EHLO"))
        .unwrap();
    assert_ne!(ehlo.to_lowercase(), "ehlo localhost", "{ehlo}");
}

// One rejected recipient fails the whole email.
#[laravel::test]
async fn one_rejected_recipient_fails_the_whole_email_and_nothing_is_sent() {
    let server = Server::with(Behavior {
        rcpt_replies: vec![("second@".into(), "550 5.1.1 no such user".into())],
        ..Behavior::default()
    })
    .await;
    let app = app_for(&server, &[]);

    app.scope(async || {
        let error = mail::to(vec![
            Address::new("first@example.com"),
            Address::new("second@example.com"),
            Address::new("third@example.com"),
        ])
        .send(hello())
        .await
        .unwrap_err();
        assert!(delivery::refused(&error), "{error:?}");
        assert_eq!(smtp_error(&error).code(), Some(550));
    })
    .await;

    assert!(
        server.messages().is_empty(),
        "the others did not get the email either"
    );
}

// A timeout after the server took the message.
#[laravel::test]
async fn a_timeout_after_data_is_a_timeout_and_is_not_refused() {
    let server = Server::with(Behavior {
        data_stall: Some(Duration::from_secs(5)),
        ..Behavior::default()
    })
    .await;
    let app = app_for(&server, &[("MAIL_TIMEOUT", "1")]);

    app.scope(async || {
        let error = mail::to("jane@example.com")
            .send(hello())
            .await
            .unwrap_err();
        assert!(!delivery::refused(&error), "{error:?}");
        let smtp = smtp_error(&error);
        assert_eq!(smtp.kind(), SmtpErrorKind::Timeout);
        assert_eq!(smtp.code(), None);
    })
    .await;

    // The server has the message: this is the case in which the retry sends a second copy.
    assert_eq!(server.messages().len(), 1);
}

#[test]
fn dropping_a_send_after_the_runtime_stopped_does_not_panic() {
    // A send that is waiting for a server that never greets, dropped after the runtime is gone.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = runtime.block_on(Server::with(Behavior {
        silent: true,
        ..Behavior::default()
    }));
    let app = app_for(&server, &[("MAIL_TIMEOUT", "30")]);
    type Send = std::pin::Pin<
        Box<dyn std::future::Future<Output = laravel::Result<laravel::mail::SentMessage>>>,
    >;
    let pending: Send = runtime.block_on(app.scope(async || {
        let mut send: Send = Box::pin(async { mail::to("jane@example.com").send(hello()).await });
        // Poll it by hand until it waits on the connection.
        for _ in 0..5 {
            std::future::poll_fn(|cx| {
                assert!(send.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        send
    }));
    drop(runtime);

    drop(pending);
}
