# SMTP for Laravel

An SMTP mail transport for [Laravel Rust](https://docs.rs/laravel-rust). It sends email through any SMTP server.

This crate is not affiliated with or endorsed by Laravel.

## Install

```shell
cargo add smtp-for-laravel
```

Register the service provider:

```rust,no_run
use std::process::ExitCode;

use laravel::Application;
use smtp_for_laravel::SmtpServiceProvider;

fn main() -> ExitCode {
    Application::configure()
        .with_providers(|providers| {
            providers.add(SmtpServiceProvider);
        })
        .run()
}
```

Set the mailer in `.env`. The variable names are the ones Laravel for PHP uses.

```ini
MAIL_MAILER=smtp
MAIL_HOST=smtp.example.com
MAIL_PORT=587
MAIL_USERNAME=...
MAIL_PASSWORD=...
```

Then send email as usual:

```rust,no_run
use laravel::mail::{self, Message};

# async fn example() -> laravel::Result<()> {
mail::to("jane@example.com")
    .send(Message::new().subject("Welcome").text("Thanks for signing up."))
    .await?;
# Ok(()) }
```

Every setting, with the variable that sets it:

| Setting | Variable | Default |
| --- | --- | --- |
| host | `MAIL_HOST` | `127.0.0.1` |
| port | `MAIL_PORT` | `587` |
| username | `MAIL_USERNAME` | none |
| password | `MAIL_PASSWORD` | none |
| encryption | `MAIL_ENCRYPTION`, `MAIL_SCHEME` | automatic, see below |
| timeout | `MAIL_TIMEOUT`, in seconds, for the whole send | 120 |
| EHLO name | `MAIL_EHLO_DOMAIN`, else the host of `APP_URL` | the machine's host name |

Empty values count as not set. A value that cannot be used (a port that is not a number or is 0, a timeout that is not above 0, an unknown encryption) fails the first send with an error that names the variable. It never falls back to a default. The provider adds a mailer named `smtp` and does not change the default mailer.

The EHLO name is the host of `APP_URL` only when that host has a dot, is not an IP address and is not `localhost`. Otherwise the client gives the machine's host name.

## More than one mailer

```rust
use laravel::config::mail::Mail;
use smtp_for_laravel::SmtpMailer;

let mut mail = Mail::default();
mail.add_mailer(
    "bulk",
    SmtpMailer::new("smtp.example.com").port(587).credentials("user", "secret"),
);
```

Use it with `mail::mailer("bulk")`. A mailer can also be part of a `failover` mailer. The settings are public fields too, so `mailer.timeout = Duration::from_secs(60)` works.

Each mailer has one connection pool, and the crate does not cap the number of concurrent connections.

## Encryption

`MAIL_ENCRYPTION` takes the values of Laravel for PHP, in any letter case:

| Value | Meaning |
| --- | --- |
| unset, empty, `null`, `auto` | the automatic rule below |
| `tls` | encryption is required: TLS from the first byte on port 465, required STARTTLS on every other port, a loopback host included |
| `ssl`, `smtps` | TLS from the first byte, on any port |
| `starttls` | required STARTTLS, on any port |
| `none` | plain text |

`MAIL_SCHEME` (Laravel 11) is read too: `smtps` is TLS from the first byte and `smtp` is the automatic rule. When both variables are set, `MAIL_ENCRYPTION` wins, unless it is `null` or `auto`. An unknown value of either fails the first send.

The automatic rule:

- Port 465 uses TLS from the first byte.
- A loopback host (`localhost`, `127.0.0.0/8`, `::1`) uses STARTTLS when the server offers it, and plain text otherwise.
- Every other host requires STARTTLS. If the server does not offer it, the send fails before any password or message is sent.

So a password never leaves the machine in clear unless you write `MAIL_ENCRYPTION=none`. The one exception is a loopback host whose server offers no STARTTLS: there the password is sent in clear on the loopback interface, which never leaves the machine.

Certificates are checked against the public web roots. Private certificate authorities and invalid certificates are not supported yet.

### Local test servers

Mailpit works with no setting on `localhost` and `127.0.0.1`: it offers no STARTTLS and the loopback rule sends plain text. Under another host name, for example `mailpit` in Docker, the rule requires STARTTLS and the send fails, so set:

```ini
MAIL_ENCRYPTION=none
```

A local server with a self-signed certificate works the same way: use `MAIL_ENCRYPTION=none` on a loopback host. Private authorities are not supported yet.

## Errors and retries

When the server answers with a 5xx reply, or the email has no address the server could be given, the error carries Laravel's `Refused`, so a queued email fails without another attempt. A 4xx reply, a timeout, a connection failure and a TLS failure are ordinary errors, so the queue tries again. The error message quotes the server's reply and never contains the password. Downcast to `SmtpError` to read the reply code and the kind.

If one recipient is rejected, the whole email fails and is not sent to the others. The crate does not split an email to stay under a server's recipient limit.

The timeout is for the whole send, from connecting to the server's last reply. The default is 120 seconds, and lettre's own connect timeout is the smaller of the timeout and 30 seconds. When a send is cut off after the server has taken the message but before its reply arrives, the email may have been delivered, and the retry sends it again with the same `Message-ID`. Keep the timeout longer than your slowest server needs.

## What it does not do

- Tags are not sent. SMTP has no tags. Use `Message::header` for a header your server understands.
- No DKIM signing. Let your relay sign.
- No private certificate authorities, no accepting invalid certificates, no XOAUTH2, no envelope sender other than the email's sender.
- A recipient address with non-ASCII characters before the `@` needs SMTPUTF8 on the server. Without it the send fails.

## Using it with Teneo

[Teneo](https://www.teneo.be/?utm_source=crates&utm_medium=readme&utm_campaign=smtp-for-laravel) is an SMTP relay. Create a relay account (the free plan is enough to try it, [sign up here](https://console.teneo.be/signup?utm_source=crates&utm_medium=readme&utm_campaign=smtp-for-laravel)), then:

```ini
MAIL_MAILER=smtp
MAIL_HOST=tlsrelay.teneo.be
MAIL_PORT=587
MAIL_USERNAME=your relay account username
MAIL_PASSWORD=your relay account password
```

Port 587 uses STARTTLS, which this crate requires for a remote host.

Prefer less configuration? [`teneo-laravel`](https://crates.io/crates/teneo-laravel) builds on this crate. It adds a `teneo` mailer with the host and port filled in, and a signed webhook route that tells your application when a message was delivered, bounced or reported as spam.

## Maintained by Teneo

This crate is maintained by Teneo. Issues and pull requests are welcome.

## License

MIT.
