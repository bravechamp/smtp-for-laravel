# Changelog

## Unreleased

- Requires Laravel Rust 0.3 (`laravel-rust` and `laravel-rust-queue` 0.3). Applications on Laravel Rust 0.1 stay on smtp-for-laravel 0.1.0.

## 0.1.0

- First release: an SMTP mail transport for Laravel Rust, with the `smtp` driver and mailer.
- Settings from `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_ENCRYPTION`, `MAIL_TIMEOUT` and `MAIL_EHLO_DOMAIN`.
- `MAIL_ENCRYPTION` reads `tls`, `ssl`, `smtps`, `starttls`, `none` and `auto`, and `MAIL_SCHEME` reads `smtp` and `smtps`, as Laravel for PHP does.
- Automatic encryption: TLS on port 465, STARTTLS when offered on a loopback host, required STARTTLS everywhere else.
- A 5xx reply, or an email with no usable address, fails a queued email without a retry. Every other failure retries.
- The timeout covers the whole send and defaults to 120 seconds. A port or timeout that can't be used fails the first send.
