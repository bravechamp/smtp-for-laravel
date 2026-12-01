//! An SMTP mail transport for [Laravel Rust](https://docs.rs/laravel-rust): send email through any
//! SMTP server.
//!
//! This crate is not affiliated with or endorsed by Laravel.
//!
//! Add the [service provider](SmtpServiceProvider):
//!
//! ```no_run
//! use std::process::ExitCode;
//!
//! use laravel::Application;
//! use smtp_for_laravel::SmtpServiceProvider;
//!
//! fn main() -> ExitCode {
//!     Application::configure()
//!         .with_providers(|providers| {
//!             providers.add(SmtpServiceProvider);
//!         })
//!         .run()
//! }
//! ```
//!
//! Then set the variables of the `smtp` mailer, the same names Laravel for PHP uses, and send
//! email as usual:
//!
//! ```ini
//! MAIL_MAILER=smtp
//! MAIL_HOST=smtp.example.com
//! MAIL_PORT=587
//! MAIL_USERNAME=...
//! MAIL_PASSWORD=...
//! ```
//!
//! ```no_run
//! use laravel::mail::{self, Message};
//!
//! # async fn example() -> laravel::Result<()> {
//! mail::to("jane@example.com")
//!     .send(Message::new().subject("Welcome").text("Thanks for signing up."))
//!     .await?;
//! # Ok(()) }
//! ```
//!
//! [`SmtpMailer`] lists every setting. [`Encryption`] explains how the connection is protected:
//! a password never crosses the network in clear unless `MAIL_ENCRYPTION=none` says so.
//!
//! When the server answers with a 5xx reply, or the email has no address the server could be
//! given, the error carries Laravel's `Refused`, so a queued email is not retried. Every other
//! failure retries. [`SmtpError`] tells them apart.

mod config;
mod error;
mod provider;
mod transport;

pub use config::{DRIVER, Encryption, Security, SmtpMailer};
pub use error::{ConfigError, SmtpError, SmtpErrorKind};
pub use provider::{SmtpServiceProvider, register};
pub use transport::SmtpTransport;

/// Compiles the README examples as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
