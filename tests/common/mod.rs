#![allow(dead_code)]
#![allow(
    clippy::struct_excessive_bools,
    clippy::too_many_lines,
    clippy::format_push_string,
    clippy::single_match_else,
    clippy::assert_is_empty
)]

//! A small SMTP server for the tests, and the application helpers.
//!
//! The server listens on 127.0.0.1 on a free port, records everything it receives, and answers
//! as its [`Behavior`] says. It speaks plain text only: it can say `STARTTLS` is available and
//! then fail the handshake, which is how the TLS failure paths are tested.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use laravel::Application;
use laravel::config::Env;
use laravel::mail::Address;
use smtp_for_laravel::SmtpServiceProvider;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// What the test server offers and how it answers.
#[derive(Clone, Debug)]
pub struct Behavior {
    pub greeting: String,
    pub advertise_auth: bool,
    pub advertise_starttls: bool,
    pub advertise_8bitmime: bool,
    pub advertise_smtputf8: bool,
    /// Never answer: the connection is accepted and left silent.
    pub silent: bool,
    pub auth_reply: String,
    pub mail_reply: String,
    /// `(text, reply)`: a `RCPT TO` line that contains `text` gets `reply`.
    pub rcpt_replies: Vec<(String, String)>,
    pub data_reply: String,
    /// How long to wait after taking the message before the reply.
    pub data_stall: Option<Duration>,
}

impl Default for Behavior {
    fn default() -> Self {
        Self {
            greeting: "220 test.local ESMTP ready".into(),
            advertise_auth: true,
            advertise_starttls: false,
            advertise_8bitmime: false,
            advertise_smtputf8: false,
            silent: false,
            auth_reply: "235 2.7.0 Authentication successful".into(),
            mail_reply: "250 2.1.0 Sender ok".into(),
            rcpt_replies: Vec::new(),
            data_reply: "250 2.0.0 Queued as TEST123".into(),
            data_stall: None,
        }
    }
}

/// One message the server accepted.
#[derive(Clone, Debug)]
pub struct Received {
    pub from: String,
    pub mail_parameters: String,
    pub recipients: Vec<String>,
    /// The DATA content, with the dot-stuffing removed and without the closing dot.
    pub data: Vec<u8>,
}

impl Received {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }

    /// The header block, with folded lines joined.
    pub fn headers(&self) -> Vec<String> {
        let text = self.text();
        let head = text.split("\r\n\r\n").next().unwrap_or_default();
        let mut headers: Vec<String> = Vec::new();
        for line in head.split("\r\n") {
            if line.starts_with(' ') || line.starts_with('\t') {
                if let Some(last) = headers.last_mut() {
                    last.push(' ');
                    last.push_str(line.trim_start());
                }
            } else {
                headers.push(line.to_owned());
            }
        }
        headers
    }

    /// The value of the first header with this name, if there is one.
    pub fn header(&self, name: &str) -> Option<String> {
        let prefix = format!("{}:", name.to_ascii_lowercase());
        self.headers().into_iter().find_map(|line| {
            line.to_ascii_lowercase()
                .starts_with(&prefix)
                .then(|| line[prefix.len()..].trim().to_owned())
        })
    }
}

#[derive(Default)]
struct Log {
    connections: usize,
    /// Every command line, as received, with the AUTH payloads in clear base64.
    commands: Vec<String>,
    /// Every byte the server received.
    raw: Vec<u8>,
    messages: Vec<Received>,
    /// Decoded credentials: `[mechanism, username, password]`.
    logins: Vec<Vec<String>>,
}

/// A running test server.
pub struct Server {
    pub port: u16,
    log: Arc<Mutex<Log>>,
}

impl Server {
    pub async fn start() -> Self {
        Self::with(Behavior::default()).await
    }

    pub async fn with(behavior: Behavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Log::default()));
        let shared = log.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let behavior = behavior.clone();
                let log = shared.clone();
                tokio::spawn(async move {
                    log.lock().unwrap().connections += 1;
                    let _ = serve(stream, behavior, log).await;
                });
            }
        });

        Self { port, log }
    }

    /// A port nothing listens on.
    pub async fn closed_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        listener.local_addr().unwrap().port()
    }

    pub fn connections(&self) -> usize {
        self.log.lock().unwrap().connections
    }

    pub fn messages(&self) -> Vec<Received> {
        self.log.lock().unwrap().messages.clone()
    }

    pub fn commands(&self) -> Vec<String> {
        self.log.lock().unwrap().commands.clone()
    }

    pub fn logins(&self) -> Vec<Vec<String>> {
        self.log.lock().unwrap().logins.clone()
    }

    pub fn raw(&self) -> Vec<u8> {
        self.log.lock().unwrap().raw.clone()
    }

    /// Whether the server received this text, in clear or as base64.
    pub fn received(&self, needle: &str) -> bool {
        let raw = self.raw();
        let contains = |haystack: &[u8], needle: &[u8]| {
            !needle.is_empty()
                && haystack
                    .windows(needle.len())
                    .any(|window| window == needle)
        };

        contains(&raw, needle.as_bytes()) || contains(&raw, STANDARD.encode(needle).as_bytes())
    }
}

async fn serve(stream: TcpStream, behavior: Behavior, log: Arc<Mutex<Log>>) -> std::io::Result<()> {
    if behavior.silent {
        tokio::time::sleep(Duration::from_secs(60)).await;
        return Ok(());
    }

    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    write
        .write_all(format!("{}\r\n", behavior.greeting).as_bytes())
        .await?;
    if !behavior.greeting.starts_with("220") {
        return Ok(());
    }

    let mut from = String::new();
    let mut parameters = String::new();
    let mut recipients: Vec<String> = Vec::new();
    loop {
        let Some(line) = read_line(&mut read, &log).await? else {
            return Ok(());
        };
        let upper = line.to_ascii_uppercase();
        log.lock().unwrap().commands.push(line.clone());

        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            let mut lines = vec!["test.local".to_owned(), "SIZE 52428800".to_owned()];
            if behavior.advertise_8bitmime {
                lines.push("8BITMIME".into());
            }
            if behavior.advertise_smtputf8 {
                lines.push("SMTPUTF8".into());
            }
            if behavior.advertise_starttls {
                lines.push("STARTTLS".into());
            }
            if behavior.advertise_auth {
                lines.push("AUTH PLAIN LOGIN".into());
            }
            let last = lines.len() - 1;
            let mut reply = String::new();
            for (index, text) in lines.iter().enumerate() {
                let separator = if index == last { ' ' } else { '-' };
                reply.push_str(&format!("250{separator}{text}\r\n"));
            }
            write.write_all(reply.as_bytes()).await?;
        } else if upper.starts_with("STARTTLS") {
            // Promise TLS and then talk nonsense, so the client's handshake fails.
            write.write_all(b"220 2.0.0 Ready to start TLS\r\n").await?;
            write.write_all(b"this is not a TLS server\r\n").await?;
            write.flush().await?;
            tokio::time::sleep(Duration::from_millis(200)).await;
            return Ok(());
        } else if upper.starts_with("AUTH PLAIN") {
            let payload = match line.split_whitespace().nth(2) {
                Some(payload) => payload.to_owned(),
                None => {
                    write.write_all(b"334 \r\n").await?;
                    read_line(&mut read, &log).await?.unwrap_or_default()
                }
            };
            let decoded = STANDARD.decode(payload.trim()).unwrap_or_default();
            let mut parts = vec!["PLAIN".to_owned()];
            parts.extend(
                String::from_utf8_lossy(&decoded)
                    .split('\0')
                    .skip(1)
                    .map(str::to_owned),
            );
            log.lock().unwrap().logins.push(parts);
            write
                .write_all(format!("{}\r\n", behavior.auth_reply).as_bytes())
                .await?;
        } else if upper.starts_with("AUTH LOGIN") {
            write.write_all(b"334 VXNlcm5hbWU6\r\n").await?;
            let user = read_line(&mut read, &log).await?.unwrap_or_default();
            write.write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
            let password = read_line(&mut read, &log).await?.unwrap_or_default();
            let decode = |text: String| {
                String::from_utf8_lossy(&STANDARD.decode(text.trim()).unwrap_or_default())
                    .into_owned()
            };
            log.lock()
                .unwrap()
                .logins
                .push(vec!["LOGIN".into(), decode(user), decode(password)]);
            write
                .write_all(format!("{}\r\n", behavior.auth_reply).as_bytes())
                .await?;
        } else if upper.starts_with("AUTH") {
            write
                .write_all(b"504 5.5.4 Unrecognized authentication type\r\n")
                .await?;
        } else if upper.starts_with("MAIL FROM:") {
            let (address, rest) = mailbox(&line["MAIL FROM:".len()..]);
            from = address;
            parameters = rest;
            recipients.clear();
            write
                .write_all(format!("{}\r\n", behavior.mail_reply).as_bytes())
                .await?;
        } else if upper.starts_with("RCPT TO:") {
            let (address, _) = mailbox(&line["RCPT TO:".len()..]);
            let reply = behavior
                .rcpt_replies
                .iter()
                .find(|(text, _)| line.contains(text.as_str()))
                .map_or_else(
                    || "250 2.1.5 Recipient ok".to_owned(),
                    |(_, reply)| reply.clone(),
                );
            if reply.starts_with('2') {
                recipients.push(address);
            }
            write.write_all(format!("{reply}\r\n").as_bytes()).await?;
        } else if upper == "DATA" {
            write
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
            let mut data: Vec<u8> = Vec::new();
            loop {
                let Some(raw) = read_raw_line(&mut read, &log).await? else {
                    return Ok(());
                };
                if raw == b".\r\n" {
                    break;
                }
                // Transparency, RFC 5321 4.5.2: one leading dot of a doubled pair is removed. A line
                // with a single leading dot is kept as it is, so a client that forgets to double
                // the dot shows in the recorded data.
                let content = raw
                    .strip_prefix(b".")
                    .filter(|rest| rest.starts_with(b"."))
                    .unwrap_or(&raw);
                data.extend_from_slice(content);
            }
            if behavior.data_reply.starts_with('2') {
                log.lock().unwrap().messages.push(Received {
                    from: from.clone(),
                    mail_parameters: parameters.clone(),
                    recipients: recipients.clone(),
                    data,
                });
            }
            if let Some(stall) = behavior.data_stall {
                // The message is taken and recorded, and the reply is late.
                tokio::time::sleep(stall).await;
            }
            write
                .write_all(format!("{}\r\n", behavior.data_reply).as_bytes())
                .await?;
        } else if upper.starts_with("RSET") || upper.starts_with("NOOP") {
            write.write_all(b"250 2.0.0 Ok\r\n").await?;
        } else if upper.starts_with("QUIT") {
            write.write_all(b"221 2.0.0 Bye\r\n").await?;
            return Ok(());
        } else {
            write
                .write_all(b"502 5.5.2 Command not recognized\r\n")
                .await?;
        }
    }
}

/// Splits what follows `MAIL FROM:` or `RCPT TO:` into the address between the angle brackets,
/// which may be a quoted local part with `>` or spaces inside, and the parameters after it.
fn mailbox(text: &str) -> (String, String) {
    let text = text.trim_start();
    let Some(inner) = text.strip_prefix('<') else {
        return (String::new(), text.to_owned());
    };
    let mut quoted = false;
    let mut escaped = false;
    for (index, c) in inner.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '>' if !quoted => {
                return (
                    inner[..index].to_owned(),
                    inner[index + 1..].trim().to_owned(),
                );
            }
            _ => {}
        }
    }

    (inner.to_owned(), String::new())
}

async fn read_raw_line<R: AsyncBufReadExt + Unpin>(
    read: &mut R,
    log: &Arc<Mutex<Log>>,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buffer = Vec::new();
    if read.read_until(b'\n', &mut buffer).await? == 0 {
        return Ok(None);
    }
    log.lock().unwrap().raw.extend_from_slice(&buffer);

    Ok(Some(buffer))
}

async fn read_line<R: AsyncBufReadExt + Unpin>(
    read: &mut R,
    log: &Arc<Mutex<Log>>,
) -> std::io::Result<Option<String>> {
    Ok(read_raw_line(read, log).await?.map(|bytes| {
        String::from_utf8_lossy(&bytes)
            .trim_end_matches(['\r', '\n'])
            .to_owned()
    }))
}

/// An application with the SMTP provider, the environment `vars` and `hello@acme.test` as the
/// default sender.
pub fn app(vars: &[(&str, &str)]) -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .replace_env(Env::from_iter(vars.iter().copied()))
        .with_providers(|providers| {
            providers.add(SmtpServiceProvider);
        })
        .with_config(|config, _| {
            config.mail.from = Address::new("hello@acme.test").with_name("Acme");
        })
        .create()
}

/// An application whose `smtp` mailer is the default and talks to `server`, with the extra
/// environment `vars`.
pub fn app_for(server: &Server, vars: &[(&str, &str)]) -> Application {
    let port = server.port.to_string();
    let mut all = vec![
        ("MAIL_MAILER", "smtp"),
        ("MAIL_HOST", "127.0.0.1"),
        ("MAIL_PORT", port.as_str()),
    ];
    all.extend_from_slice(vars);

    app(&all)
}
