//! SOCKS5, as RFC 1928 has it, with the names and passwords of RFC 1929.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};
use wormway_accounts::Account;
use wormway_runtime::Stream;

use crate::destination::{Destination, Host};
use crate::passage::{Client, Passage};
use crate::refusal::{Refusal, Reply};
use crate::service::ProxyService;
use crate::tunnel::Tunnel;

/// The version of the protocol.
const VERSION: u8 = 5;
/// The version of the messages with names and passwords.
const PASSWORD_VERSION: u8 = 1;
/// The method of clients that do not say who they are.
const NO_PASSWORD: u8 = 0;
/// The method of clients that show a name and a password.
const PASSWORD: u8 = 2;
/// The answer to clients that offer no method that the proxy takes.
const NO_METHOD: u8 = 0xff;
/// The command that asks for a connection.
const CONNECT: u8 = 1;
/// How long a client may take until it has said where it wants to go.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long telling a client that it gets nothing may take.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(1);
/// What the messages of a client are read into; each one fits.
const BUFFER: usize = 1024;

/// Serves a client until it has a connection to its destination, which is returned with its own,
/// or until it is told that it gets none.
pub(crate) async fn serve(
    service: Arc<ProxyService>,
    stream: Stream,
    client: Client,
) -> Option<Tunnel> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut wire = Wire::new(stream);
    // Whoever only looks whether somebody listens leaves without a word.
    timeout_at(deadline, wire.fill()).await.ok()?.ok()?;
    let mut passage = Passage::new(service.clone(), client, "SOCKS5");
    let asked = timeout_at(deadline, wire.shake_hands(&service, &mut passage)).await;
    let reached = match asked.unwrap_or_else(|_| Err(Refusal::late())) {
        Ok(destination) => service.reach(&destination, &mut passage).await,
        Err(refusal) => Err(refusal),
    };
    match reached {
        Ok(upstream) => {
            wire.reply(Reply::Succeeded).await.ok()?;
            Some(Tunnel {
                first: Bytes::copy_from_slice(&wire.buffer[wire.start..wire.end]),
                client: wire.stream,
                upstream,
                passage,
            })
        }
        Err(refusal) => {
            let reply = refusal.reply;
            passage.refuse(refusal);
            // The rest is not for the access log, which has its line now.
            drop(passage);
            let _ = timeout(FAREWELL_TIMEOUT, wire.turn_away(reply)).await;
            None
        }
    }
}

/// The connection of a client that sends its messages.
struct Wire {
    /// The connection.
    stream: Stream,
    /// What was read.
    buffer: [u8; BUFFER],
    /// Where in the buffer the next message starts.
    start: usize,
    /// Where in the buffer the bytes end that were read.
    end: usize,
    /// Whether the client has asked for something, so that it waits for a reply.
    asked: bool,
}

impl Wire {
    /// Starts to read from `stream`.
    fn new(stream: Stream) -> Self {
        Self {
            stream,
            buffer: [0; BUFFER],
            start: 0,
            end: 0,
            asked: false,
        }
    }

    /// Has the client show who it is, if `service` wants to know, and returns where it wants to
    /// go. `passage` gets to know both.
    async fn shake_hands(
        &mut self,
        service: &ProxyService,
        passage: &mut Passage,
    ) -> Result<Destination, Refusal> {
        let [version, count] = self.read().await?;
        if version != VERSION {
            return Err(Refusal::malformed("not SOCKS5"));
        }
        let methods = self.take(count).await?;
        let wanted: &[u8] = if service.auth {
            &[PASSWORD]
        } else {
            &[NO_PASSWORD, PASSWORD]
        };
        let method = wanted.iter().find(|method| methods.contains(method));
        self.send(&[VERSION, method.copied().unwrap_or(NO_METHOD)])
            .await?;
        let account = match method {
            Some(&PASSWORD) => self.sign_in(service, passage).await?,
            Some(_) => Ok(None),
            None => return Err(Refusal::credentials("no credentials")),
        };
        let destination = self.request(passage).await?;
        passage.count(account?.as_ref())?;
        Ok(destination)
    }

    /// Reads the name and the password of the client, and returns the account that they belong
    /// to, or `None` if `service` lets everyone in. Consumers that may not come in now are
    /// returned as such: SOCKS5 can tell them only once they have asked for something.
    async fn sign_in(
        &mut self,
        service: &ProxyService,
        passage: &mut Passage,
    ) -> Result<Result<Option<Arc<Account>>, Refusal>, Refusal> {
        let [version, length] = self.read().await?;
        if version != PASSWORD_VERSION {
            return Err(Refusal::malformed("malformed name and password"));
        }
        let name = String::from_utf8_lossy(self.take(length).await?).into_owned();
        let [length] = self.read().await?;
        let password = self.take(length).await?;
        if !service.auth {
            self.send(&[PASSWORD_VERSION, 0]).await?;
            return Ok(Ok(None));
        }
        let signed_in = service.sign_in(&name, password, passage).await;
        let known = passage.consumer.is_some();
        self.send(&[PASSWORD_VERSION, u8::from(!known)]).await?;
        match signed_in {
            Err(refusal) if !known => Err(refusal),
            signed_in => Ok(signed_in.map(Some)),
        }
    }

    /// Reads what the client asks for, and returns where it wants to go.
    async fn request(&mut self, passage: &mut Passage) -> Result<Destination, Refusal> {
        let [version, command, _, kind] = self.read().await?;
        if version != VERSION {
            return Err(Refusal::malformed("malformed request"));
        }
        self.asked = true;
        let host = match kind {
            1 => Some(IpAddr::from(self.read::<4>().await?).into()),
            3 => {
                let [length] = self.read().await?;
                Host::parse(&String::from_utf8_lossy(self.take(length).await?))
            }
            4 => Some(IpAddr::from(self.read::<16>().await?).into()),
            _ => return Err(Refusal::address()),
        };
        let port = u16::from_be_bytes(self.read().await?);
        let destination = host.and_then(|host| Destination::new(host, port));
        let destination = destination.ok_or(Refusal::malformed("no such host or port"))?;
        passage.heads_for(&destination);
        if command != CONNECT {
            return Err(Refusal::command());
        }
        Ok(destination)
    }

    /// Tells the client how it went. The address that it is reached from is nobody's business.
    async fn reply(&mut self, reply: Reply) -> io::Result<()> {
        let reply = [VERSION, reply as u8, 0, 1, 0, 0, 0, 0, 0, 0];
        self.stream.write_all(&reply).await?;
        self.stream.flush().await
    }

    /// Tells a client that has asked for something that it does not get it, and closes the
    /// connection.
    async fn turn_away(&mut self, reply: Reply) -> io::Result<()> {
        if self.asked {
            self.reply(reply).await?;
        }
        self.stream.shutdown().await?;
        // Bytes that nobody reads would have the system take back what the client did not get yet.
        while self.stream.read(&mut self.buffer).await? > 0 {}
        Ok(())
    }

    /// Sends `message`.
    async fn send(&mut self, message: &[u8]) -> Result<(), Refusal> {
        let sent = self.stream.write_all(message).await;
        sent.map_err(|_| Refusal::left())?;
        self.stream.flush().await.map_err(|_| Refusal::left())
    }

    /// Returns the next `N` bytes.
    async fn read<const N: usize>(&mut self) -> Result<[u8; N], Refusal> {
        while self.end - self.start < N {
            self.fill().await?;
        }
        let mut bytes = [0; N];
        bytes.copy_from_slice(&self.buffer[self.start..self.start + N]);
        self.start += N;
        Ok(bytes)
    }

    /// Returns the next `length` bytes.
    async fn take(&mut self, length: u8) -> Result<&[u8], Refusal> {
        let length = usize::from(length);
        while self.end - self.start < length {
            self.fill().await?;
        }
        let taken = &self.buffer[self.start..self.start + length];
        self.start += length;
        Ok(taken)
    }

    /// Reads more bytes, after those that nobody has taken yet.
    async fn fill(&mut self) -> Result<(), Refusal> {
        self.buffer.copy_within(self.start..self.end, 0);
        self.end -= self.start;
        self.start = 0;
        let read = self.stream.read(&mut self.buffer[self.end..]).await;
        match read {
            Ok(0) | Err(_) => Err(Refusal::left()),
            Ok(read) => {
                self.end += read;
                Ok(())
            }
        }
    }
}
