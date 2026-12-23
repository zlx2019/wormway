//! SOCKS5, as RFC 1928 has it, with the names and passwords of RFC 1929.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};
use wormway_accounts::Account;
use wormway_outbound::{Destination, Host};
use wormway_protocols::address::{self, Written};
use wormway_runtime::Stream;

use crate::association::{Association, PortHolder};
use crate::passage::{Client, Passage, Tally, Wish};
use crate::refusal::{Refusal, Reply};
use crate::service::{Opened, ProxyService};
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
/// The command that asks for a port to send datagrams to.
const ASSOCIATE: u8 = 3;
/// How long a client may take until it has said where it wants to go.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long telling a client that it gets nothing may take.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(1);
/// What the messages of a client are read into; each one fits.
const BUFFER: usize = 1024;
/// The address in replies that have none to tell. The one that a destination is reached from is
/// nobody's business.
const NOWHERE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// What a client asks for.
enum Command {
    /// A connection to this destination.
    Connect(Destination),
    /// A port to send datagrams to.
    Associate,
}

/// Serves a client until it has what it asked for, a connection to its destination or a port for
/// its datagrams, which is returned with its own connection, or until it is told that it gets
/// none.
pub(crate) async fn serve(
    service: Arc<ProxyService>,
    stream: Stream,
    client: Client,
) -> Option<Opened> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut wire = Wire::new(stream);
    // Whoever only looks whether somebody listens leaves without a word.
    timeout_at(deadline, wire.fill()).await.ok()?.ok()?;
    let mut passage = Passage::new(service.clone(), client, "SOCKS5");
    let asked = timeout_at(deadline, wire.shake_hands(&service, &mut passage)).await;
    let refusal = match asked.unwrap_or_else(|_| Err(Refusal::late())) {
        Ok((Command::Connect(destination), _)) => {
            match service.reach(&destination, &mut passage).await {
                Ok(upstream) => {
                    wire.reply(Reply::Succeeded, NOWHERE).await.ok()?;
                    return Some(Opened::Tunnel(Tunnel {
                        first: Bytes::copy_from_slice(&wire.buffer[wire.start..wire.end]),
                        client: wire.stream,
                        upstream,
                        passage,
                    }));
                }
                Err(refusal) => refusal,
            }
        }
        Ok((Command::Associate, tally)) => {
            match service.open_port(client, tally) {
                Ok((told, socket, datagrams)) => {
                    wire.reply(Reply::Succeeded, told).await.ok()?;
                    // Each destination that the client sends to has a line of its own.
                    passage.withdraw();
                    let holder = PortHolder::new(wire.stream, socket, client.address.ip());
                    return Some(Opened::Association(Association {
                        caller: Box::new(holder),
                        datagrams,
                        idle: service.idle_timeout,
                        shutdown: None,
                    }));
                }
                Err(refusal) => refusal,
            }
        }
        Err(refusal) => refusal,
    };
    let reply = refusal.reply;
    passage.refuse(refusal);
    // The rest is not for the access log, which has its line now.
    drop(passage);
    let _ = timeout(FAREWELL_TIMEOUT, wire.turn_away(reply)).await;
    None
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

    /// Has the client show who it is, if `service` wants to know, and returns what it asks for,
    /// with what counts what goes through. `passage` gets to know both.
    async fn shake_hands(
        &mut self,
        service: &ProxyService,
        passage: &mut Passage,
    ) -> Result<(Command, Arc<Tally>), Refusal> {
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
        let command = self.request(service, passage).await?;
        let tally = passage.count(account?.as_ref())?;
        Ok((command, tally))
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

    /// Reads what the client asks for, which `service` may not have.
    async fn request(
        &mut self,
        service: &ProxyService,
        passage: &mut Passage,
    ) -> Result<Command, Refusal> {
        let [version, command, _, kind] = self.read().await?;
        if version != VERSION {
            return Err(Refusal::malformed("malformed request"));
        }
        self.asked = true;
        let host = match kind {
            address::IPV4 => Some(IpAddr::from(self.read::<4>().await?).into()),
            address::NAME => {
                let [length] = self.read().await?;
                Host::parse(&String::from_utf8_lossy(self.take(length).await?))
            }
            address::IPV6 => Some(IpAddr::from(self.read::<16>().await?).into()),
            _ => return Err(Refusal::address()),
        };
        let port = u16::from_be_bytes(self.read().await?);
        if command == ASSOCIATE {
            passage.wish = Wish::Datagrams;
            // Where the client says that it sends from means little behind address translation.
            return service
                .udp
                .then_some(Command::Associate)
                .ok_or(Refusal::command());
        }
        let destination = host.and_then(|host| Destination::new(host, port));
        let destination = destination.ok_or(Refusal::malformed("no such host or port"))?;
        passage.heads_for(&destination);
        if command != CONNECT {
            return Err(Refusal::command());
        }
        Ok(Command::Connect(destination))
    }

    /// Tells the client how it went, and an address that goes with it.
    async fn reply(&mut self, reply: Reply, address: SocketAddr) -> io::Result<()> {
        let address = Written::from(address);
        let reply = [&[VERSION, reply as u8, 0], address.as_bytes()].concat();
        self.stream.write_all(&reply).await?;
        self.stream.flush().await
    }

    /// Tells a client that has asked for something that it does not get it, and closes the
    /// connection.
    async fn turn_away(&mut self, reply: Reply) -> io::Result<()> {
        if self.asked {
            self.reply(reply, NOWHERE).await?;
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
