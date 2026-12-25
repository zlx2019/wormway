//! Other proxies: how to reach them, and what they are asked for.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use wormway_core::config::{Transport, Uuid};
use wormway_dns::Resolver;
use wormway_protocols::shadowsocks::{self, Password};
use wormway_protocols::trojan::PasswordHash;
use wormway_protocols::websocket::{self, Target};
use wormway_protocols::{Destination, Host, trojan, vless};
use wormway_runtime::Stream;

use crate::addresses::Addresses;
use crate::datagrams::Exit;
use crate::dial::{self, Sources};
use crate::error::{ConnectError, Failure};
use crate::hysteria2::Hysteria2;
use crate::prompt::Prompt;
use crate::relayed::Relayed;
use crate::trail::{Trail, Trails};
use crate::{Connected, http, socks5};

/// Another proxy.
pub(crate) struct Server {
    /// Where it is.
    pub(crate) at: Destination,
    /// Looks up its name.
    pub(crate) resolver: Resolver,
    /// The addresses to connect to it from.
    pub(crate) sources: Sources,
    /// Makes the TLS handshake with it over TCP, for the name that its certificate has to have.
    pub(crate) tls: Option<(TlsConnector, ServerName<'static>)>,
    /// What to ask the web server for that is in front of it, inside of TLS, if there is one.
    pub(crate) websocket: Option<Target>,
    /// What it speaks.
    pub(crate) speaks: Speaks,
    /// Whether it takes datagrams.
    pub(crate) datagrams: bool,
    /// Keeps track of what goes to it, which may be this very process.
    pub(crate) trails: Trails,
}

/// What another proxy speaks, and what it wants to see.
pub(crate) enum Speaks {
    /// SOCKS5.
    Socks5 {
        /// The name and the password, if it knows its clients.
        credentials: Option<Credentials>,
        /// Whether it takes everything at once.
        pipelining: bool,
    },
    /// HTTP/1.1, with `CONNECT`, and the name and the password if it knows its clients.
    Http(Option<Credentials>),
    /// Shadowsocks.
    Shadowsocks(Box<Password>),
    /// Trojan.
    Trojan(Box<PasswordHash>),
    /// VLESS.
    Vless(Uuid),
    /// Hysteria 2, over QUIC.
    Hysteria2(Hysteria2),
}

/// The name and the password to sign in to another proxy with.
pub(crate) struct Credentials {
    /// The name.
    pub(crate) username: String,
    /// The password.
    pub(crate) password: String,
}

impl Server {
    /// Connects to `destination` through the proxy. In `trail` are the outbounds that this goes
    /// through, that of the proxy included.
    pub(crate) async fn connect(
        self: &Arc<Self>,
        destination: &Destination,
        trail: &Trail,
    ) -> Result<Connected, ConnectError> {
        if let Speaks::Hysteria2(hysteria2) = &self.speaks {
            return hysteria2.connect(self, destination, trail).await;
        }
        let mut connected = self.reach(trail).await?;
        let port = destination.port;
        connected.stream = match &self.speaks {
            Speaks::Socks5 {
                credentials,
                pipelining,
            } => {
                let credentials = credentials.as_ref();
                let stream = &mut connected.stream;
                socks5::connect(stream, credentials, *pipelining, destination).await?;
                return Ok(connected);
            }
            Speaks::Http(credentials) => {
                let stream = &mut connected.stream;
                http::connect(stream, credentials.as_ref(), destination).await?;
                return Ok(connected);
            }
            Speaks::Shadowsocks(password) => {
                let password = Password::clone(password);
                let asking = shadowsocks::connect(connected.stream, password, destination);
                prompt(asking.map_err(|error| cannot_ask(&error))?, port)
            }
            Speaks::Trojan(hash) => {
                let request = trojan::Request::Connect(destination.clone());
                prompt(trojan::ask(connected.stream, hash, &request), port)
            }
            Speaks::Vless(uuid) => {
                let request = vless::Request::Connect(destination.clone());
                prompt(vless::ask(connected.stream, uuid, &request), port)
            }
            // It has been asked already.
            Speaks::Hysteria2(_) => return Ok(connected),
        };
        Ok(connected)
    }

    /// Opens the way for the datagrams of one client through the proxy, with `trail` as for
    /// [`Server::connect`].
    pub(crate) async fn open_datagrams(
        self: &Arc<Self>,
        trail: &Trail,
    ) -> Result<Exit, ConnectError> {
        if !self.datagrams {
            return Err(ConnectError::no_datagrams("takes no datagrams"));
        }
        let cannot_send = |proxy: &dyn std::fmt::Display, error: io::Error| {
            ConnectError::outbound(format!("cannot send datagrams to {proxy}: {error}"))
        };
        let (relayed, noted) = match &self.speaks {
            Speaks::Http(_) => return Err(ConnectError::no_datagrams("takes no datagrams")),
            Speaks::Socks5 {
                credentials,
                pipelining,
            } => {
                let proxy = self.reach(trail).await?;
                let (stream, ip) = (proxy.stream, proxy.peer.ip());
                let credentials = credentials.as_ref();
                let associating = socks5::associate(stream, credentials, *pipelining, ip).await;
                // It is there. Those that know nothing but connections say so in many ways, some
                // of them by hanging up.
                let associated = associating.map_err(|error| ConnectError {
                    failure: Failure::NoDatagrams,
                    ..error
                });
                let (control, relay) = associated?;
                let source = self.sources.next(relay.ip());
                let relayed = source.and_then(|source| Relayed::to_port(control, relay, source));
                let relayed = relayed.map_err(|error| cannot_send(&relay, error))?;
                (relayed, proxy.noted)
            }
            Speaks::Shadowsocks(password) => {
                let addresses = self.addresses().await?;
                let addresses = addresses.iter();
                let addresses = addresses.map(|ip| SocketAddr::new(*ip, self.at.port));
                let password = Password::clone(password);
                let relayed = Relayed::sealed(addresses, &self.sources, password);
                let (relayed, ends) = relayed.map_err(|error| cannot_send(&self.at, error))?;
                let noted = self.trails.note(Transport::Udp, ends, trail);
                (relayed, Some(noted))
            }
            Speaks::Trojan(hash) => {
                let proxy = self.reach(trail).await?;
                let framing = Box::new(trojan::Frames::asking(**hash));
                let relayed = Relayed::over(proxy.stream, framing, proxy.peer);
                (relayed, proxy.noted)
            }
            Speaks::Vless(uuid) => {
                let proxy = self.reach(trail).await?;
                let asking = vless::ask(proxy.stream, uuid, &vless::Request::Associate);
                let framing = Box::new(vless::Frames::to_many());
                let relayed = Relayed::over(Stream::boxed(asking), framing, proxy.peer);
                (relayed, proxy.noted)
            }
            Speaks::Hysteria2(hysteria2) => {
                let session = hysteria2.open_datagrams(self, trail).await?;
                (Relayed::Shared(Box::new(session)), None)
            }
        };
        Ok(Exit::through(relayed, noted))
    }

    /// Returns the addresses of the proxy, at least one, in the order to try them.
    pub(crate) async fn addresses(&self) -> Result<Vec<IpAddr>, ConnectError> {
        let addresses = Addresses::new(&self.resolver, &self.at.host);
        let addresses = addresses.get().await.clone();
        addresses.map_err(|error| self.cannot_reach(&error.into()))
    }

    /// Connects to the proxy itself, for something that goes through `trail`.
    async fn reach(&self, trail: &Trail) -> Result<Connected, ConnectError> {
        let addresses = self.addresses().await?;
        let connecting = async {
            let stream = dial::connect(&addresses, self.at.port, &self.sources).await?;
            let ends = (stream.local_addr()?, stream.peer_addr()?);
            Ok::<_, io::Error>((stream, ends))
        };
        let connected = connecting.await;
        let (stream, ends) =
            connected.map_err(|error| self.cannot_reach(&ConnectError::from(error)))?;
        // Before anything goes there that a listener could look it up for.
        let noted = self.trails.note(Transport::Tcp, ends, trail);
        let (_, peer) = ends;
        Ok(Connected {
            stream: self.wrap(stream).await?,
            peer,
            noted: Some(noted),
            member: None,
            leaving: None,
        })
    }

    /// Returns what the logs have for a proxy that cannot be reached because of `error`.
    pub(crate) fn cannot_reach(&self, error: &ConnectError) -> ConnectError {
        ConnectError::outbound(format!("cannot reach the proxy {}: {error}", self.at))
    }

    /// Makes the TLS handshake over `stream`, if the proxy speaks TLS, and asks for WebSocket, if
    /// there is a web server in front of it.
    async fn wrap(&self, stream: TcpStream) -> Result<Stream, ConnectError> {
        let Some((connector, name)) = &self.tls else {
            return Ok(stream.into());
        };
        let encrypted = connector.connect(name.clone(), stream).await;
        let encrypted = encrypted.map_err(|error| {
            ConnectError::outbound(format!("TLS handshake with the proxy {}: {error}", self.at))
        })?;
        let Some(target) = &self.websocket else {
            return Ok(Stream::boxed(encrypted));
        };
        let asked = websocket::Stream::connect(encrypted, target).await;
        asked.map(Stream::boxed).map_err(|error| {
            let problem = match error.kind() {
                io::ErrorKind::UnexpectedEof => "it hung up".to_owned(),
                _ => error.to_string(),
            };
            ConnectError::outbound(format!(
                "no WebSocket with the proxy {}: {problem}",
                self.at
            ))
        })
    }

    /// Returns the name that the certificate of a proxy at `host` has to have, unless `sni` is
    /// set, which takes its place.
    pub(crate) fn tls_name(host: &Host, sni: Option<&str>) -> Result<ServerName<'static>, String> {
        let name = match (sni, host) {
            (Some(sni), _) => sni.to_owned(),
            (None, Host::Name(name)) => name.as_str().to_owned(),
            (None, Host::Ip(ip)) => return Ok(ServerName::from(*ip)),
        };
        ServerName::try_from(name).map_err(|error| error.to_string())
    }
}

/// Has the request on `stream` leave in time, which is for a destination at `port`.
fn prompt(stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static, port: u16) -> Stream {
    Stream::boxed(Prompt::new(stream, port))
}

/// What the logs have when a request cannot be made because of `error`.
fn cannot_ask(error: &io::Error) -> ConnectError {
    ConnectError::outbound(format!("cannot ask the proxy: {error}"))
}

/// What the logs have for a proxy that `error` cut off in the middle of what it had to say.
pub(crate) fn hung_up(error: &io::Error) -> ConnectError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => ConnectError::outbound("the proxy hung up"),
        _ => ConnectError::outbound(format!("the connection to the proxy broke: {error}")),
    }
}
