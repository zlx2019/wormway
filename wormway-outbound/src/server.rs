//! Other proxies: how to reach them, and what they are asked for.

use std::net::SocketAddr;

use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use wormway_dns::Resolver;
use wormway_protocols::{Destination, Host};
use wormway_runtime::Stream;

use crate::addresses::Addresses;
use crate::datagrams::Exit;
use crate::dial::{self, Sources};
use crate::error::ConnectError;
use crate::{Connected, http, socks5};

/// Another proxy.
pub(crate) struct Server {
    /// Where it is.
    pub(crate) at: Destination,
    /// Looks up its name.
    pub(crate) resolver: Resolver,
    /// The addresses to connect to it from.
    pub(crate) sources: Sources,
    /// Makes the TLS handshake with it, for the name that its certificate has to have.
    pub(crate) tls: Option<(TlsConnector, ServerName<'static>)>,
    /// What it speaks.
    pub(crate) speaks: Speaks,
    /// What it wants to see.
    pub(crate) credentials: Option<Credentials>,
}

/// What another proxy speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Speaks {
    /// SOCKS5.
    Socks5 {
        /// Whether it takes datagrams.
        datagrams: bool,
        /// Whether it takes everything at once.
        pipelining: bool,
    },
    /// HTTP/1.1, with `CONNECT`.
    Http,
}

/// The name and the password to sign in to another proxy with.
pub(crate) struct Credentials {
    /// The name.
    pub(crate) username: String,
    /// The password.
    pub(crate) password: String,
}

impl Server {
    /// Connects to `destination` through the proxy.
    pub(crate) async fn connect(
        &self,
        destination: &Destination,
    ) -> Result<Connected, ConnectError> {
        let (mut stream, peer) = self.reach().await?;
        let credentials = self.credentials.as_ref();
        match self.speaks {
            Speaks::Socks5 { pipelining, .. } => {
                socks5::connect(&mut stream, credentials, pipelining, destination).await?;
            }
            Speaks::Http => http::connect(&mut stream, credentials, destination).await?,
        }
        Ok(Connected { stream, peer })
    }

    /// Whether the proxy takes datagrams.
    pub(crate) fn takes_datagrams(&self) -> bool {
        matches!(self.speaks, Speaks::Socks5 { datagrams, .. } if datagrams)
    }

    /// Has the proxy open a port for datagrams.
    pub(crate) async fn open_datagrams(&self) -> Result<Exit, ConnectError> {
        let Speaks::Socks5 {
            datagrams: true,
            pipelining,
        } = self.speaks
        else {
            return Err(ConnectError::outbound("takes no datagrams"));
        };
        let (stream, peer) = self.reach().await?;
        let credentials = self.credentials.as_ref();
        let associated = socks5::associate(stream, credentials, pipelining, peer.ip()).await;
        let (control, relay) = associated?;
        let source = self.sources.next(relay.ip());
        let opened = source.and_then(|source| Exit::through_socks5(control, relay, source));
        opened.map_err(|error| {
            ConnectError::outbound(format!("cannot send datagrams to {relay}: {error}"))
        })
    }

    /// Connects to the proxy itself. Returns its address as well.
    async fn reach(&self) -> Result<(Stream, SocketAddr), ConnectError> {
        let cannot = |error: ConnectError| {
            ConnectError::outbound(format!("cannot reach the proxy {}: {error}", self.at))
        };
        let mut addresses = Addresses::new(&self.resolver, &self.at.host);
        let addresses = addresses.get().await.as_ref();
        let addresses = addresses.map_err(|error| cannot(error.clone().into()))?;
        let stream = dial::connect(addresses, self.at.port, &self.sources).await;
        let stream = stream.map_err(|error| cannot(error.into()))?;
        let peer = stream.peer_addr();
        let peer = peer.map_err(|error| cannot(error.into()))?;
        Ok((self.encrypt(stream).await?, peer))
    }

    /// Makes the TLS handshake over `stream`, if the proxy speaks TLS.
    async fn encrypt(&self, stream: TcpStream) -> Result<Stream, ConnectError> {
        let Some((connector, name)) = &self.tls else {
            return Ok(stream.into());
        };
        let encrypted = connector.connect(name.clone(), stream).await;
        encrypted.map(Stream::boxed).map_err(|error| {
            ConnectError::outbound(format!("TLS handshake with the proxy {}: {error}", self.at))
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

/// What the logs have for a proxy that `error` cut off in the middle of what it had to say.
pub(crate) fn hung_up(error: &std::io::Error) -> ConnectError {
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof => ConnectError::outbound("the proxy hung up"),
        _ => ConnectError::outbound(format!("the connection to the proxy broke: {error}")),
    }
}
