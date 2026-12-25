//! Tunnels, at the end of the machine that nobody can connect to: how it gets to the Wormway that
//! they lead to, over QUIC, over TLS, or through a web server, and signs in there.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection};
use tokio::sync::Notify;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use wormway_core::config::{self, Config, Issue, Name, Rule, TunnelTransport};
use wormway_dns::Resolver;
use wormway_protocols::Destination;
use wormway_protocols::websocket::{self, Target};
use wormway_quic::{Socket, Speed};
use wormway_runtime::{
    BoxFuture, Carriage, Engine, Services, Staged, Stream, limit_unsent, open_datagrams,
};
use wormway_tls::{ClientSettings, client_config};
use wormway_tunnel::{
    Introduction, Keeper, Key, SignInError, sign_in_quic, sign_in_tls, transport,
};

use super::door::{OVER_QUIC, OVER_TLS};
use crate::engine::{HTTP1, destination, target};
use crate::server::Server;
use crate::{Addresses, Noted, Outbound, Outbounds, Trail, datagrams, dial};

/// How long it may take to connect and to sign in.
const LIMIT: Duration = Duration::from_secs(8);
/// How long QUIC has for itself, before the connection is made over TLS at the same time.
const HEAD_START: Duration = Duration::from_secs(2);
/// How long QUIC has left once that has failed. If nobody is there, there is only silence over
/// QUIC, and the next attempt had better not wait for that.
const LAST_CHANCE: Duration = Duration::from_secs(2);

/// The ways to the other ends of the tunnels that this machine makes, which the engine builds from
/// each configuration. Clones share them.
#[derive(Clone)]
pub struct Dialers(Arc<Shared>);

/// What the clones of [`Dialers`] share.
struct Shared {
    /// Those that lead there.
    outbounds: Outbounds,
    /// Those of the configuration in effect.
    current: ArcSwap<Table>,
    /// Sets this process apart from others that sign in with the same name.
    process: String,
    /// The name of this machine, if it has one.
    host: Option<String>,
}

/// Ways by the names of the tunnels.
type Table = BTreeMap<Name, Arc<Dialer>>;

/// The way to the other end of a tunnel.
pub struct Dialer {
    /// Where that is.
    at: Destination,
    /// Looks up its name.
    resolver: Resolver,
    /// Leads there.
    outbound: Arc<Outbound>,
    /// The ways to make a link.
    transport: TunnelTransport,
    /// Makes the TLS handshake of QUIC.
    quic: Arc<QuicClientConfig>,
    /// Makes it over anything else, for the name that the other side is known by.
    tls: (TlsConnector, ServerName<'static>),
    /// The web server that is in front, if there is one.
    web: Option<WebServer>,
    /// What to sign in with.
    key: Key,
    /// What this machine says about itself.
    introduction: Introduction,
}

/// A web server that passes the connection on.
struct WebServer {
    /// Makes the TLS handshake with it, for the name that its certificate has to have.
    tls: (TlsConnector, ServerName<'static>),
    /// What to ask it for.
    target: Target,
}

/// A link that was made.
pub struct Dialed {
    /// Looks after it.
    pub keeper: Keeper,
    /// The address that it goes to.
    pub address: SocketAddr,
    /// What it goes over.
    pub carriage: Carriage,
    /// Keeps the note about it if it goes through another proxy, which should stay for as long as
    /// the link does.
    pub noted: Option<Noted>,
}

/// Why there is no link.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    /// The other side cannot be reached.
    #[error("cannot reach {0}: {1}")]
    Unreachable(Destination, String),
    /// It can be, but this machine cannot sign in there.
    #[error("cannot sign in at {0}: {1}")]
    SignIn(Destination, SignInError),
}

/// A connection to the other side, on which nobody has signed in yet.
enum Reached {
    /// Over QUIC.
    Quic(Connection, Arc<Speed>, SocketAddr),
    /// Over TLS.
    Tls(Box<TlsStream<Stream>>, SocketAddr, Option<Noted>),
}

impl Dialers {
    /// The ways through `outbounds`, whose engine has to be there before this one.
    pub fn new(outbounds: Outbounds) -> Self {
        let host = nix::unistd::gethostname().ok();
        let host = host.and_then(|host| host.into_string().ok());
        // Without random numbers, there is no TLS either.
        let process = getrandom::u64().unwrap_or_default();
        Self(Arc::new(Shared {
            outbounds,
            current: ArcSwap::default(),
            process: format!("{process:016x}"),
            host: host.filter(|host| !host.is_empty()),
        }))
    }

    /// Adds the engine that builds them.
    pub fn register(&self, services: &mut Services) {
        services.add_engine(self.clone());
    }

    /// Returns the way to the other end of the tunnel in effect that is called `name`.
    pub fn find(&self, name: &str) -> Option<Arc<Dialer>> {
        self.0.current.load().get(name).cloned()
    }

    /// Builds the ways to the other ends of `tunnels`. All problems are returned.
    fn build_all(&self, tunnels: &BTreeMap<Name, config::Tunnel>) -> Result<Table, Vec<Issue>> {
        let mut table = Table::new();
        let mut issues = Vec::new();
        for (name, tunnel) in tunnels {
            match self.build(name, tunnel) {
                Ok(dialer) => {
                    table.insert(name.clone(), Arc::new(dialer));
                }
                Err(problems) => issues.extend(problems),
            }
        }
        if issues.is_empty() {
            Ok(table)
        } else {
            Err(issues)
        }
    }

    /// Returns the way to the other end of `tunnel`, which is called `name`. It reads the files
    /// that the settings refer to.
    fn build(&self, name: &Name, tunnel: &config::Tunnel) -> Result<Dialer, Vec<Issue>> {
        let Shared {
            outbounds,
            process,
            host,
            ..
        } = &*self.0;
        let certificates = outbounds.certificates();
        let issue = |field: &str, problem: String| {
            vec![Issue::new(format!("tunnels.{name}.{field}"), problem)]
        };
        let password = tunnel.password.read(certificates.base());
        let password = password.and_then(|password| {
            let is_short = password.len() < config::Tunnel::LEAST_PASSWORD;
            let problem = || config::Tunnel::SHORT_PASSWORD.to_owned();
            if is_short {
                Err(problem())
            } else {
                Ok(password)
            }
        });
        let password = password.map_err(|problem| issue("password", problem))?;
        let at = destination(&tunnel.address);
        let at = at.ok_or_else(|| issue("address", "no such host or port".to_owned()))?;
        let outbound = tunnel.goes_through().map_or(Rule::DIRECT, Name::as_str);
        let unknown = || issue("outbound", format!("unknown outbound \"{outbound}\""));
        let outbound = outbounds.find(outbound).ok_or_else(unknown)?;
        // Both sides show what they know, whatever the certificate is.
        let settings = |protocol: &[u8]| ClientSettings {
            unchecked: true,
            alpn: vec![protocol.to_vec()],
            ..ClientSettings::default()
        };
        let own_tls = |problem: String| issue("address", format!("no TLS with it: {problem}"));
        let quic = client_config(&settings(OVER_QUIC)).map_err(own_tls)?;
        let quic = QuicClientConfig::try_from(quic).map_err(|error| own_tls(error.to_string()))?;
        let tls = client_config(&settings(OVER_TLS)).map_err(own_tls)?;
        let server = Server::tls_name(&at.host, None).map_err(own_tls)?;
        let web = tunnel.websocket.as_ref().map(|websocket| {
            let settings = tunnel.tls.clone().unwrap_or_default();
            let mut client =
                certificates.read_client_settings(&settings, &format!("tunnels.{name}.tls"))?;
            // As browsers do, since WebSocket starts with that.
            client.alpn = vec![HTTP1.to_vec()];
            let client = client_config(&client).map_err(|problem| issue("tls", problem))?;
            let server = Server::tls_name(&at.host, settings.sni.as_deref());
            let server = server.map_err(|problem| issue("tls.sni", problem))?;
            Ok::<_, Vec<Issue>>(WebServer {
                tls: (TlsConnector::from(client), server),
                target: target(websocket, settings.sni.as_deref(), &at),
            })
        });
        Ok(Dialer {
            at,
            resolver: outbounds.resolver().clone(),
            outbound,
            transport: tunnel.transport(),
            quic: Arc::new(quic),
            tls: (TlsConnector::from(tls), server),
            web: web.transpose()?,
            key: Key::new(&password),
            introduction: Introduction {
                name: tunnel.name.to_string(),
                agent: format!("{process}.{name}"),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                host: host.clone(),
                offers: tunnel.allow.iter().map(ToString::to_string).collect(),
                datagrams: tunnel.udp(),
            },
        })
    }
}

impl Engine for Dialers {
    /// Builds the ways to the other ends of the tunnels of `config`.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            let (dialers, tunnels) = (self.clone(), config.tunnels.clone());
            // It reads files.
            let built = tokio::task::spawn_blocking(move || dialers.build_all(&tunnels)).await;
            let built = built.map_err(|error| {
                let problem = format!("cannot read what the settings refer to: {error}");
                vec![Issue::new("tunnels", problem)]
            })??;
            let staged: Box<dyn Staged> = Box::new(Built {
                dialers: self.clone(),
                table: Arc::new(built),
            });
            Ok(staged)
        })
    }
}

/// The ways of a configuration that has not taken effect yet.
struct Built {
    /// Where they go.
    dialers: Dialers,
    /// They.
    table: Arc<Table>,
}

impl Staged for Built {
    /// Has every tunnel that connects from now on take them.
    fn commit(self: Box<Self>) {
        self.dialers.0.current.store(self.table);
    }
}

impl Dialer {
    /// Returns where the other end is.
    pub fn at(&self) -> &Destination {
        &self.at
    }

    /// Whether a link over QUIC is worth some more attempts while there is another one.
    pub fn prefers_quic(&self) -> bool {
        self.transport == TunnelTransport::Auto
    }

    /// Makes a link in the first way that works.
    pub async fn dial(&self) -> Result<Dialed, DialError> {
        self.in_time(async {
            match self.transport {
                TunnelTransport::Quic => self.over_quic().await,
                TunnelTransport::Tcp => self.over_tls().await,
                TunnelTransport::Auto => self.over_either().await,
            }
        })
        .await
    }

    /// Makes a link over QUIC, or none.
    pub async fn dial_quic(&self) -> Result<Dialed, DialError> {
        self.in_time(self.over_quic()).await
    }

    /// Signs in on the connection that comes of `reaching` the other side, in time.
    async fn in_time(
        &self,
        reaching: impl Future<Output = Result<Reached, String>>,
    ) -> Result<Dialed, DialError> {
        let unreachable = |problem| DialError::Unreachable(self.at.clone(), problem);
        let dialing = async {
            let reached = reaching.await.map_err(unreachable)?;
            let signed_in = self.sign_in(reached).await;
            signed_in.map_err(|error| DialError::SignIn(self.at.clone(), error))
        };
        let dialed = timeout(LIMIT, dialing).await;
        dialed.unwrap_or_else(|_| Err(unreachable("it does not answer".to_owned())))
    }

    /// Signs in on the connection that was `reached`.
    async fn sign_in(&self, reached: Reached) -> Result<Dialed, SignInError> {
        let (key, introduction) = (&self.key, &self.introduction);
        match reached {
            Reached::Quic(connection, speed, address) => Ok(Dialed {
                keeper: sign_in_quic(connection, speed, key, introduction).await?,
                address,
                carriage: Carriage::Quic,
                noted: None,
            }),
            Reached::Tls(stream, address, noted) => Ok(Dialed {
                keeper: sign_in_tls(*stream, key, introduction).await?,
                address,
                carriage: if self.web.is_some() {
                    Carriage::WebSocket
                } else {
                    Carriage::Tls
                },
                noted,
            }),
        }
    }

    /// Connects over QUIC, and over TLS as well if that takes a while or does not work.
    async fn over_either(&self) -> Result<Reached, String> {
        let has_failed = Notify::new();
        let quic = async {
            let reached = self.over_quic().await;
            if reached.is_err() {
                has_failed.notify_one();
            }
            reached
        };
        let tls = async {
            let _ = timeout(HEAD_START, has_failed.notified()).await;
            self.over_tls().await
        };
        let (mut quic, mut tls) = (pin!(quic), pin!(tls));
        let (over_quic, over_tls) = tokio::select! {
            reached = &mut quic => match reached {
                Ok(reached) => return Ok(reached),
                Err(over_quic) => (over_quic, tls.await),
            },
            reached = &mut tls => match reached {
                Ok(reached) => return Ok(reached),
                Err(over_tls) => match timeout(LAST_CHANCE, quic).await {
                    Ok(Ok(reached)) => return Ok(reached),
                    Ok(Err(over_quic)) => (over_quic, Err(over_tls)),
                    Err(_) => return Err(over_tls),
                },
            },
        };
        over_tls.map_err(|over_tls| {
            if over_quic == over_tls {
                over_quic
            } else {
                format!("{over_quic} over QUIC, and {over_tls} over TLS")
            }
        })
    }

    /// Connects over QUIC to the first address that answers.
    async fn over_quic(&self) -> Result<Reached, String> {
        let addresses = Addresses::new(&self.resolver, &self.at.host);
        let addresses = addresses.get().await.clone();
        let addresses = addresses.map_err(|error| error.to_string())?;
        let reaching = dial::race(&addresses, |address| {
            self.reach(SocketAddr::new(address, self.at.port))
        });
        reaching.await.map_err(|error| error.to_string())
    }

    /// Connects over QUIC to `peer`.
    async fn reach(&self, peer: SocketAddr) -> io::Result<Reached> {
        // An address that there is no way to is found out this way, and not by waiting.
        open_datagrams(peer, None)?;
        let socket = Socket::new(datagrams::open(None, peer)?.into_std()?)?;
        let endpoint = Arc::new(socket).endpoint()?;
        let speed = Arc::new(Speed::default());
        let mut config = ClientConfig::new(self.quic.clone());
        config.transport_config(Arc::new(transport(speed.clone(), true)));
        let (_, name) = &self.tls;
        let connecting = endpoint.connect_with(config, peer, &name.to_str());
        let connection = connecting.map_err(io::Error::other)?.await?;
        Ok(Reached::Quic(connection, speed, peer))
    }

    /// Connects over TLS, through the web server if there is one.
    async fn over_tls(&self) -> Result<Reached, String> {
        let addresses = Addresses::new(&self.resolver, &self.at.host);
        let trail = Trail::default();
        let connecting = self.outbound.connect(&self.at, &addresses, &trail);
        let connected = connecting.await.map_err(|error| error.detail)?;
        if let Stream::Tcp(stream) = &connected.stream {
            // It works without that, too.
            let _ = limit_unsent(stream);
        }
        let stream = match &self.web {
            Some(web) => web.pass(connected.stream).await?,
            None => connected.stream,
        };
        let (connector, name) = &self.tls;
        let encrypted = connector.connect(name.clone(), stream).await;
        let encrypted =
            encrypted.map_err(|error| format!("no TLS with it: {}", hung_up(&error)))?;
        Ok(Reached::Tls(
            Box::new(encrypted),
            connected.peer,
            connected.noted,
        ))
    }
}

impl WebServer {
    /// Has it pass the connection `stream` on, and returns the one to whatever is behind it.
    async fn pass(&self, stream: Stream) -> Result<Stream, String> {
        let (connector, name) = &self.tls;
        let encrypted = connector.connect(name.clone(), stream).await;
        let encrypted = encrypted
            .map_err(|error| format!("no TLS with the web server: {}", hung_up(&error)))?;
        let asked = websocket::Stream::connect(encrypted, &self.target).await;
        asked
            .map(Stream::boxed)
            .map_err(|error| format!("no WebSocket: {}", hung_up(&error)))
    }
}

/// Returns what the logs have for `error`.
fn hung_up(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => "it hung up".to_owned(),
        _ => error.to_string(),
    }
}
