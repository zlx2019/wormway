//! The listeners that are proxies: what their clients speak, who they are, and how they get to
//! their destinations.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use tokio::io::AsyncBufReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use wormway_accounts::{Account, Accounts, Counter};
use wormway_core::config::{
    Allowed, Listener, Name, PortRange, Protocol, ProxySettings, Transport,
    Tunnel as TunnelSettings,
};
use wormway_dns::Resolver;
use wormway_outbound::{
    Addresses, ConnectError, Destination, Failure, Host, Kind, Outbound, Trails,
};
use wormway_protocols::shadowsocks::Replays;
use wormway_runtime::{
    AccessLog, BoxError, BoxFuture, Connection, Connections, DatagramClient, Handover, Newcomer,
    QuicSettings, Service, ServiceFactory, Shutdown, StartedFlow, Stream, Unwrapped,
};
use wormway_tls::Certificates;

use crate::association::{self, Association};
use crate::datagrams::Datagrams;
use crate::guard::Guard;
use crate::passage::{Client, Passage, Tally};
use crate::refusal::Refusal;
use crate::rules::{Asked, Rules};
use crate::telemetry::ListenerMetrics;
use crate::tunnel::Tunnel;
use crate::{disguise, http, hysteria2, shadowsocks, socks5};

/// How long a client may take to complete the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client may take until it shows which protocol it speaks.
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long something may be silent that only its two sides end. Clocks can still count that far.
pub(crate) const FOREVER: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);
/// The first byte of SOCKS5, which no HTTP method starts with.
const SOCKS5: u8 = 5;
/// The application protocols that TLS clients can choose from.
const ALPN: [&[u8]; 2] = [HTTP2, b"http/1.1"];
/// HTTP/2 as an application protocol.
pub(crate) const HTTP2: &[u8] = b"h2";

/// What the listeners of the proxies share.
pub(crate) struct Shared {
    /// Who may use them.
    pub(crate) accounts: Accounts,
    /// Certificates of the listeners with TLS.
    pub(crate) certificates: Certificates,
    /// Looks up the names of destinations.
    pub(crate) resolver: Resolver,
    /// Tells which outbounds the clients have come through that are this very process.
    pub(crate) trails: Trails,
    /// The rules in effect; there are some before any client comes.
    pub(crate) rules: Arc<ArcSwapOption<Rules>>,
    /// What the listeners that speak Shadowsocks know of their clients.
    pub(crate) shadowsocks: Arc<ArcSwap<shadowsocks::Servers>>,
    /// The requests that those have seen of late.
    pub(crate) replays: Replays,
    /// The consumers by what the clients show of listeners that look like a web server.
    pub(crate) users: Arc<ArcSwap<disguise::Users>>,
    /// Has a real web server answer the others there.
    pub(crate) handover: Handover,
    /// What hides the listeners that nobody is to know anything of.
    pub(crate) salamanders: Arc<ArcSwap<hysteria2::Salamanders>>,
    /// Keeps clients on the internet.
    pub(crate) guard: Guard,
    /// The open connections, for the Admin API.
    pub(crate) connections: Connections,
    /// Where the lines go, if the access log is on.
    pub(crate) access_log: Option<AccessLog>,
}

/// Builds the service of each listener that is a proxy.
#[derive(Clone)]
pub(crate) struct ProxyListeners(pub(crate) Arc<Shared>);

impl ServiceFactory for ProxyListeners {
    /// Builds the service, with the TLS settings of the listener if it has some.
    fn create(&self, name: &Name, listener: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        let alpn = match listener.protocol {
            Protocol::Socks5 => &[],
            Protocol::Hysteria2 => &hysteria2::ALPN[..],
            _ => &ALPN[..],
        };
        let server_config = |tls| self.0.certificates.server_config(name, tls, alpn);
        let tls = listener.tls.as_ref().map(server_config).transpose()?;
        let hysteria2 = tls.clone().filter(|_| listener.protocol.is_quic());
        let hysteria2 = hysteria2.map(|tls| hysteria2::Settings::new(&listener.hysteria2, tls));
        let settings = &listener.proxy;
        let consumers = settings.consumers.iter().cloned().collect::<HashSet<_>>();
        Ok(Arc::new(ProxyService {
            shared: self.0.clone(),
            listener: name.clone(),
            protocol: listener.protocol,
            tls: tls.map(TlsAcceptor::from),
            auth: settings.auth(),
            consumers: Some(consumers).filter(|consumers| !consumers.is_empty()),
            private_networks: settings.private_networks(),
            connect_timeout: settings.connect_timeout().get(),
            idle_timeout: settings.idle_timeout().get(),
            udp: listener.proxies_datagrams(),
            udp_ports: settings.udp_ports,
            udp_address: settings.udp_address,
            udp_turn: AtomicU16::new(0),
            fallback: listener.fallback.clone(),
            hysteria2: hysteria2.transpose()?,
            confines: None,
            strangers: self.0.accounts.strangers(name),
            metrics: ListenerMetrics::new(name.clone()),
        }))
    }
}

/// Where everything goes that comes in over a tunnel, in place of what the configuration says about
/// the proxies.
struct Confines {
    /// No rules, so that it goes straight to its destination.
    rules: Arc<Rules>,
    /// The destinations that there are.
    allowed: Box<[Allowed]>,
}

impl Confines {
    /// Whether the name of `destination` is enough to get there, whatever its addresses are.
    fn admit_name(&self, destination: &Destination) -> bool {
        let Host::Name(name) = &destination.host else {
            return false;
        };
        let mut allowed = self.allowed.iter();
        allowed.any(|allowed| allowed.has_name(name.as_str(), destination.port))
    }

    /// Whether whatever is at `ip` may be reached at `port`.
    fn admit_ip(&self, ip: IpAddr, port: u16) -> bool {
        self.allowed.iter().any(|allowed| allowed.has_ip(ip, port))
    }
}

/// Serves the clients of one listener, or the other side of a tunnel.
pub(crate) struct ProxyService {
    /// What it shares with the others.
    pub(crate) shared: Arc<Shared>,
    /// Its name, or that of the tunnel.
    pub(crate) listener: Name,
    /// What its clients speak.
    pub(crate) protocol: Protocol,
    /// Ends their TLS.
    tls: Option<TlsAcceptor>,
    /// Whether they have to sign in.
    pub(crate) auth: bool,
    /// The consumers that may use it, unless all may.
    consumers: Option<HashSet<Name>>,
    /// Whether they may leave the internet.
    private_networks: bool,
    /// How long getting to a destination may take.
    pub(crate) connect_timeout: Duration,
    /// How long a connection may be silent.
    pub(crate) idle_timeout: Duration,
    /// Whether its clients may send datagrams.
    pub(crate) udp: bool,
    /// The ports that they send them to, unless any will do.
    udp_ports: Option<PortRange>,
    /// The address that they are told to send them to, unless it is the one that they have
    /// connected to.
    udp_address: Option<IpAddr>,
    /// Which of the ports comes next.
    udp_turn: AtomicU16,
    /// The listener that serves whoever does not know a password, if it looks like a web server.
    pub(crate) fallback: Option<Name>,
    /// What it needs to speak Hysteria 2.
    pub(crate) hysteria2: Option<hysteria2::Settings>,
    /// Where everything goes, if it comes in over a tunnel.
    confines: Option<Confines>,
    /// Counts what goes through for clients that do not sign in.
    pub(crate) strangers: Counter,
    /// Its metrics.
    pub(crate) metrics: ListenerMetrics,
}

impl Service for ProxyService {
    /// Serves one client until it is done. While the listener drains, HTTP clients get no further
    /// requests in, and tunnels go on: only their two sides know when they are done.
    fn serve(self: Arc<Self>, conn: Connection, shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(run(Box::pin(self.open(conn, shutdown))))
    }

    /// Serves one client that has asked a web server for WebSocket, and speaks Trojan or VLESS
    /// inside of that, like one that has come here.
    fn serve_unwrapped(self: Arc<Self>, conn: Unwrapped, _: Shutdown) -> BoxFuture<'static> {
        let mut client = Client::new(conn.peer, None, conn.local);
        client.proxy = conn.proxy;
        client.tls = conn.tls.and_then(|tls| version(tls.version));
        let nobody = None::<fn(_, _)>;
        let opening = disguise::serve(self, conn.stream, client, nobody);
        Box::pin(run(Box::pin(opening)))
    }

    /// Finds the session in the datagrams of clients that speak Shadowsocks.
    fn session_of(&self, datagram: &mut [u8]) -> Option<u64> {
        let servers = self.shared.shadowsocks.load();
        servers.get(&self.listener)?.session_of(datagram)
    }

    /// Starts a session for a client that speaks Shadowsocks. While the listener drains, it goes on
    /// until it is silent for a moment.
    fn start_flow(
        self: Arc<Self>,
        client: DatagramClient,
        first: &mut [u8],
        shutdown: Shutdown,
    ) -> Option<StartedFlow> {
        shadowsocks::start_session(self, &client, first, shutdown)
    }

    /// Returns how clients that speak Hysteria 2 are answered, and what hides all that.
    fn quic(&self) -> Option<QuicSettings> {
        let salamanders = self.shared.salamanders.load();
        Some(QuicSettings {
            server: self.hysteria2.as_ref()?.server(),
            salamander: salamanders.get(&self.listener).cloned(),
        })
    }

    /// Serves a client that speaks Hysteria 2 until it is gone. While the listener drains, it can go
    /// on until nothing is under way for a moment.
    fn serve_quic(self: Arc<Self>, client: Newcomer, shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(hysteria2::serve(self, client, shutdown))
    }
}

/// Runs what comes of `opening` the connection of a client, if anything does, until it is done. The
/// steps up to a tunnel are boxed, so that it does not hold on to what only they need.
pub(crate) async fn run(opening: Pin<Box<impl Future<Output = Option<Opened>>>>) {
    match opening.await {
        Some(Opened::Tunnel(tunnel)) => tunnel.run().await,
        Some(Opened::Association(association)) => Box::pin(association.run()).await,
        None => {}
    }
}

/// What the connection of a client has become.
#[expect(
    clippy::large_enum_variant,
    reason = "nearly every one is a tunnel, which needs the room anyway"
)]
pub(crate) enum Opened {
    /// A connection to its destination.
    Tunnel(Tunnel),
    /// The one that it keeps open while it sends datagrams.
    Association(Association),
}

/// What a client speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Spoken {
    /// SOCKS5.
    Socks5,
    /// HTTP/1.1, or HTTP/1.0.
    Http1,
    /// HTTP/2.
    Http2,
}

impl ProxyService {
    /// Serves the other side of the `tunnel` called `name`, with what it has in common with the
    /// `shared` listeners. Everything goes through `direct`, as far as the tunnel allows it.
    pub(crate) fn for_tunnel(
        shared: Arc<Shared>,
        name: &Name,
        tunnel: &TunnelSettings,
        direct: Arc<Outbound>,
    ) -> Self {
        Self {
            listener: name.clone(),
            protocol: Protocol::Tunnel,
            tls: None,
            auth: false,
            consumers: None,
            private_networks: true,
            connect_timeout: ProxySettings::default().connect_timeout().get(),
            // The other side knows better when something is over.
            idle_timeout: FOREVER,
            udp: tunnel.udp(),
            udp_ports: None,
            udp_address: None,
            udp_turn: AtomicU16::new(0),
            fallback: None,
            hysteria2: None,
            confines: Some(Confines {
                rules: Arc::new(Rules::none(direct)),
                allowed: tunnel.allow.clone().into(),
            }),
            strangers: shared.accounts.strangers(name),
            metrics: ListenerMetrics::new(name.clone()),
            shared,
        }
    }

    /// Serves a client until it is done, or until its connection is something else than one that
    /// asks for things, which is returned.
    async fn open(self: Arc<Self>, conn: Connection, shutdown: Shutdown) -> Option<Opened> {
        // An error means that the client is gone.
        let local = conn.stream.local_addr().ok()?;
        let mut client = Client::new(conn.peer, conn.proxy, local);
        if self.protocol == Protocol::Shadowsocks {
            return shadowsocks::serve(self, conn.stream, client).await;
        }
        if self.protocol.is_disguised() {
            // It has some, or there would be no such listener.
            let acceptor = self.tls.as_ref()?;
            let accepted = self.end_tls(acceptor, conn.stream, &mut client).await;
            let stream = accepted.map_err(|refusal| self.close(&client, refusal));
            let service = self.clone();
            let web = move |stream, read| disguise::hand_over(&service, client, stream, read);
            return disguise::serve(self, stream.ok()?, client, Some(web)).await;
        }
        let started = self.start(conn.stream, &mut client).await;
        let started = started.map_err(|refusal| self.close(&client, refusal));
        let (stream, spoken) = started.ok()??;
        match spoken {
            Spoken::Socks5 => socks5::serve(self, stream, client).await,
            Spoken::Http1 => {
                let tunnel = http::serve_http1(self, stream, client, shutdown).await;
                tunnel.map(Opened::Tunnel)
            }
            Spoken::Http2 => {
                http::serve_http2(self, stream, client, shutdown).await;
                None
            }
        }
    }

    /// Notes that the connection of `client` is closed because of `refusal`, before it is clear
    /// what it wants.
    pub(crate) fn close(&self, client: &Client, refusal: Refusal) {
        self.metrics.record(None, refusal.status);
        tracing::debug!(
            listener = %self.listener, client = %client.address,
            "closing a connection: {}", refusal.into_error()
        );
    }

    /// Has `acceptor` end the TLS of a client that has connected with `stream`, and notes in
    /// `client` which version it speaks.
    async fn end_tls(
        &self,
        acceptor: &TlsAcceptor,
        stream: TcpStream,
        client: &mut Client,
    ) -> Result<TlsStream<TcpStream>, Refusal> {
        let accepted = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
        let accepted = accepted.map_err(|_| Refusal::late())?;
        let stream = accepted.map_err(|error| {
            tracing::debug!(listener = %self.listener, client = %client.address, "TLS: {error}");
            Refusal::malformed("TLS handshake failed")
        })?;
        let spoken = stream.get_ref().1.protocol_version();
        client.tls = spoken.and_then(|spoken| version(spoken.as_str()?));
        Ok(stream)
    }

    /// Ends the TLS of a client, if the listener has some, and finds out what the client speaks.
    /// Returns `None` if it has left without a word.
    async fn start(
        &self,
        stream: TcpStream,
        client: &mut Client,
    ) -> Result<Option<(Stream, Spoken)>, Refusal> {
        let deadline = Instant::now() + FIRST_BYTE_TIMEOUT;
        let Some(acceptor) = &self.tls else {
            let spoken = match self.protocol {
                Protocol::Socks5 => Some(Spoken::Socks5),
                Protocol::HttpProxy => Some(Spoken::Http1),
                _ => {
                    let mut first = [0];
                    let peeked = tokio::time::timeout_at(deadline, stream.peek(&mut first)).await;
                    let count = peeked.map_err(|_| Refusal::late())?.unwrap_or(0);
                    spoken(&first[..count])
                }
            };
            return Ok(spoken.map(|spoken| (stream.into(), spoken)));
        };
        let mut stream = self.end_tls(acceptor, stream, client).await?;
        let spoken = match (self.protocol, stream.get_ref().1.alpn_protocol()) {
            (Protocol::Socks5, _) => Some(Spoken::Socks5),
            (_, Some(HTTP2)) => Some(Spoken::Http2),
            (Protocol::HttpProxy, _) | (_, Some(_)) => Some(Spoken::Http1),
            (_, None) => {
                let first = tokio::time::timeout_at(deadline, stream.fill_buf()).await;
                spoken(first.map_err(|_| Refusal::late())?.unwrap_or_default())
            }
        };
        Ok(spoken.map(|spoken| (Stream::boxed(stream), spoken)))
    }

    /// Returns the account of the consumer called `name`, who may use this proxy, if `password`
    /// is the right one. `passage` gets to know whose credentials they are.
    pub(crate) async fn sign_in(
        &self,
        name: &str,
        password: &[u8],
        passage: &mut Passage,
    ) -> Result<Arc<Account>, Refusal> {
        let accounts = &self.shared.accounts;
        let from = passage.client.address.ip();
        let signed_in = accounts.sign_in(name, password, from).await;
        let known = match &signed_in {
            Ok(account) => Some(account.clone()),
            Err(refusal) if refusal.knows_consumer() => accounts.find(name),
            Err(_) => None,
        };
        passage.consumer = known.map(|account| account.name().clone());
        let account = signed_in?;
        self.admit(&account)?;
        Ok(account)
    }

    /// Checks that the consumer with `account` is one of those that may use this proxy.
    pub(crate) fn admit(&self, account: &Account) -> Result<(), Refusal> {
        let allowed = self.consumers.as_ref();
        if allowed.is_some_and(|allowed| !allowed.contains(account.name())) {
            return Err(Refusal::forbidden("the consumer may not use this proxy"));
        }
        Ok(())
    }

    /// Connects the consumer with `account` to `destination`, or somebody whose name is not asked
    /// for, and notes in `passage` how that went.
    pub(crate) async fn lead(
        &self,
        account: Option<&Arc<Account>>,
        destination: &Destination,
        passage: &mut Passage,
    ) -> Result<Stream, Refusal> {
        passage.heads_for(destination);
        if let Some(account) = account {
            passage.consumer = Some(account.name().clone());
            self.admit(account)?;
        }
        passage.count(account)?;
        self.reach(destination, passage).await
    }

    /// Returns what it knows of clients that speak Shadowsocks.
    pub(crate) fn shadowsocks(&self) -> Option<Arc<shadowsocks::Server>> {
        self.shared.shadowsocks.load().get(&self.listener).cloned()
    }

    /// Connects to `destination` in the way that the rules say, and notes in `passage` how far it
    /// got.
    pub(crate) async fn reach(
        &self,
        destination: &Destination,
        passage: &mut Passage,
    ) -> Result<Stream, Refusal> {
        let started = Instant::now();
        let reached = timeout(self.connect_timeout, self.connect(destination, passage)).await;
        let reached = reached.unwrap_or_else(|_| Err(Refusal::timed_out()));
        let elapsed = started.elapsed();
        passage.connecting = Some(elapsed);
        match &reached {
            Ok(_) => self.metrics.connected(elapsed),
            Err(refusal) => tracing::debug!(
                listener = %self.listener, client = %passage.client.address, %destination,
                "not connected: {}", refusal.clone().into_error()
            ),
        }
        reached
    }

    /// Does the work of [`ProxyService::reach`], however long it takes.
    async fn connect(
        &self,
        destination: &Destination,
        passage: &mut Passage,
    ) -> Result<Stream, Refusal> {
        let rules = self.rules()?;
        let guard = self.guard(&rules, destination, Transport::Tcp);
        let addresses = Addresses::new(&self.shared.resolver, &destination.host);
        let addresses = addresses.guarded(&guard);
        let asked = passage.asks(&self.listener, destination);
        let (outbound, rule) = rules.decide(&asked, &addresses).await;
        passage.rule = rule.cloned();
        passage.outbound = Some(outbound.clone());
        let transport = match self.protocol {
            Protocol::Hysteria2 => Transport::Udp,
            _ => Transport::Tcp,
        };
        let trail = passage.client.trail(&self.shared.trails, transport);
        let connected = outbound.connect(destination, &addresses, &trail).await;
        let connected = connected.map_err(|error| self.refuse(error))?;
        if connected.member.is_some() {
            passage.outbound = connected.member;
        }
        passage.target = Some(connected.peer);
        passage.noted = connected.noted;
        Ok(connected.stream)
    }

    /// Opens a port for the datagrams of `client`, which `tally` counts. Returns the address to
    /// tell the client, and where its datagrams come and go.
    pub(crate) fn open_port(
        self: &Arc<Self>,
        client: Client,
        tally: Arc<Tally>,
    ) -> Result<(SocketAddr, UdpSocket, Datagrams), Refusal> {
        let from = client.address.ip();
        let turn = self.udp_turn.fetch_add(1, Ordering::Relaxed);
        let local = client.local.ip();
        let opened = association::open(local, self.udp_ports, turn);
        let opened = opened.and_then(|socket| Ok((socket.local_addr()?.port(), socket)));
        let (port, socket) = opened.map_err(Refusal::no_port)?;
        let told = self.udp_address;
        let told = told.unwrap_or_else(|| association::told(local, from));
        let datagrams = Datagrams::new(self.clone(), client, "SOCKS5", tally)?;
        Ok((SocketAddr::new(told, port), socket, datagrams))
    }

    /// Returns what a client gets to know of `error`, and what the logs do.
    fn refuse(&self, error: ConnectError) -> Refusal {
        let is_outside = error.failure == Failure::NotPublic && self.confines.is_some();
        let mut refusal = Refusal::from(error);
        if is_outside {
            refusal.reason = "the tunnel does not allow the destination";
        }
        refusal
    }

    /// Returns the rules in effect.
    pub(crate) fn rules(&self) -> Result<Arc<Rules>, Refusal> {
        if let Some(confines) = &self.confines {
            return Ok(confines.rules.clone());
        }
        let rules = self.shared.rules.load_full();
        rules.ok_or_else(|| Refusal::no_answer("no rules yet".to_owned()))
    }

    /// Returns what tells the addresses that clients may get to from others, for what goes to
    /// `destination` over `transport`. The ports of Wormway itself are those in `rules`.
    fn guard<'a>(
        &'a self,
        rules: &'a Rules,
        destination: &Destination,
        transport: Transport,
    ) -> impl Fn(IpAddr) -> bool + 'a {
        let (port, own_ports) = (destination.port, rules.own_ports(transport));
        let confines = self.confines.as_ref();
        let confines = confines.map(|confines| (confines, confines.admit_name(destination)));
        move |ip| match confines {
            Some((confines, is_known)) => is_known || confines.admit_ip(ip, port),
            None => self.private_networks || self.shared.guard.admits(ip, port, own_ports),
        }
    }

    /// Finds out where the datagrams go that `asked` describes, by `rules`, and at which addresses
    /// their destination is. If there are several outbounds to choose from, it is none with an ID
    /// in `tried`.
    pub(crate) async fn find(&self, rules: &Rules, asked: &Asked<'_>, tried: &[u64]) -> Found {
        let guard = self.guard(rules, asked.destination, asked.transport);
        let addresses = Addresses::new(&self.shared.resolver, &asked.destination.host);
        let addresses = addresses.guarded(&guard);
        let (decided, rule) = rules.decide(asked, &addresses).await;
        let chosen = decided.choose(asked.destination, tried);
        let outbound = chosen.unwrap_or_else(|| decided.clone());
        let addresses = match outbound.kind() {
            Kind::Block => Err(Refusal::forbidden("blocked by a rule")),
            _ if !outbound.takes_datagrams() => {
                Err(Refusal::forbidden("the outbound takes no datagrams"))
            }
            // What is there, and who may get to it, is up to the other proxy.
            Kind::Proxy => Ok(Vec::new()),
            Kind::Direct => {
                let open = addresses.open().await;
                open.map_err(|error| self.refuse(error))
            }
            Kind::Group => Err(Refusal::no_answer("no outbound is left to try".to_owned())),
        };
        Found {
            group: (decided.kind() == Kind::Group).then(|| decided.clone()),
            outbound,
            rule: rule.cloned(),
            addresses,
        }
    }
}

/// Where a destination is, and how to get there.
pub(crate) struct Found {
    /// The outbound that leads there.
    pub(crate) outbound: Arc<Outbound>,
    /// The group that has chosen it, if the rules leave that to one.
    pub(crate) group: Option<Arc<Outbound>>,
    /// The rule that says so.
    pub(crate) rule: Option<Name>,
    /// Its addresses in the order to try them, at least one if it is reached straight, or why the
    /// client does not get there.
    pub(crate) addresses: Result<Vec<IpAddr>, Refusal>,
}

/// Returns what the logs call the version of TLS that rustls calls `name`.
fn version(name: &str) -> Option<&'static str> {
    match name {
        "TLSv1_2" => Some("TLSv1.2"),
        "TLSv1_3" => Some("TLSv1.3"),
        _ => None,
    }
}

/// Returns what a client speaks whose first byte is in `first`, or `None` if it sent nothing.
fn spoken(first: &[u8]) -> Option<Spoken> {
    first.first().map(|first| match *first {
        SOCKS5 => Spoken::Socks5,
        _ => Spoken::Http1,
    })
}
