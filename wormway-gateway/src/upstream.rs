//! Upstreams at run time: a load balancer over the targets of each upstream, with host names
//! resolved again in the background, and the settings that every request to it follows.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::pending;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::net::SocketAddr as UnixAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::connectors::L4Connect;
use pingora::connectors::l4::BindTo;
use pingora::lb::discovery::ServiceDiscovery;
use pingora::lb::selection::{BackendIter, BackendSelection, Consistent, Random, RoundRobin};
use pingora::lb::{Backend, Backends, Extensions, LoadBalancer};
use pingora::protocols::Digest;
use pingora::protocols::l4::ext;
use pingora::protocols::l4::socket::SocketAddr as PeerAddr;
use pingora::protocols::l4::stream::Stream as PeerStream;
use pingora::protocols::tls::ALPN;
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorType};
use tokio::io::AsyncWriteExt;
use tokio::net::{UdpSocket, UnixStream};
use wormway_core::config::{
    Balance, HashKey, Name, RouteTimeouts, Target, TargetAddress, Timeouts, Upstream,
    UpstreamProtocol,
};
use wormway_dns::Resolver;
use wormway_outbound::{
    Addresses, ConnectError, Connected, Destination, Failure, Host, Kind, Outbound, Trail,
};
use wormway_runtime::{
    Counted, Duplex, Endpoint, Stream, TargetReport, TargetState, UpstreamReport, keep_alive,
    open_datagrams, relay,
};

use crate::changes;
use crate::health::{UpstreamHealth, Watch};
use crate::kept::Uses;
use crate::stats::Window;
use crate::telemetry::AttemptMetrics;
use crate::upstream_tls::PeerTls;

/// How many targets a selection may look at before it gives up.
const SELECT_ATTEMPTS: usize = 16;
/// How many times a request may lose the last place at a target to another one before it is
/// told that there is none.
const PLACE_ATTEMPTS: usize = 8;
/// Longest wait for the addresses of a host name.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the host names of an upstream are resolved again.
const RESOLVE_INTERVAL: Duration = Duration::from_secs(30);
/// Requests that share one HTTP/2 connection to a target at the same time; Pingora allows one.
const H2_STREAMS: usize = 100;
/// How long connections may be silent whose limit Pingora looks after.
const FOREVER: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// An upstream as the routes of one snapshot use it: the shared runtime and the settings of
/// this configuration.
pub(crate) struct CompiledUpstream {
    /// The load balancer, shared with the snapshots whose targets, balancing and health checks
    /// are the same.
    pub(crate) runtime: Arc<UpstreamRuntime>,
    /// What consistent hashing hashes, for upstreams that balance that way.
    hash_key: Option<HashKey>,
    /// Time limits of the connections and requests.
    timeouts: Timeouts,
    /// How many other targets a request tries when it cannot connect.
    retries: u32,
    /// Whether idempotent requests whose new connection was closed or reset before the response
    /// header try another target too.
    retry_on_reset: bool,
    /// The statuses with which idempotent requests try another target too.
    retry_on_status: Box<[u16]>,
    /// How requests reach the targets.
    connect: Arc<Connect>,
    /// The traffic of the routes to the upstream, kept while the upstream keeps its name.
    pub(crate) stats: Arc<Window>,
    /// The metrics of the attempts at the targets.
    pub(crate) attempts: AttemptMetrics,
}

impl CompiledUpstream {
    /// Puts the settings of `upstream` on `runtime`, reaching the targets through `connect`
    /// and counting the traffic in `stats`.
    pub(crate) fn new(
        runtime: Arc<UpstreamRuntime>,
        upstream: &Upstream,
        connect: Arc<Connect>,
        stats: Arc<Window>,
    ) -> Self {
        Self {
            attempts: AttemptMetrics::new(runtime.name.clone()),
            runtime,
            hash_key: (upstream.balance() == Balance::ConsistentHash).then(|| upstream.hash_key()),
            timeouts: upstream.timeouts,
            retries: upstream.retries(),
            retry_on_reset: upstream.retry_on_reset(),
            retry_on_status: upstream.retry_on_status.as_slice().into(),
            connect,
            stats,
        }
    }

    /// Hands the way to reach the targets to the health checks; called when the snapshot goes
    /// into effect, so that a change that is turned down never reaches them.
    pub(crate) fn publish(&self) {
        if let Some(health) = self.runtime.health() {
            health.reach(self.connect.clone());
        }
    }

    /// Returns the name of the upstream.
    pub(crate) fn name(&self) -> &Name {
        &self.runtime.name
    }

    /// Returns what consistent hashing hashes, or `None` if the upstream balances otherwise.
    pub(crate) fn hash_key(&self) -> Option<&HashKey> {
        self.hash_key.as_ref()
    }

    /// Returns how many other targets a request tries when it cannot connect.
    pub(crate) fn retries(&self) -> u32 {
        self.retries
    }

    /// Returns whether idempotent requests whose new connection was closed or reset before the
    /// response header try another target too.
    pub(crate) fn retry_on_reset(&self) -> bool {
        self.retry_on_reset
    }

    /// Returns whether idempotent requests that a target answers with `status` try another one.
    pub(crate) fn retries_status(&self, status: u16) -> bool {
        self.retry_on_status.contains(&status)
    }

    /// Returns the peer that sends a request of a route with time limits `route` to `target`.
    pub(crate) fn peer(
        &self,
        target: &Backend,
        route: &RouteTimeouts,
    ) -> pingora::Result<HttpPeer> {
        let mut peer = self.connect.peer(target)?;
        let options = &mut peer.options;
        options.total_connection_timeout = Some(self.timeouts.connect().get());
        options.read_timeout = Some(route.read.unwrap_or(self.timeouts.read()).get());
        options.write_timeout = Some(route.write.unwrap_or(self.timeouts.write()).get());
        options.idle_timeout = Some(self.timeouts.idle().get());
        Ok(peer)
    }

    /// Checks what Pingora could not about a target that it has connected to, see
    /// [`Connect::check`].
    pub(crate) fn check(&self, digest: Option<&Digest>) -> pingora::Result<()> {
        self.connect.check(digest)
    }

    /// Opens a connection to `target` for one that is passed on, within the time limit of the
    /// upstream: with `header` ahead of everything, also of a TLS handshake, then `first`, what
    /// the client has sent already.
    pub(crate) async fn open(
        &self,
        target: &Backend,
        header: &[u8],
        first: &[u8],
    ) -> pingora::Result<Stream> {
        let limit = self.connect_timeout();
        match tokio::time::timeout(limit, self.connect.open(target, header, first)).await {
            Ok(result) => result,
            Err(_) => Err(Error::new_up(ErrorType::ConnectTimedout)),
        }
    }

    /// Returns how long it may take to connect to a target.
    pub(crate) fn connect_timeout(&self) -> Duration {
        self.timeouts.connect().get()
    }

    /// Returns the way to `target` through the outbound that leads to the targets, if there is one.
    pub(crate) fn through(&self, target: &Backend) -> pingora::Result<Option<Through>> {
        let exit = self.connect.outbound.as_ref();
        exit.map(|exit| Through::new(exit, target)).transpose()
    }

    /// Whether its targets are reached in the same way as those of `other`: from the same addresses,
    /// and through the same outbound, nothing about which has changed.
    pub(crate) fn is_reached_like(&self, other: &Self) -> bool {
        self.connect.group_key == other.connect.group_key
    }

    /// Opens a UDP socket that sends datagrams to `target`, and gets those from there only.
    pub(crate) fn open_datagrams(&self, target: &Backend) -> pingora::Result<UdpSocket> {
        let PeerAddr::Inet(address) = &target.addr else {
            // Validation rules them out.
            let problem = "a Unix socket, which takes no datagrams";
            return Err(Error::explain(ErrorType::SocketError, problem));
        };
        self.connect.open_datagrams(address).map_err(|error| {
            Error::because(ErrorType::ConnectError, "a UDP socket", error).into_up()
        })
    }
}

/// How requests and health checks reach the targets of an upstream: the protocol, TLS and the
/// addresses to connect from, or the outbound to go through.
pub(crate) struct Connect {
    /// The protocol spoken with the targets.
    protocol: UpstreamProtocol,
    /// TLS to the targets, if any.
    tls: Option<PeerTls>,
    /// The addresses to connect from; empty to leave it to the system.
    bind: Box<[IpAddr]>,
    /// Whose turn it is among `bind`.
    turn: AtomicUsize,
    /// The outbound that connections go through, unless they go straight to the targets.
    outbound: Option<Exit>,
    /// Keeps connections that differ in trust or in the way that they take apart in the pool of
    /// Pingora, which does not tell them apart itself.
    group_key: u64,
}

impl Connect {
    /// Reaches the targets with `protocol`, over `tls` if set, from the addresses `bind`, if any,
    /// or through `outbound` if set.
    pub(crate) fn new(
        protocol: UpstreamProtocol,
        tls: Option<PeerTls>,
        bind: &[IpAddr],
        outbound: Option<Exit>,
    ) -> Self {
        let group_key = if tls.is_none() && bind.is_empty() && outbound.is_none() {
            0
        } else {
            let mut hasher = DefaultHasher::new();
            tls.as_ref().map(PeerTls::group_key).hash(&mut hasher);
            bind.hash(&mut hasher);
            let outbound = outbound.as_ref().map(|exit| exit.outbound.id());
            outbound.hash(&mut hasher);
            hasher.finish()
        };
        Self {
            protocol,
            tls,
            bind: bind.into(),
            turn: AtomicUsize::new(0),
            outbound,
            group_key,
        }
    }

    /// Whether the outbound looks up the host names of the targets.
    pub(crate) fn names_are_remote(&self) -> bool {
        self.outbound.as_ref().is_some_and(Exit::takes_names)
    }

    /// Whether no target can be reached for now, whatever it does, because there is no machine at the
    /// other end of the tunnel that leads there.
    pub(crate) fn is_cut_off(&self) -> bool {
        let exit = self.outbound.as_ref();
        exit.is_some_and(|exit| exit.outbound.is_deserted())
    }

    /// Returns a peer that reaches `target`, without time limits. Fails only for a target
    /// without an address to connect to, which resolved targets have.
    pub(crate) fn peer(&self, target: &Backend) -> pingora::Result<HttpPeer> {
        let sni = self
            .tls
            .as_ref()
            .map(|tls| tls.sni(target))
            .unwrap_or_default();
        let mut peer = match (&self.outbound, &target.addr) {
            (Some(exit), _) => through(exit, target, sni, self.group_key)?,
            (None, PeerAddr::Inet(address)) => {
                let mut peer = HttpPeer::new(*address, false, sni)?;
                peer.group_key = self.group_key;
                peer.options.bind_to = self.bind_to(address);
                peer
            }
            (None, PeerAddr::Unix(address)) => {
                let path = address.as_pathname().and_then(|path| path.to_str());
                let mut peer = HttpPeer::new_uds(path.ok_or_else(no_path)?, false, sni)?;
                peer.group_key = self.group_key;
                peer
            }
        };
        if let Some(tls) = &self.tls {
            tls.configure(&mut peer);
        }
        // HTTP/2 only: over TLS through ALPN, without TLS from the first byte.
        if matches!(self.protocol, UpstreamProtocol::H2 | UpstreamProtocol::H2c) {
            peer.options.alpn = ALPN::H2;
            peer.options.max_h2_streams = H2_STREAMS;
        }
        Ok(peer)
    }

    /// Opens a connection to `target` that starts with `header`, then with a TLS handshake if
    /// the targets are reached over TLS, then with `first`.
    async fn open(&self, target: &Backend, header: &[u8], first: &[u8]) -> pingora::Result<Stream> {
        let mut stream = self.reach(target).await?;
        match &self.tls {
            Some(tls) => {
                send(&mut stream, header).await?;
                let mut stream = tls.handshake(target, stream).await?;
                send(&mut stream, first).await?;
                Ok(stream)
            }
            // Together, so that they leave in one packet.
            None => {
                match (header, first) {
                    ([], only) | (only, []) => send(&mut stream, only).await?,
                    _ => send(&mut stream, &[header, first].concat()).await?,
                }
                Ok(stream)
            }
        }
    }

    /// Opens a connection to `target`, without the TLS that may be spoken there.
    pub(crate) async fn reach(&self, target: &Backend) -> pingora::Result<Stream> {
        if let Some(exit) = &self.outbound {
            let connected = Through::new(exit, target)?.connect().await?;
            return Ok(connected.stream);
        }
        Ok(match &target.addr {
            PeerAddr::Inet(address) => {
                let stream = ext::connect(address, self.bind_to(address).as_ref()).await;
                let stream = stream.map_err(Error::into_up)?;
                // Neither is needed for the connection to work.
                let _ = stream.set_nodelay(true);
                let _ = keep_alive(&stream);
                stream.into()
            }
            PeerAddr::Unix(address) => {
                let path = address.as_pathname().ok_or_else(no_path)?;
                let stream = ext::connect_uds(path).await;
                stream.map_err(Error::into_up)?.into()
            }
        })
    }

    /// Opens a UDP socket for datagrams to and from `target` only.
    fn open_datagrams(&self, target: &SocketAddr) -> io::Result<UdpSocket> {
        open_datagrams(*target, self.source(target))
    }

    /// Returns where to connect to `target` from, if the upstream says so.
    fn bind_to(&self, target: &SocketAddr) -> Option<BindTo> {
        let mut bind = BindTo::default();
        bind.addr = Some(SocketAddr::new(self.source(target)?, 0));
        Some(bind)
    }

    /// Returns the next address to connect to `target` from, among those of its family.
    fn source(&self, target: &SocketAddr) -> Option<IpAddr> {
        if self.bind.is_empty() {
            return None;
        }
        let fits = |address: &&IpAddr| address.is_ipv4() == target.is_ipv4();
        let count = self.bind.iter().filter(fits).count();
        let turn = self
            .turn
            .fetch_add(1, Ordering::Relaxed)
            .checked_rem(count)?;
        self.bind.iter().filter(fits).nth(turn).copied()
    }

    /// Checks what Pingora could not about a target that it has connected to, which `digest` is
    /// about. Nothing may be sent there before.
    pub(crate) fn check(&self, digest: Option<&Digest>) -> pingora::Result<()> {
        self.tls.as_ref().map_or(Ok(()), |tls| tls.check(digest))
    }

    /// Whether the targets are reached over TLS.
    pub(crate) fn tls(&self) -> bool {
        self.tls.is_some()
    }

    /// Returns the configured name that TLS sends to every target, if any.
    pub(crate) fn sni(&self) -> Option<&str> {
        self.tls.as_ref().and_then(PeerTls::name)
    }
}

/// An outbound that leads to the targets of an upstream.
#[derive(Clone)]
pub(crate) struct Exit {
    /// The outbound.
    pub(crate) outbound: Arc<Outbound>,
    /// Looks up the names of targets that a group has go straight there.
    pub(crate) resolver: Resolver,
}

impl Exit {
    /// Whether it takes the names of targets, which somebody else looks up then: another proxy, or
    /// each member of a group.
    pub(crate) fn takes_names(&self) -> bool {
        matches!(self.outbound.kind(), Kind::Proxy | Kind::Group)
    }
}

/// The way to a target through an outbound.
pub(crate) struct Through {
    /// The outbound.
    pub(crate) exit: Exit,
    /// The target.
    pub(crate) destination: Destination,
}

impl fmt::Debug for Through {
    /// Writes where it leads.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} through {:?}", self.destination, self.exit.outbound)
    }
}

impl Through {
    /// The way to `target` through `exit`.
    fn new(exit: &Exit, target: &Backend) -> pingora::Result<Self> {
        let destination = destination(target).ok_or_else(|| {
            // Validation rules them out.
            let problem = "a Unix socket, which no outbound leads to";
            Error::explain(ErrorType::SocketError, problem)
        })?;
        Ok(Self {
            exit: exit.clone(),
            destination,
        })
    }

    /// Opens a connection to the target.
    async fn connect(&self) -> pingora::Result<Connected> {
        let Exit { outbound, resolver } = &self.exit;
        let addresses = Addresses::new(resolver, &self.destination.host);
        // Requests have gone through no outbound yet. If this one leads to a proxy of the same
        // process, whose rules send them the same way, that one stops them.
        let trail = Trail::default();
        let connected = outbound.connect(&self.destination, &addresses, &trail);
        connected.await.map_err(no_way)
    }
}

/// Returns what Pingora calls it when nothing gets to a target through an outbound because of
/// `error`.
pub(crate) fn no_way(error: ConnectError) -> Box<Error> {
    let kind = match error.failure {
        Failure::Refused => ErrorType::ConnectRefused,
        Failure::TimedOut => ErrorType::ConnectTimedout,
        Failure::NetworkUnreachable | Failure::HostUnreachable => ErrorType::ConnectNoRoute,
        _ => ErrorType::ConnectError,
    };
    Error::because(kind, "through an outbound", error).into_up()
}

#[async_trait]
impl L4Connect for Through {
    /// Opens a connection to the target for Pingora, whatever the address of the peer is.
    async fn connect(&self, _: &PeerAddr) -> pingora::Result<PeerStream> {
        let Connected {
            stream, leaving, ..
        } = self.connect().await?;
        Ok(match stream {
            Stream::Tcp(stream) => stream.into(),
            Stream::Unix(stream) => stream.into(),
            // Pingora tells the connections in its pool apart by their socket, so one with
            // something in between gets another socket in front.
            Stream::Boxed(stream) => {
                let pair = UnixStream::pair();
                let (near, far) = pair.map_err(|error| {
                    Error::because(ErrorType::SocketError, "a pair of sockets", error)
                })?;
                let mut near = PeerStream::from(near);
                let uses = Uses::of(&mut near)?;
                let unneeded = async move {
                    match leaving {
                        Some(leaving) => leaving.await,
                        None => pending().await,
                    }
                    uses.end().await;
                };
                tokio::spawn(pass(far, stream, unneeded));
                near
            }
        })
    }
}

/// Passes bytes on between `near`, whose other end is in the pool of Pingora, and `stream`, until
/// one of them is over, or the connection is `unneeded`.
async fn pass(
    mut near: UnixStream,
    mut stream: Box<dyn Duplex>,
    unneeded: impl Future<Output = ()> + Send,
) {
    let counted = Counted::default();
    tokio::select! {
        _ = relay(&mut near, &mut stream, FOREVER, &counted) => {}
        () = unneeded => {
            // Pingora takes it out of the pool, and the target hears that nothing more comes.
            drop(near);
            let _ = stream.shutdown().await;
        }
    }
}

/// Returns a peer that reaches `target` through `exit`. The name `sni` is for the TLS that is
/// spoken there, and `group_key` keeps it apart from peers with other settings.
fn through(
    exit: &Exit,
    target: &Backend,
    sni: String,
    group_key: u64,
) -> pingora::Result<HttpPeer> {
    let way = Through::new(exit, target)?;
    // Before it takes a connection from its pool, Pingora makes sure that it leads to the address
    // of the peer, which those through another proxy do not. It leaves this address out.
    let anywhere = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), way.destination.port);
    let mut peer = HttpPeer::new(anywhere, false, sni)?;
    let mut hasher = DefaultHasher::new();
    (group_key, &way.destination).hash(&mut hasher);
    peer.group_key = hasher.finish();
    peer.options.custom_l4 = Some(Arc::new(way));
    Ok(peer)
}

/// Returns where `target` is, unless it is a Unix socket.
pub(crate) fn destination(target: &Backend) -> Option<Destination> {
    if let Some(named) = target.ext.get::<Destination>() {
        return Some(named.clone());
    }
    let address = target.addr.as_inet()?;
    Destination::new(address.ip().into(), address.port())
}

/// The error for a Unix socket without a path, which resolved targets do not have.
fn no_path() -> Box<Error> {
    Error::explain(ErrorType::SocketError, "a Unix socket without a path")
}

/// Sends `bytes`, if there are any, to a target.
async fn send(stream: &mut Stream, bytes: &[u8]) -> pingora::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let sent = async {
        stream.write_all(bytes).await?;
        stream.flush().await
    };
    sent.await.map_err(|error| {
        Error::because(ErrorType::WriteError, "the start of a connection", error).into_up()
    })
}

/// The load balancer of an upstream and the targets it balances over.
///
/// A new configuration reuses the runtime of an upstream whose targets, balancing and health
/// checks did not change, so its state, such as the position of the round robin and the
/// requests in progress, carries over. The health of the targets carries over to a new runtime
/// as long as the health checks stay the same.
pub(crate) struct UpstreamRuntime {
    /// The upstream, for the log.
    name: Name,
    /// Targets the runtime was built from.
    targets: Vec<Target>,
    /// Whether their host names are for another proxy to look up.
    remote: bool,
    /// Balancing the runtime was built from.
    balance: Balance,
    /// The targets that get requests as long as one of them can.
    primary: Tier,
    /// The targets that step in when none of the others can, if there are any.
    backup: Option<Tier>,
    /// The requests in progress at each target.
    loads: Arc<Loads>,
    /// Whether the requests in progress are counted: some targets have a limit, or the
    /// upstream balances by them.
    counted: bool,
    /// The targets as registered with the health of the upstream; `None` without health
    /// checks.
    watch: Option<Watch>,
}

/// Targets that share requests.
struct Tier {
    /// The targets with host names resolved, which the load balancer reads on every update.
    resolved: Arc<ArcSwap<BTreeSet<Backend>>>,
    /// Picks the target of each request.
    balancer: Balancer,
    /// Where the next search through every target starts, for requests without a key.
    turn: AtomicUsize,
}

/// A target picked for a request.
pub(crate) struct Picked {
    /// The target.
    pub(crate) target: Backend,
    /// The request counted at the target, for upstreams that count.
    pub(crate) inflight: Option<Inflight>,
}

impl UpstreamRuntime {
    /// Builds the runtime of upstream `name` with `settings`, after resolving its host names.
    /// With `health`, targets that were never probed are probed through `connect` first. The
    /// problems come with the index of their target. With host names, a task resolves them
    /// again every 30 seconds until the runtime is dropped.
    pub(crate) async fn new(
        name: &Name,
        settings: &Upstream,
        health: Option<Arc<UpstreamHealth>>,
        connect: &Arc<Connect>,
    ) -> Result<Arc<Self>, Vec<(usize, String)>> {
        let remote = connect.names_are_remote();
        let resolved = resolve(&settings.targets, remote).await?;
        let watch = health.map(|health| health.watch());
        if let Some(watch) = &watch {
            let unprobed = watch.update(&resolved.all());
            watch.health().probe(unprobed, connect.clone()).await;
        }
        let loads = Arc::new(Loads::default());
        loads.assign(&resolved);
        let balance = settings.balance();
        let limited = |target: &Target| target.concurrency_limit.is_some();
        let has_backup = settings.targets.iter().any(|target| target.backup);
        let runtime = Arc::new(Self {
            name: name.clone(),
            targets: settings.targets.clone(),
            remote,
            balance,
            primary: Tier::new(balance, resolved.primary, &loads),
            backup: has_backup.then(|| Tier::new(balance, resolved.backup, &loads)),
            counted: balance == Balance::LeastConn || settings.targets.iter().any(limited),
            loads,
            watch,
        });
        for tier in runtime.tiers() {
            // Reads the resolved targets; it does not wait for anything.
            if let Err(error) = tier.balancer.update().await {
                return Err(vec![(0, error.to_string())]);
            }
        }
        let names = settings
            .targets
            .iter()
            .any(|target| matches!(target.address, TargetAddress::Name { .. }));
        if names && !remote {
            tokio::spawn(keep_resolving(Arc::downgrade(&runtime)));
        }
        Ok(runtime)
    }

    /// Returns the tiers, the one in reserve last.
    fn tiers(&self) -> impl Iterator<Item = &Tier> {
        std::iter::once(&self.primary).chain(&self.backup)
    }

    /// Whether the runtime balances over the targets of `settings`, which `connect` reaches, in its
    /// way, and checks their health as `settings` asks.
    pub(crate) fn serves(&self, settings: &Upstream, connect: &Connect) -> bool {
        let checks = match self.health() {
            Some(health) => health.checks_as(settings),
            None => settings.health_check.is_none() && settings.passive.is_none(),
        };
        self.targets == settings.targets
            && self.remote == connect.names_are_remote()
            && self.balance == settings.balance()
            && checks
    }

    /// Returns the health of the targets, for upstreams with health checks.
    pub(crate) fn health(&self) -> Option<&Arc<UpstreamHealth>> {
        self.watch.as_ref().map(Watch::health)
    }

    /// Picks a healthy target below its limit that `accept` takes, for a request with
    /// consistent-hashing key `key`, and counts the request at it. Backups come after all other
    /// targets. When only targets that the passive checks took out are left, they are picked
    /// anyway, as in Nginx: an upstream with one target keeps it.
    pub(crate) fn select(&self, key: &[u8], accept: impl Fn(&Backend) -> bool) -> Option<Picked> {
        let Some(health) = self.health() else {
            return self.pick(key, &accept);
        };
        let now = Instant::now();
        let usable = |target: &Backend| health.usable(&target.addr, now) && accept(target);
        self.pick(key, &usable).or_else(|| {
            let up = |target: &Backend| health.up(&target.addr) && accept(target);
            health.passive().then(|| self.pick(key, &up)).flatten()
        })
    }

    /// Picks a target below its limit that `accept` takes, a backup only if no other target
    /// fits, and counts the request at it.
    fn pick(&self, key: &[u8], accept: &dyn Fn(&Backend) -> bool) -> Option<Picked> {
        self.tiers().find_map(|tier| {
            if !self.counted {
                let target = tier.pick(key, accept)?;
                return Some(Picked {
                    target,
                    inflight: None,
                });
            }
            let loads = self.loads.0.load();
            let free = |target: &Backend| {
                loads.get(&target.addr).is_none_or(Load::has_room) && accept(target)
            };
            for _ in 0..PLACE_ATTEMPTS {
                let target = tier.pick(key, &free)?;
                let Some(load) = loads.get(&target.addr) else {
                    // Not expected: the loads follow the targets.
                    return Some(Picked {
                        target,
                        inflight: None,
                    });
                };
                // Another request may have taken the last place in the meantime.
                if let Some(inflight) = Inflight::within(&load.inflight, load.limit) {
                    return Some(Picked {
                        target,
                        inflight: Some(inflight),
                    });
                }
            }
            None
        })
    }

    /// Whether what goes to the target at `addr` may go on: it is among the targets, and the
    /// active checks have not failed.
    pub(crate) fn keeps(&self, addr: &PeerAddr) -> bool {
        let listed = |tier: &Tier| tier.resolved.load().iter().any(|to| to.addr == *addr);
        self.tiers().any(listed) && self.health().is_none_or(|health| health.up(addr))
    }

    /// Returns the upstream with the health of each of its targets.
    pub(crate) fn report(&self) -> UpstreamReport {
        let health = self.health();
        let now = Instant::now();
        let mut targets = Vec::new();
        for (tier, backup) in self.tiers().zip([false, true]) {
            targets.extend(tier.resolved.load().iter().map(|target| {
                let (state, since, reason) = match health {
                    Some(health) => health.report(&target.addr, now),
                    None => (TargetState::Healthy, None, None),
                };
                TargetReport {
                    address: endpoint(target).to_string(),
                    host: target
                        .ext
                        .get::<TargetHost>()
                        .map(|TargetHost(host)| host.to_string()),
                    weight: u32::try_from(target.weight).unwrap_or(u32::MAX),
                    backup,
                    state,
                    since,
                    reason,
                }
            }));
        }
        UpstreamReport {
            name: self.name.clone(),
            health_check: health.and_then(|health| health.kind()),
            passive: health.is_some_and(|health| health.passive()),
            targets,
        }
    }

    /// Counts a request to `target` that failed with `error`, for the passive checks.
    pub(crate) fn failed(&self, target: &Backend, error: &pingora::Error) {
        if let Some(health) = self.health() {
            health.failed(target, error, Instant::now());
        }
    }

    /// Counts a request to `target`, sent at `sent`, that got its response header, for the
    /// passive checks.
    pub(crate) fn passed(&self, target: &Backend, sent: Instant) {
        if let Some(health) = self.health() {
            health.passed(target, sent, Instant::now());
        }
    }

    /// Resolves the host names again and updates the targets; on failure the targets stay.
    /// New addresses are probed before they get requests.
    async fn refresh(&self) {
        let resolved = match resolve(&self.targets, self.remote).await {
            Ok(resolved) => resolved,
            Err(problems) => {
                for (index, problem) in problems {
                    tracing::warn!(
                        upstream = %self.name,
                        target = %self.targets[index].address,
                        "{problem}; the last addresses stay in use"
                    );
                }
                return;
            }
        };
        if let Some(watch) = &self.watch {
            let unprobed = watch.update(&resolved.all());
            let health = watch.health();
            health.probe(unprobed, health.reaching()).await;
        }
        self.loads.assign(&resolved);
        self.primary.replace(resolved.primary, &self.name).await;
        if let Some(backup) = &self.backup {
            backup.replace(resolved.backup, &self.name).await;
        }
    }
}

impl Tier {
    /// Balances over `targets` by `balance`, once the load balancer is updated.
    fn new(balance: Balance, targets: BTreeSet<Backend>, loads: &Arc<Loads>) -> Self {
        let resolved = Arc::new(ArcSwap::from_pointee(targets));
        let backends = Backends::new(Box::new(Resolved(resolved.clone())));
        Self {
            resolved,
            balancer: Balancer::new(balance, backends, loads.clone()),
            turn: AtomicUsize::new(0),
        }
    }

    /// Balances over `targets` from now on, for upstream `name`.
    async fn replace(&self, targets: BTreeSet<Backend>, name: &Name) {
        let targets = Arc::new(targets);
        let before = self.resolved.swap(targets.clone());
        if let Err(error) = self.balancer.update().await {
            tracing::warn!(upstream = %name, "cannot update the targets: {error}");
        }
        if before != targets {
            changes::note();
        }
    }

    /// Picks a target that `accept` takes: one that the load balancer offers, or else the first
    /// of all the targets. The load balancer offers a few targets only, which may all be
    /// refused when most targets are not usable.
    fn pick(&self, key: &[u8], accept: &dyn Fn(&Backend) -> bool) -> Option<Backend> {
        self.balancer
            .select(key, accept)
            .or_else(|| self.search(key, accept))
    }

    /// Returns the first target that `accept` takes, looking at every target from a place that
    /// `key` decides, or that moves on with every search when there is no key.
    fn search(&self, key: &[u8], accept: &dyn Fn(&Backend) -> bool) -> Option<Backend> {
        let targets = self.resolved.load();
        let start = if key.is_empty() {
            self.turn.fetch_add(1, Ordering::Relaxed)
        } else {
            let mut hasher = DefaultHasher::new();
            key.hash(&mut hasher);
            hasher.finish() as usize
        };
        let start = start.checked_rem(targets.len())?;
        targets
            .iter()
            .skip(start)
            .chain(targets.iter().take(start))
            .find(|target| accept(target))
            .cloned()
    }
}

/// Returns the address of `target` as the reports and the logs have it.
pub(crate) fn endpoint(target: &Backend) -> Endpoint {
    if let Some(named) = target.ext.get::<Destination>() {
        return Endpoint::Name(named.to_string());
    }
    match &target.addr {
        PeerAddr::Inet(address) => Endpoint::Ip(*address),
        PeerAddr::Unix(address) => {
            Endpoint::Unix(address.as_pathname().map(Into::into).unwrap_or_default())
        }
    }
}

/// The host name that a target was resolved from, which TLS sends and checks by default.
#[derive(Clone)]
pub(crate) struct TargetHost(pub(crate) Arc<str>);

/// Resolves the host names of `targets` every 30 seconds while the runtime lives.
async fn keep_resolving(runtime: Weak<UpstreamRuntime>) {
    let start = tokio::time::Instant::now() + RESOLVE_INTERVAL;
    let mut ticks = tokio::time::interval_at(start, RESOLVE_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        let Some(runtime) = runtime.upgrade() else {
            return;
        };
        runtime.refresh().await;
    }
}

/// The targets of an upstream with their host names resolved.
#[derive(Default)]
pub(crate) struct ResolvedTargets {
    /// Those that get requests as long as one of them can.
    primary: BTreeSet<Backend>,
    /// Those in reserve.
    backup: BTreeSet<Backend>,
    /// The most requests in progress at the targets that have such a limit.
    limits: HashMap<PeerAddr, usize>,
}

impl ResolvedTargets {
    /// Returns every target.
    fn all(&self) -> BTreeSet<Backend> {
        self.primary.union(&self.backup).cloned().collect()
    }
}

/// Returns the backends of `targets`: each IP address and Unix socket, and each address of each
/// host name with the settings of the name, or the name itself if it is `remote`, for another
/// proxy to look up. The problems come with the index of their target.
pub(crate) async fn resolve(
    targets: &[Target],
    remote: bool,
) -> Result<ResolvedTargets, Vec<(usize, String)>> {
    let mut resolved = ResolvedTargets::default();
    let mut problems = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let mut named = None;
        let (addresses, host) = match &target.address {
            TargetAddress::Ip(address) => (vec![PeerAddr::Inet(*address)], None),
            TargetAddress::Name { host, port } if remote => {
                // Pingora knows targets by an address: the name takes the place of the path of a
                // Unix socket, which nobody opens.
                let name = target.address.to_string();
                let address = UnixAddr::from_pathname(&name).ok();
                let destination = Host::parse(host).and_then(|host| Destination::new(host, *port));
                let (Some(address), Some(destination)) = (address, destination) else {
                    problems.push((index, "too long a name for another proxy".to_owned()));
                    continue;
                };
                named = Some(destination);
                let host = TargetHost(host.as_str().into());
                (vec![PeerAddr::Unix(address)], Some(host))
            }
            TargetAddress::Name { host, port } => match lookup(host, *port).await {
                Ok(addresses) => (
                    addresses.into_iter().map(PeerAddr::Inet).collect(),
                    Some(TargetHost(host.as_str().into())),
                ),
                Err(problem) => {
                    problems.push((index, problem));
                    continue;
                }
            },
            TargetAddress::Unix(path) => match UnixAddr::from_pathname(path) {
                Ok(address) => (vec![PeerAddr::Unix(address)], None),
                Err(error) => {
                    problems.push((index, format!("cannot use the path: {error}")));
                    continue;
                }
            },
        };
        for address in addresses {
            if let Some(limit) = target.concurrency_limit {
                resolved.limits.insert(address.clone(), limit as usize);
            }
            let mut backend = Backend {
                addr: address,
                weight: target.weight as usize,
                ext: Extensions::new(),
            };
            if let Some(host) = &host {
                backend.ext.insert(host.clone());
            }
            if let Some(named) = &named {
                backend.ext.insert(named.clone());
            }
            if target.backup {
                resolved.backup.insert(backend);
            } else {
                resolved.primary.insert(backend);
            }
        }
    }
    if problems.is_empty() {
        Ok(resolved)
    } else {
        Err(problems)
    }
}

/// Returns the addresses of `host` with `port`, within the time limit.
async fn lookup(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(addresses)) => {
            let addresses: Vec<_> = addresses.collect();
            if addresses.is_empty() {
                Err(format!("{host} has no addresses"))
            } else {
                Ok(addresses)
            }
        }
        Ok(Err(error)) => Err(format!("cannot resolve {host}: {error}")),
        Err(_) => Err(format!(
            "cannot resolve {host}: no answer within {}s",
            RESOLVE_TIMEOUT.as_secs()
        )),
    }
}

/// The service discovery of an upstream: the targets as last resolved.
struct Resolved(Arc<ArcSwap<BTreeSet<Backend>>>);

#[async_trait]
impl ServiceDiscovery for Resolved {
    /// Returns the targets as last resolved, all enabled.
    async fn discover(&self) -> pingora::Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        Ok((BTreeSet::clone(&self.0.load()), HashMap::new()))
    }
}

/// A load balancer with the selection of one way of balancing.
enum Balancer {
    /// Each request goes to the next target in turn.
    RoundRobin(LoadBalancer<RoundRobin>),
    /// Each request goes to a target picked at random.
    Random(LoadBalancer<Random>),
    /// Each request goes to the target with the fewest requests in progress.
    LeastConn(LoadBalancer<LeastConn>),
    /// Requests with the same key go to the same target.
    ConsistentHash(LoadBalancer<Consistent>),
}

impl Balancer {
    /// Creates the load balancer of `balance` over `backends`, whose requests in progress
    /// `loads` counts.
    fn new(balance: Balance, backends: Backends, loads: Arc<Loads>) -> Self {
        match balance {
            Balance::RoundRobin => Self::RoundRobin(LoadBalancer::from_backends(backends)),
            Balance::Random => Self::Random(LoadBalancer::from_backends(backends)),
            Balance::LeastConn => Self::LeastConn(LoadBalancer::from_backends_with_config(
                backends,
                Some(loads),
            )),
            Balance::ConsistentHash => Self::ConsistentHash(LoadBalancer::from_backends(backends)),
        }
    }

    /// Reads the targets again and rebuilds the selection if they changed.
    async fn update(&self) -> pingora::Result<()> {
        match self {
            Self::RoundRobin(balancer) => balancer.update().await,
            Self::Random(balancer) => balancer.update().await,
            Self::LeastConn(balancer) => balancer.update().await,
            Self::ConsistentHash(balancer) => balancer.update().await,
        }
    }

    /// Picks a healthy target that `accept` takes, for a request with key `key`.
    fn select(&self, key: &[u8], accept: impl Fn(&Backend) -> bool) -> Option<Backend> {
        let accept = |target: &Backend, healthy: bool| healthy && accept(target);
        match self {
            Self::RoundRobin(balancer) => balancer.select_with(key, SELECT_ATTEMPTS, accept),
            Self::Random(balancer) => balancer.select_with(key, SELECT_ATTEMPTS, accept),
            Self::LeastConn(balancer) => balancer.select_with(key, SELECT_ATTEMPTS, accept),
            Self::ConsistentHash(balancer) => balancer.select_with(key, SELECT_ATTEMPTS, accept),
        }
    }
}

/// The requests in progress at each target of an upstream, kept while the targets change.
#[derive(Default)]
pub(crate) struct Loads(ArcSwap<HashMap<PeerAddr, Load>>);

/// The requests in progress at a target.
#[derive(Clone)]
struct Load {
    /// How many there are.
    inflight: Arc<AtomicUsize>,
    /// How many there may be.
    limit: usize,
}

impl Default for Load {
    /// No requests, and no limit.
    fn default() -> Self {
        Self {
            inflight: Arc::default(),
            limit: usize::MAX,
        }
    }
}

impl Load {
    /// Whether the target may take another request.
    fn has_room(&self) -> bool {
        self.inflight.load(Ordering::Relaxed) < self.limit
    }
}

impl Loads {
    /// Follows `targets` from now on: those that stay keep their count, and those that are gone
    /// are forgotten.
    fn assign(&self, targets: &ResolvedTargets) {
        let current = self.0.load();
        let next = targets
            .primary
            .iter()
            .chain(&targets.backup)
            .map(|target| {
                let load = Load {
                    inflight: current
                        .get(&target.addr)
                        .map_or_else(Arc::default, |load| load.inflight.clone()),
                    limit: targets
                        .limits
                        .get(&target.addr)
                        .copied()
                        .unwrap_or(usize::MAX),
                };
                (target.addr.clone(), load)
            })
            .collect();
        self.0.store(Arc::new(next));
    }
}

/// A request in progress at a target or on a route, counted until the guard is dropped.
pub(crate) struct Inflight(Arc<AtomicUsize>);

impl Inflight {
    /// Counts one more request on `counter` if fewer than `limit` are in progress.
    pub(crate) fn within(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let before = counter.fetch_add(1, Ordering::Relaxed);
        let counted = Self(counter.clone());
        // Over the limit, dropping the guard takes the request back off.
        (before < limit).then_some(counted)
    }
}

impl Drop for Inflight {
    /// The request is over.
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The selection of `least_conn`: the target with the fewest requests in progress relative to
/// its weight, and among equals, each in turn.
pub(crate) struct LeastConn {
    /// The targets with their counters.
    targets: Box<[(Backend, Arc<AtomicUsize>)]>,
    /// Turn of the next request, where the search for the least busy target starts.
    turn: AtomicUsize,
}

impl LeastConn {
    /// Whether target `a` is less busy than target `b`: fewer requests per unit of weight.
    fn less_busy(&self, a: usize, b: usize) -> bool {
        let load = |index: usize| {
            let (target, counter) = &self.targets[index];
            (
                counter.load(Ordering::Relaxed) as u128,
                target.weight as u128,
            )
        };
        let ((a_load, a_weight), (b_load, b_weight)) = (load(a), load(b));
        a_load * b_weight < b_load * a_weight
    }

    /// Returns the indexes of the targets, starting at `start` and wrapping around.
    fn from(&self, start: usize) -> impl Iterator<Item = usize> + use<> {
        let len = self.targets.len();
        (start..len).chain(0..start)
    }
}

impl BackendSelection for LeastConn {
    type Iter = LeastConnIter;
    type Config = Arc<Loads>;

    /// Builds the selection over `backends` with their counters in `loads`.
    fn build_with_config(backends: &BTreeSet<Backend>, loads: &Arc<Loads>) -> Self {
        let loads = loads.0.load();
        let targets = backends.iter().map(|target| {
            let counter = loads.get(&target.addr).map(|load| load.inflight.clone());
            (target.clone(), counter.unwrap_or_default())
        });
        Self {
            targets: targets.collect(),
            turn: AtomicUsize::new(0),
        }
    }

    /// Builds the selection over `backends` with new counters.
    fn build(backends: &BTreeSet<Backend>) -> Self {
        Self::build_with_config(backends, &Arc::default())
    }

    /// Returns the targets from the least busy one, starting the search at the next turn.
    fn iter(self: &Arc<Self>, _key: &[u8]) -> LeastConnIter {
        let start = match self.targets.len() {
            0 => 0,
            len => self.turn.fetch_add(1, Ordering::Relaxed) % len,
        };
        LeastConnIter {
            selection: self.clone(),
            start,
            order: Vec::new(),
            given: 0,
        }
    }
}

/// The targets of [`LeastConn`] from the least busy one.
pub(crate) struct LeastConnIter {
    /// The selection.
    selection: Arc<LeastConn>,
    /// Where the search starts, so that equally busy targets take turns.
    start: usize,
    /// Every target from the least busy one, sorted only when the first one is not taken.
    order: Vec<usize>,
    /// How many targets were given.
    given: usize,
}

impl BackendIter for LeastConnIter {
    /// Gives the least busy target first, in one pass, then the others by how busy they are.
    fn next(&mut self) -> Option<&Backend> {
        let selection = &self.selection;
        let index = if self.given == 0 {
            selection.from(self.start).reduce(|best, index| {
                if selection.less_busy(index, best) {
                    index
                } else {
                    best
                }
            })?
        } else {
            if self.order.is_empty() {
                self.order = selection.from(self.start).collect();
                // A stable sort keeps equally busy targets in turn order.
                self.order.sort_by(|&a, &b| {
                    if selection.less_busy(a, b) {
                        std::cmp::Ordering::Less
                    } else if selection.less_busy(b, a) {
                        std::cmp::Ordering::Greater
                    } else {
                        std::cmp::Ordering::Equal
                    }
                });
            }
            *self.order.get(self.given)?
        };
        self.given += 1;
        Some(&self.selection.targets[index].0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The runtime of an upstream with `targets`, balanced by `balance`.
    async fn runtime(targets: &[&str], balance: Balance) -> Arc<UpstreamRuntime> {
        let targets = targets
            .iter()
            .map(|target| Target::new(target.parse().unwrap()))
            .collect();
        runtime_of(targets, balance).await
    }

    /// The runtime of an upstream with `targets`, balanced by `balance`.
    async fn runtime_of(targets: Vec<Target>, balance: Balance) -> Arc<UpstreamRuntime> {
        let settings = Upstream {
            targets,
            balance: Some(balance),
            ..Upstream::default()
        };
        UpstreamRuntime::new(&"app".parse().unwrap(), &settings, None, &plain())
            .await
            .unwrap()
    }

    /// Reaches targets without TLS.
    fn plain() -> Arc<Connect> {
        Arc::new(Connect::new(UpstreamProtocol::H1, None, &[], None))
    }

    /// The address of `target`.
    fn address(target: &Backend) -> String {
        endpoint(target).to_string()
    }

    /// The address of the target that `upstream` picks for a request without a key.
    fn pick(upstream: &UpstreamRuntime) -> Option<String> {
        upstream
            .select(&[], |_| true)
            .map(|picked| address(&picked.target))
    }

    /// With every target equally busy, least_conn takes them in turn; a busy target is avoided
    /// until the others are as busy.
    #[tokio::test]
    async fn picks_the_least_busy_target() {
        let upstream = runtime(&["10.0.0.1:80", "10.0.0.2:80"], Balance::LeastConn).await;
        let picks: Vec<_> = (0..4).map(|_| pick(&upstream).unwrap()).collect();
        assert_eq!(picks.iter().filter(|a| *a == "10.0.0.1:80").count(), 2);

        let busy = upstream.select(&[], |_| true).unwrap();
        for _ in 0..3 {
            assert_ne!(pick(&upstream).unwrap(), address(&busy.target));
        }
        drop(busy);
        let picks: BTreeSet<_> = (0..2).map(|_| pick(&upstream).unwrap()).collect();
        assert_eq!(picks.len(), 2);
    }

    /// Weights scale how busy a target may get: weight 2 takes two requests for one.
    #[tokio::test]
    async fn weighs_requests_in_progress() {
        let targets = vec![
            Target::new("10.0.0.1:80".parse().unwrap()),
            Target {
                weight: 2,
                ..Target::new("10.0.0.2:80".parse().unwrap())
            },
        ];
        let upstream = runtime_of(targets, Balance::LeastConn).await;
        let held: Vec<_> = (0..3)
            .map(|_| upstream.select(&[], |_| true).unwrap())
            .collect();
        let mut picks: Vec<_> = held.iter().map(|picked| address(&picked.target)).collect();
        picks.sort();
        assert_eq!(picks, ["10.0.0.1:80", "10.0.0.2:80", "10.0.0.2:80"]);
    }

    /// The selection skips what `accept` refuses, and other ways of balancing count nothing.
    #[tokio::test]
    async fn skips_refused_targets() {
        for balance in [
            Balance::RoundRobin,
            Balance::Random,
            Balance::LeastConn,
            Balance::ConsistentHash,
        ] {
            let upstream = runtime(&["10.0.0.1:80", "10.0.0.2:80"], balance).await;
            for _ in 0..4 {
                let picked = upstream
                    .select(b"key", |target| address(target) != "10.0.0.1:80")
                    .unwrap();
                assert_eq!(address(&picked.target), "10.0.0.2:80", "{balance:?}");
            }
            let none = upstream.select(b"key", |_| false);
            assert!(none.is_none(), "{balance:?}");
            let picked = upstream.select(b"key", |_| true).unwrap();
            assert_eq!(picked.inflight.is_some(), balance == Balance::LeastConn);
        }
    }

    /// When the load balancer offers only refused targets, every target is looked at: the one
    /// usable target among many is always found, and the same one for the same key.
    #[tokio::test]
    async fn finds_the_last_usable_target() {
        let addresses: Vec<String> = (1..=40).map(|i| format!("10.0.0.{i}:80")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        for balance in [
            Balance::RoundRobin,
            Balance::Random,
            Balance::LeastConn,
            Balance::ConsistentHash,
        ] {
            let upstream = runtime(&addresses, balance).await;
            for key in 0..50 {
                let key = format!("user-{key}");
                let picked =
                    upstream.select(key.as_bytes(), |target| address(target) == "10.0.0.7:80");
                assert_eq!(
                    picked.map(|picked| address(&picked.target)).as_deref(),
                    Some("10.0.0.7:80")
                );
            }
            let two = |target: &Backend| {
                matches!(address(target).as_str(), "10.0.0.7:80" | "10.0.0.9:80")
            };
            let first = address(&upstream.select(b"key", two).unwrap().target);
            let again = address(&upstream.select(b"key", two).unwrap().target);
            if balance == Balance::ConsistentHash {
                assert_eq!(first, again);
            }
        }
    }

    /// Consistent hashing sends a key to the same target every time.
    #[tokio::test]
    async fn hashes_keys_to_targets() {
        let upstream = runtime(
            &["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"],
            Balance::ConsistentHash,
        )
        .await;
        let mut targets = BTreeSet::new();
        for key in 0..50 {
            let key = format!("user-{key}");
            let pick = || {
                let picked = upstream.select(key.as_bytes(), |_| true).unwrap();
                address(&picked.target)
            };
            let first = pick();
            for _ in 0..3 {
                assert_eq!(pick(), first);
            }
            targets.insert(first);
        }
        assert_eq!(targets.len(), 3);
    }

    /// Backups get requests only when no other target can take them, whatever the balancing.
    #[tokio::test]
    async fn keeps_backups_in_reserve() {
        let targets = || {
            let backup = Target {
                backup: true,
                ..Target::new("unix:/run/spare.sock".parse().unwrap())
            };
            vec![
                Target::new("10.0.0.1:80".parse().unwrap()),
                backup,
                Target::new("10.0.0.2:80".parse().unwrap()),
            ]
        };
        for balance in [
            Balance::RoundRobin,
            Balance::Random,
            Balance::LeastConn,
            Balance::ConsistentHash,
        ] {
            let upstream = runtime_of(targets(), balance).await;
            for _ in 0..10 {
                assert_ne!(pick(&upstream).unwrap(), "unix:/run/spare.sock");
            }
            let spare = upstream.select(&[], |target| target.addr.as_inet().is_none());
            assert_eq!(address(&spare.unwrap().target), "unix:/run/spare.sock");
            let report = upstream.report().targets;
            let backups: Vec<_> = report.iter().map(|target| target.backup).collect();
            assert_eq!(backups, [false, false, true]);
            assert_eq!(report[2].address, "unix:/run/spare.sock");
        }
    }

    /// A target at its limit gets no more requests until one of them ends; a backup steps in,
    /// and when it is full too, there is no target.
    #[tokio::test]
    async fn limits_the_requests_at_a_target() {
        let limited = |address: &str, limit, backup| Target {
            concurrency_limit: Some(limit),
            backup,
            ..Target::new(address.parse().unwrap())
        };
        let targets = vec![
            limited("10.0.0.1:80", 2, false),
            limited("10.0.0.2:80", 1, true),
        ];
        let upstream = runtime_of(targets, Balance::RoundRobin).await;
        let mut held: Vec<_> = (0..3)
            .map(|_| upstream.select(&[], |_| true).unwrap())
            .collect();
        let picks: Vec<_> = held.iter().map(|picked| address(&picked.target)).collect();
        assert_eq!(picks, ["10.0.0.1:80", "10.0.0.1:80", "10.0.0.2:80"]);
        assert!(upstream.select(&[], |_| true).is_none());
        held.remove(0);
        assert_eq!(pick(&upstream).as_deref(), Some("10.0.0.1:80"));
        // Dropped at once, so there is room again.
        assert_eq!(pick(&upstream).as_deref(), Some("10.0.0.1:80"));
    }

    /// Host names are resolved, and a name that does not resolve is reported with its index.
    #[tokio::test]
    async fn resolves_host_names() {
        let targets: Vec<Target> = ["127.0.0.1:81", "localhost:80", "unix:/run/app.sock"]
            .iter()
            .map(|target| Target::new(target.parse().unwrap()))
            .collect();
        let backends = resolve(&targets, false).await.unwrap().primary;
        let named: Vec<_> = backends
            .iter()
            .filter(|backend| backend.addr.as_inet().is_some_and(|a| a.port() == 80))
            .collect();
        assert!(!named.is_empty());
        for backend in named {
            let host = backend.ext.get::<TargetHost>().map(|host| &*host.0);
            assert_eq!(host, Some("localhost"));
        }
        assert!(
            backends
                .iter()
                .any(|backend| address(backend) == "unix:/run/app.sock")
        );
        let long = format!("unix:/{}", "a".repeat(200));
        let unknown = vec![
            Target::new("127.0.0.1:81".parse().unwrap()),
            Target::new("unknown.invalid:80".parse().unwrap()),
            Target::new(long.parse().unwrap()),
        ];
        let problems = resolve(&unknown, false).await.err().unwrap();
        assert_eq!(problems.len(), 2);
        assert_eq!((problems[0].0, problems[1].0), (1, 2));
        assert!(problems[0].1.contains("unknown.invalid"), "{problems:?}");
    }

    /// A refresh takes the addresses that the names have now.
    #[tokio::test]
    async fn refreshes_the_targets() {
        let upstream = runtime(&["10.0.0.1:80"], Balance::RoundRobin).await;
        assert_eq!(pick(&upstream).as_deref(), Some("10.0.0.1:80"));
        let moved = Backend::new("10.0.0.9:80").unwrap();
        let name = "app".parse().unwrap();
        upstream.primary.replace([moved].into(), &name).await;
        assert_eq!(pick(&upstream).as_deref(), Some("10.0.0.9:80"));
    }

    /// Peers connect from the configured addresses of the family of the target, in turn, and
    /// are kept apart from peers that connect from others.
    #[tokio::test]
    async fn connects_from_the_configured_addresses() {
        let bind: Vec<IpAddr> = ["192.0.2.1", "::1", "192.0.2.2"]
            .iter()
            .map(|address| address.parse().unwrap())
            .collect();
        let connect = Connect::new(UpstreamProtocol::H1, None, &bind, None);
        let source = |target: &str| {
            let peer = connect.peer(&Backend::new(target).unwrap()).unwrap();
            peer.options
                .bind_to
                .and_then(|bind| bind.addr)
                .map(|address| address.ip().to_string())
        };
        let sources: BTreeSet<_> = (0..4).map(|_| source("10.0.0.1:80").unwrap()).collect();
        assert_eq!(
            sources.into_iter().collect::<Vec<_>>(),
            ["192.0.2.1", "192.0.2.2"]
        );
        assert_eq!(source("[::2]:80").as_deref(), Some("::1"));
        let target = Backend::new("10.0.0.1:80").unwrap();
        let other = plain().peer(&target).unwrap();
        assert!(other.options.bind_to.is_none());
        assert_ne!(other.group_key, connect.peer(&target).unwrap().group_key);
    }
}
