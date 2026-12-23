//! The listeners that pass connections on. Each connection gets a route by its client and, with
//! TLS, by the host name that the client asks for; then the upstream of the route gets a
//! connection of its own, and what both sides send goes through until they are done.
//!
//! TLS either ends here, so that the upstream gets what it carries, or is passed on as it is. A
//! connection that its route turns away, or that finds no upstream, is closed, with a TLS alert
//! that says why if the client expects TLS from the upstream.

mod hello;

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use pingora::Error;
use pingora::lb::Backend;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use wormway_core::config::{LimitKey, Listener, Name, Protocol};
use wormway_core::routing::{Request, RequestHeaders};
use wormway_runtime::{
    AccessLog, BoxError, BoxFuture, Connection, Counted, Direction, End, Meter, Pass, Record,
    Service, ServiceFactory, Shutdown, Stream, keep_alive, proxy_header, relay,
};
use wormway_tls::Certificates;

use crate::client::ip_key;
use crate::headers::RequestId;
use crate::limit::{Key, Pace, Place};
use crate::probe::describe;
use crate::proxy::{attempt_result, error_status};
use crate::route::{CompiledRoute, stable_hash};
use crate::snapshot::GatewaySnapshot;
use crate::stats;
use crate::telemetry::{self, ConnectionMetrics};
use crate::upstream::{CompiledUpstream, Inflight, endpoint};

/// How long a client may take to complete the TLS handshake with Wormway.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Into how many pieces the bytes of a second are cut under a bandwidth limit.
const PIECES_PER_SECOND: u64 = 8;
/// How long telling a client that its connection ends may take.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(1);

/// Builds the service of each listener with protocol `tcp` or `tls`.
#[derive(Clone)]
pub(crate) struct TcpListeners {
    /// Routes and upstreams in effect, shared by every listener.
    snapshot: Arc<ArcSwap<GatewaySnapshot>>,
    /// Certificates of the listeners where TLS ends.
    certificates: Certificates,
    /// Where every listener writes the line of each connection, if the access log is on.
    access_log: Option<AccessLog>,
}

impl TcpListeners {
    /// Creates the factory.
    pub(crate) fn new(
        snapshot: Arc<ArcSwap<GatewaySnapshot>>,
        certificates: Certificates,
        access_log: Option<AccessLog>,
    ) -> Self {
        Self {
            snapshot,
            certificates,
            access_log,
        }
    }
}

impl ServiceFactory for TcpListeners {
    /// Builds the service, with the TLS settings of the listener if TLS ends there.
    fn create(&self, name: &Name, listener: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        let start = match (listener.protocol, &listener.tls) {
            (Protocol::Tls, _) => Start::Hello,
            (_, Some(settings)) => {
                let alpn: Vec<&[u8]> = settings.alpn.iter().map(String::as_bytes).collect();
                let config = self.certificates.server_config(name, settings, &alpn)?;
                Start::Handshake(config.into())
            }
            (_, None) => Start::Plain,
        };
        Ok(Arc::new(TcpService {
            listener: name.clone(),
            start,
            snapshot: self.snapshot.clone(),
            access_log: self.access_log.clone(),
            unrouted: ConnectionMetrics::new(name.clone(), None),
        }))
    }
}

/// How the connections of a listener start.
enum Start {
    /// With what they carry.
    Plain,
    /// With a TLS handshake that ends TLS here.
    Handshake(TlsAcceptor),
    /// With the ClientHello of a TLS handshake that the upstream answers.
    Hello,
}

/// Passes the connections of one listener on.
struct TcpService {
    /// The listener.
    listener: Name,
    /// How its connections start.
    start: Start,
    /// Routes and upstreams in effect.
    snapshot: Arc<ArcSwap<GatewaySnapshot>>,
    /// Where the line of each connection goes, if the access log is on.
    access_log: Option<AccessLog>,
    /// The metrics of the connections that match no route.
    unrouted: ConnectionMetrics,
}

impl Service for TcpService {
    /// Passes one connection on until it ends. A listener that drains leaves its connections
    /// alone: only the two sides know when they are done.
    fn serve(self: Arc<Self>, conn: Connection, _shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move { self.pass(conn).await })
    }
}

/// Who connected, and where to.
struct Ends {
    /// The client.
    client: SocketAddr,
    /// The trusted proxy that connected for the client, if one did.
    proxy: Option<IpAddr>,
    /// The address of the listener.
    server: SocketAddr,
}

/// The side of the client, once it is clear what it wants.
struct Client {
    /// The connection, without the TLS that ends here.
    stream: Stream,
    /// The host name that the client asks for, if TLS tells one.
    host: Option<String>,
    /// What the client has sent already, for the upstream.
    first: Vec<u8>,
    /// The version of the TLS that ends here.
    tls: Option<String>,
}

/// How far a connection got.
#[derive(Default)]
struct Trip {
    /// The route.
    route: Option<Arc<CompiledRoute>>,
    /// The upstream that the route sends the connection to.
    upstream: Option<Arc<CompiledUpstream>>,
    /// The target that the connection went to, or the last one tried.
    target: Option<Backend>,
    /// From choosing the first target to the connection with the last one.
    upstream_duration: Option<Duration>,
    /// The connection counted among those of its route, while the route limits them.
    place: Option<Place>,
    /// The connection counted at its target, for upstreams that count.
    inflight: Option<Inflight>,
}

/// Why a connection is not passed on.
struct Refusal {
    /// The status that says so, as HTTP would.
    status: u16,
    /// The reason, for the logs.
    reason: Cow<'static, str>,
    /// Whether the upstream is to blame, which is worth a warning.
    failure: bool,
}

impl Refusal {
    /// A connection that the listener or its route turns away.
    fn new(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason: reason.into(),
            failure: false,
        }
    }

    /// A connection whose upstream has no target left to try, after the last one failed with
    /// `error`, if any was tried.
    fn no_target(error: Option<&Error>) -> Self {
        Self {
            status: error.map_or(503, error_status),
            reason: error.map_or_else(|| "no target available".into(), |e| describe(e).into()),
            failure: true,
        }
    }
}

impl TcpService {
    /// Passes `conn` on, from its start to its end.
    async fn pass(&self, conn: Connection) {
        let started = Instant::now();
        let Ok(server) = conn.stream.local_addr() else {
            // The client is gone.
            return;
        };
        let ends = Ends {
            client: SocketAddr::new(conn.peer.ip().to_canonical(), conn.peer.port()),
            proxy: conn.proxy.map(|proxy| proxy.ip().to_canonical()),
            server,
        };
        // The connection works without it.
        let _ = keep_alive(&conn.stream);
        // The steps up to the relay are boxed, so that the connection does not hold on to what
        // only they need.
        let mut client = match Box::pin(self.start(conn.stream)).await {
            Ok(client) => client,
            Err(refusal) => {
                tracing::debug!(
                    listener = %self.listener, client = %ends.client, status = refusal.status,
                    "connection closed: {}", refusal.reason
                );
                self.unrouted.record(refusal.status);
                return;
            }
        };
        let mut trip = Trip::default();
        let connected = Box::pin(self.connect(&ends, &mut client, &mut trip, started)).await;
        let counted = Counted::default();
        let (status, error) = match connected {
            Ok(mut upstream) => (
                200,
                self.relay(&mut client, &mut upstream, &trip, &counted)
                    .await,
            ),
            Err(refusal) => {
                self.log_refusal(&refusal, &ends, &trip);
                Box::pin(self.turn_away(&mut client.stream, refusal.status)).await;
                (refusal.status, Some(refusal.reason))
            }
        };
        self.metrics(&trip).record(status);
        if let Some(access_log) = &self.access_log
            && trip.route.as_ref().is_none_or(|route| route.access_log)
        {
            access_log.write(Record {
                time: SystemTime::now(),
                client_ip: Some(ends.client.ip()),
                client_port: Some(ends.client.port()),
                proxy_ip: ends.proxy,
                method: None,
                host: client.host,
                uri: None,
                protocol: match self.start {
                    Start::Plain | Start::Handshake(_) => "TCP",
                    Start::Hello => "TLS",
                },
                status,
                request_bytes: counted.up(),
                response_bytes: counted.down(),
                duration: started.elapsed(),
                listener: self.listener.clone(),
                route: trip.route.as_ref().map(|route| route.name.clone()),
                upstream: trip
                    .upstream
                    .as_ref()
                    .map(|upstream| upstream.name().clone()),
                target: trip.target.as_ref().map(|target| endpoint(&target.addr)),
                upstream_duration: trip.upstream_duration,
                consumer: None,
                request_id: None,
                user_agent: None,
                referer: None,
                tls: client.tls,
                request_headers: access_log.request_headers(|_| None),
                response_headers: access_log.response_headers(|_| None),
                error: error.map(Cow::into_owned),
            });
        }
    }

    /// Learns what the client wants: from its ClientHello, or by ending its TLS.
    async fn start(&self, mut stream: TcpStream) -> Result<Client, Refusal> {
        match &self.start {
            Start::Plain => Ok(Client {
                stream: stream.into(),
                host: None,
                first: Vec::new(),
                tls: None,
            }),
            Start::Hello => match hello::read(&mut stream).await {
                Ok(hello) => Ok(Client {
                    stream: stream.into(),
                    host: hello.host,
                    first: hello.bytes,
                    tls: None,
                }),
                Err(error) => Err(Refusal {
                    status: match error {
                        hello::HelloError::Late => 408,
                        _ => 400,
                    },
                    reason: error.to_string().into(),
                    failure: false,
                }),
            },
            Start::Handshake(acceptor) => {
                let accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream));
                let stream = accepted
                    .await
                    .map_err(|_| Refusal::new(408, "TLS handshake timed out"))?
                    .map_err(|error| Refusal {
                        status: 400,
                        reason: format!("TLS handshake failed: {error}").into(),
                        failure: false,
                    })?;
                let (_, tls) = stream.get_ref();
                let version = tls.protocol_version().and_then(|version| version.as_str());
                Ok(Client {
                    host: tls.server_name().map(str::to_owned),
                    first: Vec::new(),
                    tls: version.map(|version| version.replace('_', ".")),
                    stream: Stream::boxed(stream),
                })
            }
        }
    }

    /// Finds the route of a connection and connects to its upstream, unless the route turns the
    /// connection away. Notes in `trip` how far it got, and counts the connection in the traffic
    /// of the last minute.
    async fn connect(
        &self,
        ends: &Ends,
        client: &mut Client,
        trip: &mut Trip,
        started: Instant,
    ) -> Result<Stream, Refusal> {
        let snapshot = self.snapshot.load_full();
        let result = self.reach(&snapshot, ends, client, trip).await;
        let error = result.as_ref().is_err_and(|refusal| refusal.status >= 500);
        let (second, duration) = (stats::second(), Some(started.elapsed()));
        snapshot.all.record(second, error, duration);
        if let Some(route) = &trip.route {
            route.stats.record(second, error, duration);
        }
        if let Some(upstream) = &trip.upstream {
            upstream.stats.record(second, error, trip.upstream_duration);
        }
        result
    }

    /// Does the work of [`TcpService::connect`] with the routes and upstreams of `snapshot`.
    async fn reach(
        &self,
        snapshot: &GatewaySnapshot,
        ends: &Ends,
        client: &mut Client,
        trip: &mut Trip,
    ) -> Result<Stream, Refusal> {
        let ip = ends.client.ip();
        let route = self
            .find_route(snapshot, client.host.as_deref(), ip)
            .ok_or_else(|| Refusal::new(404, "no route matches"))?;
        trip.route = Some(route.clone());
        trip.place = admit(route, ip)?;
        let upstream = route.upstream(|key| match key {
            Some(_) => stable_hash(&ip_key(ip)),
            None => RequestId::new().number(),
        });
        // Validation asks for an upstream.
        let upstream = upstream.ok_or_else(|| Refusal::new(500, "route without upstream"))?;
        trip.upstream = Some(upstream.clone());
        let header = route
            .passed_on
            .as_ref()
            .and_then(|passed_on| passed_on.proxy_protocol)
            .map(|version| proxy_header(version, ends.client, ends.server))
            .unwrap_or_default();
        let first = std::mem::take(&mut client.first);
        self.try_targets(upstream, ip, (&header, &first), trip)
            .await
    }

    /// Returns the route in `snapshot` of a connection from `ip` that asks for `host`, if for any.
    fn find_route<'a>(
        &self,
        snapshot: &'a GatewaySnapshot,
        host: Option<&str>,
        ip: IpAddr,
    ) -> Option<&'a Arc<CompiledRoute>> {
        // Routes on these listeners have no conditions on the rest.
        let request = Request {
            host,
            path: b"/",
            method: "",
            headers: &NoHeaders,
            query: b"",
            client: Some(ip),
        };
        snapshot.route(self.listener.as_str(), &request)
    }

    /// Connects to a target of `upstream` for a client at `ip`, sending `header` and `first`
    /// ahead of the rest. A target that cannot be reached counts as failed, and another one is
    /// tried, as many times as the upstream allows and as long as there is one left.
    async fn try_targets(
        &self,
        upstream: &CompiledUpstream,
        ip: IpAddr,
        (header, first): (&[u8], &[u8]),
        trip: &mut Trip,
    ) -> Result<Stream, Refusal> {
        let key = upstream.hash_key().map(|_| ip_key(ip)).unwrap_or_default();
        let started = Instant::now();
        let mut tried: Vec<Backend> = Vec::new();
        let mut failure = None;
        for _ in 0..=upstream.retries() {
            let picked = upstream.runtime.select(&key, |target| {
                !tried.iter().any(|seen| seen.addr == target.addr)
            });
            let Some(picked) = picked else {
                break;
            };
            let target = trip.target.insert(picked.target);
            let sent = Instant::now();
            let opened = upstream.open(target, header, first).await;
            trip.upstream_duration = Some(started.elapsed());
            upstream
                .attempts
                .record(attempt_result(opened.as_ref().err().map(|error| &**error)));
            match opened {
                Ok(stream) => {
                    upstream.runtime.passed(target, sent);
                    trip.inflight = picked.inflight;
                    return Ok(stream);
                }
                Err(error) => {
                    upstream.runtime.failed(target, &error);
                    tracing::debug!(
                        listener = %self.listener, upstream = %upstream.name(),
                        target = %target.addr, "cannot connect: {}", describe(&error)
                    );
                    tried.push(target.clone());
                    failure = Some(error);
                }
            }
        }
        Err(Refusal::no_target(failure.as_deref()))
    }

    /// Relays between `client` and `upstream` until both are done, counting the bytes in
    /// `counted`. Returns why the connection ended early, if it did.
    async fn relay(
        &self,
        client: &mut Client,
        upstream: &mut Stream,
        trip: &Trip,
        counted: &Counted,
    ) -> Option<Cow<'static, str>> {
        let route = trip.route.as_ref()?;
        let passed_on = route.passed_on.as_ref()?;
        let flow = Flow {
            counted,
            metrics: self.metrics(trip),
            pace: route
                .bandwidth_limit
                .as_ref()
                .map(|limit| Mutex::new(Pace::new(limit))),
        };
        match relay(&mut client.stream, upstream, passed_on.idle, &flow).await {
            End::Finished | End::Stopped => None,
            End::Idle => Some("silent for too long".into()),
            End::Client(error) => Some(format!("client: {error}").into()),
            End::Upstream(error) => Some(format!("upstream: {error}").into()),
        }
    }

    /// Returns the metrics that a connection counts in: those of its route, if it has one.
    fn metrics<'a>(&'a self, trip: &'a Trip) -> &'a ConnectionMetrics {
        trip.route
            .as_ref()
            .and_then(|route| route.passed_on.as_ref()?.metrics(&self.listener))
            .unwrap_or(&self.unrouted)
    }

    /// Logs why a connection is not passed on: a warning if its upstream is to blame.
    fn log_refusal(&self, refusal: &Refusal, ends: &Ends, trip: &Trip) {
        let route = trip.route.as_ref().map_or("-", |route| route.name.as_str());
        let Refusal { status, reason, .. } = refusal;
        if !refusal.failure {
            tracing::debug!(
                listener = %self.listener, route, client = %ends.client, status,
                "connection turned away: {reason}"
            );
            return;
        }
        let upstream = trip.upstream.as_ref();
        let upstream = upstream.map_or("-", |upstream| upstream.name().as_str());
        let target = trip.target.as_ref().map(|target| target.addr.to_string());
        let target = target.as_deref().unwrap_or("-");
        tracing::warn!(
            listener = %self.listener, route, upstream, target, status,
            "connection failed: {reason}"
        );
    }

    /// Closes the connection of a client that is not passed on, for the reason that `status`
    /// says. A client that waits for the TLS handshake of the upstream gets an alert instead.
    async fn turn_away(&self, stream: &mut Stream, status: u16) {
        let farewell = async {
            if matches!(self.start, Start::Hello) {
                stream.write_all(&alert(status)).await?;
            }
            stream.shutdown().await
        };
        // The connection is closed either way.
        let _ = tokio::time::timeout(FAREWELL_TIMEOUT, farewell).await;
    }
}

/// Returns the TLS alert, in a record of its own, that tells a client why the handshake goes no
/// further.
fn alert(status: u16) -> [u8; 7] {
    let description = match status {
        // access_denied
        403 => 49,
        // unrecognized_name
        404 => 112,
        // internal_error
        _ => 80,
    };
    // An alert record of TLS 1.0, as before any version is agreed on, with a fatal alert.
    [21, 3, 1, 0, 2, 2, description]
}

/// Checks the access rules and the limits of `route` for a connection from `ip`. Returns its
/// place among those of the route, if the route limits how many there are.
fn admit(route: &CompiledRoute, ip: IpAddr) -> Result<Option<Place>, Refusal> {
    if !route.access.admits(ip) {
        return Err(Refusal::new(403, "address not allowed"));
    }
    // Validation leaves only these two keys.
    let key = |key: &LimitKey| match key {
        LimitKey::Route => Key::Route,
        _ => Key::Ip(ip),
    };
    let place = match &route.concurrency_limit {
        Some(limiter) => {
            let place = limiter.enter(&key(limiter.key()));
            Some(place.ok_or_else(|| Refusal::new(503, "concurrency limit reached"))?)
        }
        None => None,
    };
    if let Some(limiter) = &route.rate_limit
        && limiter
            .check(&key(limiter.key()), Instant::now())
            .wait
            .is_some()
    {
        telemetry::rate_limited(&route.name);
        return Err(Refusal::new(429, "rate limit reached"));
    }
    Ok(place)
}

/// The headers of a connection, which has none.
struct NoHeaders;

impl RequestHeaders for NoHeaders {
    /// There is no header.
    fn any(&self, _name: &str, _test: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        false
    }
}

/// Counts what goes through a connection, and slows down what goes to the client if its route
/// says so.
struct Flow<'a> {
    /// The bytes of this connection.
    counted: &'a Counted,
    /// The bytes of its route.
    metrics: &'a ConnectionMetrics,
    /// Spreads what goes to the client over time.
    pace: Option<Mutex<Pace>>,
}

impl Flow<'_> {
    /// Does `act` with the pace of `direction`, if it has one.
    fn paced<T>(&self, direction: Direction, act: impl FnOnce(&mut Pace) -> T) -> Option<T> {
        let pace = self
            .pace
            .as_ref()
            .filter(|_| direction == Direction::Down)?;
        Some(act(&mut pace
            .lock()
            .unwrap_or_else(PoisonError::into_inner)))
    }
}

impl Meter for Flow<'_> {
    /// Counts the bytes, and has the next ones to the client wait for their turn.
    fn count(&self, direction: Direction, bytes: usize) -> Pass {
        self.counted.add(direction, bytes);
        self.metrics.pass(direction, bytes);
        let pause = self.paced(direction, |pace| pace.pause(bytes, Instant::now()));
        pause.flatten().map_or(Pass::On, Pass::After)
    }

    /// Reads what goes out in a part of a second at once, so that the client does not wait for
    /// long in between.
    fn piece(&self, direction: Direction) -> usize {
        let piece = self.paced(direction, |pace| {
            (pace.piece() / PIECES_PER_SECOND).max(1024)
        });
        piece.map_or(usize::MAX, |piece| {
            usize::try_from(piece).unwrap_or(usize::MAX)
        })
    }
}
