//! The listeners that pass connections on. Each connection gets a route by its client and, with
//! TLS, by the host name that the client asks for; then the upstream of the route gets a
//! connection of its own, and what both sides send goes through until they are done.
//!
//! TLS either ends here, so that the upstream gets what it carries, or is passed on as it is. A
//! connection that its route turns away, or that finds no upstream, is closed, with a TLS alert
//! that says why if the client expects TLS from the upstream.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use pingora::lb::Backend;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use wormway_accounts::Counter;
use wormway_core::config::{Listener, Name, Protocol, Transport};
use wormway_runtime::{
    BoxError, BoxFuture, CLOSED, Connection, Counted, Direction, End, Meter, Pass, Service,
    ServiceFactory, Shutdown, Stream, keep_alive, proxy_header, relay,
};
use wormway_tls::Certificates;

use super::hello::{self, HelloError};
use super::{CUT, Common, Ends, Outcome, Recorders, Refusal, Trip, count_traffic, pick};
use crate::limit::Pace;
use crate::probe::describe;
use crate::proxy::attempt_result;
use crate::snapshot::GatewaySnapshot;
use crate::telemetry::ConnectionMetrics;
use crate::upstream::CompiledUpstream;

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
    /// Keep track of the connections.
    recorders: Recorders,
}

impl TcpListeners {
    /// Creates the factory.
    pub(crate) fn new(
        snapshot: Arc<ArcSwap<GatewaySnapshot>>,
        certificates: Certificates,
        recorders: Recorders,
    ) -> Self {
        Self {
            snapshot,
            certificates,
            recorders,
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
            common: Common::new(name.clone(), Transport::Tcp, &self.recorders),
            start,
            snapshot: self.snapshot.clone(),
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
    /// The listener, the access log and the metrics.
    common: Common,
    /// How the connections start.
    start: Start,
    /// Routes and upstreams in effect.
    snapshot: Arc<ArcSwap<GatewaySnapshot>>,
}

impl Service for TcpService {
    /// Passes one connection on until it ends. A listener that drains leaves its connections
    /// alone: only the two sides know when they are done.
    fn serve(self: Arc<Self>, conn: Connection, _shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move { self.pass(conn).await })
    }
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

/// A connection on its way through. It is counted and gets its line in the access log when it is
/// dropped, which is also how the runtime cuts it at the shutdown timeout.
struct Passing<'a> {
    /// The listener, the access log and the metrics.
    common: &'a Common,
    /// The client, and what it connected to.
    ends: Ends,
    /// The route, the upstream and the target.
    trip: Trip,
    /// The bytes that went each way.
    counted: Arc<Counted>,
    /// When the connection came.
    started: Instant,
    /// How it went.
    outcome: Outcome,
}

impl Drop for Passing<'_> {
    /// Counts the connection and writes its line.
    fn drop(&mut self) {
        let Self {
            common,
            ends,
            trip,
            counted,
            started,
            outcome,
        } = self;
        common.finish(ends, trip, counted, *started, outcome);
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
                self.common.log_refusal(&refusal, &ends, &Trip::default());
                self.common.unrouted.record(refusal.status);
                return;
            }
        };
        let mut passing = Passing {
            common: &self.common,
            ends,
            trip: Trip::default(),
            counted: Arc::default(),
            started,
            outcome: Outcome {
                status: 503,
                protocol: match self.start {
                    Start::Plain | Start::Handshake(_) => "TCP",
                    Start::Hello => "TLS",
                },
                host: client.host.clone(),
                tls: client.tls.take(),
                error: Some(CUT.into()),
            },
        };
        let Passing { ends, trip, .. } = &mut passing;
        let sent = client.first.len();
        let connected = Box::pin(self.connect(ends, &mut client, trip, started)).await;
        match connected {
            Ok(mut upstream) => {
                self.common.strangers.connect();
                passing.outcome.status = 200;
                let end = CancellationToken::new();
                let Passing {
                    ends,
                    trip,
                    counted,
                    outcome,
                    ..
                } = &passing;
                let _listing = self.common.list(ends, trip, outcome, counted, &end);
                let relay = self.relay(&mut client, &mut upstream, trip, counted, sent);
                let error = tokio::select! {
                    biased;
                    error = relay => error,
                    () = end.cancelled() => Some(CLOSED.into()),
                };
                passing.outcome.error = error;
            }
            Err(refusal) => {
                self.common
                    .log_refusal(&refusal, &passing.ends, &passing.trip);
                passing.outcome.status = refusal.status;
                passing.outcome.error = Some(refusal.reason);
                Box::pin(self.turn_away(&mut client.stream, refusal.status)).await;
            }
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
                    status: if matches!(error, HelloError::Late) {
                        408
                    } else {
                        400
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
        count_traffic(&snapshot.all, trip, error, started.elapsed());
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
        let (ip, host) = (ends.client.ip(), client.host.as_deref());
        let (route, upstream) = self.common.route(snapshot, host, ip, trip)?;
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
        let started = Instant::now();
        let mut tried: Vec<Backend> = Vec::new();
        let mut failure = None;
        for _ in 0..=upstream.retries() {
            let Some(picked) = pick(upstream, ip, &tried) else {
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
                        listener = %self.common.listener, upstream = %upstream.name(),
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
    /// `counted`, with those that were `sent` to the upstream before. Returns why the connection
    /// ended early, if it did.
    async fn relay(
        &self,
        client: &mut Client,
        upstream: &mut Stream,
        trip: &Trip,
        counted: &Counted,
        sent: usize,
    ) -> Option<Cow<'static, str>> {
        let route = trip.route.as_ref()?;
        let idle = route.timeouts.idle(false).get();
        let measured = Measured {
            counted,
            metrics: self.common.metrics(trip),
            strangers: &self.common.strangers,
            pace: route
                .bandwidth_limit
                .as_ref()
                .map(|limit| Mutex::new(Pace::new(limit))),
        };
        measured.count(Direction::Up, sent);
        match relay(&mut client.stream, upstream, idle, &measured).await {
            End::Finished | End::Stopped => None,
            End::Idle => Some("silent for too long".into()),
            End::Client(error) => {
                // What the client has sent is not all that it wanted to.
                upstream.break_off();
                Some(format!("client: {error}").into())
            }
            End::Upstream(error) => Some(format!("upstream: {error}").into()),
        }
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

/// Counts what goes through a connection, and slows down what goes to the client if its route
/// says so.
struct Measured<'a> {
    /// The bytes of this connection.
    counted: &'a Counted,
    /// The bytes of its route.
    metrics: &'a ConnectionMetrics,
    /// The bytes of its listener.
    strangers: &'a Counter,
    /// Spreads what goes to the client over time.
    pace: Option<Mutex<Pace>>,
}

impl Measured<'_> {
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

impl Meter for Measured<'_> {
    /// Counts the bytes, and has the next ones to the client wait for their turn.
    fn count(&self, direction: Direction, bytes: usize) -> Pass {
        self.counted.add(direction, bytes);
        self.metrics.pass(direction, bytes);
        self.strangers.add(direction, bytes as u64);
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
