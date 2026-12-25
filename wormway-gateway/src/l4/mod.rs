//! What passes connections and flows of datagrams on without looking into what they carry: each
//! gets a route by its client and, with TLS, by the host name that the client asks for, and goes
//! to the upstream of the route.

mod detour;
mod hello;
mod tcp;
mod udp;
mod way;

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use pingora::Error;
use pingora::lb::Backend;
use tokio_util::sync::CancellationToken;
use wormway_accounts::{Accounts, Counter};
use wormway_core::config::{LimitKey, Name, Transport};
use wormway_core::routing::{Request, RequestHeaders};
use wormway_runtime::{AccessLog, Connections, Counted, Listing, OpenConnection, Record, Way};

pub(crate) use self::tcp::TcpListeners;
pub(crate) use self::udp::UdpListeners;
use crate::client::ip_key;
use crate::headers::RequestId;
use crate::limit::{Key, Place};
use crate::probe::describe;
use crate::proxy::error_status;
use crate::route::{CompiledRoute, stable_hash};
use crate::snapshot::GatewaySnapshot;
use crate::stats::{self, Window};
use crate::telemetry::{self, ConnectionMetrics};
use crate::upstream::{CompiledUpstream, Inflight, Picked, endpoint};

/// Why a connection or a flow ended that had to when its listener was gone: nothing says so but
/// that the runtime drops it.
const CUT: &str = "cut at the shutdown timeout";

/// What keeps track of what these listeners pass on.
#[derive(Clone)]
pub(crate) struct Recorders {
    /// Count how much goes through.
    pub(crate) accounts: Accounts,
    /// The list of what is open.
    pub(crate) connections: Connections,
    /// Where the line of each connection or flow goes, if the access log is on.
    pub(crate) access_log: Option<AccessLog>,
}

/// What the services of these listeners have in common.
struct Common {
    /// The listener.
    listener: Name,
    /// What it passes on: connections, or flows of datagrams.
    transport: Transport,
    /// The list of what is open.
    connections: Connections,
    /// Where the line of each connection or flow goes, if the access log is on.
    access_log: Option<AccessLog>,
    /// Counts what goes through. Nobody has to say here who they are.
    strangers: Counter,
    /// The metrics of what matches no route.
    unrouted: ConnectionMetrics,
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

/// How a connection or a flow went, for the log.
struct Outcome {
    /// The status that says so, as HTTP would.
    status: u16,
    /// The protocol, such as `TCP`.
    protocol: &'static str,
    /// The host name that the client asked for, if TLS told one.
    host: Option<String>,
    /// The version of the TLS that ended here.
    tls: Option<String>,
    /// Why it ended early, if it did.
    error: Option<Cow<'static, str>>,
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

impl Common {
    /// Creates what the service of `listener` needs, which passes on what goes over `transport`,
    /// and which `recorders` keep track of.
    fn new(listener: Name, transport: Transport, recorders: &Recorders) -> Self {
        Self {
            unrouted: ConnectionMetrics::new(listener.clone(), None),
            strangers: recorders.accounts.strangers(&listener),
            listener,
            transport,
            connections: recorders.connections.clone(),
            access_log: recorders.access_log.clone(),
        }
    }

    /// Finds the route in `snapshot` of a client at `ip` that asks for `host`, if for any, and
    /// the upstream that it goes to, unless the route turns the client away. Notes in `trip` how
    /// far it got.
    fn route<'a>(
        &self,
        snapshot: &'a GatewaySnapshot,
        host: Option<&str>,
        ip: IpAddr,
        trip: &mut Trip,
    ) -> Result<(&'a CompiledRoute, &'a CompiledUpstream), Refusal> {
        let route = self.find_route(snapshot, host, ip);
        let route = route.ok_or_else(|| Refusal::new(404, "no route matches"))?;
        trip.route = Some(route.clone());
        trip.place = admit(route, ip)?;
        let upstream = route.upstream(|key| match key {
            Some(_) => stable_hash(&ip_key(ip)),
            None => RequestId::new().number(),
        });
        // Validation asks for an upstream.
        let upstream = upstream.ok_or_else(|| Refusal::new(500, "route without upstream"))?;
        trip.upstream = Some(upstream.clone());
        Ok((route, upstream))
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

    /// Returns the metrics that a connection or a flow counts in: those of its route, if it has one.
    fn metrics<'a>(&'a self, trip: &'a Trip) -> &'a ConnectionMetrics {
        trip.route
            .as_ref()
            .and_then(|route| route.passed_on.as_ref()?.metrics(&self.listener))
            .unwrap_or(&self.unrouted)
    }

    /// Adds a connection or a flow to the list of open ones for as long as the result is kept, now
    /// that it has got as far as `trip` says. `end` ends it.
    fn list(
        &self,
        ends: &Ends,
        trip: &Trip,
        outcome: &Outcome,
        counted: &Arc<Counted>,
        end: &CancellationToken,
    ) -> Option<Listing> {
        let (route, upstream) = (trip.route.as_ref()?, trip.upstream.as_ref()?);
        Some(self.connections.list(OpenConnection {
            listener: self.listener.clone(),
            protocol: outcome.protocol,
            transport: self.transport,
            client: ends.client,
            consumer: None,
            destination: outcome.host.clone(),
            way: Way::Gateway {
                route: route.name.clone(),
                upstream: upstream.name().clone(),
            },
            target: trip.target.as_ref().map(endpoint),
            counted: counted.clone(),
            end: end.clone(),
        }))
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

    /// Counts a connection or a flow that ended as `outcome` says, and writes its line to the
    /// access log unless its route leaves it out. The line takes the texts of `outcome`.
    fn finish(
        &self,
        ends: &Ends,
        trip: &Trip,
        counted: &Counted,
        started: Instant,
        outcome: &mut Outcome,
    ) {
        self.metrics(trip).record(outcome.status);
        let Some(access_log) = &self.access_log else {
            return;
        };
        if trip.route.as_ref().is_some_and(|route| !route.access_log) {
            return;
        }
        let upstream = trip.upstream.as_ref();
        access_log.write(Record {
            time: SystemTime::now(),
            client_ip: Some(ends.client.ip()),
            client_port: Some(ends.client.port()),
            proxy_ip: ends.proxy,
            method: None,
            host: outcome.host.take(),
            uri: None,
            protocol: outcome.protocol,
            status: outcome.status,
            request_bytes: counted.up(),
            response_bytes: counted.down(),
            duration: started.elapsed(),
            listener: self.listener.clone(),
            route: trip.route.as_ref().map(|route| route.name.clone()),
            upstream: upstream.map(|upstream| upstream.name().clone()),
            target: trip.target.as_ref().map(endpoint),
            upstream_duration: trip.upstream_duration,
            consumer: None,
            request_id: None,
            user_agent: None,
            referer: None,
            tls: outcome.tls.take(),
            request_headers: access_log.request_headers(|_| None),
            response_headers: access_log.response_headers(|_| None),
            error: outcome.error.take().map(Cow::into_owned),
        });
    }
}

/// Counts a connection or a flow in the traffic of the last minute, which `all` counts for
/// everything, as an error if `error`, with how long it took to reach the upstream.
fn count_traffic(all: &Window, trip: &Trip, error: bool, duration: Duration) {
    let second = stats::second();
    all.record(second, error, Some(duration));
    if let Some(route) = &trip.route {
        route.stats.record(second, error, Some(duration));
    }
    if let Some(upstream) = &trip.upstream {
        upstream.stats.record(second, error, trip.upstream_duration);
    }
}

/// Picks a target of `upstream` for a client at `ip` that is not among `tried`.
fn pick(upstream: &CompiledUpstream, ip: IpAddr, tried: &[Backend]) -> Option<Picked> {
    let key = upstream.hash_key().map(|_| ip_key(ip)).unwrap_or_default();
    upstream.runtime.select(&key, |target| {
        !tried.iter().any(|seen| seen.addr == target.addr)
    })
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
