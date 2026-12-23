//! Metrics of the requests, of the connections that are passed on, and of the attempts at the
//! targets of the upstreams. They go to the process-wide recorder, if one is installed.

use std::sync::OnceLock;
use std::time::Duration;

use metrics::{Counter, Histogram, counter, describe_counter, describe_histogram, histogram};
use wormway_core::config::Name;
use wormway_runtime::Direction;

/// Requests that ended, by listener, route and status.
const REQUESTS_TOTAL: &str = "wormway_http_requests_total";
/// Time from the request header to the end of the response, by route.
const REQUEST_DURATION: &str = "wormway_http_request_duration_seconds";
/// Connections passed on that ended, by listener, route and status.
const CONNECTIONS_TOTAL: &str = "wormway_l4_connections_total";
/// Bytes of the connections passed on, by listener, route and direction.
const BYTES_TOTAL: &str = "wormway_l4_bytes_total";
/// Datagrams that were lost for want of room, by listener, route and direction.
const DATAGRAMS_LOST_TOTAL: &str = "wormway_l4_datagrams_lost_total";
/// Attempts at the targets of the upstreams, by upstream and result.
const UPSTREAM_REQUESTS_TOTAL: &str = "wormway_upstream_requests_total";
/// Requests turned away by the rate limit of their route, by route.
const RATE_LIMITED_TOTAL: &str = "wormway_rate_limited_total";

/// Registers the help text of every gateway metric.
pub(crate) fn describe() {
    describe_counter!(
        REQUESTS_TOTAL,
        "HTTP requests that ended, by listener, route (empty without one) and status (499 when the client left before the response)."
    );
    describe_histogram!(
        REQUEST_DURATION,
        "Seconds from the request header to the end of the response, by route (empty without one)."
    );
    describe_counter!(
        CONNECTIONS_TOTAL,
        "Connections and flows of datagrams passed on that ended, by listener, route (empty without one) and status, which says how they went as for HTTP: 200 when the upstream was reached."
    );
    describe_counter!(
        BYTES_TOTAL,
        "Bytes of the connections and flows of datagrams passed on, by listener, route and direction: in, from the clients, or out, to them."
    );
    describe_counter!(
        DATAGRAMS_LOST_TOTAL,
        "Datagrams that were not sent on because the system had no room for them, by listener, route and direction."
    );
    describe_counter!(
        UPSTREAM_REQUESTS_TOTAL,
        "Attempts at the targets of the upstreams, retries included, by upstream and result: ok, or timeout or error when the target failed."
    );
    describe_counter!(
        RATE_LIMITED_TOTAL,
        "Requests answered with 429 because the rate limit of their route was reached, by route."
    );
}

/// Statuses whose counters [`ByStatus`] keeps, in order; the others are looked up in the
/// registry every time.
const KEPT_STATUSES: [u16; 22] = [
    200, 201, 204, 206, 301, 302, 304, 307, 308, 400, 401, 403, 404, 405, 408, 413, 429, 499, 500,
    502, 503, 504,
];
/// Results of the attempts at targets.
const RESULTS: [&str; 3] = ["ok", "timeout", "error"];

/// Counters by status that keep the handles they take from the registry, so that counting
/// neither looks them up nor allocates their labels again.
struct ByStatus([OnceLock<Counter>; KEPT_STATUSES.len()]);

impl ByStatus {
    /// Counters that nothing was counted by yet.
    const fn new() -> Self {
        Self([const { OnceLock::new() }; KEPT_STATUSES.len()])
    }

    /// Counts one with `status`, by the counter that `look_up` finds.
    fn count(&self, status: u16, look_up: impl Fn(u16) -> Counter) {
        match KEPT_STATUSES.binary_search(&status) {
            Ok(index) => self.0[index].get_or_init(|| look_up(status)).increment(1),
            Err(_) => look_up(status).increment(1),
        }
    }
}

/// The request metrics of one route, or of the requests that matched no route, on one listener.
/// It keeps the handles it takes from the registry.
pub(crate) struct RequestMetrics {
    /// The listener.
    listener: Name,
    /// The route, `None` for the requests that matched none.
    route: Option<Name>,
    /// Counters of the requests.
    requests: ByStatus,
    /// Time to the end of the response.
    duration: OnceLock<Histogram>,
}

impl RequestMetrics {
    /// The metrics of `route` on `listener`; `route` is `None` for the requests that matched no
    /// route.
    pub(crate) fn new(listener: Name, route: Option<Name>) -> Self {
        Self {
            listener,
            route,
            requests: ByStatus::new(),
            duration: OnceLock::new(),
        }
    }

    /// Returns the listener.
    pub(crate) fn listener(&self) -> &Name {
        &self.listener
    }

    /// Counts a request that ended with `status` after `duration`.
    pub(crate) fn record(&self, status: u16, duration: Duration) {
        self.requests.count(status, |status| {
            counter!(
                REQUESTS_TOTAL,
                "listener" => self.listener.to_string(),
                "route" => label(self.route.as_ref()),
                "status" => status.to_string()
            )
        });
        self.duration
            .get_or_init(|| histogram!(REQUEST_DURATION, "route" => label(self.route.as_ref())))
            .record(duration.as_secs_f64());
    }
}

/// The metrics of the connections that one route passes on, or of those that matched no route,
/// on one listener. It keeps the handles it takes from the registry.
pub(crate) struct ConnectionMetrics {
    /// The listener.
    listener: Name,
    /// The route, `None` for the connections that matched none.
    route: Option<Name>,
    /// Counters of the connections.
    connections: ByStatus,
    /// Counters of the bytes, from the clients and to them.
    bytes: [OnceLock<Counter>; 2],
    /// Counters of the datagrams lost, from the clients and to them.
    lost: [OnceLock<Counter>; 2],
}

impl ConnectionMetrics {
    /// The metrics of `route` on `listener`; `route` is `None` for the connections that matched
    /// no route.
    pub(crate) fn new(listener: Name, route: Option<Name>) -> Self {
        Self {
            listener,
            route,
            connections: ByStatus::new(),
            bytes: [const { OnceLock::new() }; 2],
            lost: [const { OnceLock::new() }; 2],
        }
    }

    /// Returns the listener.
    pub(crate) fn listener(&self) -> &Name {
        &self.listener
    }

    /// Counts a connection that ended with `status`.
    pub(crate) fn record(&self, status: u16) {
        self.connections.count(status, |status| {
            counter!(
                CONNECTIONS_TOTAL,
                "listener" => self.listener.to_string(),
                "route" => label(self.route.as_ref()),
                "status" => status.to_string()
            )
        });
    }

    /// Counts `bytes` that went `direction`.
    pub(crate) fn pass(&self, direction: Direction, bytes: usize) {
        self.by_direction(&self.bytes, BYTES_TOTAL, direction)
            .increment(bytes as u64);
    }

    /// Counts a datagram that should have gone `direction` but was lost.
    pub(crate) fn lose(&self, direction: Direction) {
        self.by_direction(&self.lost, DATAGRAMS_LOST_TOTAL, direction)
            .increment(1);
    }

    /// Returns the counter of metric `name` for `direction`, kept in `handles`.
    fn by_direction<'a>(
        &self,
        handles: &'a [OnceLock<Counter>; 2],
        name: &'static str,
        direction: Direction,
    ) -> &'a Counter {
        let (index, label_value) = match direction {
            Direction::Up => (0, "in"),
            Direction::Down => (1, "out"),
        };
        handles[index].get_or_init(|| {
            counter!(
                name,
                "listener" => self.listener.to_string(),
                "route" => label(self.route.as_ref()),
                "direction" => label_value
            )
        })
    }
}

/// Returns the label of `route`: empty for what matched none.
fn label(route: Option<&Name>) -> String {
    route.map(Name::to_string).unwrap_or_default()
}

/// The metrics of the attempts at the targets of one upstream, which keep their handles as
/// [`RequestMetrics`] does.
pub(crate) struct AttemptMetrics {
    /// The upstream.
    upstream: Name,
    /// Counters of the attempts, by result in [`RESULTS`].
    attempts: [OnceLock<Counter>; RESULTS.len()],
}

impl AttemptMetrics {
    /// The metrics of the attempts at the targets of `upstream`.
    pub(crate) fn new(upstream: Name) -> Self {
        Self {
            upstream,
            attempts: [const { OnceLock::new() }; RESULTS.len()],
        }
    }

    /// Counts an attempt that ended with `result`: `ok`, `timeout` or `error`.
    pub(crate) fn record(&self, result: &'static str) {
        let attempts = || counter!(UPSTREAM_REQUESTS_TOTAL, "upstream" => self.upstream.to_string(), "result" => result);
        match RESULTS.iter().position(|known| *known == result) {
            Some(index) => self.attempts[index].get_or_init(attempts).increment(1),
            None => attempts().increment(1),
        }
    }
}

/// Counts a request of `route` that its rate limit turned away.
pub(crate) fn rate_limited(route: &Name) {
    counter!(RATE_LIMITED_TOTAL, "route" => route.to_string()).increment(1);
}
