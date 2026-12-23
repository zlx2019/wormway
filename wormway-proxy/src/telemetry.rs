//! Metrics of the proxies. They go to the process-wide recorder, if one is installed.

use std::time::Duration;

use metrics::{Counter, Histogram, counter, describe_counter, describe_histogram, histogram};
use wormway_core::config::Name;
use wormway_runtime::Direction;

/// What clients asked for, by listener, outbound and status.
const REQUESTS_TOTAL: &str = "wormway_proxy_requests_total";
/// Bytes to destinations and back, by listener and direction.
const BYTES_TOTAL: &str = "wormway_proxy_bytes_total";
/// Time it took to get to destinations, by listener.
const CONNECT_DURATION: &str = "wormway_proxy_connect_duration_seconds";

/// Registers the help text of every metric of the proxies.
pub(crate) fn describe() {
    describe_counter!(
        REQUESTS_TOTAL,
        "Connections and plain HTTP requests through the proxies that ended, by listener, outbound (empty when they did not get that far) and status, which says how they went as for HTTP: 200 for a connection to its destination."
    );
    describe_counter!(
        BYTES_TOTAL,
        "Bytes through the proxies, by listener and direction: in, from the clients, or out, to them."
    );
    describe_histogram!(
        CONNECT_DURATION,
        "Seconds it took to look up destinations and to connect to them, by listener."
    );
}

/// The metrics of one listener. It keeps the handles that are used for every piece.
pub(crate) struct ListenerMetrics {
    /// The listener.
    listener: Name,
    /// Counters of the bytes from the clients, and of those to them.
    bytes: [Counter; 2],
    /// The time to connect.
    connect_duration: Histogram,
}

impl ListenerMetrics {
    /// The metrics of `listener`.
    pub(crate) fn new(listener: Name) -> Self {
        let bytes = |direction: &'static str| counter!(BYTES_TOTAL, "listener" => listener.to_string(), "direction" => direction);
        Self {
            bytes: [bytes("in"), bytes("out")],
            connect_duration: histogram!(CONNECT_DURATION, "listener" => listener.to_string()),
            listener,
        }
    }

    /// Counts what a client asked for, which ended with `status` and went to `outbound`, if it
    /// got that far.
    pub(crate) fn record(&self, outbound: Option<&Name>, status: u16) {
        counter!(
            REQUESTS_TOTAL,
            "listener" => self.listener.to_string(),
            "outbound" => outbound.map(Name::to_string).unwrap_or_default(),
            "status" => status.to_string()
        )
        .increment(1);
    }

    /// Counts `bytes` that went `direction`.
    pub(crate) fn pass(&self, direction: Direction, bytes: usize) {
        let [up, down] = &self.bytes;
        match direction {
            Direction::Up => up,
            Direction::Down => down,
        }
        .increment(bytes as u64);
    }

    /// Notes that it took `duration` to get to a destination.
    pub(crate) fn connected(&self, duration: Duration) {
        self.connect_duration.record(duration.as_secs_f64());
    }
}
