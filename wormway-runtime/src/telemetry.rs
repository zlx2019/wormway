//! Metrics recorded by the runtime. They go to the process-wide recorder, if one is installed.

use metrics::{Counter, Gauge, counter, describe_counter, describe_gauge, gauge};
use wormway_core::config::Name;

/// Connections accepted, by listener.
const CONNECTIONS_TOTAL: &str = "wormway_connections_total";
/// Connections closed before their protocol started, by listener and reason.
const CONNECTIONS_REFUSED_TOTAL: &str = "wormway_connections_refused_total";
/// Connections open, by listener.
const CONNECTIONS_ACTIVE: &str = "wormway_connections_active";
/// Configuration changes, by result.
const CONFIG_APPLIES_TOTAL: &str = "wormway_config_applies_total";

/// Registers the help text of every runtime metric.
pub(crate) fn describe() {
    describe_counter!(
        CONNECTIONS_TOTAL,
        "Connections accepted, by listener; with UDP, flows started or refused."
    );
    describe_counter!(
        CONNECTIONS_REFUSED_TOTAL,
        "Connections closed before their protocol started, by listener and reason (access: refused by the access rules, max_connections: too many at once, proxy_protocol: no valid PROXY protocol header); with UDP, datagrams dropped that would have started a flow."
    );
    describe_gauge!(
        CONNECTIONS_ACTIVE,
        "Connections open, by listener; with UDP, flows."
    );
    describe_counter!(
        CONFIG_APPLIES_TOTAL,
        "Configuration changes, by result (ok or error)."
    );
}

/// Handles to the connection metrics of one listener, looked up once instead of per
/// connection.
pub(crate) struct ConnectionMetrics {
    /// Counts the connections accepted.
    pub(crate) accepted: Counter,
    /// Tracks the connections open.
    pub(crate) active: Gauge,
    /// Counts those refused by the access rules.
    pub(crate) denied: Counter,
    /// Counts those refused because there were too many already.
    pub(crate) full: Counter,
    /// Counts those of trusted proxies without a valid PROXY protocol header.
    pub(crate) unannounced: Counter,
}

impl ConnectionMetrics {
    /// Looks up the metrics of `listener`.
    pub(crate) fn new(listener: &Name) -> Self {
        let label = || listener.to_string();
        let refused =
            |reason| counter!(CONNECTIONS_REFUSED_TOTAL, "listener" => label(), "reason" => reason);
        Self {
            accepted: counter!(CONNECTIONS_TOTAL, "listener" => label()),
            active: gauge!(CONNECTIONS_ACTIVE, "listener" => label()),
            denied: refused("access"),
            full: refused("max_connections"),
            unannounced: refused("proxy_protocol"),
        }
    }
}

/// Counts one configuration change that succeeded or failed.
pub(crate) fn config_applied(ok: bool) {
    let result = if ok { "ok" } else { "error" };
    counter!(CONFIG_APPLIES_TOTAL, "result" => result).increment(1);
}
