//! Prometheus output of the metrics.

use std::fmt::Write;
use std::time::{Duration, UNIX_EPOCH};

use metrics_exporter_prometheus::{BuildError, PrometheusBuilder, PrometheusHandle};
use wormway_runtime::{
    AgentState, CertificateReport, ConsumerReport, CrewReport, GroupReport, MemberState,
    TargetState, TunnelReport, TunnelState, UpstreamReport,
};

/// Upper bounds of the buckets of every histogram, in seconds: from 5 milliseconds to a minute.
const BUCKETS: [f64; 13] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];

/// How often the samples of the histograms move into their buckets between scrapes.
const UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Renders the metrics of the process in the Prometheus text format.
#[derive(Clone)]
pub struct Metrics(PrometheusHandle);

impl Metrics {
    /// Installs the process-wide recorder that the `metrics` macros report to, and records the
    /// build information. Only one recorder can be installed per process. Run
    /// [`Metrics::keep_up`] next to it.
    pub fn install() -> Result<Self, MetricsError> {
        let handle = PrometheusBuilder::new()
            .set_buckets(&BUCKETS)
            .and_then(PrometheusBuilder::install_recorder)
            .map_err(MetricsError)?;
        metrics::describe_gauge!(
            "wormway_build_info",
            "Always 1, labeled with the Wormway version."
        );
        metrics::gauge!("wormway_build_info", "version" => env!("CARGO_PKG_VERSION")).set(1.0);
        Ok(Self(handle))
    }

    /// Creates a recorder that is not installed, so nothing reports to it. For tests.
    pub fn detached() -> Self {
        Self(PrometheusBuilder::new().build_recorder().handle())
    }

    /// Moves the samples of the histograms into their buckets every few seconds, so that they
    /// do not pile up in memory when nobody scrapes. Runs until its runtime stops.
    pub async fn keep_up(self) {
        let mut interval = tokio::time::interval(UPKEEP_INTERVAL);
        loop {
            interval.tick().await;
            self.0.run_upkeep();
        }
    }

    /// Returns the metrics in the Prometheus text format.
    pub fn render(&self) -> String {
        self.0.render()
    }
}

/// Writes the gauges of the state in effect in the Prometheus text format: whether each target
/// of `upstreams` gets requests, and when each of `certificates` expires. They are computed at
/// each scrape, so that targets and certificates that are gone leave no series behind. Names
/// and addresses need no escaping in label values.
pub(crate) fn write_state(
    out: &mut String,
    upstreams: &[UpstreamReport],
    certificates: &[CertificateReport],
) {
    if upstreams
        .iter()
        .any(|upstream| !upstream.targets.is_empty())
    {
        let name = "wormway_upstream_target_healthy";
        write_family(
            out,
            name,
            "gauge",
            "Whether a target of an upstream gets requests: 1 when its checks pass or it has none, 0 when the active checks failed or the passive checks took it out.",
        );
        for upstream in upstreams {
            for target in &upstream.targets {
                let healthy = u8::from(target.state == TargetState::Healthy);
                let (upstream, target) = (&upstream.name, &target.address);
                let _ = writeln!(
                    out,
                    "{name}{{upstream=\"{upstream}\",target=\"{target}\"}} {healthy}"
                );
            }
        }
        out.push('\n');
    }
    if !certificates.is_empty() {
        let name = "wormway_certificate_expiry_timestamp_seconds";
        write_family(
            out,
            name,
            "gauge",
            "When a certificate in effect expires, in seconds since the Unix epoch.",
        );
        for certificate in certificates {
            let expiry = certificate
                .not_after
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            let _ = writeln!(
                out,
                "{name}{{certificate=\"{}\"}} {expiry}",
                certificate.name
            );
        }
        out.push('\n');
    }
}

/// Returns a number for the state of a member of a group, if it has one.
type Reading = fn(&MemberState) -> Option<f64>;

/// Writes how the members of each of `groups` are doing in the Prometheus text format, as
/// [`write_state`] does.
pub(crate) fn write_groups(out: &mut String, groups: &[GroupReport]) {
    let families: [(&str, &str, Reading); 2] = [
        (
            "wormway_outbound_healthy",
            "Whether an outbound of a group works: 1 when it has answered or nobody has looked yet, 0 when it has not.",
            |state| Some(f64::from(u8::from(!matches!(state, MemberState::Down(_))))),
        ),
        (
            "wormway_outbound_latency_seconds",
            "How long an answer took the last time through an outbound of a group that works.",
            |state| match state {
                MemberState::Up(latency) => Some(latency.as_secs_f64()),
                _ => None,
            },
        ),
    ];
    for (name, help, number) in families {
        let numbers = groups.iter().flat_map(|group| {
            let members = group.members.iter();
            let numbers = members.filter_map(|member| Some((member, number(&member.state)?)));
            numbers.map(|(member, number)| (&group.name, &member.name, number))
        });
        let mut numbers = numbers.peekable();
        if numbers.peek().is_none() {
            continue;
        }
        write_family(out, name, "gauge", help);
        for (group, member, number) in numbers {
            let labels = format!("group=\"{group}\",outbound=\"{member}\"");
            let _ = writeln!(out, "{name}{{{labels}}} {number}");
        }
        out.push('\n');
    }
}

/// Returns a number for how a tunnel is doing, if it has one.
type Measure = fn(&TunnelState) -> Option<f64>;

/// Writes how many machines are there for each of `outbounds`, and how each of `tunnels` is doing, in
/// the Prometheus text format, as [`write_state`] does.
pub(crate) fn write_tunnels(out: &mut String, outbounds: &[CrewReport], tunnels: &[TunnelReport]) {
    if !outbounds.is_empty() {
        let name = "wormway_tunnel_machines";
        let help = "Machines that have signed in for an outbound and can be asked for connections.";
        write_family(out, name, "gauge", help);
        for CrewReport { outbound, agents } in outbounds {
            let there = agents
                .iter()
                .filter(|agent| agent.state == AgentState::There);
            let count = there.count();
            let _ = writeln!(out, "{name}{{outbound=\"{outbound}\"}} {count}");
        }
        out.push('\n');
    }
    let numbers: [(&str, &str, Measure); 2] = [
        (
            "wormway_tunnel_up",
            "Whether a tunnel that this machine makes is up: 1 if it is, 0 if not.",
            |state| Some(f64::from(u8::from(matches!(state, TunnelState::Up(_))))),
        ),
        (
            "wormway_tunnel_latency_seconds",
            "How long it takes to get to the other end of a tunnel that is up, and back.",
            |state| match state {
                TunnelState::Up(link) => Some(link.latency?.as_secs_f64()),
                _ => None,
            },
        ),
    ];
    for (name, help, number) in numbers {
        let numbers = tunnels.iter();
        let numbers = numbers.filter_map(|tunnel| Some((&tunnel.name, number(&tunnel.state)?)));
        let mut numbers = numbers.peekable();
        if numbers.peek().is_none() {
            continue;
        }
        write_family(out, name, "gauge", help);
        for (tunnel, number) in numbers {
            let _ = writeln!(out, "{name}{{tunnel=\"{tunnel}\"}} {number}");
        }
        out.push('\n');
    }
}

/// Returns a number of a consumer, if it has one.
type Number = fn(&ConsumerReport) -> Option<u64>;

/// Writes what each of `consumers` uses in the Prometheus text format, as [`write_state`] does.
pub(crate) fn write_consumers(out: &mut String, consumers: &[ConsumerReport]) {
    let families: [(&str, &str, &str, Number); 4] = [
        (
            "wormway_consumer_connections",
            "gauge",
            "Open connections of a consumer.",
            |consumer| Some(consumer.connections as u64),
        ),
        (
            "wormway_consumer_bytes_total",
            "counter",
            "Bytes both ways of a consumer.",
            |consumer| Some(consumer.total),
        ),
        (
            "wormway_consumer_used_bytes",
            "gauge",
            "Bytes both ways of a consumer in the period of its quota, or in the month without one.",
            |consumer| Some(consumer.used),
        ),
        (
            "wormway_consumer_quota_bytes",
            "gauge",
            "The most bytes that a consumer with a quota may use in its period.",
            |consumer| consumer.quota,
        ),
    ];
    for (name, kind, help, number) in families {
        let numbers = consumers.iter();
        let numbers = numbers.filter_map(|consumer| Some((&consumer.name, number(consumer)?)));
        let mut numbers = numbers.peekable();
        if numbers.peek().is_none() {
            continue;
        }
        write_family(out, name, kind, help);
        for (consumer, number) in numbers {
            let _ = writeln!(out, "{name}{{consumer=\"{consumer}\"}} {number}");
        }
        out.push('\n');
    }
}

/// Writes the help and type lines of `name`, a metric of this `kind`.
fn write_family(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// The recorder could not be installed, usually because another one already was.
#[derive(Debug, thiserror::Error)]
#[error("cannot install the metrics recorder")]
pub struct MetricsError(#[source] BuildError);

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use wormway_runtime::ConsumerState;

    use super::*;

    /// Metrics that no consumer has a number for are left out altogether.
    #[test]
    fn leaves_out_metrics_without_numbers() {
        let mut text = String::new();
        write_consumers(&mut text, &[]);
        assert_eq!(text, "");
        let consumer = ConsumerReport {
            name: "alice".parse().unwrap(),
            state: ConsumerState::Active,
            connections: 1,
            total: 2,
            used: 3,
            quota: None,
            since: SystemTime::now(),
            until: None,
        };
        write_consumers(&mut text, &[consumer]);
        assert_eq!(text.matches("# TYPE ").count(), 3, "{text}");
        assert!(!text.contains("quota_bytes"), "{text}");
    }
}
