//! Tunnels, at both ends: the machines that have signed in for outbounds, the tunnels that this one
//! makes, and what others need to make one.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use wormway_core::config::{Name, PublicHost};
use wormway_core::time::rfc3339;
use wormway_runtime::{
    AgentReport, AgentState, CrewReport, InviteLink, InviteReport, TunnelReport, TunnelState,
};

use super::Admin;
use super::error::ApiError;

/// What `GET /api/v1/status/tunnels` reports.
#[derive(Serialize)]
pub(crate) struct TunnelsResponse {
    /// The outbounds in effect that machines sign in for, in name order.
    outbounds: Vec<OutboundStatus>,
    /// The tunnels in effect that this machine makes, in name order.
    tunnels: Vec<TunnelStatus>,
}

/// An outbound that machines sign in for.
#[derive(Serialize)]
struct OutboundStatus {
    /// Its name.
    name: Name,
    /// The machines that have signed in, in the order in which they came.
    machines: Vec<MachineStatus>,
}

/// A machine that has signed in.
#[derive(Serialize)]
struct MachineStatus {
    /// What sets it apart from others that have signed in for the same outbound. It stays the same
    /// when it connects again.
    id: String,
    /// Its name; `null` if it has not told that.
    host: Option<String>,
    /// The version of its Wormway.
    version: String,
    /// Where it lets others get to.
    allow: Vec<String>,
    /// Whether it passes datagrams on.
    udp: bool,
    /// The address that it has connected from.
    address: String,
    /// What its connection goes over: `quic`, `tls` or `websocket`.
    over: String,
    /// When it has signed in, as an RFC 3339 timestamp in UTC.
    since: String,
    /// `up`, `silent` if it has not answered for a moment, so that nothing new goes there, or
    /// `leaving` if it only waits for what goes through it.
    state: &'static str,
    /// How long it takes to get there and back, in seconds; `null` if nobody knows.
    latency: Option<f64>,
    /// How many connections and ways for datagrams go through it.
    streams: usize,
    /// How many bytes have come from there.
    received: u64,
    /// How many bytes have gone there.
    sent: u64,
}

/// A tunnel that this machine makes.
#[derive(Serialize)]
struct TunnelStatus {
    /// Its name.
    name: Name,
    /// `up`, `down`, or `starting` as long as it has not been up and nothing has gone wrong.
    state: &'static str,
    /// Since when it is up or down, as an RFC 3339 timestamp in UTC; `null` while it starts.
    since: Option<String>,
    /// Why it is down; `null` when it is not.
    reason: Option<String>,
    /// The connection that carries it; `null` unless it is up.
    link: Option<LinkStatus>,
}

/// The connection of a tunnel that is up.
#[derive(Serialize)]
struct LinkStatus {
    /// The address that it goes to.
    address: String,
    /// What it goes over, how long it takes to get there and back, and what goes through it, as
    /// for a machine that has signed in.
    over: String,
    /// See `over`.
    latency: Option<f64>,
    /// See `over`.
    streams: usize,
    /// See `over`.
    received: u64,
    /// See `over`.
    sent: u64,
}

impl From<CrewReport> for OutboundStatus {
    /// Takes the report of the outbounds.
    fn from(report: CrewReport) -> Self {
        Self {
            name: report.outbound,
            machines: report.agents.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<AgentReport> for MachineStatus {
    /// Takes the report of the outbounds.
    fn from(report: AgentReport) -> Self {
        Self {
            id: report.id,
            host: report.host,
            version: report.version,
            allow: report.offers,
            udp: report.takes_datagrams,
            address: report.address.to_string(),
            over: report.carriage.to_string(),
            since: rfc3339(report.since),
            state: match report.state {
                AgentState::There => "up",
                AgentState::Silent => "silent",
                AgentState::Leaving => "leaving",
            },
            latency: report.latency.map(|latency| latency.as_secs_f64()),
            streams: report.streams,
            received: report.received,
            sent: report.sent,
        }
    }
}

impl From<TunnelReport> for TunnelStatus {
    /// Takes the report of the tunnel.
    fn from(report: TunnelReport) -> Self {
        let (state, since, reason, link) = match report.state {
            TunnelState::Starting => ("starting", None, None, None),
            TunnelState::Up(link) => {
                let status = LinkStatus {
                    address: link.address.to_string(),
                    over: link.carriage.to_string(),
                    latency: link.latency.map(|latency| latency.as_secs_f64()),
                    streams: link.streams,
                    received: link.received,
                    sent: link.sent,
                };
                ("up", Some(link.since), None, Some(status))
            }
            TunnelState::Down { since, problem } => ("down", Some(since), Some(problem), None),
        };
        Self {
            name: report.name,
            state,
            since: since.map(rfc3339),
            reason,
            link,
        }
    }
}

/// `GET /api/v1/status/tunnels`: the machines that have signed in for outbounds, and how the tunnels
/// are doing that this one makes.
pub(crate) async fn status(State(admin): State<Arc<Admin>>) -> Json<TunnelsResponse> {
    let tunnels = admin.server.tunnels().await;
    Json(TunnelsResponse {
        outbounds: admin.server.agents().into_iter().map(Into::into).collect(),
        tunnels: tunnels.into_iter().map(Into::into).collect(),
    })
}

/// The query of `GET /api/v1/outbounds/{name}/links`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinksParams {
    /// The host that leads to the listeners whose settings do not tell where machines reach them.
    /// Default: one that the configuration suggests, if it does.
    host: Option<PublicHost>,
}

/// What `GET /api/v1/outbounds/{name}/links` answers.
#[derive(Serialize)]
pub(crate) struct LinksResponse {
    /// The host that leads to the listeners whose settings do not tell; `null` if nobody knows
    /// any, in which case they are left out.
    host: Option<PublicHost>,
    /// The links that machines sign in with, one for each way into a listener for tunnels.
    links: Vec<MachineLink>,
}

/// A link that a machine signs in with, as `wormway agent` takes it.
#[derive(Serialize)]
struct MachineLink {
    /// The listener.
    listener: Name,
    /// What sets it apart from other ways into the same listener.
    name: String,
    /// The link, which holds the password.
    url: String,
}

impl From<InviteReport> for LinksResponse {
    /// Takes the report of what a machine needs.
    fn from(report: InviteReport) -> Self {
        Self {
            host: report.host,
            links: report.links.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<InviteLink> for MachineLink {
    /// Takes the report of the link.
    fn from(report: InviteLink) -> Self {
        let InviteLink {
            listener,
            name,
            url,
        } = report;
        Self {
            listener,
            name,
            url,
        }
    }
}

/// `GET /api/v1/outbounds/{name}/links`: the links that machines sign in for an outbound with.
pub(crate) async fn links(
    State(admin): State<Arc<Admin>>,
    name: Result<Path<Name>, PathRejection>,
    params: Result<Query<LinksParams>, QueryRejection>,
) -> Result<Json<LinksResponse>, ApiError> {
    let (Path(name), Query(params)) = (name?, params?);
    let snapshot = admin.server.snapshot();
    if !snapshot.config.outbounds.contains_key(&name) {
        return Err(ApiError::not_found(format!("outbounds.{name}")));
    }
    let report = admin.server.invite(&name, params.host.as_ref());
    let report = report.ok_or_else(|| {
        let problem = format!("outbounds.{name} is not one that machines sign in for");
        ApiError::new(StatusCode::CONFLICT, "not_a_tunnel", problem)
    })?;
    Ok(Json(report.into()))
}
