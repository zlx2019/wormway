//! The connections that are open: those that the proxies and the listeners without HTTP pass on,
//! and an end to them on request.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use wormway_core::config::{Name, Transport};
use wormway_core::time::rfc3339;
use wormway_runtime::{ConnectionFilter, ConnectionReport, Way};

use super::Admin;
use super::error::ApiError;

/// How many connections an answer holds unless the request says so.
const DEFAULT_LIMIT: usize = 100;
/// The most connections that an answer holds.
const MAX_LIMIT: usize = 10_000;

/// The query of `GET /api/v1/connections`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListParams {
    /// Those of this consumer only, or of clients that nobody knows if it is empty.
    consumer: Option<String>,
    /// Those on this listener only.
    listener: Option<String>,
    /// How many to return at most, the latest ones. Default: 100.
    limit: Option<usize>,
}

/// The query of `DELETE /api/v1/connections`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CloseParams {
    /// Those of this consumer only, or of clients that nobody knows if it is empty.
    consumer: Option<String>,
    /// Those on this listener only.
    listener: Option<String>,
}

/// What `GET /api/v1/connections` answers.
#[derive(Serialize)]
pub(crate) struct ConnectionsResponse {
    /// How many there are, those included that the answer leaves out.
    total: usize,
    /// The latest of them, the latest one first.
    connections: Vec<OpenConnection>,
}

/// One connection in the answer.
#[derive(Serialize)]
struct OpenConnection {
    /// Its ID, which no other connection ever has.
    id: u64,
    /// When it was opened, as an RFC 3339 timestamp in UTC.
    since: String,
    /// The listener that the client has connected to.
    listener: Name,
    /// The protocol that it speaks there, such as `SOCKS5` or `TLS`.
    protocol: &'static str,
    /// `tcp`, or `udp` for what the client exchanges with one destination.
    transport: Transport,
    /// The client: its address, with its port if that is known.
    client: String,
    /// The consumer that it is; `null` if nobody knows.
    consumer: Option<Name>,
    /// Where it wants to go; `null` if it has not said so.
    destination: Option<String>,
    /// The rule that decided where it goes; `null` if none matches, or on the gateway.
    rule: Option<Name>,
    /// The outbound that the rule leads to; `null` on the gateway.
    outbound: Option<Name>,
    /// The route that decided where it goes; `null` on proxies.
    route: Option<Name>,
    /// The upstream that the route leads to; `null` on proxies.
    upstream: Option<Name>,
    /// The address that it goes to.
    target: Option<String>,
    /// The bytes from the client so far.
    upload: u64,
    /// The bytes to it.
    download: u64,
}

impl From<ConnectionReport> for OpenConnection {
    /// Takes the report of the services.
    fn from(report: ConnectionReport) -> Self {
        let (rule, outbound, route, upstream) = match report.way {
            Way::Proxy { rule, outbound } => (rule, Some(outbound), None, None),
            Way::Gateway { route, upstream } => (None, None, Some(route), Some(upstream)),
        };
        Self {
            id: report.id,
            since: rfc3339(report.since),
            listener: report.listener,
            protocol: report.protocol,
            transport: report.transport,
            client: shown(report.client),
            consumer: report.consumer,
            destination: report.destination,
            rule,
            outbound,
            route,
            upstream,
            target: report.target,
            upload: report.up,
            download: report.down,
        }
    }
}

/// Returns how `client` is shown: without a port if that is not known, as with web servers in front
/// that only tell its address.
fn shown(client: SocketAddr) -> String {
    match client.port() {
        0 => client.ip().to_string(),
        _ => client.to_string(),
    }
}

/// `GET /api/v1/connections`: the connections that are open, of a consumer or on a listener if the
/// request says so.
pub(crate) async fn list(
    State(admin): State<Arc<Admin>>,
    params: Result<Query<ListParams>, QueryRejection>,
) -> Result<Json<ConnectionsResponse>, ApiError> {
    let Query(params) = params?;
    let filter = ConnectionFilter {
        listener: params.listener,
        consumer: params.consumer,
    };
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
    let (total, reports) = admin.server.connections().report(&filter, limit);
    Ok(Json(ConnectionsResponse {
        total,
        connections: reports.into_iter().map(Into::into).collect(),
    }))
}

/// `DELETE /api/v1/connections/{id}`: ends a connection.
pub(crate) async fn close(
    State(admin): State<Arc<Admin>>,
    id: Result<Path<u64>, PathRejection>,
) -> Result<StatusCode, ApiError> {
    let Path(id) = id?;
    if admin.server.connections().close(id) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found(format!("connection {id}")))
    }
}

/// `DELETE /api/v1/connections`: ends every connection, or those of a consumer or on a listener if
/// the request says so.
pub(crate) async fn close_all(
    State(admin): State<Arc<Admin>>,
    params: Result<Query<CloseParams>, QueryRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Query(params) = params?;
    let closed = admin.server.connections().close_all(&ConnectionFilter {
        listener: params.listener,
        consumer: params.consumer,
    });
    Ok(Json(serde_json::json!({ "closed": closed })))
}
