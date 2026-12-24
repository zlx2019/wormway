//! The groups of outbounds: how their members are doing, and looking at them on request.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Serialize;
use wormway_core::config::Name;
use wormway_core::time::rfc3339;
use wormway_runtime::{GroupReport, MemberReport, MemberState};

use super::Admin;
use super::error::ApiError;

/// What `GET /api/v1/status/outbounds` reports.
#[derive(Serialize)]
pub(crate) struct OutboundsResponse {
    /// The groups in effect, in name order.
    groups: Vec<GroupStatus>,
}

/// One group in the report.
#[derive(Serialize)]
pub(crate) struct GroupStatus {
    /// Name of the group.
    name: Name,
    /// Its members, in the order of the configuration.
    members: Vec<MemberStatus>,
}

/// One member of a group in the report.
#[derive(Serialize)]
struct MemberStatus {
    /// Name of the outbound.
    name: Name,
    /// `up`, `down`, or `unknown` as long as nobody has looked.
    state: &'static str,
    /// How long an answer took through it the last time, in seconds; `null` unless it is up.
    latency: Option<f64>,
    /// When somebody has looked last, as an RFC 3339 timestamp in UTC; `null` when nobody has.
    checked: Option<String>,
    /// Why it is down; `null` when it is not.
    reason: Option<String>,
    /// Whether everything goes through this one: always `false` for groups that spread it.
    picked: bool,
}

impl From<GroupReport> for GroupStatus {
    /// Takes the report of the outbounds.
    fn from(report: GroupReport) -> Self {
        Self {
            name: report.name,
            members: report.members.into_iter().map(MemberStatus::from).collect(),
        }
    }
}

impl From<MemberReport> for MemberStatus {
    /// Takes the report of the outbounds.
    fn from(report: MemberReport) -> Self {
        let (state, latency, reason) = match report.state {
            MemberState::Unknown => ("unknown", None, None),
            MemberState::Up(latency) => ("up", Some(latency.as_secs_f64()), None),
            MemberState::Down(reason) => ("down", None, Some(reason)),
        };
        Self {
            name: report.name,
            state,
            latency,
            checked: report.checked.map(rfc3339),
            reason,
            picked: report.is_picked,
        }
    }
}

/// `GET /api/v1/status/outbounds`: the groups in effect and how their members are doing.
pub(crate) async fn status(State(admin): State<Arc<Admin>>) -> Json<OutboundsResponse> {
    let groups = admin.server.groups().into_iter();
    Json(OutboundsResponse {
        groups: groups.map(Into::into).collect(),
    })
}

/// `POST /api/v1/outbounds/{name}/check`: looks at every member of a group, and answers with how
/// they are doing once all of that is done.
pub(crate) async fn check(
    State(admin): State<Arc<Admin>>,
    name: Result<Path<Name>, PathRejection>,
) -> Result<Json<GroupStatus>, ApiError> {
    let Path(name) = name?;
    let snapshot = admin.server.snapshot();
    if !snapshot.config.outbounds.contains_key(&name) {
        return Err(ApiError::not_found(format!("outbounds.{name}")));
    }
    let report = admin.server.look_at_group(&name).await.ok_or_else(|| {
        let problem = format!("outbounds.{name} is not a group");
        ApiError::new(StatusCode::CONFLICT, "not_a_group", problem)
    })?;
    Ok(Json(report.into()))
}
