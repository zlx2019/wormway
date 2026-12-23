//! What the consumers use: how each is doing, what went through by time, consumer and listener,
//! and new starts for quotas.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use wormway_core::config::{Name, Timestamp};
use wormway_core::time::rfc3339;
use wormway_runtime::{ConsumerReport, ConsumerState};

use super::Admin;
use super::error::ApiError;
use crate::store::{UsageGroup, UsageQuery, UsageSum};

/// How far back usage is added up unless the request says so: 30 days.
const DEFAULT_RANGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// The most seconds that days may start before or after those in UTC.
const MAX_OFFSET: i64 = 24 * 60 * 60;

/// What `GET /api/v1/status/consumers` reports.
#[derive(Serialize)]
pub(crate) struct ConsumersResponse {
    /// Every consumer in effect, in name order.
    consumers: Vec<ConsumerStatus>,
}

/// One consumer in the report. Times are RFC 3339 timestamps in UTC.
#[derive(Serialize)]
struct ConsumerStatus {
    /// Name of the consumer.
    name: Name,
    /// `active`, or why it may not come in: `turned_off`, `expired` or `used_up`.
    state: &'static str,
    /// Its open connections.
    connections: usize,
    /// The bytes both ways in the period of its quota, or in the month without one.
    used: u64,
    /// The most bytes that it may use in the period; `null` without a quota.
    quota: Option<u64>,
    /// When the period started; `null` for a quota that does not come back.
    since: Option<String>,
    /// When the next one starts; `null` for a quota that does not come back.
    until: Option<String>,
}

impl From<ConsumerReport> for ConsumerStatus {
    /// Takes the report of the account.
    fn from(report: ConsumerReport) -> Self {
        Self {
            name: report.name,
            state: match report.state {
                ConsumerState::Active => "active",
                ConsumerState::TurnedOff => "turned_off",
                ConsumerState::Expired => "expired",
                ConsumerState::UsedUp => "used_up",
            },
            connections: report.connections,
            used: report.used,
            quota: report.quota,
            since: (report.since > UNIX_EPOCH).then(|| rfc3339(report.since)),
            until: report.until.map(rfc3339),
        }
    }
}

/// `GET /api/v1/status/consumers`: whether each consumer may come in, and what it uses.
pub(crate) async fn consumers(State(admin): State<Arc<Admin>>) -> Json<ConsumersResponse> {
    let consumers = admin.server.consumers().into_iter();
    Json(ConsumersResponse {
        consumers: consumers.map(Into::into).collect(),
    })
}

/// `POST /api/v1/consumers/{name}/reset-quota`: has what a consumer has used in its period no
/// longer count towards its quota.
pub(crate) async fn reset_quota(
    State(admin): State<Arc<Admin>>,
    name: Result<Path<Name>, PathRejection>,
) -> Result<StatusCode, ApiError> {
    let Path(name) = name?;
    let reset = admin.server.reset_quota(&name).await;
    if reset.map_err(|error| ApiError::internal(&*error))? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found(format!("consumers.{name}")))
    }
}

/// The query of `GET /api/v1/usage`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UsageParams {
    /// The first moment. Default: 30 days before the last.
    since: Option<Timestamp>,
    /// The last moment. Default: now.
    until: Option<Timestamp>,
    /// What to add up by. Default: the day.
    #[serde(default)]
    group: Group,
    /// The seconds that the days and months start before those in UTC, such as 28800 for UTC+8.
    /// Default: 0.
    #[serde(default)]
    offset: i64,
    /// Only what this consumer has used, or clients that nobody knows if it is empty. Default:
    /// everybody.
    consumer: Option<String>,
    /// Only what went through this listener. Default: all.
    listener: Option<String>,
}

/// What usage can be added up by.
#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Group {
    /// The hour.
    Hour,
    /// The day.
    #[default]
    Day,
    /// The month.
    Month,
    /// The consumer.
    Consumer,
    /// The listener.
    Listener,
}

/// What `GET /api/v1/usage` answers.
#[derive(Serialize)]
pub(crate) struct UsageResponse {
    /// The first moment, as an RFC 3339 timestamp in UTC.
    since: String,
    /// The last moment.
    until: String,
    /// What was used, in the order of what it is added up by. Hours, days and months without any
    /// are left out.
    usage: Vec<Usage>,
}

/// What was used.
#[derive(Serialize)]
struct Usage {
    /// What it is added up by.
    #[serde(flatten)]
    of: Of,
    /// The bytes from the clients.
    upload: u64,
    /// The bytes to them.
    download: u64,
    /// The connections, or the requests over HTTP.
    connections: u64,
}

/// What usage is added up by.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Of {
    /// When the hour, the day or the month started.
    Time(String),
    /// The consumer; `null` for clients that nobody knows.
    Consumer(Option<String>),
    /// The listener.
    Listener(String),
}

impl Usage {
    /// Takes what the database has added up by `group`.
    fn new(group: Group, sum: UsageSum) -> Self {
        let UsageSum { time, used } = sum;
        Self {
            of: match group {
                Group::Hour | Group::Day | Group::Month => Of::Time(rfc3339(time)),
                Group::Consumer => {
                    Of::Consumer(Some(used.consumer).filter(|name| !name.is_empty()))
                }
                Group::Listener => Of::Listener(used.listener),
            },
            upload: used.upload,
            download: used.download,
            connections: used.connections,
        }
    }
}

/// `GET /api/v1/usage`: what went through, added up by the hour, the day, the month, the consumer
/// or the listener. What is older than some weeks is known by the day only.
pub(crate) async fn usage(
    State(admin): State<Arc<Admin>>,
    params: Result<Query<UsageParams>, QueryRejection>,
) -> Result<Json<UsageResponse>, ApiError> {
    let Query(params) = params?;
    if params.offset.abs() > MAX_OFFSET {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the offset must be a day at most",
        ));
    }
    let until = params.until.map_or_else(SystemTime::now, Timestamp::time);
    let since = match params.since {
        Some(since) => since.time(),
        None => until.checked_sub(DEFAULT_RANGE).unwrap_or(UNIX_EPOCH),
    };
    let group = params.group;
    let query = UsageQuery {
        since,
        until,
        group: match group {
            Group::Hour => UsageGroup::Hour,
            Group::Day => UsageGroup::Day,
            Group::Month => UsageGroup::Month,
            Group::Consumer => UsageGroup::Consumer,
            Group::Listener => UsageGroup::Listener,
        },
        offset: params.offset,
        consumer: params.consumer,
        listener: params.listener,
    };
    admin.server.save_usage().await;
    let sums = admin.store.usage(&query).await?.into_iter();
    Ok(Json(UsageResponse {
        since: rfc3339(since),
        until: rfc3339(until),
        usage: sums.map(|sum| Usage::new(group, sum)).collect(),
    }))
}
