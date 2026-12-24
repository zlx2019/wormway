//! What consumers need to get in: links to the listeners, and where their apps fetch them.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use serde::{Deserialize, Serialize};
use wormway_core::config::{Name, Protocol, PublicHost};
use wormway_runtime::{LinkReport, QrCode, ShareReport, SubscriptionReport};

use super::Admin;
use super::error::ApiError;

/// The query of `GET /api/v1/consumers/{name}/links`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinksParams {
    /// The host that leads to the listeners whose settings do not tell where clients reach them.
    /// Default: one that the configuration suggests, if it does.
    host: Option<PublicHost>,
}

/// What `GET /api/v1/consumers/{name}/links` answers.
#[derive(Serialize)]
pub(crate) struct LinksResponse {
    /// The host that leads to the listeners whose settings do not tell; `null` if nobody knows
    /// any, in which case they are left out.
    host: Option<PublicHost>,
    /// Where the apps of the consumer fetch everything, for each route with a subscription, in name
    /// order.
    subscriptions: Vec<SubscriptionLink>,
    /// The links to the listeners that it may use, in name order.
    links: Vec<ListenerLink>,
}

/// Where apps fetch what a consumer needs.
#[derive(Serialize)]
struct SubscriptionLink {
    /// The route with the subscription.
    route: Name,
    /// The address, which is as secret as the password.
    url: String,
    /// The address for a phone to read; `null` if it is too long for that.
    code: Option<Code>,
}

/// A link to a listener with all that an app needs to use it.
#[derive(Serialize)]
struct ListenerLink {
    /// The listener.
    listener: Name,
    /// The protocol that it speaks.
    protocol: Protocol,
    /// What apps call it.
    name: String,
    /// The link, which holds the password.
    url: String,
    /// The link for a phone to read; `null` if it is too long for that.
    code: Option<Code>,
}

/// A QR code as a drawing.
#[derive(Serialize)]
struct Code {
    /// How many units it is wide and high, with the light border that readers need.
    size: usize,
    /// The dark parts as the path of an SVG image, on a light ground.
    path: String,
}

impl From<ShareReport> for LinksResponse {
    /// Takes the report of what the consumer needs.
    fn from(report: ShareReport) -> Self {
        let subscriptions = report.subscriptions.into_iter();
        Self {
            host: report.host,
            subscriptions: subscriptions.map(Into::into).collect(),
            links: report.links.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<SubscriptionReport> for SubscriptionLink {
    /// Takes the report of the subscription.
    fn from(report: SubscriptionReport) -> Self {
        Self {
            route: report.route,
            url: report.url,
            code: report.code.map(Into::into),
        }
    }
}

impl From<LinkReport> for ListenerLink {
    /// Takes the report of the link.
    fn from(report: LinkReport) -> Self {
        Self {
            listener: report.listener,
            protocol: report.protocol,
            name: report.name,
            url: report.url,
            code: report.code.map(Into::into),
        }
    }
}

impl From<QrCode> for Code {
    /// Takes the drawing.
    fn from(code: QrCode) -> Self {
        let QrCode { size, path } = code;
        Self { size, path }
    }
}

/// `GET /api/v1/consumers/{name}/links`: the links that a consumer gets in with, and the addresses
/// where its apps fetch them.
pub(crate) async fn links(
    State(admin): State<Arc<Admin>>,
    name: Result<Path<Name>, PathRejection>,
    params: Result<Query<LinksParams>, QueryRejection>,
) -> Result<Json<LinksResponse>, ApiError> {
    let (Path(name), Query(params)) = (name?, params?);
    let report = admin.server.share(&name, params.host.as_ref());
    let report = report.ok_or_else(|| ApiError::not_found(format!("consumers.{name}")))?;
    Ok(Json(report.into()))
}
