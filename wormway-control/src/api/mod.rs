//! The Admin API: status, configuration, entities, usage, connections and metrics over HTTP,
//! behind a bearer token.

mod auth;
mod certificates;
mod config;
mod connections;
mod credentials;
mod entity;
mod error;
mod groups;
mod links;
mod status;
mod tunnels;
mod usage;

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{delete, get, post, put};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use wormway_core::config::ConfigSource;
use wormway_runtime::Server;

use crate::prometheus::Metrics;
use crate::store::{Store, StoreError};
use crate::token::AdminToken;
use error::ApiError;

/// State of the Admin API.
pub struct Admin {
    /// The server whose configuration the API reads and changes.
    server: Arc<Server>,
    /// Saved versions of the dynamic settings.
    store: Store,
    /// Token that requests must present.
    token: AdminToken,
    /// Output of `/metrics`.
    metrics: Metrics,
    /// ID of this instance.
    instance: String,
    /// When the API started, for the uptime.
    started: Instant,
    /// Saved version in effect. Changes hold the lock from start to end, so they do not
    /// overlap.
    current: Mutex<Option<i64>>,
}

impl Admin {
    /// Creates the API for `server`. In database mode the newest saved version must be the one
    /// the server runs.
    pub async fn new(
        server: Arc<Server>,
        store: Store,
        token: AdminToken,
        metrics: Metrics,
    ) -> Result<Arc<Self>, StoreError> {
        let instance = store.instance_id().await?;
        let current = match server.snapshot().config.config.source {
            ConfigSource::Db => store.latest_version().await?.map(|(version, _)| version.id),
            ConfigSource::File => None,
        };
        Ok(Arc::new(Self {
            server,
            store,
            token,
            metrics,
            instance,
            started: Instant::now(),
            current: Mutex::new(current),
        }))
    }

    /// Returns the routes of the API, and of the dashboard with the `ui` feature. Everything
    /// except `/healthz` and the dashboard files needs the token.
    pub fn router(self: &Arc<Self>) -> Router {
        let protected = Router::new()
            .route("/api/v1/status", get(status::status))
            .route("/api/v1/status/upstreams", get(status::upstreams))
            .route("/api/v1/status/outbounds", get(groups::status))
            .route("/api/v1/status/tunnels", get(tunnels::status))
            .route("/api/v1/status/certificates", get(certificates::status))
            .route("/api/v1/status/consumers", get(usage::consumers))
            .route("/api/v1/stats", get(status::stats))
            .route("/api/v1/usage", get(usage::usage))
            .route(
                "/api/v1/connections",
                get(connections::list).delete(connections::close_all),
            )
            .route("/api/v1/connections/{id}", delete(connections::close))
            .route("/api/v1/config", get(config::show).put(config::replace))
            .route("/api/v1/config/validate", post(config::validate))
            .route("/api/v1/config/versions", get(config::versions))
            .route("/api/v1/config/versions/{id}", get(config::version))
            .route(
                "/api/v1/config/versions/{id}/rollback",
                post(config::rollback),
            )
            .route(
                "/api/v1/certificates/{name}/renew",
                post(certificates::renew),
            )
            .route("/api/v1/outbounds/{name}/check", post(groups::check))
            .route("/api/v1/outbounds/{name}/links", get(tunnels::links))
            .route(
                "/api/v1/consumers/{name}/password",
                put(credentials::set_password),
            )
            .route(
                "/api/v1/consumers/{name}/api-keys",
                post(credentials::add_api_key),
            )
            .route(
                "/api/v1/consumers/{name}/reset-quota",
                post(usage::reset_quota),
            )
            .route("/api/v1/consumers/{name}/links", get(links::links))
            .route("/metrics", get(status::metrics));
        let protected = entity::routes(protected).route_layer(middleware::from_fn_with_state(
            self.clone(),
            auth::authorize,
        ));
        let router = Router::new()
            .route("/healthz", get(status::healthz))
            .merge(protected);
        #[cfg(feature = "ui")]
        let router = router.merge(crate::ui::routes::<crate::ui::Dist, _>());
        router
            .fallback(error::not_found)
            .method_not_allowed_fallback(error::method_not_allowed)
            .with_state(self.clone())
    }

    /// Refuses changes when the dynamic settings come from the configuration file.
    fn require_database_source(&self) -> Result<(), ApiError> {
        match self.server.snapshot().config.config.source {
            ConfigSource::Db => Ok(()),
            ConfigSource::File => Err(ApiError::new(
                StatusCode::CONFLICT,
                "read_only",
                "the dynamic settings come from the configuration file (config.source = \"file\"): \
                 edit the file and send SIGHUP",
            )),
        }
    }
}

/// Serves the Admin API on `listener` until `shutdown` completes, then lets the requests in
/// progress finish.
pub async fn serve(
    listener: TcpListener,
    admin: Arc<Admin>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    axum::serve(listener, admin.router())
        .with_graceful_shutdown(shutdown)
        .await
}
