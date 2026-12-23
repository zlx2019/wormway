//! A running service together with what is needed to drain it.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};
use wormway_core::config::{Listener, Name};
use wormway_core::net::{AccessList, IpSet};

use crate::proxy_protocol;
use crate::service::{Connection, Service, Shutdown};
use crate::telemetry::ConnectionMetrics;

/// A service, the connections it serves and the signals that end them.
pub(crate) struct Host {
    /// Listener the service was built for, for logs.
    name: Name,
    /// The protocol service.
    service: Arc<dyn Service>,
    /// Turns `true` when draining starts.
    shutdown: watch::Sender<bool>,
    /// Tasks of the connections being served.
    connections: TaskTracker,
    /// Ends the connections that outlive the shutdown timeout.
    kill: CancellationToken,
    /// Who may connect.
    door: Arc<Door>,
}

/// Who may connect to a listener, and whom it believes about the addresses of clients.
struct Door {
    /// Listener, for logs.
    listener: Name,
    /// The proxies whose connections start with a PROXY protocol header, if any do.
    announced: IpSet,
    /// The addresses let through.
    access: AccessList,
    /// Counts the connections.
    metrics: ConnectionMetrics,
}

impl Door {
    /// Takes the rules of `listener`, called `name`.
    fn new(name: Name, listener: &Listener) -> Self {
        let announced = if listener.proxy_protocol() {
            IpSet::new(&listener.trusted_proxies)
        } else {
            IpSet::default()
        };
        Self {
            announced,
            access: listener.access.list(),
            metrics: ConnectionMetrics::new(&name),
            listener: name,
        }
    }

    /// Whether the client of `conn` may connect. Counts it if not.
    fn admits(&self, conn: &Connection) -> bool {
        let admitted = self.access.admits(conn.peer.ip());
        if !admitted {
            self.metrics.denied.increment(1);
            debug!(listener = %self.listener, peer = %conn.peer, "refused by the access rules");
        }
        admitted
    }

    /// Reads the PROXY protocol header of `conn`, which comes from a trusted proxy, and returns
    /// the connection with the address of the client, or `None` if there is no valid header.
    async fn announce(&self, mut conn: Connection) -> Option<Connection> {
        match proxy_protocol::read(&mut conn.stream).await {
            Ok(Some(client)) => {
                conn.proxy = Some(std::mem::replace(&mut conn.peer, client));
                Some(conn)
            }
            Ok(None) => Some(conn),
            Err(error) => {
                self.metrics.unannounced.increment(1);
                debug!(listener = %self.listener, peer = %conn.peer, "closing a connection: {error}");
                None
            }
        }
    }
}

impl Host {
    /// Wraps a newly built service of `listener`, called `name`.
    pub(crate) fn new(name: Name, listener: &Listener, service: Arc<dyn Service>) -> Self {
        Self {
            door: Arc::new(Door::new(name.clone(), listener)),
            name,
            service,
            shutdown: watch::channel(false).0,
            connections: TaskTracker::new(),
            kill: CancellationToken::new(),
        }
    }

    /// Serves `conn` in a tracked task on the current runtime, if its client may connect.
    pub(crate) fn spawn(&self, conn: Connection) {
        self.door.metrics.accepted.increment(1);
        let shutdown = self.shutdown.subscribe();
        if self.door.announced.contains(conn.peer.ip()) {
            self.track(serve_announced(
                self.door.clone(),
                self.service.clone(),
                conn,
                shutdown,
            ));
        } else if self.door.admits(&conn) {
            self.track(self.service.clone().serve(conn, shutdown));
        }
    }

    /// Runs `serve`, which serves a connection, until it ends or the shutdown timeout does.
    fn track(&self, serve: impl Future<Output = ()> + Send + 'static) {
        let kill = self.kill.clone();
        let active = self.door.metrics.active.clone();
        active.increment(1.0);
        self.connections.spawn(async move {
            // Dropping the service future closes the connection.
            tokio::select! {
                () = serve => {}
                () = kill.cancelled() => {}
            }
            active.decrement(1.0);
        });
    }

    /// Tells the service and its connections to finish. It returns at once; call
    /// [`Host::finish_drain`] to wait for them.
    pub(crate) fn begin_drain(&self) {
        info!(listener = %self.name, connections = self.connections.len(), "draining");
        // `send_replace` also updates the value when no connection is subscribed.
        self.shutdown.send_replace(true);
        self.connections.close();
    }

    /// Waits up to `timeout` for the connections to end after [`Host::begin_drain`], then
    /// closes the ones still open.
    pub(crate) async fn finish_drain(&self, timeout: Duration) {
        let finished = tokio::time::timeout(timeout, async {
            self.service.drain().await;
            self.connections.wait().await;
        })
        .await;
        if finished.is_err() {
            warn!(
                listener = %self.name,
                connections = self.connections.len(),
                "shutdown timeout reached, closing the remaining connections"
            );
            self.kill.cancel();
            self.connections.wait().await;
        }
        info!(listener = %self.name, "drained");
    }
}

/// Serves `conn`, which comes from a trusted proxy that tells the address of the client first,
/// if that client may connect.
async fn serve_announced(
    door: Arc<Door>,
    service: Arc<dyn Service>,
    conn: Connection,
    shutdown: Shutdown,
) {
    // Boxed, so that a connection does not hold on to what only its start needs.
    let announced = Box::pin(door.announce(conn)).await;
    if let Some(conn) = announced
        && door.admits(&conn)
    {
        service.serve(conn, shutdown).await;
    }
}
