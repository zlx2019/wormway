//! A tunnel that runs, together with what is needed to end it.

use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{info, warn};
use wormway_core::config::Name;

use crate::tunnels::{TunnelReport, TunnelService};

/// The service of a tunnel, and the signals that end it.
pub(crate) struct Runner {
    /// The name of the tunnel.
    name: Name,
    /// Keeps it up.
    service: Arc<dyn TunnelService>,
    /// Turns `true` when draining starts.
    shutdown: watch::Sender<bool>,
    /// The task that the service runs in.
    task: TaskTracker,
    /// Ends what outlives the shutdown timeout.
    kill: CancellationToken,
}

impl Runner {
    /// Wraps the newly built `service` of the tunnel called `name`.
    pub(crate) fn new(name: Name, service: Arc<dyn TunnelService>) -> Self {
        Self {
            name,
            service,
            shutdown: watch::Sender::new(false),
            task: TaskTracker::new(),
            kill: CancellationToken::new(),
        }
    }

    /// Has the service run on the runtime of `handle`.
    pub(crate) fn start(&self, handle: &Handle) {
        let running = self.service.clone().run(self.shutdown.subscribe());
        let kill = self.kill.clone();
        let task = async move {
            tokio::select! {
                () = running => {}
                () = kill.cancelled() => {}
            }
        };
        self.task.spawn_on(task, handle);
        self.task.close();
    }

    /// Returns how the tunnel is doing.
    pub(crate) fn report(&self) -> TunnelReport {
        TunnelReport {
            name: self.name.clone(),
            state: self.service.state(),
        }
    }

    /// Tells the service that the tunnel is no longer needed. It returns at once; call
    /// [`Runner::finish_drain`] to wait until it is gone.
    pub(crate) fn begin_drain(&self) {
        info!(tunnel = %self.name, "draining");
        self.shutdown.send_replace(true);
    }

    /// Waits up to `timeout` for what goes through the tunnel to end after
    /// [`Runner::begin_drain`], then closes it.
    pub(crate) async fn finish_drain(&self, timeout: Duration) {
        let finished = tokio::time::timeout(timeout, self.task.wait()).await;
        if finished.is_err() {
            warn!(tunnel = %self.name, "shutdown timeout reached, closing the tunnel");
            self.kill.cancel();
            self.task.wait().await;
        }
        info!(tunnel = %self.name, "drained");
    }
}
