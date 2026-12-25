//! Tunnels, at the end of the machine that nobody can connect to. It connects to another Wormway,
//! stays connected, and serves what that one asks for: connections to destinations near it, and
//! datagrams that go there, as far as the settings of the tunnel allow it. What comes in goes
//! straight to its destination, whatever the rules for the proxies say.

mod link;
mod ways;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use wormway_core::config::{self, Name};
use wormway_outbound::{Dialed, Dialers, Outbound};
use wormway_runtime::{
    BoxError, BoxFuture, Carriage, Shutdown, TunnelFactory, TunnelService, TunnelState,
    UplinkReport,
};
use wormway_tunnel::Link;

use crate::association::drained;
use crate::service::{ProxyService, Shared};

/// How long this machine waits at most before it connects again when a link has ended.
const FIRST_PAUSE: Duration = Duration::from_millis(500);
/// The same when that has failed a few times, during the first [`SOON`]: the other side may only
/// have to start again. The pause doubles until then.
const LONG_PAUSE: Duration = Duration::from_secs(2);
/// The same after that.
const LONGEST_PAUSE: Duration = Duration::from_secs(15);
/// How long it takes until nobody expects the other side back any moment.
const SOON: Duration = Duration::from_secs(60);
/// How long a link has to have been there for the pauses to start over.
const LASTING: Duration = Duration::from_secs(10);
/// How often QUIC gets another chance while the link goes over TLS.
const TRY_QUIC_EVERY: Duration = Duration::from_secs(600);

/// Builds what keeps each tunnel up.
pub(crate) struct Agents {
    /// What the tunnels share with the listeners of the proxies.
    pub(crate) shared: Arc<Shared>,
    /// Leads straight to destinations.
    pub(crate) direct: Arc<Outbound>,
    /// The ways to the other ends.
    pub(crate) dialers: Dialers,
}

impl TunnelFactory for Agents {
    /// Builds what keeps the tunnel called `name` up, which has the settings `tunnel`.
    fn create(
        &self,
        name: &Name,
        tunnel: &config::Tunnel,
    ) -> Result<Arc<dyn TunnelService>, BoxError> {
        let (shared, direct) = (self.shared.clone(), self.direct.clone());
        Ok(Arc::new(Agent {
            service: Arc::new(ProxyService::for_tunnel(shared, name, tunnel, direct)),
            dialers: self.dialers.clone(),
            status: Mutex::new(Status::Starting),
        }))
    }
}

/// Keeps a tunnel up.
struct Agent {
    /// Serves what comes in over it.
    service: Arc<ProxyService>,
    /// The ways to the other ends, that of this one among them.
    dialers: Dialers,
    /// How it is doing.
    status: Mutex<Status>,
}

/// How a tunnel is doing.
enum Status {
    /// There was no link so far, and nothing has gone wrong either.
    Starting,
    /// There is one.
    Up(Up),
    /// There is none.
    Down {
        /// Since when.
        since: SystemTime,
        /// Why.
        problem: String,
    },
}

/// A link that is there.
struct Up {
    /// The link.
    link: Link,
    /// The address that it goes to.
    address: std::net::SocketAddr,
    /// What it goes over.
    carriage: Carriage,
    /// Since when it is there.
    since: SystemTime,
}

/// The link that was made last.
struct Current {
    /// The link.
    link: Link,
    /// What it goes over.
    carriage: Carriage,
    /// When it was made.
    since: Instant,
    /// Tells when there has to be another one, and why.
    lost: oneshot::Receiver<String>,
}

impl TunnelService for Agent {
    /// Keeps the tunnel up until `shutdown` tells that it is no longer needed.
    fn run(self: Arc<Self>, shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move {
            let mut links = JoinSet::new();
            tokio::select! {
                () = self.keep_up(&mut links, &shutdown) => {}
                () = drained(Some(shutdown.clone())) => {}
            }
            // Each of them leaves by itself.
            while links.join_next().await.is_some() {}
        })
    }

    /// Returns how the tunnel is doing.
    fn state(&self) -> TunnelState {
        match &*self.status() {
            Status::Starting => TunnelState::Starting,
            Status::Up(up) => {
                let (received, sent) = up.link.traffic();
                TunnelState::Up(UplinkReport {
                    address: up.address,
                    carriage: up.carriage,
                    since: up.since,
                    latency: up.link.rtt(),
                    streams: up.link.streams(),
                    received,
                    sent,
                })
            }
            Status::Down { since, problem } => TunnelState::Down {
                since: *since,
                problem: problem.clone(),
            },
        }
    }
}

impl Agent {
    /// Returns the name of the tunnel.
    fn name(&self) -> &Name {
        &self.service.listener
    }

    /// Locks the status, whatever has happened to somebody who had it before.
    fn status(&self) -> MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes a link, and another one whenever the last one is of no use any longer. Each of them is
    /// served by one of the tasks in `links`, until `shutdown` or the other side ends it.
    async fn keep_up(self: &Arc<Self>, links: &mut JoinSet<()>, shutdown: &Shutdown) {
        let mut pause = Pause::default();
        let mut last: Option<Current> = None;
        loop {
            let Dialed {
                keeper,
                address,
                carriage,
                noted,
            } = self.next(last.as_mut(), &mut pause).await;
            let link = keeper.link().clone();
            tracing::info!(tunnel = %self.name(), %address, over = %carriage, "the tunnel is up");
            *self.status() = Status::Up(Up {
                link: link.clone(),
                address,
                carriage,
                since: SystemTime::now(),
            });
            if let Some(last) = last.take() {
                last.link.leave();
            }
            let (tell, lost) = oneshot::channel();
            // Those that are over.
            while links.try_join_next().is_some() {}
            links.spawn({
                let (service, shutdown) = (self.service.clone(), shutdown.clone());
                async move {
                    link::serve(service, keeper, address, tell, shutdown).await;
                    drop(noted);
                }
            });
            last = Some(Current {
                link,
                carriage,
                since: Instant::now(),
                lost,
            });
        }
    }

    /// Returns the link that takes the place of the `last` one: once that is of no use any longer,
    /// or once there is a better one. In between two attempts to make one is a `pause`.
    async fn next(&self, last: Option<&mut Current>, pause: &mut Pause) -> Dialed {
        if let Some(last) = last {
            let problem = match self.outlast(last).await {
                Ok(better) => return better,
                Err(problem) => problem,
            };
            pause.note_link(last.since.elapsed());
            self.goes_down(problem);
        }
        loop {
            sleep(pause.next()).await;
            // It is there as long as the tunnel is.
            let Some(dialer) = self.dialers.find(self.name().as_str()) else {
                continue;
            };
            match dialer.dial().await {
                Ok(dialed) => return dialed,
                Err(error) => self.goes_down(error.to_string()),
            }
        }
    }

    /// Waits until `last` is of no use any longer, and returns why, or the link over QUIC that can
    /// take its place before that.
    async fn outlast(&self, last: &mut Current) -> Result<Dialed, String> {
        let gone = |_| "the link is gone".to_owned();
        let lost = &mut last.lost;
        loop {
            let dialer = self.dialers.find(self.name().as_str());
            let dialer = dialer.filter(|dialer| dialer.prefers_quic());
            let Some(dialer) = dialer.filter(|_| last.carriage != Carriage::Quic) else {
                return Err(lost.await.unwrap_or_else(gone));
            };
            if let Ok(problem) = timeout(TRY_QUIC_EVERY, &mut *lost).await {
                return Err(problem.unwrap_or_else(gone));
            }
            tokio::select! {
                dialed = dialer.dial_quic() => match dialed {
                    Ok(dialed) => return Ok(dialed),
                    Err(error) => tracing::debug!(tunnel = %self.name(), "still no QUIC: {error}"),
                },
                problem = &mut *lost => return Err(problem.unwrap_or_else(gone)),
            }
        }
    }

    /// Takes note that there is no link because of `problem`, which the logs get to know once.
    fn goes_down(&self, problem: String) {
        let mut status = self.status();
        let since = match &*status {
            Status::Down {
                since,
                problem: last,
            } => {
                if *last == problem {
                    tracing::debug!(tunnel = %self.name(), "the tunnel is still down: {problem}");
                    return;
                }
                *since
            }
            Status::Starting | Status::Up(_) => SystemTime::now(),
        };
        tracing::warn!(tunnel = %self.name(), "the tunnel is down: {problem}");
        *status = Status::Down { since, problem };
    }
}

/// How long to wait before the next attempt to connect: a random time, so that many machines do
/// not come at once when the other side is back, and a longer one each time.
struct Pause {
    /// The longest that the next one may be.
    most: Duration,
    /// When there was the first one.
    since: Instant,
}

impl Default for Pause {
    /// There is nothing to wait for the first time.
    fn default() -> Self {
        Self {
            most: Duration::ZERO,
            since: Instant::now(),
        }
    }
}

impl Pause {
    /// Starts over if the link that has just ended has `lasted`: the other side works, and has only
    /// been gone since then.
    fn note_link(&mut self, lasted: Duration) {
        if lasted >= LASTING {
            *self = Self::default();
        }
    }

    /// Returns how long to wait this time.
    fn next(&mut self) -> Duration {
        let most = self.most;
        let is_soon = self.since.elapsed() < SOON;
        let longest = if is_soon { LONG_PAUSE } else { LONGEST_PAUSE };
        self.most = (2 * most).clamp(FIRST_PAUSE, longest);
        // Somewhere between half of it and all of it.
        let share = f64::from(getrandom::u32().unwrap_or(u32::MAX)) / f64::from(u32::MAX);
        most.mul_f64(0.5 + share / 2.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pauses get longer, up to a point, which comes sooner in the beginning, and are not the
    /// same for everybody. They start over after a link that has lasted.
    #[tokio::test(start_paused = true)]
    async fn waits_longer_each_time() {
        let mut pause = Pause::default();
        assert_eq!(pause.next(), Duration::ZERO);
        let check = |pause: &mut Pause, expected: &[u64]| {
            for most in expected {
                let (next, most) = (pause.next(), Duration::from_millis(*most));
                assert!((most / 2..=most).contains(&next), "{next:?} of {most:?}");
            }
        };
        check(&mut pause, &[500, 1000, 2000, 2000, 2000]);
        tokio::time::advance(SOON).await;
        // The first one was decided before that.
        check(&mut pause, &[2000, 4000, 8000, 15_000, 15_000]);
        let mut pauses: Vec<_> = (0..20).map(|_| pause.next()).collect();
        pauses.dedup();
        assert!(pauses.len() > 10);
        pause.note_link(LASTING / 2);
        check(&mut pause, &[15_000]);
        pause.note_link(LASTING);
        assert_eq!(pause.next(), Duration::ZERO);
        check(&mut pause, &[500, 1000, 2000, 2000]);
    }
}
