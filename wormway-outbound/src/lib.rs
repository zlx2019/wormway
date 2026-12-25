//! The ways out of Wormway: straight to destinations, from certain addresses of this machine if
//! that matters, through other proxies, through machines that have connected here for that,
//! whichever of several of these works best, or nowhere.
//!
//! [`Outbounds`] is the engine that builds the outbounds of each configuration. The proxies send
//! the connections and datagrams of their clients through the [`Outbound`] that the rules name,
//! and the gateway reaches upstreams through them. What goes straight out has its name looked up
//! here; other proxies and machines look names up themselves, in whatever network they are.
//!
//! [`Dialers`] are for the machines at the other end: how they get to a Wormway that everybody can
//! connect to, and sign in there.

mod addresses;
mod attempts;
mod datagrams;
mod dial;
mod engine;
mod error;
mod group;
mod http;
mod hysteria2;
mod prompt;
mod relayed;
mod server;
mod shared;
mod socks5;
mod trail;
mod tunnel;

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, timeout};
use wormway_core::config::Name;
use wormway_runtime::{BoxFuture, Stream};

pub use wormway_protocols::{Destination, Host};

pub use crate::addresses::Addresses;
pub use crate::datagrams::{Exit, Received, Target};
use crate::dial::Sources;
pub use crate::engine::Outbounds;
pub use crate::error::{ConnectError, Failure};
use crate::group::Group;
use crate::server::Server;
pub use crate::trail::{Noted, Trail, Trails};
use crate::tunnel::Tunnel;
pub use crate::tunnel::{DialError, Dialed, Dialer, Dialers};

/// How long groups prefer others for datagrams after a proxy has refused them.
const REFUSAL_COUNTS: Duration = Duration::from_secs(60);

/// A way out for connections.
pub struct Outbound {
    /// Its name.
    name: Name,
    /// Sets it apart from all others.
    id: u64,
    /// Where it leads.
    way: Way,
    /// Whether something did not get out this way, whatever its destination, since the last look at
    /// it, if it belongs to a group.
    is_failing: AtomicBool,
    /// When the proxy has refused datagrams, unless it has taken some since.
    refused: Mutex<Option<Instant>>,
}

/// Where an outbound leads.
enum Way {
    /// Straight to destinations, from these addresses.
    Direct(Arc<Sources>),
    /// To another proxy.
    Proxy(Arc<Server>),
    /// To what machines can reach that have connected to this one.
    Tunnel(Tunnel),
    /// To one of several others.
    Group(Arc<Group>),
    /// Nowhere.
    Block,
}

/// How an outbound treats connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// It connects straight to the addresses of the destination, which has to be looked up.
    Direct,
    /// It leaves the destination to another proxy, or to another machine.
    Proxy,
    /// It leaves them to another outbound, whose kind counts.
    Group,
    /// It refuses them.
    Block,
}

/// A connection that an outbound has made.
pub struct Connected {
    /// The connection.
    pub stream: Stream,
    /// The address that it goes to: that of the destination, or of the other proxy.
    pub peer: SocketAddr,
    /// Keeps the note about it if it goes to another proxy, which should stay for as long as the
    /// connection does.
    pub noted: Option<Noted>,
    /// The outbound that it goes through, if that is one of a group which was asked for it.
    pub member: Option<Arc<Outbound>>,
    /// Is ready once the way there is about to close, if that is something that others wait for:
    /// whoever does not need the connection any longer should not hold on to it then.
    pub leaving: Option<BoxFuture<'static, ()>>,
}

impl Outbound {
    /// The outbound called `name`, which leads `way`.
    fn new(name: Name, way: Way) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            name,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            way,
            is_failing: AtomicBool::new(false),
            refused: Mutex::default(),
        }
    }

    /// Returns its name.
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Returns what sets it apart from every other one, those of the same name in other
    /// configurations included, unless nothing about it has changed.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Returns how it treats connections.
    pub fn kind(&self) -> Kind {
        match self.way {
            Way::Direct(_) => Kind::Direct,
            Way::Proxy(_) | Way::Tunnel(_) => Kind::Proxy,
            Way::Group(_) => Kind::Group,
            Way::Block => Kind::Block,
        }
    }

    /// Returns the outbounds that it leaves everything to, if it is a group.
    pub(crate) fn group(&self) -> Option<&Arc<Group>> {
        match &self.way {
            Way::Group(group) => Some(group),
            _ => None,
        }
    }

    /// Returns the tunnel that it leads through, if it does.
    pub(crate) fn tunnel(&self) -> Option<&Tunnel> {
        match &self.way {
            Way::Tunnel(tunnel) => Some(tunnel),
            _ => None,
        }
    }

    /// Whether something did not get out this way since the last look at it, or whether it is a group
    /// without a member that works.
    pub(crate) fn is_failing(&self) -> bool {
        self.is_failing.load(Ordering::Relaxed) || self.group().is_some_and(|group| !group.works())
    }

    /// Takes note that something did not get out this way.
    pub(crate) fn fail(&self) {
        self.is_failing.store(true, Ordering::Relaxed);
    }

    /// Takes note that a look has shown that things do get out this way. Connections do not show
    /// that: many of them have to wait for an answer that may never come.
    pub(crate) fn recover(&self) {
        self.is_failing.store(false, Ordering::Relaxed);
    }

    /// Connects to `destination`. Outbounds that go straight there ask for its `addresses`. This is
    /// for something that has gone through the outbounds in `trail` already. The caller decides how
    /// long it may take.
    pub async fn connect(
        &self,
        destination: &Destination,
        addresses: &Addresses<'_>,
        trail: &Trail,
    ) -> Result<Connected, ConnectError> {
        let connected = match &self.way {
            Way::Direct(sources) => {
                let addresses = addresses.open().await?;
                let stream = dial::connect(&addresses, destination.port, sources).await?;
                return Ok(Connected {
                    peer: stream.peer_addr()?,
                    stream: stream.into(),
                    noted: None,
                    member: None,
                    leaving: None,
                });
            }
            Way::Proxy(server) => {
                let trail = self.follow(trail)?;
                server.connect(destination, &trail).await
            }
            Way::Tunnel(tunnel) => {
                self.follow(trail)?;
                tunnel.connect(destination).await
            }
            Way::Group(group) => group.connect(destination, addresses, trail).await,
            Way::Block => return Err(self.block()),
        };
        connected.map_err(|error| {
            if error.failure == Failure::Outbound {
                self.fail();
            }
            error.through(&self.name)
        })
    }

    /// Whether it takes datagrams, as its settings have it.
    pub fn takes_datagrams(&self) -> bool {
        match &self.way {
            Way::Direct(_) => true,
            Way::Proxy(server) => server.datagrams,
            Way::Tunnel(tunnel) => tunnel.takes_datagrams(),
            Way::Group(group) => group.takes_datagrams(),
            Way::Block => false,
        }
    }

    /// Returns the outbound that datagrams to `destination` go through: this one, unless it is a
    /// group, whose members decide. It is none with an ID in `tried`, so there may be none left.
    pub fn choose(self: &Arc<Self>, destination: &Destination, tried: &[u64]) -> Option<Arc<Self>> {
        match &self.way {
            Way::Group(group) => group.choose(destination, tried),
            _ => (!tried.contains(&self.id)).then(|| self.clone()),
        }
    }

    /// Whether datagrams had better leave the outbound with the ID `chosen`, which this one has
    /// [chosen](Outbound::choose) before: it has turned out not to work, and there is one that
    /// does.
    pub fn leaves(&self, chosen: u64) -> bool {
        self.group().is_some_and(|group| group.leaves(chosen))
    }

    /// Whether nothing gets out this way for now because there is no machine at the other end of the
    /// tunnel, or of any of those in a group that has nothing else. That says nothing about the
    /// destinations.
    pub fn is_deserted(&self) -> bool {
        match &self.way {
            Way::Tunnel(tunnel) => tunnel.presence().is_err(),
            Way::Group(group) => group.is_deserted(),
            Way::Direct(_) | Way::Proxy(_) | Way::Block => false,
        }
    }

    /// Opens the way for the datagrams of one client, which have gone through the outbounds in
    /// `trail` already. What goes straight out has nothing to wait for; another proxy has as much
    /// time as `limit`. A group is to [choose](Outbound::choose) another outbound for it.
    pub async fn open_datagrams(
        &self,
        trail: &Trail,
        limit: Duration,
    ) -> Result<Exit, ConnectError> {
        let opening: BoxFuture<'_, _> = match &self.way {
            Way::Direct(sources) => return Ok(Exit::straight(sources.clone())),
            Way::Proxy(server) => {
                let trail = self.follow(trail)?;
                Box::pin(async move { server.open_datagrams(&trail).await })
            }
            Way::Tunnel(tunnel) => {
                self.follow(trail)?;
                Box::pin(tunnel.open_datagrams())
            }
            Way::Group(_) => return Err(ConnectError::outbound("is a group").through(&self.name)),
            Way::Block => return Err(self.block()),
        };
        let opened = timeout(limit, opening).await;
        let opened = opened.unwrap_or_else(|_| {
            Err(ConnectError {
                failure: Failure::TimedOut,
                detail: "the proxy took too long to open the way".to_owned(),
            })
        });
        let failure = opened.as_ref().err().map(|error| error.failure);
        // It is up to nobody but the proxy: there is no destination yet.
        if matches!(failure, Some(Failure::Outbound | Failure::TimedOut)) {
            self.fail();
        }
        let refused = failure == Some(Failure::NoDatagrams);
        *self.refused() = refused.then(Instant::now);
        opened.map_err(|error| error.through(&self.name))
    }

    /// Returns when the proxy has refused datagrams.
    fn refused(&self) -> MutexGuard<'_, Option<Instant>> {
        self.refused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether datagrams get out this way for all that anybody knows: it takes them, and the proxy
    /// has not refused any just now.
    pub(crate) fn passes_datagrams(&self) -> bool {
        match &self.way {
            Way::Group(group) => group.passes_datagrams(),
            // Whoever has signed in says so.
            Way::Tunnel(tunnel) => tunnel.passes_datagrams(),
            _ => {
                let refused = *self.refused();
                self.takes_datagrams()
                    && refused.is_none_or(|refused| refused.elapsed() >= REFUSAL_COUNTS)
            }
        }
    }

    /// Returns why nothing goes out this way.
    fn block(&self) -> ConnectError {
        ConnectError {
            failure: Failure::Blocked,
            detail: "leads nowhere".to_owned(),
        }
        .through(&self.name)
    }

    /// Returns `trail` with this outbound at the end, or an error if it is on there already.
    fn follow(&self, trail: &Trail) -> Result<Trail, ConnectError> {
        if trail.contains(&self.id) {
            let problem = "leads back here: what goes out this way comes in again, and the rules send it out the same way";
            return Err(ConnectError::outbound(problem).through(&self.name));
        }
        Ok(trail.iter().copied().chain([self.id]).collect())
    }
}

impl fmt::Debug for Outbound {
    /// Writes the name, and nothing that others should not know.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Outbound");
        debug.field("name", &self.name.as_str());
        debug.field("kind", &self.kind()).finish_non_exhaustive()
    }
}
