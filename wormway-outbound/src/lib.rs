//! The ways out of Wormway: straight to destinations, from certain addresses of this machine if
//! that matters, through other proxies, or nowhere.
//!
//! [`Outbounds`] is the engine that builds the outbounds of each configuration. The proxies send
//! the connections and datagrams of their clients through the [`Outbound`] that the rules name,
//! and the gateway reaches upstreams through them. What goes straight out has its name looked up
//! here; other proxies look names up themselves, in whatever network they are.

mod addresses;
mod datagrams;
mod dial;
mod engine;
mod error;
mod http;
mod hysteria2;
mod prompt;
mod relayed;
mod server;
mod socks5;
mod trail;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use wormway_core::config::Name;
use wormway_runtime::Stream;

pub use wormway_protocols::{Destination, Host};

pub use crate::addresses::Addresses;
pub use crate::datagrams::{Exit, Received, Target};
use crate::dial::Sources;
pub use crate::engine::Outbounds;
pub use crate::error::{ConnectError, Failure};
use crate::server::Server;
pub use crate::trail::{Noted, Trail, Trails};

/// A way out for connections.
pub struct Outbound {
    /// Its name.
    name: Name,
    /// Sets it apart from all others.
    id: u64,
    /// Where it leads.
    way: Way,
}

/// Where an outbound leads.
enum Way {
    /// Straight to destinations, from these addresses.
    Direct(Arc<Sources>),
    /// To another proxy.
    Proxy(Arc<Server>),
    /// Nowhere.
    Block,
}

/// How an outbound treats connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// It connects straight to the addresses of the destination, which has to be looked up.
    Direct,
    /// It leaves the destination to another proxy.
    Proxy,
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
}

impl Outbound {
    /// The outbound called `name`, which leads `way`.
    fn new(name: Name, way: Way) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            name,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            way,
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
            Way::Proxy(_) => Kind::Proxy,
            Way::Block => Kind::Block,
        }
    }

    /// Connects to `destination`, which is at one of `addresses`: those are for outbounds that go
    /// straight there, in the order to try them. This is for something that has gone through the
    /// outbounds in `trail` already. The caller decides how long it may take.
    pub async fn connect(
        &self,
        destination: &Destination,
        addresses: &[IpAddr],
        trail: &Trail,
    ) -> Result<Connected, ConnectError> {
        match &self.way {
            Way::Direct(sources) => {
                let stream = dial::connect(addresses, destination.port, sources).await?;
                Ok(Connected {
                    peer: stream.peer_addr()?,
                    stream: stream.into(),
                    noted: None,
                })
            }
            Way::Proxy(server) => {
                let connecting = async {
                    let trail = self.follow(trail)?;
                    server.connect(destination, &trail).await
                };
                connecting.await.map_err(|error| error.through(&self.name))
            }
            Way::Block => Err(ConnectError::outbound("leads nowhere").through(&self.name)),
        }
    }

    /// Whether it takes datagrams.
    pub fn takes_datagrams(&self) -> bool {
        match &self.way {
            Way::Direct(_) => true,
            Way::Proxy(server) => server.datagrams,
            Way::Block => false,
        }
    }

    /// Opens the way for the datagrams of one client, which have gone through the outbounds in
    /// `trail` already. What goes straight out has nothing to wait for. The caller decides how long
    /// it may take.
    pub async fn open_datagrams(&self, trail: &Trail) -> Result<Exit, ConnectError> {
        match &self.way {
            Way::Direct(sources) => Ok(Exit::straight(sources.clone())),
            Way::Proxy(server) => {
                let opening = async {
                    let trail = self.follow(trail)?;
                    server.open_datagrams(&trail).await
                };
                opening.await.map_err(|error| error.through(&self.name))
            }
            Way::Block => Err(ConnectError::outbound("leads nowhere").through(&self.name)),
        }
    }

    /// Returns `trail` with this outbound at the end, or an error if it is on there already.
    fn follow(&self, trail: &Trail) -> Result<Trail, ConnectError> {
        if trail.contains(&self.id) {
            let problem = "leads back here: what goes out this way comes in again, and the rules send it out the same way";
            return Err(ConnectError::outbound(problem));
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
