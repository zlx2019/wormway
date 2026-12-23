//! Listeners for QUIC, where each client has one connection for everything. One socket takes what
//! comes in at an address, and its endpoint tells the connections apart by the numbers that it has
//! given them, so that a client may move to another address.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use quinn::{Connection, ConnectionError, Endpoint, Incoming, ServerConfig};
use tokio_util::sync::CancellationToken;
use wormway_quic::{Salamander, Socket};

use crate::host::Host;

/// How many clients may be about to connect at a time that have not shown yet that they are where
/// they say. Others have to show it first, which takes them one more round trip.
const MAX_UNPROVEN: usize = 100;
/// How long the connections of an endpoint may take to end after everything is over that was served
/// on them: their clients have to hear about it.
const FAREWELL: Duration = Duration::from_secs(1);

/// What the sockets of a listener need to know of its service to take clients over QUIC.
pub struct QuicSettings {
    /// How clients are answered before the service gets to see them.
    pub server: ServerConfig,
    /// What hides everything that is sent and received, if anything does.
    pub salamander: Option<Salamander>,
}

/// A client that wants to connect over QUIC.
pub struct Newcomer {
    /// Its first packet.
    incoming: Incoming,
    /// The address of this machine that it connects to.
    local: SocketAddr,
    /// Its place in the crowd, if it has not shown yet where it is.
    place: Option<Place>,
}

impl Newcomer {
    /// Returns the address of the client.
    pub fn peer(&self) -> SocketAddr {
        self.incoming.remote_address()
    }

    /// Returns the address of this machine that the client connects to.
    pub fn local(&self) -> SocketAddr {
        self.local
    }

    /// Lets the client connect as `config` says, and returns the connection once it stands. It can
    /// take for ever if the client says nothing more, or never was where it said.
    pub async fn accept(self, config: Arc<ServerConfig>) -> Result<Connection, ConnectionError> {
        // Its place is free again once this is over, whatever came of it.
        let _place = self.place;
        self.incoming.accept_with(config)?.await
    }

    /// Tells the client that it cannot connect.
    pub(crate) fn refuse(self) {
        self.incoming.refuse();
    }

    /// Leaves the client without an answer.
    pub(crate) fn ignore(self) {
        self.incoming.ignore();
    }

    /// Has the client join `crowd`, unless it has shown where it is already. If there is no place
    /// left, it is told to come back with proof, and this returns `None`.
    pub(crate) fn join(mut self, crowd: &Crowd) -> Option<Self> {
        if !self.incoming.remote_address_validated() {
            self.place = crowd.place();
            if self.place.is_none() {
                // Whoever has shown nothing can be told that.
                let _ = self.incoming.retry();
                return None;
            }
        }
        Some(self)
    }
}

/// The clients of an address that are about to connect and have not shown yet that they are where
/// they say. Anyone can start connections in the name of others, each of which keeps the machine
/// busy for a while.
#[derive(Default)]
pub(crate) struct Crowd(Arc<AtomicUsize>);

impl Crowd {
    /// Takes a place, if there is one left.
    fn place(&self) -> Option<Place> {
        // Only one loop takes them.
        if self.0.load(Ordering::Relaxed) >= MAX_UNPROVEN {
            return None;
        }
        self.0.fetch_add(1, Ordering::Relaxed);
        Some(Place(self.0.clone()))
    }
}

/// A place in a [`Crowd`], until it is dropped.
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    /// Leaves it to others.
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The endpoint of an address, which takes the clients of a listener there.
pub(crate) struct Entrance {
    /// The endpoint.
    endpoint: Endpoint,
    /// Its socket.
    socket: Arc<Socket>,
}

impl Entrance {
    /// Starts an endpoint with `socket` on the current runtime.
    pub(crate) fn open(socket: Socket) -> io::Result<Self> {
        let socket = Arc::new(socket);
        let endpoint = socket.clone().endpoint()?;
        Ok(Self { endpoint, socket })
    }

    /// Takes clients the way that the service of `host` wants it from now on. Connections go on,
    /// unless something else hides them now than what their clients know.
    pub(crate) fn serve(&self, host: &Host) {
        let settings = host.quic();
        let (server, salamander) = settings.map_or((None, None), |settings| {
            (Some(settings.server), settings.salamander)
        });
        self.socket.hide(salamander);
        self.endpoint.set_server_config(server);
    }

    /// Hands clients to the host in `target` at that time until `stop` is cancelled. The
    /// connections that there are then go on.
    pub(crate) fn accept(
        &self,
        target: Arc<ArcSwap<Host>>,
        stop: CancellationToken,
    ) -> impl Future<Output = ()> + Send + use<> {
        let (endpoint, mut local) = (self.endpoint.clone(), self.socket.local());
        async move {
            let crowd = Crowd::default();
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = stop.cancelled() => None,
                    accepted = endpoint.accept() => accepted,
                };
                let Some(incoming) = accepted else {
                    break;
                };
                if let Some(ip) = incoming.local_ip() {
                    local.set_ip(ip);
                }
                let newcomer = Newcomer {
                    incoming,
                    local,
                    place: None,
                };
                target.load().spawn_quic(newcomer, &crowd);
            }
            endpoint.set_server_config(None);
        }
    }

    /// Waits until the last connection is gone, for not much longer than `timeout`, by when nothing
    /// is served on them any longer.
    pub(crate) fn wait_idle(&self, timeout: Duration) -> impl Future<Output = ()> + Send + use<> {
        let endpoint = self.endpoint.clone();
        async move {
            let limit = timeout.saturating_add(FAREWELL);
            // The others hear nothing, and notice after a while.
            let _ = tokio::time::timeout(limit, endpoint.wait_idle()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only so many clients are in a crowd at a time.
    #[test]
    fn has_places_for_some() {
        let crowd = Crowd::default();
        let mut places: Vec<_> = std::iter::from_fn(|| crowd.place()).collect();
        assert_eq!(places.len(), MAX_UNPROVEN);
        places.pop();
        assert!(crowd.place().is_some());
    }
}
