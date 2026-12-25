//! Listeners for QUIC, where each client has one connection for everything. One socket takes what
//! comes in at an address, and its endpoint tells the connections apart by the numbers that it has
//! given them, so that a client may move to another address.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use quinn::{Connection, ConnectionError, ConnectionId, Endpoint, Incoming, ServerConfig};
use tokio_util::sync::CancellationToken;
use wormway_quic::{Salamander, Socket};

use crate::host::Host;

/// How many clients may be about to connect at a time that have not shown yet that they are where
/// they say. Others have to show it first, which takes them one more round trip.
const MAX_UNPROVEN: usize = 100;
/// How many of those are remembered that were turned away last. What else they have sent by then
/// follows within moments.
const TURNED_AWAY: usize = 64;
/// How long the connections of an endpoint may take to end after everything is over that was served
/// on them: their clients have to hear about it. It would be much longer for those that have not
/// answered for a while.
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

    /// Tells the client that it cannot connect, which is one of `crowd`.
    pub(crate) fn refuse(self, crowd: &mut Crowd) {
        crowd.turn_away(self.incoming.orig_dst_cid(), false);
        self.incoming.refuse();
    }

    /// Leaves the client without an answer.
    pub(crate) fn ignore(self) {
        self.incoming.ignore();
    }

    /// Has the client join `crowd`, unless it has shown where it is already. If there is no place
    /// left, it is told to come back with proof, and this returns `None`, as it does for what comes
    /// late from a client that was turned away.
    pub(crate) fn join(mut self, crowd: &mut Crowd) -> Option<Self> {
        let id = self.incoming.orig_dst_cid();
        let has_proof = self.incoming.remote_address_validated();
        if crowd.has_turned_away(id, has_proof) {
            self.ignore();
            return None;
        }
        if !has_proof {
            self.place = crowd.place();
            if self.place.is_none() {
                crowd.turn_away(id, true);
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
pub(crate) struct Crowd {
    /// How many there are.
    count: Arc<AtomicUsize>,
    /// Those that were turned away last, by the numbers that they had chosen for their connections,
    /// and whether they may come back with proof. What a client begins with often takes more than
    /// one packet. The later ones would look like another client, one that never says more.
    turned_away: VecDeque<(ConnectionId, bool)>,
}

impl Crowd {
    /// Takes a place, if there is one left.
    fn place(&self) -> Option<Place> {
        // Only one loop takes them.
        if self.count.load(Ordering::Relaxed) >= MAX_UNPROVEN {
            return None;
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        Some(Place(self.count.clone()))
    }

    /// Remembers that the client with this `id` was turned away, and whether it `may_return` with
    /// proof.
    fn turn_away(&mut self, id: ConnectionId, may_return: bool) {
        if self.turned_away.len() >= TURNED_AWAY {
            self.turned_away.pop_front();
        }
        self.turned_away.push_back((id, may_return));
    }

    /// Whether the client with this `id` was turned away, which may have come back as it
    /// `has_proof`.
    fn has_turned_away(&self, id: ConnectionId, has_proof: bool) -> bool {
        let mut turned_away = self.turned_away.iter();
        turned_away.any(|(other, may_return)| *other == id && !(has_proof && *may_return))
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
            let mut crowd = Crowd::default();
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
                target.load().spawn_quic(newcomer, &mut crowd);
            }
            endpoint.set_server_config(None);
        }
    }

    /// Waits until the last connection is gone, for not much longer than `timeout` or until `over`
    /// is cancelled: nothing is served on them any longer then.
    pub(crate) fn wait_idle(
        &self,
        timeout: Duration,
        over: CancellationToken,
    ) -> impl Future<Output = ()> + Send + use<> {
        let endpoint = self.endpoint.clone();
        async move {
            let last = async {
                let _ = tokio::time::timeout(timeout, over.cancelled()).await;
                tokio::time::sleep(FAREWELL).await;
            };
            tokio::select! {
                () = endpoint.wait_idle() => {}
                // The others hear nothing, and notice after a while.
                () = last => {}
            }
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

    /// Those that were turned away last are known for a while, also with proof unless they were
    /// asked for that.
    #[test]
    fn knows_who_was_turned_away() {
        let id = |number: usize| ConnectionId::new(&number.to_be_bytes());
        let mut crowd = Crowd::default();
        crowd.turn_away(id(0), false);
        crowd.turn_away(id(1), true);
        let known = |crowd: &Crowd, number| {
            [false, true].map(|has_proof| crowd.has_turned_away(id(number), has_proof))
        };
        assert_eq!(known(&crowd, 0), [true, true]);
        assert_eq!(known(&crowd, 1), [true, false]);
        assert_eq!(known(&crowd, 2), [false, false]);
        for number in 2..=TURNED_AWAY {
            crowd.turn_away(id(number), false);
        }
        assert_eq!(known(&crowd, 0), [false, false]);
        assert_eq!(known(&crowd, 1), [true, false]);
        // It has come back, and there was no room.
        crowd.turn_away(id(1), false);
        assert_eq!(known(&crowd, 1), [true, true]);
    }
}
