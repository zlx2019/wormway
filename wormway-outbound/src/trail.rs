//! What this process sends to itself. An outbound may lead to a listener of the same Wormway, by
//! mistake or on purpose. What comes in there is known for what has gone through which outbounds
//! already, so that nothing goes round in circles until there is no room for anything.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wormway_core::config::Transport;

/// The IDs of the outbounds that something has gone through on its way.
pub type Trail = Arc<[u64]>;

/// What sets something apart that has left: the address that it leaves from, and for connections
/// the one that they go to as well, since several can leave from the same address.
type Place = (SocketAddr, Option<SocketAddr>);

/// What has left for other proxies, any of which may be this very process, and through which
/// outbounds. Clones share it.
#[derive(Clone, Default)]
pub struct Trails(Arc<Mutex<HashMap<Place, Trail>>>);

impl Trails {
    /// Returns which outbounds something has gone through that comes in over `transport` from one
    /// address at another: none, unless this process itself has sent it.
    pub fn of(&self, transport: Transport, from: SocketAddr, to: SocketAddr) -> Trail {
        let place = place(transport, from, to);
        self.lock().get(&place).cloned().unwrap_or_default()
    }

    /// Notes that what leaves over `transport` from one address to another has gone through `trail`,
    /// for as long as the result is kept.
    pub(crate) fn note(
        &self,
        transport: Transport,
        (from, to): (SocketAddr, SocketAddr),
        trail: &Trail,
    ) -> Noted {
        let place = place(transport, from, to);
        self.lock().insert(place, trail.clone());
        Noted {
            trails: self.clone(),
            place,
        }
    }

    /// Returns the trails, whatever has happened to somebody who had them before.
    fn lock(&self) -> MutexGuard<'_, HashMap<Place, Trail>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Returns what sets apart what goes over `transport` from one address to another. Listeners do not
/// always know where datagrams were sent to, but no two sockets send them from the same address.
fn place(transport: Transport, from: SocketAddr, to: SocketAddr) -> Place {
    let [from, to] = [from, to].map(|at| SocketAddr::new(at.ip().to_canonical(), at.port()));
    (from, (transport == Transport::Tcp).then_some(to))
}

/// Keeps a note about something that goes to another proxy, which is of use for as long as that is
/// open.
pub struct Noted {
    /// Where it is.
    trails: Trails,
    /// What it is about.
    place: Place,
}

impl Drop for Noted {
    /// Takes the note away.
    fn drop(&mut self) {
        self.trails.lock().remove(&self.place);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What this process sends itself is known by where it comes from and where it goes, however
    /// the listener writes that, for as long as it matters.
    #[test]
    fn follows_what_comes_back() {
        let trails = Trails::default();
        let [here, there, elsewhere, mapped]: [SocketAddr; 4] = [
            "127.0.0.1:1000",
            "127.0.0.1:1080",
            "127.0.0.1:1081",
            "[::ffff:127.0.0.1]:1000",
        ]
        .map(|at| at.parse().unwrap());
        let of = |from, to| trails.of(Transport::Tcp, from, to);
        let (one, two): (Trail, Trail) = ([1].into(), [1, 2].into());
        let first = trails.note(Transport::Tcp, (here, there), &one);
        let second = trails.note(Transport::Tcp, (here, elsewhere), &two);
        assert_eq!([of(here, there), of(mapped, there)], [one.clone(), one]);
        assert_eq!(of(here, elsewhere), two);
        assert!(of(there, here).is_empty());
        assert!(trails.of(Transport::Udp, here, there).is_empty());
        drop(first);
        assert!(of(here, there).is_empty());
        assert_eq!(of(here, elsewhere), two);

        let third = trails.note(Transport::Udp, (here, there), &two);
        drop(second);
        let any = "0.0.0.0:1080".parse().unwrap();
        assert_eq!(trails.of(Transport::Udp, here, any), two);
        assert!(of(here, elsewhere).is_empty());
        drop(third);
        assert!(trails.lock().is_empty());
    }
}
