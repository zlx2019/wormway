//! The connections that are open. Services list those that they pass on, with who has them and
//! where they go, so that the Admin API can show them, and end them on request.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio_util::sync::CancellationToken;
use wormway_core::config::{Name, Transport};

use crate::access_log::Endpoint;
use crate::relay::Counted;

/// Into how many parts the list is cut, each with a lock of its own, so that whoever reads all of
/// it holds nobody up for long.
const PARTS: usize = 16;
/// How many IDs there are for each millisecond that passes between two starts of the program: more
/// than there are connections, so that an ID means the same one for good.
const IDS_PER_MILLISECOND: u64 = 1000;

/// Why a connection ended that somebody ended through the Admin API.
pub const CLOSED: &str = "closed on request";

/// The connections that are open. Clones share them.
#[derive(Clone)]
pub struct Connections(Arc<Shared>);

/// What the clones of [`Connections`] share.
struct Shared {
    /// The connections by their IDs, each in the part that the rest of its ID says.
    parts: [Mutex<HashMap<u64, Arc<Entry>>>; PARTS],
    /// The ID of the next one.
    next: AtomicU64,
}

/// A connection that a service passes on, or what a client exchanges with one destination over
/// UDP.
pub struct OpenConnection {
    /// The listener that the client has connected to.
    pub listener: Name,
    /// The protocol that it speaks there, such as `SOCKS5` or `TLS`.
    pub protocol: &'static str,
    /// Whether it is a connection, or what goes over UDP.
    pub transport: Transport,
    /// The client.
    pub client: SocketAddr,
    /// The consumer that it is, if it has shown that.
    pub consumer: Option<Name>,
    /// Where it wants to go, if it has said so.
    pub destination: Option<String>,
    /// What decided where it goes.
    pub way: Way,
    /// The address that it goes to.
    pub target: Option<Endpoint>,
    /// The bytes that went each way.
    pub counted: Arc<Counted>,
    /// Ends it.
    pub end: CancellationToken,
}

/// What decided where a connection goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    /// A route of the gateway, which leads to an upstream.
    Gateway {
        /// The route.
        route: Name,
        /// The upstream.
        upstream: Name,
    },
    /// The rules of the proxies, which lead to an outbound.
    Proxy {
        /// The rule, unless none matches.
        rule: Option<Name>,
        /// The outbound.
        outbound: Name,
    },
}

/// A connection in the list.
struct Entry {
    /// When it was opened.
    since: SystemTime,
    /// The connection.
    connection: OpenConnection,
}

/// Keeps a connection in the list until it is dropped.
pub struct Listing {
    /// The list.
    connections: Connections,
    /// The ID of the connection.
    id: u64,
}

impl Drop for Listing {
    /// The connection is over.
    fn drop(&mut self) {
        self.connections.part(self.id).remove(&self.id);
    }
}

/// Which connections are meant.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionFilter {
    /// Those on this listener only.
    pub listener: Option<String>,
    /// Those of this consumer only, or of clients that nobody knows if it is empty.
    pub consumer: Option<String>,
}

impl ConnectionFilter {
    /// Whether `connection` is one of them.
    fn admits(&self, connection: &OpenConnection) -> bool {
        let consumer = connection.consumer.as_ref().map_or("", Name::as_str);
        let listener = connection.listener.as_str();
        self.listener.as_ref().is_none_or(|name| name == listener)
            && self.consumer.as_ref().is_none_or(|name| name == consumer)
    }
}

/// An open connection, as the Admin API shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionReport {
    /// Its ID, which grows with time.
    pub id: u64,
    /// When it was opened.
    pub since: SystemTime,
    /// The listener that the client has connected to.
    pub listener: Name,
    /// The protocol that it speaks there.
    pub protocol: &'static str,
    /// Whether it is a connection, or what goes over UDP.
    pub transport: Transport,
    /// The client.
    pub client: SocketAddr,
    /// The consumer that it is, if it has shown that.
    pub consumer: Option<Name>,
    /// Where it wants to go, if it has said so.
    pub destination: Option<String>,
    /// What decided where it goes.
    pub way: Way,
    /// The address that it goes to.
    pub target: Option<String>,
    /// The bytes from the client so far.
    pub up: u64,
    /// The bytes to it.
    pub down: u64,
}

impl Default for Connections {
    /// Creates an empty list.
    fn default() -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let millis = u64::try_from(now.unwrap_or_default().as_millis()).unwrap_or_default();
        Self(Arc::new(Shared {
            parts: Default::default(),
            next: AtomicU64::new(millis.saturating_mul(IDS_PER_MILLISECOND)),
        }))
    }
}

impl Connections {
    /// Adds `connection` for as long as the result is kept.
    pub fn list(&self, connection: OpenConnection) -> Listing {
        let id = self.0.next.fetch_add(1, Ordering::Relaxed);
        let entry = Entry {
            since: SystemTime::now(),
            connection,
        };
        self.part(id).insert(id, Arc::new(entry));
        Listing {
            connections: self.clone(),
            id,
        }
    }

    /// Returns how many connections `filter` admits, and the latest of them, `most` at most, the
    /// latest one first.
    pub fn report(&self, filter: &ConnectionFilter, most: usize) -> (usize, Vec<ConnectionReport>) {
        let mut found = self.find(filter);
        found.sort_unstable_by_key(|(id, _)| std::cmp::Reverse(*id));
        let count = found.len();
        let reports = found.iter().take(most).map(|(id, entry)| entry.report(*id));
        (count, reports.collect())
    }

    /// Ends the connection with this ID. Returns `false` if there is none.
    pub fn close(&self, id: u64) -> bool {
        let entry = self.part(id).get(&id).cloned();
        entry.is_some_and(|entry| {
            entry.connection.end.cancel();
            true
        })
    }

    /// Ends every connection that `filter` admits, and returns how many there were.
    pub fn close_all(&self, filter: &ConnectionFilter) -> usize {
        let found = self.find(filter);
        for (_, entry) in &found {
            entry.connection.end.cancel();
        }
        found.len()
    }

    /// Returns the connections that `filter` admits, in no order.
    fn find(&self, filter: &ConnectionFilter) -> Vec<(u64, Arc<Entry>)> {
        let mut found = Vec::new();
        for part in &self.0.parts {
            let part = part.lock().unwrap_or_else(PoisonError::into_inner);
            let admitted = part
                .iter()
                .filter(|(_, entry)| filter.admits(&entry.connection));
            found.extend(admitted.map(|(id, entry)| (*id, entry.clone())));
        }
        found
    }

    /// Locks the part of the list that `id` is in.
    fn part(&self, id: u64) -> MutexGuard<'_, HashMap<u64, Arc<Entry>>> {
        // The remainder is below PARTS, so it fits.
        let part = &self.0.parts[(id % PARTS as u64) as usize];
        part.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Entry {
    /// Reports the connection, which has this ID.
    fn report(&self, id: u64) -> ConnectionReport {
        let connection = &self.connection;
        ConnectionReport {
            id,
            since: self.since,
            listener: connection.listener.clone(),
            protocol: connection.protocol,
            transport: connection.transport,
            client: connection.client,
            consumer: connection.consumer.clone(),
            destination: connection.destination.clone(),
            way: connection.way.clone(),
            target: connection.target.as_ref().map(Endpoint::to_string),
            up: connection.counted.up(),
            down: connection.counted.down(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::Direction;

    /// A connection of `consumer`, unless that is empty, on `listener`.
    fn connection(consumer: &str, listener: &str) -> OpenConnection {
        OpenConnection {
            listener: listener.parse().unwrap(),
            protocol: "SOCKS5",
            transport: Transport::Tcp,
            client: "192.0.2.1:5000".parse().unwrap(),
            consumer: consumer.parse().ok(),
            destination: Some("example.com:443".to_owned()),
            way: Way::Proxy {
                rule: None,
                outbound: "direct".parse().unwrap(),
            },
            target: Some(Endpoint::Name("example.com:443".to_owned())),
            counted: Arc::default(),
            end: CancellationToken::new(),
        }
    }

    /// Asks for what `consumer` has on `listener`, or for everything where they are `None`.
    fn filter(consumer: Option<&str>, listener: Option<&str>) -> ConnectionFilter {
        ConnectionFilter {
            listener: listener.map(str::to_owned),
            consumer: consumer.map(str::to_owned),
        }
    }

    /// Connections are listed until they are dropped, the latest first, with what went through
    /// them so far, all of them or those of a consumer or a listener.
    #[test]
    fn lists_connections_while_they_are_open() {
        let connections = Connections::default();
        let counted = Arc::new(Counted::default());
        let first = connections.list(OpenConnection {
            counted: counted.clone(),
            ..connection("alice", "home")
        });
        let more: Vec<_> = (0..40)
            .map(|_| connections.list(connection("", "home")))
            .collect();
        let last = connections.list(connection("alice", "office"));
        counted.add(Direction::Up, 3);
        counted.add(Direction::Down, 4);

        let (count, reports) = connections.report(&filter(None, None), 100);
        assert_eq!((count, reports.len()), (42, 42));
        assert!(reports.is_sorted_by(|one, next| one.id > next.id));
        let (count, reports) = connections.report(&filter(None, None), 1);
        assert_eq!((count, reports.len()), (42, 1));
        assert_eq!(reports[0].listener.as_str(), "office");

        let (count, reports) = connections.report(&filter(Some("alice"), Some("home")), 100);
        let report = ConnectionReport {
            id: first.id,
            since: reports[0].since,
            listener: "home".parse().unwrap(),
            protocol: "SOCKS5",
            transport: Transport::Tcp,
            client: "192.0.2.1:5000".parse().unwrap(),
            consumer: "alice".parse().ok(),
            destination: Some("example.com:443".to_owned()),
            way: Way::Proxy {
                rule: None,
                outbound: "direct".parse().unwrap(),
            },
            target: Some("example.com:443".to_owned()),
            up: 3,
            down: 4,
        };
        assert_eq!((count, reports), (1, vec![report]));
        for (consumer, listener, expected) in [
            (Some(""), None, 40),
            (Some("alice"), None, 2),
            (None, Some("home"), 41),
            (Some(""), Some("office"), 0),
        ] {
            let (count, _) = connections.report(&filter(consumer, listener), 100);
            assert_eq!(count, expected, "{consumer:?} {listener:?}");
        }
        drop((first, more));
        assert_eq!(connections.report(&filter(None, None), 100).0, 1);
        drop(last);
        assert_eq!(connections.report(&filter(None, None), 100).0, 0);
    }

    /// Connections end on request: one by its ID, or all that are meant.
    #[test]
    fn ends_connections_on_request() {
        let connections = Connections::default();
        let open = |consumer: &str| {
            let connection = connection(consumer, "home");
            let end = connection.end.clone();
            (connections.list(connection), end)
        };
        let [one, two, three] = ["alice", "alice", ""].map(open);
        let ended = || [&one, &two, &three].map(|(_, end)| end.is_cancelled());
        assert!(connections.close(two.0.id));
        assert_eq!(ended(), [false, true, false]);
        assert_eq!(connections.close_all(&filter(Some("alice"), None)), 2);
        assert_eq!(ended(), [true, true, false]);
        let gone = three.0.id;
        drop(three);
        assert!(!connections.close(gone));
    }

    /// IDs are not used again, not even after a restart, and fit into the numbers of JavaScript.
    #[test]
    fn gives_each_connection_an_id_of_its_own() {
        let id = |connections: &Connections| connections.list(connection("", "home")).id;
        let connections = Connections::default();
        let (first, second) = (id(&connections), id(&connections));
        assert_eq!(second, first + 1);
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert!(id(&Connections::default()) > second);
        assert!(second < 1 << 53);
    }
}
