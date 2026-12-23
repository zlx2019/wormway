//! The datagrams of one client: where each of them goes, and what comes back.
//!
//! The first one for a destination has the rules say how to get there, and the name looked up;
//! those after it follow until the destination has been silent for a while, or the rules change.
//! They all leave through one socket for each version of IP, and what comes in there goes to the
//! client whoever sent it, which is what clients of games and calls need to find each other.
//! Every destination counts as one thing that the client asked for, with its line in the access
//! log.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep};
use wormway_accounts::Session;
use wormway_core::config::{Name, Transport};
use wormway_runtime::{Direction, Meter, Pass, bind_datagrams, send_datagram_to};

use crate::address;
use crate::destination::Destination;
use crate::passage::{Client, Passage, Tally, Wish};
use crate::refusal::Refusal;
use crate::rules::{Asked, Rules};
use crate::service::{Found, ProxyService};
use crate::tunnel::{CUT, USED_UP};

/// How long a destination may be silent until it is forgotten, the least that RFC 4787 asks of
/// those that keep track of datagrams.
const PEER_IDLE: Duration = Duration::from_secs(120);
/// Most destinations of a client that are kept track of; those that have been silent for longest
/// make room for others.
const MAX_PEERS: usize = 1024;
/// Most addresses that a client may have written before all of them are looked at again.
const MAX_ROUTES: usize = 4096;
/// How many datagrams wait for their destination to be found.
const WAITING: usize = 8;
/// Room for the largest datagram.
const MAX_LEN: usize = 64 * 1024;

thread_local! {
    /// What the datagrams of this thread are received into, so that no client holds room of its
    /// own.
    static SCRATCH: RefCell<Box<[u8]>> = RefCell::new(vec![0; MAX_LEN].into());
}

/// Calls `act` with room for the largest datagram.
pub(crate) fn with_scratch<T>(act: impl FnOnce(&mut [u8]) -> T) -> T {
    SCRATCH.with_borrow_mut(|scratch| act(scratch))
}

/// The datagrams of a client.
pub(crate) struct Datagrams {
    /// The proxy.
    service: Arc<ProxyService>,
    /// The client.
    client: Client,
    /// The protocol that it speaks.
    protocol: &'static str,
    /// The consumer that it is.
    consumer: Option<Name>,
    /// The connection of the consumer.
    session: Option<Arc<Session>>,
    /// The rules that the routes come from.
    rules: Arc<Rules>,
    /// Where datagrams go, by their destination as the client writes it.
    routes: HashMap<Box<[u8]>, Route>,
    /// The destinations that are being looked for.
    lookups: JoinSet<LookedUp>,
    /// Those that were found, by their address.
    peers: HashMap<SocketAddr, Peer>,
    /// Counts what others send.
    strangers: Tally,
    /// The way out.
    sockets: Sockets,
    /// Holds back what comes in, while the limits of the consumer say so.
    pause: Option<Pin<Box<Sleep>>>,
}

/// Where datagrams for a destination go.
enum Route {
    /// Nowhere yet: it is being looked for, and these wait.
    Unknown(Vec<Box<[u8]>>),
    /// To this address.
    To(SocketAddr),
    /// Nowhere, since then.
    Refused(Instant),
}

/// A destination that the client sends to.
struct Peer {
    /// Its line in the access log.
    passage: Passage,
    /// Counts what goes there and what comes back.
    tally: Arc<Tally>,
    /// When something last did.
    heard: Instant,
}

/// What was found out about a destination.
struct LookedUp {
    /// How the client writes it.
    written: Box<[u8]>,
    /// What that means.
    destination: Destination,
    /// Where it is.
    found: Result<Found, Refusal>,
}

impl Datagrams {
    /// The datagrams of `client`, a consumer with `session` if clients have to say who they are,
    /// which speaks `protocol` with `service`.
    pub(crate) fn new(
        service: Arc<ProxyService>,
        client: Client,
        protocol: &'static str,
        session: Option<Arc<Session>>,
    ) -> Result<Self, Refusal> {
        let consumer = session.as_ref();
        Ok(Self {
            rules: service.rules()?,
            client,
            protocol,
            consumer: consumer.map(|session| session.account().name().clone()),
            routes: HashMap::new(),
            lookups: JoinSet::new(),
            peers: HashMap::new(),
            strangers: Tally::new(service.clone(), session.clone()),
            sockets: Sockets::default(),
            pause: None,
            session,
            service,
        })
    }

    /// Returns the connection of the consumer.
    pub(crate) fn session(&self) -> Option<Arc<Session>> {
        self.session.clone()
    }

    /// Passes `payload` on to the destination that the client writes as `written`. Datagrams get
    /// lost now and then, so nobody has to know if this one does.
    pub(crate) fn send(&mut self, written: &[u8], payload: &[u8]) -> Pass {
        self.follow_rules();
        match self.routes.get_mut(written) {
            Some(Route::To(target)) => {
                let target = *target;
                if let Some(peer) = self.peers.get_mut(&target) {
                    let _ = self.sockets.send(payload, target);
                    return peer.count(Direction::Up, payload.len());
                }
                // It has made room for another one.
                self.look_for(written, payload)
            }
            Some(Route::Unknown(waiting)) => {
                if waiting.len() < WAITING {
                    waiting.push(payload.into());
                }
                Pass::On
            }
            Some(Route::Refused(_)) => Pass::On,
            None => self.look_for(written, payload),
        }
    }

    /// Has every destination looked at again if the rules have changed.
    fn follow_rules(&mut self) {
        let Ok(rules) = self.service.rules() else {
            return;
        };
        if !Arc::ptr_eq(&rules, &self.rules) || self.routes.len() >= MAX_ROUTES {
            self.rules = rules;
            self.routes.clear();
            self.lookups = JoinSet::new();
        }
    }

    /// Looks for the destination that the client writes as `written`, where `payload` is to go.
    fn look_for(&mut self, written: &[u8], payload: &[u8]) -> Pass {
        let Some(destination) = address::read(written) else {
            return Pass::On;
        };
        let mut lookup = Box::pin(look_up(
            self.service.clone(),
            self.rules.clone(),
            self.client.address.ip(),
            self.consumer.clone(),
            written.into(),
            destination,
        ));
        // Most of the time there is nothing to wait for.
        let waiting = vec![payload.into()];
        match lookup
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(looked_up) => self.settle(looked_up, &waiting),
            Poll::Pending => {
                self.routes.insert(written.into(), Route::Unknown(waiting));
                self.lookups.spawn(lookup);
                Pass::On
            }
        }
    }

    /// Takes note of what was found out about a destination, and sends it what is `waiting`.
    fn settle(&mut self, looked_up: LookedUp, waiting: &[Box<[u8]>]) -> Pass {
        let LookedUp {
            written,
            destination,
            found,
        } = looked_up;
        let mut passage = Passage::new(self.service.clone(), self.client, self.protocol);
        passage.wish = Wish::Datagrams;
        passage.consumer.clone_from(&self.consumer);
        passage.heads_for(&destination);
        let addresses = found.and_then(|found| {
            passage.rule = found.rule;
            passage.outbound = Some(found.outbound);
            found.addresses
        });
        let first = waiting.first().map_or(&[][..], |first| first);
        let target =
            addresses.and_then(|addresses| self.sockets.reach(&addresses, destination.port, first));
        let target = match target {
            Ok(target) => target,
            Err(refusal) => {
                passage.refuse(refusal);
                self.routes.insert(written, Route::Refused(Instant::now()));
                return Pass::On;
            }
        };
        self.routes.insert(written, Route::To(target));
        if self.peers.contains_key(&target) {
            // It has another name as well.
            passage.withdraw();
        } else {
            self.make_room();
            passage.target = Some(target);
            passage.status = 200;
            passage.error = Some(CUT.into());
            let peer = Peer {
                tally: passage.count_for(self.session.clone()),
                passage,
                heard: Instant::now(),
            };
            self.peers.insert(target, peer);
        }
        let mut pass = Pass::On;
        for (index, payload) in waiting.iter().enumerate() {
            if index > 0 {
                let _ = self.sockets.send(payload, target);
            }
            if let Some(peer) = self.peers.get_mut(&target) {
                pass = peer.count(Direction::Up, payload.len());
            }
        }
        pass
    }

    /// Forgets the destination that has been silent for longest if there are too many.
    fn make_room(&mut self) {
        if self.peers.len() < MAX_PEERS {
            return;
        }
        let oldest = self.peers.iter().min_by_key(|(_, peer)| peer.heard);
        let oldest = oldest.map(|(target, _)| *target);
        if let Some(peer) = oldest.and_then(|oldest| self.peers.remove(&oldest)) {
            peer.end(None);
        }
    }

    /// Hands what comes back to `deliver`, with the address that it comes from, until there is
    /// nothing more for now. It is ready once nothing may go on, with why.
    pub(crate) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut deliver: impl FnMut(SocketAddr, &[u8]),
    ) -> Poll<&'static str> {
        while let Poll::Ready(Some(found)) = self.lookups.poll_join_next(cx) {
            let Ok(looked_up) = found else { continue };
            let waiting = self.routes.remove(&looked_up.written);
            if let Some(Route::Unknown(waiting)) = waiting
                && self.settle(looked_up, &waiting) == Pass::Stop
            {
                return Poll::Ready(USED_UP);
            }
        }
        if let Some(pause) = &mut self.pause {
            ready!(pause.as_mut().poll(cx));
            self.pause = None;
        }
        with_scratch(|scratch| {
            while let Poll::Ready((from, length)) = self.sockets.poll_receive(cx, scratch) {
                let pass = match self.peers.get_mut(&from) {
                    Some(peer) => peer.count(Direction::Down, length),
                    None => self.strangers.count(Direction::Down, length),
                };
                match pass {
                    Pass::On => deliver(from, &scratch[..length]),
                    Pass::After(wait) => {
                        deliver(from, &scratch[..length]);
                        let mut pause = Box::pin(tokio::time::sleep(wait));
                        // It is over already if the wait is a short one.
                        if pause.as_mut().poll(cx).is_pending() {
                            self.pause = Some(pause);
                            break;
                        }
                    }
                    Pass::Stop => return Poll::Ready(USED_UP),
                }
            }
            Poll::Pending
        })
    }

    /// Forgets the destinations that have been silent for a while.
    pub(crate) fn sweep(&mut self) {
        let is_old = |heard: &Instant| heard.elapsed() >= PEER_IDLE;
        for (_, peer) in self.peers.extract_if(|_, peer| is_old(&peer.heard)) {
            peer.end(None);
        }
        let peers = &self.peers;
        self.routes.retain(|_, route| match route {
            Route::Unknown(_) => true,
            Route::To(target) => peers.contains_key(target),
            Route::Refused(since) => !is_old(since),
        });
    }

    /// Ends all of it, because of `error` if it should go on otherwise.
    pub(crate) fn end(&mut self, error: Option<&'static str>) {
        for (_, peer) in self.peers.drain() {
            peer.end(error);
        }
    }
}

impl Peer {
    /// Counts `bytes` that went `direction`.
    fn count(&mut self, direction: Direction, bytes: usize) -> Pass {
        self.heard = Instant::now();
        self.tally.count(direction, bytes)
    }

    /// Ends the line in the access log, with `error` if there is one.
    fn end(mut self, error: Option<&'static str>) {
        self.passage.error = error.map(Into::into);
    }
}

/// Finds out where `destination` is that a client at `client`, who is `consumer`, writes as
/// `written`, and whether it may go there by `rules`.
async fn look_up(
    service: Arc<ProxyService>,
    rules: Arc<Rules>,
    client: IpAddr,
    consumer: Option<Name>,
    written: Box<[u8]>,
    destination: Destination,
) -> LookedUp {
    let asked = Asked {
        listener: &service.listener,
        consumer: consumer.as_ref(),
        client,
        destination: &destination,
        transport: Transport::Udp,
    };
    let finding = service.find(&rules, &asked);
    let found = tokio::time::timeout(service.connect_timeout, finding).await;
    LookedUp {
        found: found.map_err(|_| Refusal::timed_out()),
        written,
        destination,
    }
}

/// The sockets that datagrams leave through, one for each version of IP, once there is one to
/// send.
#[derive(Default)]
struct Sockets {
    /// The one for IPv4.
    v4: Option<UdpSocket>,
    /// The one for IPv6.
    v6: Option<UdpSocket>,
}

impl Sockets {
    /// Returns the socket for `target`.
    fn towards(&mut self, target: SocketAddr) -> io::Result<&UdpSocket> {
        let (socket, any) = match target {
            SocketAddr::V4(_) => (&mut self.v4, IpAddr::from(Ipv4Addr::UNSPECIFIED)),
            SocketAddr::V6(_) => (&mut self.v6, IpAddr::from(Ipv6Addr::UNSPECIFIED)),
        };
        Ok(match socket {
            Some(socket) => socket,
            None => socket.insert(bind_datagrams(SocketAddr::new(any, 0))?),
        })
    }

    /// Sends `payload` to `target`.
    fn send(&mut self, payload: &[u8], target: SocketAddr) -> io::Result<()> {
        send_datagram_to(self.towards(target)?, payload, target)
    }

    /// Sends `payload` to `port` at the first of `addresses` that there is a way to, and returns
    /// which one that is. Whether somebody is there, nobody can tell.
    fn reach(
        &mut self,
        addresses: &[IpAddr],
        port: u16,
        payload: &[u8],
    ) -> Result<SocketAddr, Refusal> {
        use io::ErrorKind::{AddrNotAvailable, HostUnreachable, NetworkUnreachable};
        let mut failure = None;
        for address in addresses {
            let target = SocketAddr::new(*address, port);
            let sent = match self.towards(target) {
                Ok(socket) => send_datagram_to(socket, payload, target),
                Err(error) => {
                    failure.get_or_insert(error);
                    continue;
                }
            };
            match sent {
                Err(error)
                    if matches!(
                        error.kind(),
                        AddrNotAvailable | HostUnreachable | NetworkUnreachable
                    ) =>
                {
                    failure.get_or_insert(error);
                }
                // If it was too long, or there was no room, the next one may get there.
                _ => return Ok(target),
            }
        }
        let none = || AddrNotAvailable.into();
        Err(failure.unwrap_or_else(none).into())
    }

    /// Receives a datagram into `scratch`. Returns who sent it and how long it is.
    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &mut [u8],
    ) -> Poll<(SocketAddr, usize)> {
        for socket in [&self.v4, &self.v6].into_iter().flatten() {
            let mut buffer = ReadBuf::new(scratch);
            // An error is about something that was sent before.
            while let Poll::Ready(received) = socket.poll_recv_from(cx, &mut buffer) {
                if let Ok(from) = received {
                    return Poll::Ready((from, buffer.filled().len()));
                }
            }
        }
        Poll::Pending
    }
}
