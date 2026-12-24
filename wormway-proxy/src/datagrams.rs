//! The datagrams of one client: where each of them goes, and what comes back.
//!
//! The first one for a destination has the rules say how to get there, and the name looked up;
//! those after it follow until the destination has been silent for a while, or the rules change.
//! Each outbound is a way out of its own. All that goes straight out leaves through one socket for
//! each version of IP, and what comes in there goes to the client whoever sent it, which is what
//! clients of games and calls need to find each other. Every destination counts as one thing that
//! the client asked for, with its line in the access log.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep};
use wormway_core::config::{Name, Protocol, Transport};
use wormway_outbound::{Destination, Exit, Kind, Outbound, Received, Target, Trail};
use wormway_protocols::address::{self, NAME};
use wormway_runtime::{Direction, Listing, Meter, Pass};

use crate::passage::{Client, Passage, Tally, Wish};
use crate::refusal::Refusal;
use crate::rules::{Asked, Rules};
use crate::service::{Found, ProxyService};
use crate::tunnel::{CUT, USED_UP};

/// How long a destination may be silent until it is forgotten, the least that RFC 4787 asks of
/// those that keep track of datagrams. Those that the client may not send to are not asked about
/// for as long.
const PEER_IDLE: Duration = Duration::from_secs(120);
/// How long a destination that there was no way to is not looked for again.
const LOOK_AGAIN: Duration = Duration::from_secs(5);
/// Most destinations of a client that are kept track of; those that have been silent for longest
/// make room for others.
const MAX_PEERS: usize = 1024;
/// Most addresses that a client may have written before all of them are looked at again.
const MAX_ROUTES: usize = 4096;
/// How many datagrams wait for their destination to be found.
const WAITING: usize = 8;
/// How long a way through an outbound of a group may take to open before another one is chosen.
const NEXT_OUTBOUND: Duration = Duration::from_secs(4);
/// How long datagrams go on through that one until the group is asked again.
const ASK_AGAIN: Duration = Duration::from_secs(1);
/// Room for the largest datagram.
const MAX_LEN: usize = 64 * 1024;
/// Why destinations end that another proxy no longer leads to.
const WAY_CLOSED: &str = "the next proxy closed the way";
/// Why destinations end that there is a better way to.
const WAY_LEFT: &str = "the next proxy does not work any longer, but another one does";

thread_local! {
    /// What the datagrams of this thread are received into, so that no client holds room of its
    /// own.
    static SCRATCH: RefCell<Box<[u8]>> = RefCell::new(vec![0; MAX_LEN].into());
}

/// Calls `act` with room for the largest datagram.
pub(crate) fn with_scratch<T>(act: impl FnOnce(&mut [u8]) -> T) -> T {
    SCRATCH.with_borrow_mut(|scratch| act(scratch))
}

/// A destination as SOCKS5 writes it: as the client does, or as what comes back is marked.
type Mark = Box<[u8]>;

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
    /// The outbounds that its datagrams have gone through, if it is this very process.
    trail: Trail,
    /// The rules that the routes come from.
    rules: Arc<Rules>,
    /// Where datagrams go, by their destination as the client writes it.
    routes: HashMap<Mark, Route>,
    /// The destinations that are being looked for.
    lookups: JoinSet<LookedUp>,
    /// The ways out, few enough to look at each.
    ways: Vec<Way>,
    /// Those that are being opened.
    openings: JoinSet<Opened>,
    /// What all of it is a part of. It counts what others send.
    whole: Arc<Tally>,
    /// Holds back what comes in, while the limits of the consumer say so.
    pause: Option<Pin<Box<Sleep>>>,
}

/// Where datagrams for a destination go.
enum Route {
    /// Nowhere yet: it is being looked for, and these wait.
    Unknown(Vec<Box<[u8]>>),
    /// Through the outbound with this ID, to the peer with this mark.
    To(u64, Mark),
    /// Nowhere, until then.
    Refused(Instant),
}

/// A way out: what goes through one outbound.
struct Way {
    /// The ID of the outbound.
    id: u64,
    /// Whether it is open.
    state: WayState,
    /// The destinations that the client sends to there, by what marks what comes back from them.
    peers: HashMap<Mark, Peer>,
    /// The marks that peers turned out to have which the client knows by a name, for ways through
    /// other proxies, which look names up.
    aliases: Option<HashMap<Mark, Mark>>,
    /// Whether nothing has been looked for there since all routes were given up.
    stale: bool,
}

/// Whether a way is open.
enum WayState {
    /// Not yet. What was found out about these destinations waits.
    Opening(Vec<LookedUp>),
    /// It is.
    Open(Box<Exit>),
}

/// A destination that the client sends to.
struct Peer {
    /// Where its datagrams go.
    target: Target,
    /// Its line in the access log.
    passage: Passage,
    /// Counts what goes there and what comes back.
    tally: Arc<Tally>,
    /// Keeps it in the list of open connections.
    _listing: Option<Listing>,
    /// When something last did.
    heard: Instant,
    /// The group that has chosen the way, and when it was asked last.
    group: Option<(Arc<Outbound>, Instant)>,
}

/// What was found out about a destination.
struct LookedUp {
    /// How the client writes it.
    written: Mark,
    /// What that means.
    destination: Destination,
    /// Where it is.
    found: Result<Found, Refusal>,
    /// The IDs of outbounds of a group that turned out not to lead there.
    tried: Vec<u64>,
}

/// What became of a way that was to be opened.
struct Opened {
    /// The ID of the outbound.
    id: u64,
    /// The way.
    exit: Result<Exit, Refusal>,
}

impl Datagrams {
    /// The datagrams of `client`, which speaks `protocol` with `service`. They are a part of what
    /// `whole` counts.
    pub(crate) fn new(
        service: Arc<ProxyService>,
        client: Client,
        protocol: &'static str,
        whole: Arc<Tally>,
    ) -> Result<Self, Refusal> {
        let transport = match service.protocol {
            Protocol::Shadowsocks | Protocol::Hysteria2 => Transport::Udp,
            // They depend on a connection.
            _ => Transport::Tcp,
        };
        Ok(Self {
            rules: service.rules()?,
            trail: client.trail(&service.shared.trails, transport),
            client,
            protocol,
            consumer: whole.consumer().cloned(),
            routes: HashMap::new(),
            lookups: JoinSet::new(),
            ways: Vec::new(),
            openings: JoinSet::new(),
            whole,
            pause: None,
            service,
        })
    }

    /// Returns what all of it is a part of.
    pub(crate) fn whole(&self) -> Arc<Tally> {
        self.whole.clone()
    }

    /// Passes `payload` on to the destination that the client writes as `written`. Datagrams get
    /// lost now and then, so nobody has to know if this one does.
    pub(crate) fn send(&mut self, written: &[u8], payload: &[u8]) -> Pass {
        self.follow_rules();
        match self.routes.get_mut(written) {
            Some(Route::To(id, peer)) => {
                let way = self.ways.iter_mut().find(|way| way.id == *id);
                match way.and_then(|way| way.send(peer, payload)) {
                    Some(pass) => pass,
                    // It has made room for another one, or the way is closed.
                    None => self.look_for(written, payload),
                }
            }
            Some(Route::Unknown(waiting)) => {
                if waiting.len() < WAITING {
                    waiting.push(payload.into());
                }
                Pass::On
            }
            Some(Route::Refused(until)) if Instant::now() < *until => Pass::On,
            Some(Route::Refused(_)) | None => self.look_for(written, payload),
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
            self.openings = JoinSet::new();
            self.ways
                .retain(|way| matches!(way.state, WayState::Open(_)));
            for way in &mut self.ways {
                way.stale = true;
            }
        }
    }

    /// Looks for the destination that the client writes as `written`, where `payload` is to go.
    fn look_for(&mut self, written: &[u8], payload: &[u8]) -> Pass {
        let Some(destination) = address::read(written) else {
            return Pass::On;
        };
        let waiting = vec![payload.into()];
        self.routes.insert(written.into(), Route::Unknown(waiting));
        self.look_up(written.into(), destination, Vec::new())
    }

    /// Looks up where `destination` is, which the client writes as `written`, and how to get there
    /// if not through the outbounds with the IDs `tried`.
    fn look_up(&mut self, written: Mark, destination: Destination, tried: Vec<u64>) -> Pass {
        let lookup = look_up(
            self.service.clone(),
            self.rules.clone(),
            self.client.address.ip(),
            self.consumer.clone(),
            (written, destination, tried),
        );
        // Most of the time there is nothing to wait for.
        match ready_or_spawn(&mut self.lookups, lookup) {
            Some(looked_up) => self.arrive(looked_up),
            None => Pass::On,
        }
    }

    /// Has what waits for a destination go there, now that it is clear where that is, once the
    /// way there is open.
    fn arrive(&mut self, looked_up: LookedUp) -> Pass {
        let found = looked_up.found.as_ref().ok();
        let Some(found) = found.filter(|found| found.addresses.is_ok()) else {
            return self.settle(looked_up);
        };
        let (outbound, has_others) = (found.outbound.clone(), found.group.is_some());
        let id = outbound.id();
        match self.ways.iter_mut().find(|way| way.id == id) {
            Some(way) => match &mut way.state {
                WayState::Open(_) => self.settle(looked_up),
                WayState::Opening(waiting) => {
                    waiting.push(looked_up);
                    Pass::On
                }
            },
            None => {
                self.ways.push(Way::opening(&outbound, looked_up));
                let limit = self.service.connect_timeout;
                let limit = if has_others {
                    limit.min(NEXT_OUTBOUND)
                } else {
                    limit
                };
                let opening = open(outbound, self.trail.clone(), limit);
                match ready_or_spawn(&mut self.openings, opening) {
                    Some(opened) => self.enter(opened),
                    None => Pass::On,
                }
            }
        }
    }

    /// Has what waits for a way go there, now that it is open, or cannot be opened.
    fn enter(&mut self, opened: Opened) -> Pass {
        let Some(index) = self.ways.iter().position(|way| way.id == opened.id) else {
            return Pass::On;
        };
        let (waiting, refusal) = match opened.exit {
            Ok(exit) => {
                let state = &mut self.ways[index].state;
                (
                    std::mem::replace(state, WayState::Open(Box::new(exit))),
                    None,
                )
            }
            Err(refusal) => (self.ways.swap_remove(index).state, Some(refusal)),
        };
        let WayState::Opening(waiting) = waiting else {
            return Pass::On;
        };
        let mut pass = Pass::On;
        for mut looked_up in waiting {
            if let (Ok(found), Some(refusal)) = (&mut looked_up.found, &refusal) {
                found.addresses = Err(refusal.clone());
                looked_up.tried.push(opened.id);
                let (to, tried) = (&looked_up.destination, &looked_up.tried);
                let group = found.group.as_ref();
                if group.is_some_and(|group| group.choose(to, tried).is_some()) {
                    pass = self.look_up(looked_up.written, looked_up.destination, looked_up.tried);
                    continue;
                }
            }
            pass = self.settle(looked_up);
        }
        pass
    }

    /// Takes note of what was found out about a destination, and sends it what waits for that.
    fn settle(&mut self, looked_up: LookedUp) -> Pass {
        let LookedUp {
            written,
            destination,
            found,
            ..
        } = looked_up;
        let Some(Route::Unknown(waiting)) = self.routes.remove(&written) else {
            return Pass::On;
        };
        let mut passage = Passage::new(self.service.clone(), self.client, self.protocol);
        passage.wish = Wish::Datagrams;
        passage.consumer.clone_from(&self.consumer);
        passage.heads_for(&destination);
        let first = waiting.first().map_or(&[][..], |first| first);
        let reached = found.and_then(|found| {
            let id = found.outbound.id();
            passage.rule = found.rule;
            passage.outbound = Some(found.outbound);
            let addresses = found.addresses?;
            let way = self.ways.iter_mut().find(|way| way.id == id);
            let way = way.ok_or_else(|| Refusal::no_answer(WAY_CLOSED.to_owned()))?;
            let target = way.reach(&written, &addresses, destination.port, first)?;
            Ok((id, target, found.group))
        });
        let (id, target, group) = match reached {
            Ok(reached) => reached,
            Err(refusal) => {
                let wait = match refusal.status {
                    403 => PEER_IDLE,
                    _ => LOOK_AGAIN,
                };
                passage.refuse(refusal);
                let until = Instant::now() + wait;
                self.routes.insert(written, Route::Refused(until));
                return Pass::On;
            }
        };
        let peer = target.written.clone();
        self.routes.insert(written, Route::To(id, peer.clone()));
        self.greet(id, target, group, passage);
        let Some(way) = self.ways.iter_mut().find(|way| way.id == id) else {
            return Pass::On;
        };
        let mut pass = way.count(&peer, Direction::Up, first.len());
        for payload in waiting.iter().skip(1) {
            pass = way.send(&peer, payload);
        }
        pass.unwrap_or(Pass::On)
    }

    /// Keeps track of the peer at `target`, through the way with this ID, which `group` has chosen
    /// if there is one, unless it is known by another name already. `passage` is its line in the
    /// access log.
    fn greet(
        &mut self,
        id: u64,
        target: Target,
        group: Option<Arc<Outbound>>,
        mut passage: Passage,
    ) {
        let known = |way: &Way| way.id == id && way.peers.contains_key(&target.written);
        if self.ways.iter().any(known) {
            passage.withdraw();
            return;
        }
        self.make_room();
        let now = Instant::now();
        passage.target = Some(target.address);
        passage.status = 200;
        passage.error = Some(CUT.into());
        let peer = Peer {
            tally: passage.count_with(self.whole.part()),
            _listing: passage.list(),
            passage,
            heard: now,
            target,
            group: group.map(|group| (group, now)),
        };
        if let Some(way) = self.ways.iter_mut().find(|way| way.id == id) {
            way.peers.insert(peer.target.written.clone(), peer);
        }
    }

    /// Forgets the destination that has been silent for longest if there are too many.
    fn make_room(&mut self) {
        let count: usize = self.ways.iter().map(|way| way.peers.len()).sum();
        if count < MAX_PEERS {
            return;
        }
        let ways = self.ways.iter_mut();
        let oldest = ways.filter_map(|way| {
            let oldest = way.peers.iter().min_by_key(|(_, peer)| peer.heard);
            let (key, heard) = oldest.map(|(key, peer)| (key.clone(), peer.heard))?;
            Some((heard, way, key))
        });
        if let Some((_, way, key)) = oldest.min_by_key(|(heard, ..)| *heard) {
            way.forget(&key, None);
        }
    }

    /// Hands what comes back to `deliver`, with the mark that says where it comes from, until
    /// there is nothing more for now. It is ready once nothing may go on, with why.
    pub(crate) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        deliver: impl FnMut(&[u8], &[u8]),
    ) -> Poll<&'static str> {
        while let Poll::Ready(Some(found)) = self.lookups.poll_join_next(cx) {
            let Ok(looked_up) = found else { continue };
            if self.arrive(looked_up) == Pass::Stop {
                return Poll::Ready(USED_UP);
            }
        }
        while let Poll::Ready(Some(opened)) = self.openings.poll_join_next(cx) {
            let Ok(opened) = opened else { continue };
            if self.enter(opened) == Pass::Stop {
                return Poll::Ready(USED_UP);
            }
        }
        for way in &mut self.ways {
            if let WayState::Open(exit) = &mut way.state {
                exit.flush(cx);
            }
        }
        if let Some(pause) = &mut self.pause {
            ready!(pause.as_mut().poll(cx));
            self.pause = None;
        }
        with_scratch(|scratch| self.poll_ways(cx, scratch, deliver))
    }

    /// Hands what comes back through every way to `deliver`, see [`Datagrams::poll`], receiving it
    /// into `scratch`.
    fn poll_ways(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &mut [u8],
        mut deliver: impl FnMut(&[u8], &[u8]),
    ) -> Poll<&'static str> {
        let mut index = 0;
        while let Some(way) = self.ways.get_mut(index) {
            let WayState::Open(exit) = &mut way.state else {
                index += 1;
                continue;
            };
            let Received { from, payload } = match exit.poll_receive(cx, scratch) {
                Poll::Pending => {
                    index += 1;
                    continue;
                }
                Poll::Ready(None) => {
                    self.ways.swap_remove(index).end(Some(WAY_CLOSED));
                    continue;
                }
                Poll::Ready(Some(received)) => received,
            };
            let counted = way.count(from, Direction::Down, payload.len());
            let pass = match counted {
                Some(pass) => pass,
                None => self.whole.count(Direction::Down, payload.len()),
            };
            match pass {
                Pass::On => deliver(from, payload),
                Pass::After(wait) => {
                    deliver(from, payload);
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
    }

    /// Forgets the destinations that have been silent for a while, and ways that no rule leads to
    /// any longer.
    pub(crate) fn sweep(&mut self) {
        let now = Instant::now();
        for way in &mut self.ways {
            way.sweep(now);
        }
        self.ways
            .retain(|way| !way.stale || !way.peers.is_empty() || way.is_opening());
        let ways = &self.ways;
        self.routes.retain(|_, route| match route {
            Route::Unknown(_) => true,
            Route::To(id, peer) => {
                let mut ways = ways.iter();
                ways.any(|way| way.id == *id && way.peers.contains_key(peer))
            }
            Route::Refused(until) => now < *until,
        });
    }

    /// Ends all of it, because of `error` if it should go on otherwise.
    pub(crate) fn end(&mut self, error: Option<&'static str>) {
        for way in self.ways.drain(..) {
            way.end(error);
        }
    }
}

impl Way {
    /// The way through `outbound`, which is being opened for `first`.
    fn opening(outbound: &Outbound, first: LookedUp) -> Self {
        Self {
            id: outbound.id(),
            state: WayState::Opening(vec![first]),
            peers: HashMap::new(),
            aliases: (outbound.kind() == Kind::Proxy).then(HashMap::new),
            stale: false,
        }
    }

    /// Whether it is not open yet.
    fn is_opening(&self) -> bool {
        matches!(self.state, WayState::Opening(_))
    }

    /// Sends `payload` to a destination for the first time, see [`Exit::reach`].
    fn reach(
        &mut self,
        written: &[u8],
        addresses: &[IpAddr],
        port: u16,
        payload: &[u8],
    ) -> Result<Target, Refusal> {
        self.stale = false;
        match &mut self.state {
            WayState::Open(exit) => Ok(exit.reach(written, addresses, port, payload)?),
            WayState::Opening(_) => Err(Refusal::no_answer("the way is not open".to_owned())),
        }
    }

    /// Sends `payload` to the peer that is marked `peer`, and counts it. Returns `None` if there
    /// is none, or if it had better be reached in another way by now.
    fn send(&mut self, peer: &[u8], payload: &[u8]) -> Option<Pass> {
        if self.peers.get_mut(peer)?.is_left(self.id) {
            self.forget(peer, Some(WAY_LEFT));
            // Once the proxy is back, it may not know this one any longer.
            self.stale = true;
            return None;
        }
        let peer = self.peers.get_mut(peer)?;
        if let WayState::Open(exit) = &mut self.state {
            let _ = exit.send(&peer.target, payload);
        }
        Some(peer.count(Direction::Up, payload.len()))
    }

    /// Counts `bytes` that went `direction` for the peer that is marked `peer`. Returns `None` if
    /// there is none.
    fn count(&mut self, peer: &[u8], direction: Direction, bytes: usize) -> Option<Pass> {
        match self.peers.get_mut(peer) {
            Some(peer) => Some(peer.count(direction, bytes)),
            None => self.count_alias(peer, direction, bytes),
        }
    }

    /// Counts for the peer behind `mark` that the client knows by a name, which another proxy has
    /// looked up: the first time, that is the one with the same port that the client has sent to
    /// last.
    fn count_alias(&mut self, mark: &[u8], direction: Direction, bytes: usize) -> Option<Pass> {
        let aliases = self.aliases.as_mut()?;
        if !aliases.contains_key(mark) && aliases.len() < MAX_PEERS {
            let port = mark.last_chunk::<2>()?;
            let named = |key: &[u8]| key.first() == Some(&NAME) && key.ends_with(port);
            let named = self.peers.iter().filter(|(key, _)| named(key));
            let (last, _) = named.max_by_key(|(_, peer)| peer.heard)?;
            aliases.insert(mark.into(), last.clone());
        }
        let peer = self.peers.get_mut(aliases.get(mark)?)?;
        Some(peer.count(direction, bytes))
    }

    /// Forgets the peer that is marked `key`, because of `error` if there is one.
    fn forget(&mut self, key: &[u8], error: Option<&'static str>) {
        if let Some(aliases) = &mut self.aliases {
            aliases.retain(|_, peer| **peer != *key);
        }
        if let Some(peer) = self.peers.remove(key) {
            peer.end(error);
        }
    }

    /// Forgets the peers that have been silent for a while at `now`.
    fn sweep(&mut self, now: Instant) {
        let is_old = |peer: &Peer| now.duration_since(peer.heard) >= PEER_IDLE;
        for (_, peer) in self.peers.extract_if(|_, peer| is_old(peer)) {
            peer.end(None);
        }
        if let Some(aliases) = &mut self.aliases {
            aliases.retain(|_, peer| self.peers.contains_key(peer));
        }
        if let WayState::Open(exit) = &mut self.state {
            exit.rest();
        }
    }

    /// Ends it, because of `error` if there is one.
    fn end(mut self, error: Option<&'static str>) {
        for (_, peer) in self.peers.drain() {
            peer.end(error);
        }
    }
}

impl Peer {
    /// Whether the group that has chosen the way with the ID `way` would have datagrams go another
    /// way by now, as far as it was asked just now.
    fn is_left(&mut self, way: u64) -> bool {
        let Some((group, asked)) = &mut self.group else {
            return false;
        };
        if asked.elapsed() < ASK_AGAIN {
            return false;
        }
        *asked = Instant::now();
        group.leaves(way)
    }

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

/// Returns what `future` comes to if there is nothing to wait for, otherwise has it go on in
/// `tasks`.
fn ready_or_spawn<T: Send + 'static>(
    tasks: &mut JoinSet<T>,
    future: impl Future<Output = T> + Send + 'static,
) -> Option<T> {
    let mut future = Box::pin(future);
    let polled = future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    match polled {
        Poll::Ready(done) => Some(done),
        Poll::Pending => {
            tasks.spawn(future);
            None
        }
    }
}

/// Opens the way through `outbound` for what has gone through `trail` before, unless it takes longer
/// than `limit`.
async fn open(outbound: Arc<Outbound>, trail: Trail, limit: Duration) -> Opened {
    let opened = outbound.open_datagrams(&trail, limit).await;
    Opened {
        id: outbound.id(),
        exit: opened.map_err(Refusal::from),
    }
}

/// Finds out where `destination` is that a client at `client`, who is `consumer`, writes as
/// `written`, and whether it may go there by `rules`. The outbounds with the IDs `tried` do not
/// count.
async fn look_up(
    service: Arc<ProxyService>,
    rules: Arc<Rules>,
    client: IpAddr,
    consumer: Option<Name>,
    (written, destination, tried): (Mark, Destination, Vec<u64>),
) -> LookedUp {
    let asked = Asked {
        listener: &service.listener,
        consumer: consumer.as_ref(),
        client,
        destination: &destination,
        transport: Transport::Udp,
    };
    let finding = service.find(&rules, &asked, &tried);
    let found = tokio::time::timeout(service.connect_timeout, finding).await;
    LookedUp {
        found: found.map_err(|_| Refusal::timed_out()),
        written,
        destination,
        tried,
    }
}
