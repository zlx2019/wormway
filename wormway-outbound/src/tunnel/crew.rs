//! The machines that have signed in for one outbound. They get to the same destinations, so it does
//! not matter which of them a connection goes through.

use std::cmp::Reverse;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use wormway_runtime::{AgentReport, AgentState, Carriage, Stream};
use wormway_tunnel::{Answer, Answered, Frames, Introduction, Key, Link, Request, Transport};

use crate::datagrams::Exit;
use crate::error::ConnectError;
use crate::relayed::Relayed;
use crate::shared::{Inboxes, Session};

/// How long somebody waits for a machine that has just left, or that has not had the time to come
/// yet: it is back at once if nothing is wrong with it.
const PATIENCE: Duration = Duration::from_secs(3);
/// How long a machine counts as one that has just left.
const JUST_NOW: Duration = Duration::from_secs(10);
/// How often somebody who waits looks whether a machine that has been silent answers again.
const LOOK_AGAIN: Duration = Duration::from_millis(100);
/// How long it may take until there is room for another stream on a link.
const ROOM_WITHIN: Duration = Duration::from_secs(1);
/// How many ways for datagrams there may be on a link: half as many as streams. Anybody can have a
/// listener of the gateway open some, from addresses that are not theirs, and connections still
/// have to get through then.
const MOST_WAYS: usize = 8192;
/// How long a way for datagrams goes on when its link is about to end, for the answers that are on
/// their way. There is another link by then, or none.
const LAST_ANSWERS: Duration = Duration::from_secs(1);

/// The machines that have signed in with one password, for as long as that is good for the same
/// outbound.
pub(crate) struct Crew {
    /// What they show that they know.
    key: Key,
    /// Who is there.
    state: Mutex<State>,
    /// Tells those who wait that somebody has come, or that nobody will.
    changed: watch::Sender<()>,
}

/// Who is there of a [`Crew`].
struct State {
    /// They, in the order in which they came.
    members: Vec<Arc<Member>>,
    /// When the last one has left, or when there could first be one.
    left: Instant,
    /// Whether nobody can sign in any longer.
    is_dismissed: bool,
}

/// A machine that has signed in, on one link. If it makes another one, that is another member.
pub(crate) struct Member {
    /// What it says about itself.
    introduction: Introduction,
    /// The link.
    link: Link,
    /// Its address.
    peer: SocketAddr,
    /// What the link goes over.
    carriage: Carriage,
    /// When it has signed in.
    since: SystemTime,
    /// Where datagrams come in.
    inboxes: Arc<Inboxes>,
    /// How many ways for datagrams there are.
    ways: AtomicUsize,
}

/// One of the ways for datagrams through a member, until it is dropped.
struct Share(Arc<Member>);

/// Why there is no machine to go through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Absence {
    /// None has been there for a while.
    Long,
    /// One has left just now, or could not come yet.
    Short,
    /// Those that are there do not answer.
    Silent,
    /// Those that are there take no datagrams.
    NoDatagrams,
    /// There are too many ways for datagrams.
    Full,
}

impl Absence {
    /// Whether it may be over in a moment.
    fn is_short(self) -> bool {
        matches!(self, Self::Short | Self::Silent)
    }

    /// Returns what is wrong, for people.
    fn as_str(self) -> &'static str {
        match self {
            Self::Long | Self::Short => "no machine is signed in",
            Self::Silent => "the machine does not answer",
            Self::NoDatagrams => "the machine takes no datagrams",
            Self::Full => "too many clients send datagrams through the machine",
        }
    }
}

impl From<Absence> for ConnectError {
    /// Nothing gets out this way for now.
    fn from(absence: Absence) -> Self {
        match absence {
            Absence::NoDatagrams => Self::no_datagrams(absence.as_str()),
            _ => Self::outbound(absence.as_str()),
        }
    }
}

impl Crew {
    /// One that nobody has joined yet. Those who do have to know `password`.
    pub(crate) fn new(password: &str) -> Self {
        Self {
            key: Key::new(password),
            state: Mutex::new(State {
                members: Vec::new(),
                left: Instant::now(),
                is_dismissed: false,
            }),
            changed: watch::Sender::new(()),
        }
    }

    /// Returns what its members have to show that they know.
    pub(crate) fn key(&self) -> &Key {
        &self.key
    }

    /// Locks who is there, whatever has happened to somebody who had it before.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lets the machine at `peer` join that has said `introduction` about itself, with `link`,
    /// which goes over `carriage`, for as long as the result is kept. It is `None` if nobody can
    /// any longer.
    pub(crate) fn join(
        self: &Arc<Self>,
        introduction: Introduction,
        link: Link,
        peer: SocketAddr,
        carriage: Carriage,
    ) -> Option<Place> {
        let mut state = self.lock();
        if state.is_dismissed {
            return None;
        }
        // It has made another link because there is something wrong with the last one, which it may
        // not have been able to say.
        for last in &state.members {
            if last.introduction.agent == introduction.agent {
                last.link.leave();
            }
        }
        let member = Arc::new(Member {
            introduction,
            link,
            peer,
            carriage,
            since: SystemTime::now(),
            inboxes: Arc::default(),
            ways: AtomicUsize::new(0),
        });
        state.members.push(member.clone());
        drop(state);
        self.changed.send_replace(());
        Some(Place {
            crew: self.clone(),
            member,
            has_left: false,
        })
    }

    /// Lets nobody join any longer, and has those leave that are there. What goes through them goes
    /// on to its end.
    pub(crate) fn dismiss(&self) {
        let mut state = self.lock();
        state.is_dismissed = true;
        for member in &state.members {
            member.link.leave();
        }
        drop(state);
        self.changed.send_replace(());
    }

    /// Returns the member with the least to do, which takes datagrams if it is `for_datagrams`. If
    /// there is none, but probably will be, this waits for it for a while.
    pub(crate) async fn choose(&self, for_datagrams: bool) -> Result<Arc<Member>, ConnectError> {
        let mut absence = match self.find(for_datagrams) {
            Ok(member) => return Ok(member),
            Err(absence) => absence,
        };
        let mut changed = self.changed.subscribe();
        let deadline = Instant::now() + PATIENCE;
        while absence.is_short() && Instant::now() < deadline {
            // Somebody may have come before this one has listened.
            match self.find(for_datagrams) {
                Ok(member) => return Ok(member),
                Err(now) => absence = now,
            }
            let next = deadline.min(Instant::now() + LOOK_AGAIN);
            let _ = timeout_at(next, changed.changed()).await;
        }
        Err(absence.into())
    }

    /// Returns the member with the least to do, if there is one right now, as for [`Self::choose`].
    fn find(&self, for_datagrams: bool) -> Result<Arc<Member>, Absence> {
        let state = self.lock();
        let there = || {
            let members = state.members.iter().enumerate();
            members.filter(|(_, member)| member.link.takes_more())
        };
        let takes_any = |member: &Member| !for_datagrams || member.introduction.datagrams;
        let has_room = |member: &Member| !for_datagrams || member.has_room();
        let fits = |member: &Member| takes_any(member) && has_room(member);
        let answers = there().filter(|(_, member)| fits(member) && !member.link.is_silent());
        // Among several, the one that came last is the most likely to be there.
        let best = answers.min_by_key(|(place, member)| (member.link.streams(), Reverse(*place)));
        if let Some((_, best)) = best {
            return Ok(best.clone());
        }
        Err(if there().any(|(_, member)| fits(member)) {
            Absence::Silent
        } else if there().any(|(_, member)| takes_any(member)) {
            Absence::Full
        } else if there().next().is_some() {
            Absence::NoDatagrams
        } else if !state.is_dismissed && state.left.elapsed() < JUST_NOW {
            Absence::Short
        } else {
            Absence::Long
        })
    }

    /// Returns how far away the machine is that connections go through, or why there is none.
    pub(crate) fn presence(&self) -> Result<Duration, &'static str> {
        let member = self.find(false).map_err(Absence::as_str)?;
        Ok(member.link.rtt().unwrap_or_default())
    }

    /// Whether one of those that are there takes datagrams.
    pub(crate) fn takes_datagrams(&self) -> bool {
        self.find(true).is_ok()
    }

    /// Returns who is there, in the order in which they came.
    pub(crate) fn report(&self) -> Vec<AgentReport> {
        let state = self.lock();
        state.members.iter().map(|member| member.report()).collect()
    }
}

/// The place of a member in its [`Crew`], until it is dropped.
pub(crate) struct Place {
    /// The crew.
    crew: Arc<Crew>,
    /// The member.
    member: Arc<Member>,
    /// Whether nothing new goes through it already.
    has_left: bool,
}

impl Place {
    /// Hands on a `datagram` that has come in from the member.
    pub(crate) fn sort(&self, datagram: &[u8]) {
        self.member.inboxes.sort(datagram);
    }

    /// Takes note that nothing new goes through the member from now on.
    pub(crate) fn leave(&mut self) {
        if !self.has_left {
            self.has_left = true;
            self.crew.lock().left = Instant::now();
        }
    }
}

impl Drop for Place {
    /// Has the crew forget the member.
    fn drop(&mut self) {
        self.leave();
        let mut state = self.crew.lock();
        let members = &mut state.members;
        members.retain(|member| !Arc::ptr_eq(member, &self.member));
    }
}

impl Share {
    /// Adds another one to those through `member`.
    fn of(member: &Arc<Member>) -> Self {
        member.ways.fetch_add(1, Ordering::Relaxed);
        Self(member.clone())
    }
}

impl Drop for Share {
    /// There is one less.
    fn drop(&mut self) {
        self.0.ways.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Member {
    /// Whether there may be another way for datagrams.
    fn has_room(&self) -> bool {
        self.ways.load(Ordering::Relaxed) < MOST_WAYS
    }

    /// Returns its address.
    pub(crate) fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Waits until it leaves, for which it has to wait for all that goes through it.
    pub(crate) async fn leaves(&self) {
        self.link.leaves().await;
    }

    /// Opens a stream that begins with `request`. It is `None` if there has to be another link for
    /// that.
    async fn open(&self, request: &Request) -> Option<wormway_tunnel::Stream> {
        let opening = async {
            let mut stream = self.link.open().await.ok()?;
            stream.write_all(&request.write()).await.ok()?;
            Some(stream)
        };
        timeout(ROOM_WITHIN, opening).await.ok()?
    }

    /// Asks it for something, and returns the stream for that with its answer, or `None` if there
    /// has to be another link for that: this one is over, or the machine has fallen silent.
    pub(crate) async fn ask(&self, request: &Request) -> Option<(Stream, Answer)> {
        let asking = async {
            let mut stream = self.open(request).await?;
            let answer = Answer::read(&mut stream).await.ok()?;
            Some((Stream::boxed(stream), answer))
        };
        tokio::select! {
            biased;
            answered = asking => answered,
            () = self.link.falls_silent() => None,
        }
    }

    /// Opens a way for the datagrams of one client, or returns `None` if there has to be another
    /// link for that. It is over soon after the link has begun to leave, so that this does not have
    /// to wait for it.
    pub(crate) async fn open_datagrams(self: &Arc<Self>) -> Option<Exit> {
        let share = Share::of(self);
        let relayed = self.relay_datagrams().await?;
        let over = async move {
            share.0.leaves().await;
            sleep(LAST_ANSWERS).await;
        };
        Some(Exit::through(relayed, None).until(over))
    }

    /// Opens the way itself, on which datagrams do not wait for the answer.
    async fn relay_datagrams(&self) -> Option<Relayed> {
        let Some(connection) = self.link.quic() else {
            let stream = self.open(&Request::Datagrams(0)).await?;
            let stream = Stream::boxed(Answered::new(stream));
            return Some(Relayed::over(
                stream,
                Box::new(Frames::default()),
                self.peer,
            ));
        };
        let place = self.inboxes.open();
        let mut stream = self.open(&Request::Datagrams(place.number)).await?;
        let session = Session::new(connection.clone(), self.peer, place, async move {
            // All that comes there is whether it takes them.
            let mut answer = [0; 64];
            while matches!(stream.read(&mut answer).await, Ok(1..)) {}
        });
        Some(Relayed::Shared(Box::new(session)))
    }

    /// Returns how it is doing.
    fn report(&self) -> AgentReport {
        let (link, introduction) = (&self.link, &self.introduction);
        let (received, sent) = link.traffic();
        AgentReport {
            id: introduction.agent.clone(),
            host: introduction.host.clone(),
            version: introduction.version.clone(),
            offers: introduction.offers.clone(),
            takes_datagrams: introduction.datagrams,
            address: self.peer,
            carriage: self.carriage,
            since: self.since,
            state: if !link.takes_more() {
                AgentState::Leaving
            } else if link.is_silent() {
                AgentState::Silent
            } else {
                AgentState::There
            },
            latency: link.rtt(),
            streams: link.streams(),
            received,
            sent,
        }
    }
}

/// Returns what a link goes over that uses `transport`, inside of WebSocket or not.
pub(crate) fn carriage(transport: Transport, is_websocket: bool) -> Carriage {
    match transport {
        Transport::Quic => Carriage::Quic,
        Transport::Tcp if is_websocket => Carriage::WebSocket,
        Transport::Tcp => Carriage::Tls,
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;
    use tokio::time::advance;
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use wormway_tls::{ClientSettings, client_config};
    use wormway_tunnel::{Keeper, admit_tls, sign_in_tls};

    use super::super::door::own_tls;
    use super::*;

    /// Has a machine sign in for `crew`. Returns its end of the link, what it says about itself, and
    /// this end.
    async fn meet(crew: &Crew) -> (Keeper, Introduction, Keeper) {
        let (near, far) = duplex(1 << 16);
        let introduction = Introduction {
            name: "home".to_owned(),
            agent: "one".to_owned(),
            version: "0".to_owned(),
            host: None,
            offers: Vec::new(),
            datagrams: true,
        };
        let settings = ClientSettings {
            unchecked: true,
            ..ClientSettings::default()
        };
        let connector = TlsConnector::from(client_config(&settings).unwrap());
        let acceptor = TlsAcceptor::from(Arc::new(own_tls().unwrap()));
        let machine = async {
            let name = ServerName::try_from("any.test").unwrap();
            let tls = connector.connect(name, far).await.unwrap();
            sign_in_tls(tls, crew.key(), &introduction).await.unwrap()
        };
        let here = async {
            let tls = acceptor.accept(near).await.unwrap();
            admit_tls(tls, |_| Some(crew.key().clone())).await.unwrap()
        };
        let (machine, (introduction, keeper)) = tokio::join!(machine, here);
        (machine, introduction, keeper)
    }

    /// A machine takes only so many ways for datagrams, and one that has signed in just before the
    /// outbound went has no place there any longer.
    #[tokio::test]
    async fn has_limits() {
        let crew = Arc::new(Crew::new("correct horse battery"));
        let (_machine, introduction, keeper) = meet(&crew).await;
        let join = || {
            let (introduction, link) = (introduction.clone(), keeper.link().clone());
            let peer = "192.0.2.1:7443".parse().unwrap();
            crew.join(introduction, link, peer, Carriage::Tls)
        };
        let place = join().expect("a place");
        assert_eq!(crew.report().len(), 1);
        let member = crew.find(true).expect("a machine");
        // However many clients send datagrams, there is room for connections.
        member.ways.store(MOST_WAYS - 1, Ordering::Relaxed);
        let share = Share::of(&member);
        assert_eq!(crew.find(true).err(), Some(Absence::Full));
        assert!(crew.find(false).is_ok());
        drop(share);
        assert!(crew.find(true).is_ok());
        crew.dismiss();
        assert!(!keeper.link().takes_more());
        assert!(join().is_none());
        drop(place);
        assert!(crew.report().is_empty());
    }

    /// Somebody waits for a machine if one has just been there, or could not come yet, and for no
    /// longer than that is likely to help.
    #[tokio::test(start_paused = true)]
    async fn waits_only_where_that_may_help() {
        let crew = Crew::new("correct horse battery");
        let waits = async || {
            let began = Instant::now();
            let error = crew.choose(false).await.err().expect("nobody is there");
            assert_eq!(error.detail, "no machine is signed in");
            began.elapsed()
        };
        let at_once = Duration::ZERO;
        assert_eq!(waits().await, PATIENCE);
        advance(JUST_NOW).await;
        assert_eq!(waits().await, at_once);
        crew.lock().left = Instant::now();
        assert_eq!(waits().await, PATIENCE);
        // Nobody will come any longer.
        crew.dismiss();
        assert_eq!(waits().await, at_once);
    }
}
