//! Links: what an agent and the server have once the agent has signed in. The server opens streams
//! on it, each for something that it wants of the agent.
//!
//! The two sides have one more stream to talk to each other on. All that they say there is that
//! they leave: no more streams, and those that there are can go on to their end.

use std::future::{Future, pending, poll_fn};
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use h2::{Ping, PingPong};
use quinn::{Connection, ConnectionError, TransportConfig, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, Interval, MissedTickBehavior, sleep_until, timeout};
use tokio_rustls::{client, server};
use wormway_quic::Speed;

use crate::greeting::{self, Introduction, SignInError};
use crate::http2::{self, Asked, Asking, Carrier, Counted, Traffic};
use crate::proof::{Binding, Key};
use crate::signs::{Marks, Signs};

/// How many bytes a stream may be ahead of whoever reads it, which is what one holds whose
/// destination has stopped to read.
pub(crate) const STREAM_WINDOW: u32 = 4 << 20;
/// The same for all streams of a link. They are for many different people, so those of some that
/// have stopped must not be all that there is room for.
pub(crate) const WINDOW: u32 = 256 << 20;
/// How many streams a link may have at a time. Every visitor of a service has one or more of them,
/// some of which stay for long.
pub(crate) const STREAMS: u32 = 16_384;

/// How often a link is looked after.
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// How often a side asks for a sign of the other one over HTTP/2: while there are streams, and
/// otherwise. That also keeps those in between from forgetting the connection.
const ASK_EVERY: (Duration, Duration) = (Duration::from_secs(2), Duration::from_secs(10));
/// The same over QUIC, where whatever is sent asks for one, if there is nothing to send.
const KEEP_ALIVE: Duration = Duration::from_secs(5);
/// How long the other side may be silent before nobody relies on the link any longer.
const SILENCE: Duration = Duration::from_millis(2500);
/// How long it may be silent before the link ends.
const GONE: Duration = Duration::from_secs(15);
/// How long a link stays after its last stream, when there are to be no more, besides four round
/// trips: what was sent last may still be on its way, or may have to be sent again.
const LINGER: Duration = Duration::from_millis(250);
/// The most that this is all in all, and what it is if nobody knows how long a round trip takes.
const MAX_LINGER: Duration = Duration::from_millis(1500);
/// How long an agent that is turned away has to hear why.
const FAREWELL: Duration = Duration::from_secs(1);

/// What a side says that leaves.
const LEAVE: u8 = 1;
/// What a connection is closed with when nothing is wrong, as HTTP/3 has it.
const NO_ERROR: VarInt = VarInt::from_u32(0x100);

/// Returns the limits of a connection over QUIC that is to be a link, and that sends at `speed`: at
/// the end of the agent, or at that of the server.
pub fn transport(speed: Arc<Speed>, is_agent: bool) -> TransportConfig {
    let mut transport = wormway_quic::transport(speed);
    // An agent opens one, to sign in.
    let streams = if is_agent { STREAMS } else { 1 };
    transport
        .stream_receive_window(STREAM_WINDOW.into())
        .receive_window(WINDOW.into())
        .max_concurrent_bidi_streams(streams.into())
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .keep_alive_interval(Some(KEEP_ALIVE));
    transport
}

/// A link. Clones are the same one.
#[derive(Clone)]
pub struct Link(Arc<Shared>);

/// What the clones of a [`Link`] and its [`Keeper`] share.
struct Shared {
    /// What it goes over.
    way: Way,
    /// How many streams there are.
    streams: AtomicUsize,
    /// Whether one of the two sides leaves.
    is_leaving: watch::Sender<bool>,
    /// Whether the other side is silent.
    is_silent: watch::Sender<bool>,
    /// Tells the keeper that the last stream is over for now, once there are to be no more.
    is_unused: Notify,
    /// Tells it to say that this side leaves.
    leaves: Notify,
    /// Tells it that the link has to end.
    ends: Notify,
}

/// What a link goes over.
enum Way {
    /// QUIC.
    Quic(Connection),
    /// HTTP/2 over TLS.
    Http2 {
        /// Opens streams, at the end of the server.
        requests: Option<Mutex<SendRequest<Bytes>>>,
        /// Counts the bytes.
        traffic: Arc<Traffic>,
        /// How many microseconds the last sign of the other side took.
        rtt: AtomicU64,
    },
}

/// How a link gets to the other side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// Over QUIC, which goes over UDP.
    Quic,
    /// Over TLS, which goes over TCP.
    Tcp,
}

impl Shared {
    /// Takes note that one of the two sides leaves. Returns whether nobody knew.
    fn note_leaving(&self) -> bool {
        self.is_leaving
            .send_if_modified(|is_leaving| !std::mem::replace(is_leaving, true))
    }

    /// Takes note that the other side `took` so long to answer.
    fn note_rtt(&self, took: Duration) {
        if let Way::Http2 { rtt, .. } = &self.way {
            let took = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
            rtt.store(took.max(1), Ordering::Relaxed);
        }
    }
}

impl Link {
    /// The link that goes `way`, which is new.
    fn new(way: Way) -> Self {
        Self(Arc::new(Shared {
            way,
            streams: AtomicUsize::new(0),
            is_leaving: watch::Sender::new(false),
            is_silent: watch::Sender::new(false),
            is_unused: Notify::new(),
            leaves: Notify::new(),
            ends: Notify::new(),
        }))
    }

    /// Opens a stream to the agent. It can take for ever if there are as many as there can be.
    pub async fn open(&self) -> io::Result<Stream> {
        if !self.takes_more() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let user = User::new(self);
        let stream = match &self.0.way {
            Way::Quic(connection) => {
                let (send, receive) = connection.open_bi().await?;
                Inner::Quic(wormway_quic::Stream::new(send, receive))
            }
            Way::Http2 { requests, .. } => {
                let requests = requests.as_ref().ok_or(io::ErrorKind::Unsupported)?;
                let requests = {
                    let requests = requests.lock().unwrap_or_else(PoisonError::into_inner);
                    requests.clone()
                };
                let mut requests = requests.ready().await.map_err(http2::broken)?;
                Inner::Http2(http2::open(&mut requests, false)?)
            }
        };
        Ok(Stream {
            inner: stream,
            user,
        })
    }

    /// Returns the connection, if it is one over QUIC, which carries datagrams as well.
    pub fn quic(&self) -> Option<&Connection> {
        match &self.0.way {
            Way::Quic(connection) => Some(connection),
            Way::Http2 { .. } => None,
        }
    }

    /// Returns how it gets to the other side.
    pub fn transport(&self) -> Transport {
        match self.0.way {
            Way::Quic(_) => Transport::Quic,
            Way::Http2 { .. } => Transport::Tcp,
        }
    }

    /// Returns how many streams there are.
    pub fn streams(&self) -> usize {
        self.0.streams.load(Ordering::Relaxed)
    }

    /// Whether there may be more streams.
    pub fn takes_more(&self) -> bool {
        !*self.0.is_leaving.borrow()
    }

    /// Waits until there are to be no more streams. Those that nobody needs had better be closed
    /// then, since the link stays until the last one is over.
    pub async fn leaves(&self) {
        let mut is_leaving = self.0.is_leaving.subscribe();
        // What it is about has not gone, since this is here.
        let _ = is_leaving.wait_for(|is_leaving| *is_leaving).await;
    }

    /// Whether the other side has not answered for a while, so that others would be better.
    pub fn is_silent(&self) -> bool {
        *self.0.is_silent.borrow()
    }

    /// Waits until it [is](Self::is_silent).
    pub async fn falls_silent(&self) {
        let mut is_silent = self.0.is_silent.subscribe();
        // What it is about has not gone, since this is here.
        let _ = is_silent.wait_for(|is_silent| *is_silent).await;
    }

    /// Returns how long it takes to get there and back, as far as that is known.
    pub fn rtt(&self) -> Option<Duration> {
        match &self.0.way {
            Way::Quic(connection) => Some(connection.rtt()),
            Way::Http2 { rtt, .. } => match rtt.load(Ordering::Relaxed) {
                0 => None,
                rtt => Some(Duration::from_micros(rtt)),
            },
        }
    }

    /// Returns how many bytes have come in over it, and how many went out.
    pub fn traffic(&self) -> (u64, u64) {
        match &self.0.way {
            Way::Quic(connection) => {
                let stats = connection.stats();
                (stats.udp_rx.bytes, stats.udp_tx.bytes)
            }
            Way::Http2 { traffic, .. } => (
                traffic.received.load(Ordering::Relaxed),
                traffic.sent.load(Ordering::Relaxed),
            ),
        }
    }

    /// Leaves: there are no more streams, which the other side gets to know, and once the last one
    /// is over, the link ends.
    pub fn leave(&self) {
        if self.0.note_leaving() {
            self.0.leaves.notify_one();
        }
    }

    /// Ends the link, whatever goes on there.
    pub fn end(&self) {
        self.0.note_leaving();
        self.0.ends.notify_one();
    }
}

/// One of those that a link is for: a stream, for as long as it is there.
struct User(Link);

impl User {
    /// Joins the others on `link`.
    fn new(link: &Link) -> Self {
        link.0.streams.fetch_add(1, Ordering::Relaxed);
        Self(link.clone())
    }
}

impl Drop for User {
    /// Leaves the link.
    fn drop(&mut self) {
        let was_last = self.0.0.streams.fetch_sub(1, Ordering::Relaxed) == 1;
        if was_last && !self.0.takes_more() {
            self.0.0.is_unused.notify_one();
        }
    }
}

/// A stream of a link, like a connection. It breaks off when it is dropped before it was shut down.
pub struct Stream {
    /// The stream.
    inner: Inner,
    /// Has the link stay.
    user: User,
}

/// A stream of either kind of link.
enum Inner {
    /// Over QUIC.
    Quic(wormway_quic::Stream),
    /// Over HTTP/2.
    Http2(http2::Stream),
}

impl Stream {
    /// Returns the link that it is on.
    pub fn link(&self) -> &Link {
        &self.user.0
    }
}

/// Calls the same method on whichever stream there is.
macro_rules! forward {
    ($stream:expr, $pinned:ident => $call:expr) => {
        match &mut $stream.get_mut().inner {
            Inner::Quic(stream) => {
                let $pinned = Pin::new(stream);
                $call
            }
            Inner::Http2(stream) => {
                let $pinned = Pin::new(stream);
                $call
            }
        }
    };
}

impl AsyncRead for Stream {
    /// Reads what the other side has sent.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        forward!(self, stream => stream.poll_read(cx, buffer))
    }
}

impl AsyncWrite for Stream {
    /// Sends as much of `bytes` as there is room for.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        forward!(self, stream => stream.poll_write(cx, bytes))
    }

    /// Sends as much of the pieces as there is room for.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        forward!(self, stream => stream.poll_write_vectored(cx, bytes))
    }

    /// Nothing is held back.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        forward!(self, stream => stream.poll_flush(cx))
    }

    /// Tells the other side that this was all.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        forward!(self, stream => stream.poll_shutdown(cx))
    }
}

/// What happens on a link.
pub enum Event {
    /// The server has opened a stream. Only agents see this.
    Stream(Stream),
    /// A datagram has come in, which only happens over QUIC.
    Datagram(Bytes),
    /// The other side leaves, so there has to be another link for whatever comes next.
    Leaving,
    /// The other side has fallen silent, so another link would be good to have.
    Silent,
    /// The link has ended, for this reason.
    Ended(String),
}

/// Looks after a link. Nothing goes over it unless somebody waits for what is [next](Self::next),
/// and it ends when this is dropped.
pub struct Keeper {
    /// The link.
    link: Link,
    /// What it takes to go on.
    engine: Engine,
    /// What the other side shows of itself.
    signs: Signs,
    /// When to look after it.
    looks: Interval,
    /// Whether the other side has to hear that this one leaves.
    has_to_say: bool,
    /// When the link ends, if nobody uses it any longer.
    ends: Option<Instant>,
}

/// What it takes for a link to go on.
enum Engine {
    /// Over QUIC.
    Quic {
        /// The connection.
        connection: Connection,
        /// The stream that both sides talk to each other on.
        control: wormway_quic::Stream,
        /// Makes room for what is on its way.
        room: Pin<Box<dyn Future<Output = ()> + Send>>,
        /// Whether the other side opens streams.
        is_agent: bool,
    },
    /// Over HTTP/2, at the end of the server.
    Asking {
        /// The connection.
        connection: Asking,
        /// The stream that both sides talk to each other on.
        control: http2::Stream,
        /// Asks for signs of the other side.
        pings: Pings,
    },
    /// The same at the end of the agent.
    Asked {
        /// The connection.
        connection: Asked,
        /// The stream that both sides talk to each other on, once the server has opened it.
        control: Option<http2::Stream>,
        /// Asks for signs of the other side.
        pings: Pings,
    },
}

/// What has happened on a connection.
enum Happened {
    /// The other side has opened a stream.
    Stream(Inner),
    /// A datagram has come in.
    Datagram(Bytes),
    /// The other side has said this.
    Said(u8),
    /// The connection is over, for this reason.
    Ended(String),
    /// It is time to look after the link.
    Look,
    /// This side leaves.
    Leave,
    /// Nothing that anybody has to know.
    Nothing,
}

/// Asks for signs of the other side over HTTP/2.
struct Pings {
    /// What carries them.
    pings: PingPong,
    /// When the last one left.
    last: Instant,
    /// Whether it waits for its answer.
    waits: bool,
    /// How many there were.
    count: u64,
}

impl Pings {
    /// Returns what asks over a connection that has `pings`, and has it ask at once.
    fn new(pings: Option<PingPong>) -> Result<Self, SignInError> {
        let nobody_else = "somebody else has the pings of the connection";
        let mut pings = Self {
            pings: pings.ok_or_else(|| io::Error::other(nobody_else))?,
            last: Instant::now(),
            waits: false,
            count: 0,
        };
        pings.send(Instant::now());
        Ok(pings)
    }

    /// Asks `now`, unless the last answer is still to come.
    fn send(&mut self, now: Instant) {
        if !self.waits && self.pings.send_ping(Ping::opaque()).is_ok() {
            (self.last, self.waits) = (now, true);
            self.count += 1;
        }
    }

    /// Waits for the answer to the last one, and returns how long that took. It never comes on a
    /// connection that is over.
    async fn answered(&mut self) -> Duration {
        if !self.waits {
            return pending().await;
        }
        let answered = poll_fn(|cx| self.pings.poll_pong(cx)).await;
        if answered.is_err() {
            return pending().await;
        }
        self.waits = false;
        self.last.elapsed()
    }
}

/// Returns why a connection is over that has ended with `error`, if that is known.
fn reason(error: Option<String>) -> Happened {
    Happened::Ended(error.unwrap_or_else(|| "the other side has closed it".to_owned()))
}

/// Returns what is wrong with a connection over QUIC that is over because of `error`. That the other
/// side has closed it is nothing wrong.
fn trouble(error: &ConnectionError) -> Option<String> {
    match error {
        ConnectionError::ApplicationClosed(closed) if closed.error_code == NO_ERROR => None,
        error => Some(error.to_string()),
    }
}

/// Returns what the other side has said, or that the stream is over that it says things on.
fn said(byte: io::Result<u8>, why: impl FnOnce() -> Option<String>) -> Happened {
    match byte {
        Ok(byte) => Happened::Said(byte),
        Err(_) => reason(why()),
    }
}

impl Engine {
    /// Waits for what happens next. `rtt` gets to know how long the other side takes to answer.
    async fn next(&mut self, rtt: impl Fn(Duration)) -> Happened {
        match self {
            Self::Quic {
                connection,
                control,
                room,
                is_agent,
            } => {
                let why = || trouble(&connection.close_reason()?);
                tokio::select! {
                    accepted = connection.accept_bi(), if *is_agent => match accepted {
                        Ok((send, receive)) => {
                            Happened::Stream(Inner::Quic(wormway_quic::Stream::new(send, receive)))
                        }
                        Err(error) => reason(trouble(&error)),
                    },
                    received = connection.read_datagram() => match received {
                        Ok(datagram) => Happened::Datagram(datagram),
                        Err(error) => reason(trouble(&error)),
                    },
                    byte = control.read_u8() => said(byte, why),
                    () = room => Happened::Nothing,
                }
            }
            Self::Asking {
                connection,
                control,
                pings,
            } => tokio::select! {
                ended = connection => {
                    reason(ended.err().map(|error| http2::broken(error).to_string()))
                }
                byte = control.read_u8() => said(byte, || None),
                took = pings.answered() => {
                    rtt(took);
                    Happened::Nothing
                }
            },
            Self::Asked {
                connection,
                control,
                pings,
            } => {
                let hears = async {
                    match control {
                        Some(control) => control.read_u8().await,
                        None => pending().await,
                    }
                };
                let accepted = tokio::select! {
                    accepted = connection.accept() => accepted,
                    byte = hears => return said(byte, || None),
                    took = pings.answered() => {
                        rtt(took);
                        return Happened::Nothing;
                    }
                };
                let (request, respond) = match accepted {
                    Some(Ok(accepted)) => accepted,
                    Some(Err(error)) => return reason(Some(http2::broken(error).to_string())),
                    None => return reason(None),
                };
                match http2::accept(request, respond) {
                    Ok((stream, true)) if control.is_none() => {
                        *control = Some(stream);
                        Happened::Nothing
                    }
                    Ok((stream, _)) => Happened::Stream(Inner::Http2(stream)),
                    // The server has given it up already.
                    Err(_) => Happened::Nothing,
                }
            }
        }
    }

    /// Has the other side hear `byte`. Returns whether it is on its way.
    fn say(&mut self, cx: &mut Context<'_>, byte: u8) -> bool {
        let written = match self {
            Self::Quic { control, .. } => Pin::new(control).poll_write(cx, &[byte]),
            Self::Asking { control, .. } => Pin::new(control).poll_write(cx, &[byte]),
            Self::Asked { control, .. } => match control {
                Some(control) => Pin::new(control).poll_write(cx, &[byte]),
                None => Poll::Pending,
            },
        };
        written.is_ready()
    }

    /// Returns what the other side has shown of itself so far, `now` that the link `is_used` or
    /// not, and asks it for a sign if it is time for that.
    fn marks(&mut self, now: Instant, is_used: bool, traffic: (u64, u64)) -> Marks {
        match self {
            Self::Quic { connection, .. } => Marks::from(&connection.stats()),
            Self::Asking { pings, .. } | Self::Asked { pings, .. } => {
                let (often, seldom) = ASK_EVERY;
                let every = if is_used { often } else { seldom };
                if now - pings.last >= every {
                    pings.send(now);
                }
                let (heard, _) = traffic;
                Marks {
                    heard,
                    asked: pings.count,
                }
            }
        }
    }
}

impl Keeper {
    /// Looks after `link`, which goes on with `engine`.
    fn new(link: Link, engine: Engine) -> Self {
        let mut looks = tokio::time::interval(LOOK_EVERY);
        looks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            link,
            engine,
            signs: Signs::new(Instant::now()),
            looks,
            has_to_say: false,
            ends: None,
        }
    }

    /// Returns the link.
    pub fn link(&self) -> &Link {
        &self.link
    }

    /// Waits until something happens that others have to know. Nothing gets lost if somebody stops
    /// to wait.
    pub async fn next(&mut self) -> Event {
        loop {
            let ends = self.ends();
            let shared = &self.link.0;
            let happened = tokio::select! {
                happened = self.engine.next(|took| shared.note_rtt(took)) => happened,
                _ = self.looks.tick() => Happened::Look,
                () = shared.leaves.notified() => Happened::Leave,
                () = shared.is_unused.notified() => Happened::Nothing,
                () = sleep_until(ends.unwrap_or_else(Instant::now)), if ends.is_some() => {
                    Happened::Ended("nobody needs it any longer".to_owned())
                }
                () = shared.ends.notified() => Happened::Ended("it was closed".to_owned()),
            };
            match happened {
                Happened::Stream(inner) => {
                    let user = User::new(&self.link);
                    return Event::Stream(Stream { inner, user });
                }
                Happened::Datagram(datagram) => return Event::Datagram(datagram),
                Happened::Said(LEAVE) if shared.note_leaving() => return Event::Leaving,
                Happened::Ended(reason) => {
                    shared.note_leaving();
                    return Event::Ended(reason);
                }
                Happened::Look => {
                    if let Some(event) = self.look().await {
                        return event;
                    }
                }
                Happened::Leave => {
                    self.has_to_say = true;
                    self.say_goodbye().await;
                }
                // Later versions may have more to say.
                Happened::Said(_) | Happened::Nothing => {}
            }
        }
    }

    /// Returns when the link ends, if there are to be no more streams and the last one is over.
    fn ends(&mut self) -> Option<Instant> {
        if self.link.takes_more() || self.link.streams() > 0 {
            self.ends = None;
        } else if self.ends.is_none() {
            let lingers = self.link.rtt().map(|rtt| LINGER + 4 * rtt);
            let lingers = lingers.map_or(MAX_LINGER, |lingers| lingers.min(MAX_LINGER));
            self.ends = Some(Instant::now() + lingers);
        }
        self.ends
    }

    /// Tells the other side that this one leaves, if it can be told now.
    async fn say_goodbye(&mut self) {
        if self.has_to_say {
            let said = poll_fn(|cx| Poll::Ready(self.engine.say(cx, LEAVE)));
            self.has_to_say = !said.await;
        }
    }

    /// Looks after the link, and returns what others have to know of what has become of it.
    async fn look(&mut self) -> Option<Event> {
        self.say_goodbye().await;
        let (now, streams) = (Instant::now(), self.link.streams());
        let marks = self.engine.marks(now, streams > 0, self.link.traffic());
        let silence = self.signs.silence(now, marks);
        if silence >= GONE {
            self.link.0.note_leaving();
            return Some(Event::Ended("no sign of the other side".to_owned()));
        }
        let far = self.link.rtt().map_or(Duration::ZERO, |rtt| 4 * rtt);
        let is_silent = silence >= SILENCE.max(far);
        let has_changed = self.link.0.is_silent.send_if_modified(|was_silent| {
            let has_changed = *was_silent != is_silent;
            *was_silent = is_silent;
            has_changed
        });
        (is_silent && has_changed).then_some(Event::Silent)
    }
}

impl Drop for Keeper {
    /// Ends the link.
    fn drop(&mut self) {
        self.link.0.note_leaving();
        if let Engine::Quic { connection, .. } = &self.engine {
            wormway_quic::close(connection, NO_ERROR);
        }
    }
}

/// The error for a connection that nothing sets apart from others.
fn unbound() -> SignInError {
    let problem = "the connection speaks no TLS 1.3";
    io::Error::new(io::ErrorKind::Unsupported, problem).into()
}

/// Returns the link over `connection`, which sends at `speed`, with `control` to talk on.
fn over_quic(
    connection: Connection,
    speed: Arc<Speed>,
    control: wormway_quic::Stream,
    is_agent: bool,
) -> Keeper {
    let link = Link::new(Way::Quic(connection.clone()));
    let roomy = connection.clone();
    let engine = Engine::Quic {
        connection,
        control,
        room: Box::pin(async move { speed.make_room(&roomy).await }),
        is_agent,
    };
    Keeper::new(link, engine)
}

/// Signs in at the server that `connection` leads to, over QUIC and at `speed`, as the agent that
/// knows `key` and says `introduction` about itself.
pub async fn sign_in_quic(
    connection: Connection,
    speed: Arc<Speed>,
    key: &Key,
    introduction: &Introduction,
) -> Result<Keeper, SignInError> {
    let binding = Binding::of_quic(&connection).ok_or_else(unbound)?;
    let (send, receive) = connection.open_bi().await.map_err(io::Error::from)?;
    let mut control = wormway_quic::Stream::new(send, receive);
    greeting::sign_in(&mut control, binding, key, introduction).await?;
    Ok(over_quic(connection, speed, control, true))
}

/// Signs in like [`sign_in_quic`] over `tls`, whatever that goes over.
pub async fn sign_in_tls(
    mut tls: client::TlsStream<impl Carrier + 'static>,
    key: &Key,
    introduction: &Introduction,
) -> Result<Keeper, SignInError> {
    let binding = Binding::of_tls(tls.get_ref().1).ok_or_else(unbound)?;
    greeting::sign_in(&mut tls, binding, key, introduction).await?;
    let traffic = Arc::<Traffic>::default();
    let answering = http2::answer(Counted::new(tls, traffic.clone()));
    let mut connection = answering.await.map_err(http2::broken)?;
    let engine = Engine::Asked {
        pings: Pings::new(connection.ping_pong())?,
        connection,
        control: None,
    };
    let link = Link::new(Way::Http2 {
        requests: None,
        traffic,
        rtt: AtomicU64::new(0),
    });
    Ok(Keeper::new(link, engine))
}

/// Lets the agent in that has connected over QUIC with `connection`, which sends at `speed`, if it
/// knows the key that `find` has for its name. Returns what it says about itself as well.
pub async fn admit_quic(
    connection: Connection,
    speed: Arc<Speed>,
    find: impl FnOnce(&str) -> Option<Key>,
) -> Result<(Introduction, Keeper), SignInError> {
    let binding = Binding::of_quic(&connection).ok_or_else(unbound)?;
    let (send, receive) = connection.accept_bi().await.map_err(io::Error::from)?;
    let mut control = wormway_quic::Stream::new(send, receive);
    match greeting::admit(&mut control, binding, find).await {
        Ok(introduction) => {
            let keeper = over_quic(connection, speed, control, false);
            Ok((introduction, keeper))
        }
        Err(error) => {
            // Closing the connection would lose what the agent is to hear.
            let _ = control.shutdown().await;
            let _ = timeout(FAREWELL, control.delivered()).await;
            wormway_quic::close(&connection, NO_ERROR);
            Err(error)
        }
    }
}

/// Lets an agent in like [`admit_quic`] over `tls`, whatever that goes over.
pub async fn admit_tls(
    mut tls: server::TlsStream<impl Carrier + 'static>,
    find: impl FnOnce(&str) -> Option<Key>,
) -> Result<(Introduction, Keeper), SignInError> {
    let binding = Binding::of_tls(tls.get_ref().1).ok_or_else(unbound)?;
    let introduction = match greeting::admit(&mut tls, binding, find).await {
        Ok(introduction) => introduction,
        Err(error) => {
            let _ = timeout(FAREWELL, tls.shutdown()).await;
            return Err(error);
        }
    };
    let traffic = Arc::<Traffic>::default();
    let asking = http2::ask(Counted::new(tls, traffic.clone()));
    let (requests, mut connection) = asking.await.map_err(http2::broken)?;
    let mut requests = requests.ready().await.map_err(http2::broken)?;
    let engine = Engine::Asking {
        control: http2::open(&mut requests, true)?,
        pings: Pings::new(connection.ping_pong())?,
        connection,
    };
    let link = Link::new(Way::Http2 {
        requests: Some(Mutex::new(requests)),
        traffic,
        rtt: AtomicU64::new(0),
    });
    Ok((introduction, Keeper::new(link, engine)))
}
