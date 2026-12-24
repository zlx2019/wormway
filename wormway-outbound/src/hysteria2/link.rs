//! A connection to a server that speaks Hysteria 2. It carries whatever goes there: a stream for
//! each connection to a destination, and the datagrams of all clients.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use h3::client::SendRequest;
use http::Request;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, ConnectionStats, VarInt};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior, sleep, timeout};
use wormway_core::config::Transport;
use wormway_protocols::hysteria2::{HOST, PATH, SIGNED_IN, SignIn, Welcome};
use wormway_quic::{Salamander, Socket, Speed, Stream};
use wormway_runtime::open_datagrams;

use super::Outcome;
use super::session::Inboxes;
use crate::datagrams;
use crate::dial::race;
use crate::error::ConnectError;
use crate::server::Server;
use crate::trail::{Noted, Trail};

/// How long it may take to connect and to sign in.
const LIMIT: Duration = Duration::from_secs(8);
/// How long the server may take until there is room for another stream. If it takes longer, it lets
/// a client have only so many, and there has to be another link.
const PATIENCE: Duration = Duration::from_secs(1);
/// How often a link that has nothing to say asks for a sign of the server, so that nobody in between
/// forgets it.
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// How often a link is looked after. The times below end in between, so that a moment more or less
/// makes no difference.
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// How long nothing may come back from the server. After that, others get a new link: it has probably
/// lost this one, or there is no way to it for now.
const SILENCE: Duration = Duration::from_millis(2500);
/// How long the server may take to show a sign of itself after it was asked for something, unless it
/// is far away. After that, nobody relies on it without one.
const DOUBT: Duration = Duration::from_millis(250);
/// How often somebody looks whether there is one then.
const LOOK_AGAIN: Duration = Duration::from_millis(25);
/// How long a link stays that nobody uses.
const IDLE: Duration = Duration::from_millis(299_500);
/// The same if nobody gets it any longer: what was sent last may still be on its way.
const LINGER: Duration = Duration::from_millis(2500);
/// What a connection is closed with when nothing is wrong, as HTTP/3 has it.
const NO_ERROR: VarInt = VarInt::from_u32(0x100);

/// What it takes to connect to a server.
pub(crate) struct Settings {
    /// Makes the TLS handshake with it.
    pub(crate) crypto: Arc<QuicClientConfig>,
    /// The name that its certificate has to have.
    pub(crate) name: String,
    /// What hides everything, if anything does.
    pub(crate) salamander: Option<Salamander>,
    /// What to sign in with.
    pub(crate) sign_in: SignIn,
    /// How many bytes can leave for it in a second, or 0 if nobody knows.
    pub(crate) send: u64,
}

/// A connection to a server that has let it in.
pub(crate) struct Link {
    /// The connection.
    connection: Connection,
    /// The address of the server.
    peer: SocketAddr,
    /// Whether the server takes datagrams.
    datagrams: bool,
    /// Since when the server answers on another one that has taken its place, if it does.
    replaced: OnceLock<Instant>,
    /// Who uses it.
    users: Mutex<Users>,
    /// When somebody has first asked for something since the last packet came in.
    asked: Mutex<Asked>,
    /// Where datagrams go that come in.
    inboxes: Arc<Inboxes>,
}

/// When somebody has asked a server for something.
struct Asked {
    /// How many packets had come in by then.
    heard: u64,
    /// When that was.
    at: Instant,
}

/// Who uses a link.
struct Users {
    /// How many there are.
    count: usize,
    /// Whether there may be more of them.
    takes_more: bool,
}

/// Something that uses a link, which stays for that long.
pub(super) struct User(Arc<Link>);

impl User {
    /// Returns the link.
    pub(super) fn link(&self) -> &Link {
        &self.0
    }
}

impl Drop for User {
    /// Leaves the link.
    fn drop(&mut self) {
        lock(&self.0.users).count -= 1;
    }
}

/// Locks something, whatever has happened to somebody who had it before.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Link {
    /// Returns the address of the server.
    pub(super) fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Returns the connection.
    pub(super) fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Returns where the datagrams of its sessions come in.
    pub(super) fn inboxes(&self) -> &Arc<Inboxes> {
        &self.inboxes
    }

    /// Whether the server takes datagrams.
    pub(super) fn takes_datagrams(&self) -> bool {
        self.datagrams
    }

    /// Whether others may still use it.
    pub(super) fn takes_more(&self) -> bool {
        lock(&self.users).takes_more
    }

    /// Lets somebody use it, unless it takes nobody any longer.
    pub(super) fn join(self: &Arc<Self>) -> Option<User> {
        let mut users = lock(&self.users);
        if !users.takes_more {
            return None;
        }
        users.count += 1;
        Some(User(self.clone()))
    }

    /// Takes nobody any longer. Those who use it may go on.
    fn retire(&self) {
        lock(&self.users).takes_more = false;
    }

    /// Takes nobody any longer if nobody uses it. Returns whether that is so.
    fn retire_unused(&self) -> bool {
        let mut users = lock(&self.users);
        if users.count == 0 {
            users.takes_more = false;
        }
        users.count == 0
    }

    /// Opens a stream that begins with `request`. It is `None` if there has to be another link for
    /// that: this one has ended, or the server takes no more streams.
    pub(super) async fn open(self: &Arc<Self>, request: &[u8]) -> Option<Stream> {
        let user = self.join()?;
        let opening = async {
            let opened = timeout(PATIENCE, self.connection.open_bi()).await;
            let (send, receive) = opened.ok()?.ok()?;
            let mut stream = Stream::new(send, receive).keeping(user);
            stream.write_all(request).await.ok()?;
            Some(stream)
        };
        let opened = opening.await;
        if opened.is_none() {
            self.retire();
        }
        opened
    }

    /// Returns whether the server is there, for all that anybody knows once it was asked for
    /// something. If it should have shown a sign of itself since it was asked before, this waits for
    /// one, for as long as others would still get the link.
    pub(super) async fn is_there(&self) -> bool {
        let stats = self.connection.stats();
        let heard = stats.udp_rx.datagrams;
        let waits = {
            let mut asked = lock(&self.asked);
            if asked.heard != heard {
                let at = Instant::now();
                *asked = Asked { heard, at };
            }
            asked.at.elapsed()
        };
        if waits < DOUBT.max(3 * stats.path.rtt) {
            return true;
        }
        while self.takes_more() {
            sleep(LOOK_AGAIN).await;
            if self.connection.stats().udp_rx.datagrams != heard {
                return true;
            }
        }
        false
    }
}

/// Starts to connect to `server` as `settings` say, for what goes through `trail`. Returns where it
/// shows what has come of that. The link stays for as long as somebody uses it, and for a while
/// after that. It takes the place of the `last` one, if there was any.
pub(super) fn start(
    server: Arc<Server>,
    settings: Arc<Settings>,
    trail: Trail,
    last: Option<Arc<Link>>,
) -> watch::Receiver<Option<Outcome>> {
    let (outcome, known) = watch::channel(None);
    tokio::spawn(async move {
        let connecting = timeout(LIMIT, connect(&server, &settings, &trail)).await;
        let connected = connecting.unwrap_or_else(|_| {
            let late = io::Error::new(io::ErrorKind::TimedOut, "it does not answer");
            Err(server.cannot_reach(&late.into()))
        });
        match connected {
            Ok(keeper) => {
                tracing::debug!(proxy = %server.at, peer = %keeper.link.peer, "connected");
                if let Some(last) = last {
                    // Nothing else takes its place.
                    let _ = last.replaced.set(Instant::now());
                }
                outcome.send_replace(Some(Ok(keeper.link.clone())));
                let at = server.at.clone();
                // The settings may change while the link is still in use.
                drop((server, settings));
                let ended = keeper.run(&outcome).await;
                tracing::debug!(proxy = %at, "the connection has ended: {ended}");
            }
            Err(error) => {
                outcome.send_replace(Some(Err((error, Instant::now()))));
            }
        }
    });
    known
}

/// Connects to `server` as `settings` say, and signs in there, for what goes through `trail`.
async fn connect(
    server: &Server,
    settings: &Arc<Settings>,
    trail: &Trail,
) -> Result<Keeper, ConnectError> {
    let addresses = server.addresses().await?;
    let reaching = race(&addresses, |address| async move {
        let source = server.sources.next(address)?;
        reach(SocketAddr::new(address, server.at.port), source, settings).await
    });
    let reached = reaching.await;
    let Reached {
        connection,
        speed,
        ends,
    } = reached.map_err(|error| server.cannot_reach(&error.into()))?;
    // Before anything goes there that a listener could look it up for.
    let noted = server.trails.note(Transport::Udp, ends, trail);
    let signing_in = sign_in(&connection, &settings.sign_in).await;
    let (welcome, http) = signing_in.map_err(|problem| {
        let problem = format!("cannot sign in to the proxy {}: {problem}", server.at);
        ConnectError::outbound(problem)
    })?;
    speed.fix(agreed(settings.send, welcome.receives));
    let (_, peer) = ends;
    Ok(Keeper {
        link: Arc::new(Link {
            connection,
            peer,
            datagrams: welcome.datagrams,
            replaced: OnceLock::new(),
            users: Mutex::new(Users {
                count: 0,
                takes_more: true,
            }),
            asked: Mutex::new(Asked {
                heard: 0,
                at: Instant::now(),
            }),
            inboxes: Arc::default(),
        }),
        http,
        speed,
        _noted: noted,
    })
}

/// Returns how many bytes to send in a second if so many can leave, or 0 for an unknown number, and
/// the server `receives` so many, or 0 for any number. It is 0 if that has to be found out, as it is
/// if the server does not say.
fn agreed(send: u64, receives: Option<u64>) -> u64 {
    match receives {
        None => 0,
        Some(0) => send,
        Some(_) if send == 0 => 0,
        Some(most) => send.min(most),
    }
}

/// A server that has answered.
struct Reached {
    /// The connection to it.
    connection: Connection,
    /// How fast that sends.
    speed: Arc<Speed>,
    /// The addresses that it leaves from and goes to.
    ends: (SocketAddr, SocketAddr),
}

/// Makes the handshake with the server at `peer`, from the address `source` if set.
async fn reach(
    peer: SocketAddr,
    source: Option<IpAddr>,
    settings: &Settings,
) -> io::Result<Reached> {
    let socket = Socket::new(datagrams::open(source, peer)?.into_std()?)?;
    socket.hide(settings.salamander.clone());
    // The socket does not know which address of this machine its packets leave from, but one does
    // that goes nowhere else.
    let from = open_datagrams(peer, source)?.local_addr()?.ip();
    let from = SocketAddr::new(from, socket.local().port());
    let endpoint = Arc::new(socket).endpoint()?;
    let speed = Arc::new(Speed::default());
    let mut transport = wormway_quic::transport(speed.clone());
    transport
        .keep_alive_interval(Some(KEEP_ALIVE))
        // Servers have none to open.
        .max_concurrent_bidi_streams(VarInt::from_u32(0));
    let mut config = ClientConfig::new(settings.crypto.clone());
    config.transport_config(Arc::new(transport));
    let connecting = endpoint.connect_with(config, peer, &settings.name);
    Ok(Reached {
        connection: connecting.map_err(io::Error::other)?.await?,
        speed,
        ends: (from, peer),
    })
}

/// HTTP/3 on a connection, which it closes when it is dropped.
type Http3 = (
    h3::client::Connection<h3_quinn::Connection, Bytes>,
    SendRequest<h3_quinn::OpenStreams, Bytes>,
);

/// Signs in on a `connection` with what `sign_in` says, and returns what the server says to that. An
/// error is for the logs.
async fn sign_in(connection: &Connection, sign_in: &SignIn) -> Result<(Welcome, Http3), String> {
    let carrier = h3_quinn::Connection::new(connection.clone());
    let mut builder = h3::client::builder();
    // Frames that mean nothing are of no use here.
    builder.send_grease(false);
    let building = builder.build(carrier).await;
    let (mut driver, mut requests) = building.map_err(|error| error.to_string())?;
    let mut request = Request::post(format!("https://{HOST}{PATH}"))
        .body(())
        .map_err(|error| error.to_string())?;
    *request.headers_mut() = sign_in.write().ok_or("the password is none for a header")?;
    let asking = async {
        let mut exchange = requests.send_request(request).await?;
        exchange.finish().await?;
        exchange.recv_response().await
    };
    let response = tokio::select! {
        answered = asking => answered.map_err(|error| error.to_string())?,
        error = driver.wait_idle() => return Err(error.to_string()),
    };
    match response.status().as_u16() {
        SIGNED_IN => Ok((Welcome::read(response.headers()), (driver, requests))),
        // As a web server does for whatever it does not know.
        status => Err(format!(
            "it answers with status {status}, so it does not know the password, or does not speak Hysteria 2"
        )),
    }
}

/// Looks after a link.
struct Keeper {
    /// The link.
    link: Arc<Link>,
    /// What HTTP/3 needs to go on.
    http: Http3,
    /// How fast the link sends.
    speed: Arc<Speed>,
    /// Keeps the note about it.
    _noted: Noted,
}

impl Keeper {
    /// Hands on what comes in as datagrams until the server is gone, or until nobody needs the link
    /// any longer, which others get for as long as somebody listens to `outcome`. Returns why it has
    /// ended.
    async fn run(self, outcome: &watch::Sender<Option<Outcome>>) -> String {
        let Self {
            link,
            http: (mut driver, _requests),
            speed,
            _noted,
        } = self;
        let mut room = pin!(speed.make_room(&link.connection));
        let mut http = pin!(driver.wait_idle());
        let mut looks = tokio::time::interval(LOOK_EVERY);
        looks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut signs = Signs::new(Instant::now());
        let ended = loop {
            tokio::select! {
                received = link.connection.read_datagram() => match received {
                    Ok(datagram) => link.inboxes.sort(&datagram),
                    Err(error) => break error.to_string(),
                },
                error = &mut http => break error.to_string(),
                () = &mut room => {}
                _ = looks.tick() => {
                    if let Some(reason) = signs.end(&link, outcome.is_closed()) {
                        break reason.to_owned();
                    }
                }
            }
        };
        link.retire();
        link.connection.close(NO_ERROR, b"");
        ended
    }
}

/// What a link shows of itself: whether it is of use to anybody, and whether the server is still
/// there.
struct Signs {
    /// When somebody last looked.
    looked: Instant,
    /// How many packets had come in by then.
    heard: u64,
    /// How many things had been sent that want an answer when the last packet had come in.
    asked: u64,
    /// Since when there are more of them, if there are.
    waits: Option<Instant>,
    /// How many of them were for destinations.
    carried: u64,
    /// When there were last some, or somebody who may have some.
    busy: Instant,
}

impl Signs {
    /// Those of a link that is new `now`.
    fn new(now: Instant) -> Self {
        Self {
            looked: now,
            heard: 0,
            asked: 0,
            waits: None,
            carried: 0,
            busy: now,
        }
    }

    /// Looks at `link`, and keeps others from getting it if the server is silent. Returns why it has
    /// to end, if so: the server does not know it any longer, or nobody has used it for a while,
    /// which is a short one if it `is_last`, since nobody else can get it then.
    fn end(&mut self, link: &Link, is_last: bool) -> Option<&'static str> {
        let (now, stats) = (Instant::now(), link.connection.stats());
        let silence = self.silence(now, &stats);
        if silence >= SILENCE.max(4 * stats.path.rtt) {
            link.retire();
        }
        if self.is_forgotten(now, link.replaced.get().copied()) {
            return Some("the server has forgotten it");
        }
        let (is_last, is_used) = {
            let users = lock(&link.users);
            (is_last || !users.takes_more, users.count > 0)
        };
        let unused = self.unused(now, &stats, is_used);
        let most = if is_last { LINGER } else { IDLE };
        (unused >= most && link.retire_unused()).then_some("nobody needs it")
    }

    /// Returns how long something has waited for a sign of the server, `now` that `stats` say what has
    /// gone over the link.
    fn silence(&mut self, now: Instant, stats: &ConnectionStats) -> Duration {
        let (heard, sent) = (stats.udp_rx.datagrams, &stats.frame_tx);
        // Whatever gets lost, one of the first two asks for an answer again and again.
        let asked = sent.ping + sent.immediate_ack + sent.stream + sent.datagram;
        if heard != self.heard {
            (self.heard, self.asked, self.waits) = (heard, asked, None);
        } else if asked != self.asked {
            // Nobody knows when exactly.
            self.waits.get_or_insert(self.looked);
        }
        self.looked = now;
        self.waits.map_or(Duration::ZERO, |since| now - since)
    }

    /// Whether the server cannot know the link any longer, `now` that it answers on another one since
    /// `replaced`: if this one had only waited for the way there to work again, it would have heard
    /// something by now, as it asks again after twice as long each time.
    fn is_forgotten(&self, now: Instant, replaced: Option<Instant>) -> bool {
        let (Some(waits), Some(replaced)) = (self.waits, replaced) else {
            return false;
        };
        waits < replaced && now - replaced >= replaced - waits + SILENCE
    }

    /// Returns how long the link has been of no use, `now` that `stats` say what has gone over it, and
    /// that it `is_used` or not.
    fn unused(&mut self, now: Instant, stats: &ConnectionStats, is_used: bool) -> Duration {
        let carried = stats.frame_tx.stream + stats.frame_tx.datagram;
        if is_used || carried != self.carried {
            (self.carried, self.busy) = (carried, now);
        }
        now - self.busy
    }
}

#[cfg(test)]
mod tests {
    use quinn::FrameStats;

    use super::*;

    /// Both sides have a say in how fast things leave, and if one does not know, that is found out.
    #[test]
    fn agrees_on_speeds() {
        for (send, receives, expected) in [
            (5, Some(0), 5),
            (5, Some(3), 3),
            (3, Some(5), 3),
            (0, Some(5), 0),
            (0, Some(0), 0),
            (5, None, 0),
        ] {
            assert_eq!(agreed(send, receives), expected, "{send} {receives:?}");
        }
    }

    /// A server is silent if something waits for its answer, not if there was nothing to say.
    #[test]
    fn notices_silence() {
        let began = Instant::now();
        let at = |seconds| began + Duration::from_secs(seconds);
        let (mut signs, mut stats) = (Signs::new(began), ConnectionStats::default());
        let seconds = Duration::from_secs;
        stats.udp_rx.datagrams = 5;
        stats.frame_tx.stream = 5;
        for time in 0..60 {
            assert_eq!(signs.silence(at(time), &stats), seconds(0), "{time}");
        }
        for (time, expected) in [(60, 1), (62, 3), (90, 31)] {
            stats.frame_tx.immediate_ack += 1;
            assert_eq!(signs.silence(at(time), &stats), seconds(expected), "{time}");
        }
        stats.udp_rx.datagrams += 1;
        assert_eq!(signs.silence(at(91), &stats), seconds(0));
        assert_eq!(signs.silence(at(99), &stats), seconds(0));
        let asks: [fn(&mut FrameStats); 3] = [
            |sent| sent.datagram += 1,
            |sent| sent.stream += 1,
            |sent| sent.ping += 1,
        ];
        for ask in asks {
            ask(&mut stats.frame_tx);
            assert_eq!(signs.silence(at(100), &stats), seconds(1));
            assert_eq!(signs.silence(at(103), &stats), seconds(4));
            stats.udp_rx.datagrams += 1;
            assert_eq!(signs.silence(at(99), &stats), seconds(0));
        }
    }

    /// A link that has been silent since before there was another one is given as much time after that
    /// to hear something, and a little more. If it was not silent then, nobody can tell.
    #[test]
    fn notices_that_it_is_forgotten() {
        let began = Instant::now();
        let at = |seconds| began + Duration::from_secs(seconds);
        let mut signs = Signs::new(began);
        assert!(!signs.is_forgotten(at(60), Some(at(1))));
        signs.waits = Some(at(10));
        assert!(!signs.is_forgotten(at(60), None));
        assert!(!signs.is_forgotten(at(60), Some(at(9))));
        for (time, expected) in [(14, false), (20, false), (21, true)] {
            let is_forgotten = signs.is_forgotten(at(time), Some(at(14)));
            assert_eq!(is_forgotten, expected, "{time}");
        }
    }

    /// A link is of use as long as somebody is there, or something is still on its way. Asking the
    /// server for a sign does not count.
    #[test]
    fn notices_that_nobody_needs_it() {
        let began = Instant::now();
        let at = |seconds| began + Duration::from_secs(seconds);
        let (mut signs, mut stats) = (Signs::new(began), ConnectionStats::default());
        let seconds = Duration::from_secs;
        assert_eq!(signs.unused(at(2), &stats, false), seconds(2));
        assert_eq!(signs.unused(at(9), &stats, true), seconds(0));
        stats.frame_tx.ping += 1;
        assert_eq!(signs.unused(at(12), &stats, false), seconds(3));
        stats.frame_tx.stream += 1;
        assert_eq!(signs.unused(at(13), &stats, false), seconds(0));
        assert_eq!(signs.unused(at(20), &stats, false), seconds(7));
    }
}
