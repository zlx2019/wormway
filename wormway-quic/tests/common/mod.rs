//! Two endpoints of quinn with a line in between that is as fast, as long and as bad as a test
//! wants it to be. The clock of tokio stands still while there is something to do, so that a
//! minute takes no longer than the work does. Whatever is random follows from the seed of
//! `fastrand`: a test that sets it measures the same every time.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use quinn::congestion::ControllerFactory;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, ServerConfig, TokioRuntime,
    TransportConfig, UdpPoller,
};
use rustls::RootCertStore;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::time::{Instant, Sleep};

/// How often the round trip is looked at.
const LOOK_EVERY: Duration = Duration::from_millis(50);

/// What a line is like, one way.
#[derive(Clone, Copy, Debug)]
pub struct Line {
    /// How many bytes it carries in a second.
    pub speed: f64,
    /// How long it takes to get to the other end.
    pub delay: Duration,
    /// How many bytes wait in front of it at most. More of them get lost.
    pub queue: f64,
    /// Which part gets lost on the way, whatever happens.
    pub loss: f64,
    /// How long packets wait for others, to arrive together.
    pub together: Duration,
    /// How many bytes it lets through in a second on average, and how many at once, where someone
    /// has set a limit without a queue.
    pub limit: Option<(f64, f64)>,
}

/// What has become of the packets on a line.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    /// All of them, in bytes.
    pub sent: u64,
    /// Those that got lost.
    pub lost: u64,
}

/// One way of a line, and what is on it.
struct Way {
    /// What it is like.
    line: Line,
    /// Until when it is busy with what waits in front of it.
    busy: Instant,
    /// How many bytes the limit lets through now, and when that was so.
    allowed: (f64, Instant),
    /// When packets first arrived on the line, which decides which of them do so together.
    began: Instant,
    /// What is on its way, with the time when it arrives.
    packets: VecDeque<(Instant, Vec<u8>)>,
    /// What has become of the others.
    counts: Counts,
    /// Decides what gets lost. The other way has its own, so that what is sent there makes no
    /// difference.
    random: fastrand::Rng,
    /// Waits for the next one.
    timer: Pin<Box<Sleep>>,
    /// Wakes who waits for something to be sent.
    waker: Option<Waker>,
}

impl Way {
    /// Nothing is on a new `line`.
    fn new(line: Line) -> Self {
        Self {
            line,
            busy: Instant::now(),
            allowed: (0.0, Instant::now()),
            began: Instant::now(),
            packets: VecDeque::new(),
            counts: Counts::default(),
            random: fastrand::Rng::new(),
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
            waker: None,
        }
    }

    /// Sends `packet`, if there is room for it.
    fn send(&mut self, packet: &[u8]) {
        let (now, length) = (Instant::now(), packet.len() as f64);
        let begins = self.busy.max(now);
        self.counts.sent += packet.len() as u64;
        if (begins - now).as_secs_f64() * self.line.speed + length > self.line.queue {
            self.counts.lost += packet.len() as u64;
            return;
        }
        self.busy = begins + Duration::from_secs_f64(length / self.line.speed);
        if self.random.f64() < self.line.loss || !self.is_allowed(now, length) {
            self.counts.lost += packet.len() as u64;
            return;
        }
        let mut arrives = self.busy + self.line.delay;
        if !self.line.together.is_zero() {
            let step = self.line.together.as_nanos();
            let steps = (arrives - self.began).as_nanos().div_ceil(step);
            arrives = self.began + Duration::from_nanos((steps * step) as u64);
        }
        self.packets.push_back((arrives, packet.to_vec()));
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

/// Locks one way of a line.
fn lock(way: &Mutex<Way>) -> MutexGuard<'_, Way> {
    way.lock().expect("no panic")
}

impl Way {
    /// Whether the limit lets `length` bytes through `now`.
    fn is_allowed(&mut self, now: Instant, length: f64) -> bool {
        let Some((speed, most)) = self.line.limit else {
            return true;
        };
        let (left, since) = self.allowed;
        let left = (left + speed * (now - since).as_secs_f64()).min(most);
        let is_allowed = left >= length;
        self.allowed = (if is_allowed { left - length } else { left }, now);
        is_allowed
    }
}

/// One end of a line, which looks like a socket to quinn.
pub struct End {
    /// Where it is.
    address: SocketAddr,
    /// Where the other one is.
    peer: SocketAddr,
    /// What it sends on.
    out: Arc<Mutex<Way>>,
    /// What it receives from.
    back: Arc<Mutex<Way>>,
}

impl fmt::Debug for End {
    /// Tells which one it is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "End({})", self.address)
    }
}

/// There is always room.
#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    /// Is ready.
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for End {
    /// There is nothing to wait for.
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    /// Puts packets on the line.
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let length = transmit.segment_size.unwrap_or(transmit.contents.len());
        let mut way = lock(&self.out);
        for packet in transmit.contents.chunks(length) {
            way.send(packet);
        }
        Ok(())
    }

    /// Takes a packet from the line that has arrived.
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut way = lock(&self.back);
        let mut count = 0;
        while count < buffers.len()
            && way
                .packets
                .front()
                .is_some_and(|(at, _)| *at <= Instant::now())
        {
            let (_, packet) = way.packets.pop_front().expect("a packet");
            buffers[count][..packet.len()].copy_from_slice(&packet);
            meta[count] = RecvMeta {
                addr: self.peer,
                len: packet.len(),
                stride: packet.len(),
                ecn: None,
                dst_ip: None,
            };
            count += 1;
        }
        if count > 0 {
            return Poll::Ready(Ok(count));
        }
        if let Some(next) = way.packets.front().map(|(at, _)| *at) {
            way.timer.as_mut().reset(next);
            if way.timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        } else {
            way.waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }

    /// Returns where it is.
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }

    /// Several at once, as on Linux.
    fn max_transmit_segments(&self) -> usize {
        10
    }
}

/// Two sides that are connected.
pub struct Pair {
    /// The one that has connected.
    pub client: Connection,
    /// The one that has been.
    pub server: Connection,
    /// The way to the client.
    down: Arc<Mutex<Way>>,
    /// The endpoints: the one that is connected to, and the other.
    endpoints: [Endpoint; 2],
    /// How the client connects.
    config: ClientConfig,
    /// How the server lets it.
    accepts: ServerConfig,
}

/// Where the server is.
const SERVER: &str = "192.0.2.2:443";

impl Pair {
    /// Connects two sides over lines like `down` to the client and `up` from there. The server
    /// controls how much it sends with `congestion`.
    pub async fn connect(
        down: Line,
        up: Line,
        congestion: Arc<dyn ControllerFactory + Send + Sync>,
    ) -> Self {
        let made = rcgen::generate_simple_self_signed(["site.test".to_owned()]);
        let made = made.expect("a certificate");
        let certificate = made.cert.der().clone();
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
        let accepts =
            ServerConfig::with_single_cert(vec![certificate.clone()], key).expect("settings");
        let mut roots = RootCertStore::empty();
        roots.add(certificate).expect("a root");
        let mut client = ClientConfig::with_root_certificates(Arc::new(roots)).expect("roots");
        client.transport_config(Arc::new(transport(None)));

        let [near, far] = ["192.0.2.1:5000", SERVER].map(|at| at.parse().expect("an address"));
        let [down, up] = [down, up].map(|line| Arc::new(Mutex::new(Way::new(line))));
        let endpoint = |address, peer, out: &Arc<Mutex<Way>>, back: &Arc<Mutex<Way>>, config| {
            let end = Arc::new(End {
                address,
                peer,
                out: out.clone(),
                back: back.clone(),
            });
            let (mut settings, runtime) = (EndpointConfig::default(), Arc::new(TokioRuntime));
            // Quinn skips packet numbers at random, which is enough to change what is measured.
            settings.rng_seed(Some(std::array::from_fn(|_| fastrand::u8(..))));
            Endpoint::new_with_abstract_socket(settings, config, end, runtime).expect("endpoint")
        };
        let accepting = endpoint(far, near, &down, &up, Some(accepts.clone()));
        let connecting = endpoint(near, far, &up, &down, None);
        let endpoints = [accepting, connecting];
        Self::between(endpoints, (client, accepts), down, congestion).await
    }

    /// Connects over the same line once more, where the server controls this connection with
    /// `congestion`.
    pub async fn again(&self, congestion: Arc<dyn ControllerFactory + Send + Sync>) -> Self {
        let configs = (self.config.clone(), self.accepts.clone());
        let endpoints = self.endpoints.clone();
        Self::between(endpoints, configs, self.down.clone(), congestion).await
    }

    /// Connects two `endpoints` over a line, `down` being the way to the client.
    async fn between(
        endpoints: [Endpoint; 2],
        (config, accepts): (ClientConfig, ServerConfig),
        down: Arc<Mutex<Way>>,
        congestion: Arc<dyn ControllerFactory + Send + Sync>,
    ) -> Self {
        let [accepting, connecting] = &endpoints;
        let address = SERVER.parse().expect("an address");
        let connected = connecting.connect_with(config.clone(), address, "site.test");
        let accepted = async {
            let mut accepts = accepts.clone();
            accepts.transport_config(Arc::new(transport(Some(congestion))));
            let incoming = accepting.accept().await.expect("a client");
            incoming
                .accept_with(Arc::new(accepts))
                .expect("settings")
                .await
        };
        let (client, server) = tokio::join!(connected.expect("settings"), accepted);
        Self {
            client: client.expect("connect"),
            server: server.expect("accept"),
            down,
            endpoints,
            config,
            accepts,
        }
    }

    /// Changes what the way to the client is like.
    pub fn change(&self, line: Line) {
        lock(&self.down).line = line;
    }

    /// Returns what has become of the packets to the client.
    pub fn counts(&self) -> Counts {
        lock(&self.down).counts
    }

    /// Has the server send as much as it can, for ever.
    pub fn flood(&self) {
        let server = self.server.clone();
        tokio::spawn(async move {
            let mut stream = server.open_uni().await.expect("a stream");
            let bytes = vec![7; 64 * 1024];
            while stream.write_all(&bytes).await.is_ok() {}
        });
    }

    /// Reads for `time` what the server sends, and returns what came of it, or why the connection
    /// broke.
    pub async fn measure(
        &self,
        stream: &mut quinn::RecvStream,
        time: Duration,
    ) -> Result<Measured, quinn::ReadError> {
        let (began, before) = (Instant::now(), self.counts());
        let (mut received, mut buffer) = (0, vec![0; 256 * 1024]);
        let (mut rtts, mut looks) = (Vec::new(), tokio::time::interval(LOOK_EVERY));
        while began.elapsed() < time {
            tokio::select! {
                read = stream.read(&mut buffer) => received += read?.expect("more"),
                _ = looks.tick() => rtts.push(self.server.rtt().as_secs_f64()),
            }
        }
        let after = self.counts();
        Ok(Measured {
            speed: received as f64 / began.elapsed().as_secs_f64(),
            rtt: Duration::from_secs_f64(rtts.iter().sum::<f64>() / rtts.len() as f64),
            loss: (after.lost - before.lost) as f64 / (after.sent - before.sent) as f64,
        })
    }
}

/// What came of sending for a while.
#[derive(Clone, Copy, Debug)]
pub struct Measured {
    /// The bytes per second that arrived.
    pub speed: f64,
    /// How long a round trip took.
    pub rtt: Duration,
    /// Which part got lost.
    pub loss: f64,
}

impl Measured {
    /// Returns the same with the speed as a part of `whole`.
    pub fn of(self, whole: f64) -> Self {
        Self {
            speed: self.speed / whole,
            ..self
        }
    }
}

/// Transport settings with room for a fast line, and `congestion` if that matters.
fn transport(congestion: Option<Arc<dyn ControllerFactory + Send + Sync>>) -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.receive_window((64_u32 << 20).into());
    transport.stream_receive_window((64_u32 << 20).into());
    transport.send_window(64 << 20);
    if let Some(congestion) = congestion {
        transport.congestion_controller_factory(congestion);
    }
    transport
}
