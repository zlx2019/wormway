//! Integration tests of the end where tunnels come in: listeners where machines sign in, and the
//! outbounds that lead through them. The machines here do only what the tests want of them.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use quinn::crypto::rustls::QuicClientConfig;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use wormway_core::config::{Config, DnsSettings};
use wormway_dns::Resolver;
use wormway_outbound::{Addresses, Destination, Exit, Failure, Kind, Outbound, Outbounds, Trail};
use wormway_quic::{Socket, Speed};
use wormway_runtime::{AgentState, Carriage, MemberState, Server, Services, Stream};
use wormway_tls::{Certificates, ClientSettings, client_config};
use wormway_tunnel::{
    Answer, Event, Introduction, Key, Link, Problem, Request, SignInError, Transport, sign_in_quic,
    sign_in_tls, transport,
};

/// How long any exchange may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(20);
/// Both kinds of links.
const BOTH: [Transport; 2] = [Transport::Quic, Transport::Tcp];
/// What the machines sign in with.
const PASSWORD: &str = "correct horse battery";
/// A port that refuses every connection.
const REFUSES: u16 = 1;
/// A port that nobody may get to.
const FORBIDDEN: u16 = 2;

/// Returns what comes of `work`, which has to be in time.
async fn soon<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, work).await.expect("in time")
}

/// Waits until `is_so`.
async fn until(is_so: impl Fn() -> bool) {
    soon(async {
        while !is_so() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// A Wormway that machines can sign in at.
struct Near {
    /// The server.
    server: Server,
    /// Its outbounds.
    outbounds: Outbounds,
    /// Where machines connect.
    address: SocketAddr,
    /// Where its files are.
    _dir: TempDir,
}

/// Returns the settings of a listener for tunnels at `address`, and of whatever `more` says.
fn config(address: SocketAddr, more: &str) -> Config {
    let text = format!(
        "version = 1\n[listeners.tunnel]\nlisten = [\"{address}\"]\nprotocol = \"tunnel\"\n{more}\n"
    );
    Config::from_toml(&text).expect("sound settings")
}

/// Returns the settings of an outbound called `name` that machines sign in for.
fn outbound(name: &str) -> String {
    format!("[outbounds.{name}]\nprotocol = \"tunnel\"\npassword = \"{PASSWORD}\"\n")
}

/// Returns an address of this machine that nobody listens on, over TCP or over UDP.
async fn free_address() -> SocketAddr {
    for _ in 0..100 {
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = tcp.local_addr().expect("local address");
        if UdpSocket::bind(address).await.is_ok() {
            return address;
        }
    }
    panic!("no port is free");
}

impl Near {
    /// Starts one with whatever `more` says besides the listener.
    async fn start(more: &str) -> Self {
        let dir = tempfile::tempdir().expect("a directory");
        let resolver = Resolver::new(DnsSettings::default());
        let outbounds = Outbounds::new(resolver, Certificates::new(dir.path()));
        let mut services = Services::new();
        outbounds.register(&mut services);
        let address = free_address().await;
        let config = config(address, more);
        let server = Server::start(Handle::current(), services, config).await;
        Self {
            address,
            server: server.expect("a server"),
            outbounds,
            _dir: dir,
        }
    }

    /// Switches to a configuration with what `more` says besides the listener, which stays where it
    /// is unless its settings change too.
    async fn apply(&self, more: &str) {
        let applied = self.server.apply(config(self.address, more)).await;
        applied.expect("a sound change");
    }

    /// Returns the outbound called `name`.
    fn outbound(&self, name: &str) -> Arc<Outbound> {
        self.outbounds.find(name).expect("an outbound")
    }

    /// Returns how many machines have signed in for `home`, and how they are.
    fn there(&self) -> Vec<AgentState> {
        let crews = self.server.agents();
        let home = crews.iter().find(|crew| crew.outbound.as_str() == "home");
        let agents = home.expect("the outbound").agents.iter();
        agents.map(|agent| agent.state).collect()
    }
}

/// What a machine hears of its link.
enum Heard {
    /// It has to make another one.
    Leaving,
    /// It is over.
    Ended,
}

/// A machine that has signed in. It sends back whatever it gets for any destination.
struct Far {
    /// Its link.
    link: Link,
    /// What it hears of that.
    heard: mpsc::UnboundedReceiver<Heard>,
    /// How many streams it has had.
    count: Arc<AtomicUsize>,
    /// What serves it, until it is gone.
    serving: JoinHandle<()>,
}

/// Returns what the machine called `agent` says about itself that signs in for `name`.
fn introduction(name: &str, agent: &str) -> Introduction {
    Introduction {
        name: name.to_owned(),
        agent: agent.to_owned(),
        version: "1.2.3".to_owned(),
        host: Some(format!("host-{agent}")),
        offers: vec!["10.0.0.0/8".to_owned()],
        datagrams: true,
    }
}

impl Far {
    /// Signs in at `address` over `carrier` with `password`, and says `introduction` about itself.
    async fn sign_in(
        address: SocketAddr,
        carrier: Transport,
        password: &str,
        introduction: &Introduction,
    ) -> Result<Self, SignInError> {
        let key = Key::new(password);
        let alpn: &[u8] = match carrier {
            Transport::Quic => b"h3",
            Transport::Tcp => b"h2",
        };
        let settings = ClientSettings {
            unchecked: true,
            alpn: vec![alpn.to_vec()],
            ..ClientSettings::default()
        };
        let tls = client_config(&settings).expect("sound settings");
        let mut keeper = match carrier {
            Transport::Quic => {
                let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
                socket.set_nonblocking(true).expect("a sound socket");
                let socket = Arc::new(Socket::new(socket).expect("a sound socket"));
                let endpoint = socket.endpoint().expect("an endpoint");
                let crypto = QuicClientConfig::try_from(tls).expect("TLS 1.3");
                let speed = Arc::new(Speed::default());
                let mut config = quinn::ClientConfig::new(Arc::new(crypto));
                config.transport_config(Arc::new(transport(speed.clone(), true)));
                let connecting = endpoint.connect_with(config, address, "any.test");
                let connection = connecting.expect("a sound address").await;
                let connection = connection.map_err(std::io::Error::from)?;
                sign_in_quic(connection, speed, &key, introduction).await?
            }
            Transport::Tcp => {
                let stream = TcpStream::connect(address).await?;
                let name = ServerName::try_from("any.test").expect("a name");
                let stream = TlsConnector::from(tls).connect(name, stream).await?;
                sign_in_tls(stream, &key, introduction).await?
            }
        };
        let (sender, heard) = mpsc::unbounded_channel();
        let (link, count) = (keeper.link().clone(), Arc::<AtomicUsize>::default());
        let counted = count.clone();
        let serving = tokio::spawn(async move {
            loop {
                match keeper.next().await {
                    Event::Stream(stream) => {
                        counted.fetch_add(1, Ordering::Relaxed);
                        tokio::spawn(answer(stream));
                    }
                    Event::Datagram(datagram) => {
                        let connection = keeper.link().quic().expect("QUIC");
                        connection.send_datagram(datagram).expect("room");
                    }
                    Event::Leaving => drop(sender.send(Heard::Leaving)),
                    Event::Silent => {}
                    Event::Ended(_) => break,
                }
            }
            let _ = sender.send(Heard::Ended);
        });
        Ok(Self {
            link,
            heard,
            count,
            serving,
        })
    }

    /// Signs in for `home` at `near` over `carrier` as the machine called `agent`, and waits until
    /// that has it.
    async fn come(near: &Near, carrier: Transport, agent: &str) -> Self {
        let (introduction, began) = (introduction("home", agent), SystemTime::now());
        let signing_in = Self::sign_in(near.address, carrier, PASSWORD, &introduction);
        let far = soon(signing_in).await.expect("a sound password");
        let is_there = || {
            let crews = near.server.agents();
            let mut agents = crews.iter().flat_map(|crew| &crew.agents);
            agents.any(|other| other.id == agent && other.since >= began)
        };
        until(is_there).await;
        far
    }

    /// Returns how many streams it has had.
    fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    /// Waits until it hears that it has to make another link.
    async fn hears_leaving(&mut self) {
        assert!(matches!(
            soon(self.heard.recv()).await,
            Some(Heard::Leaving)
        ));
    }

    /// Waits until its link is over.
    async fn hears_end(&mut self) {
        while !matches!(soon(self.heard.recv()).await, Some(Heard::Ended) | None) {}
    }

    /// Goes without a word.
    fn vanish(self) {
        self.serving.abort();
    }
}

/// Answers what `stream` begins with, and sends back what comes behind it.
async fn answer(mut stream: wormway_tunnel::Stream) -> std::io::Result<()> {
    let answer = match Request::read(&mut stream).await? {
        Request::Connect(to) if to.port == REFUSES => {
            Answer::Denied(Problem::Refused, "connection refused".to_owned())
        }
        Request::Connect(to) if to.port == FORBIDDEN => {
            Answer::Denied(Problem::NotAllowed, format!("{to} is not allowed"))
        }
        _ => Answer::Granted,
    };
    stream.write_all(&answer.write()).await?;
    if answer == Answer::Granted {
        let (mut reader, mut writer) = tokio::io::split(&mut stream);
        tokio::io::copy(&mut reader, &mut writer).await?;
    }
    stream.shutdown().await
}

/// Connects to `port` of a host that only the machine at the other end knows.
async fn connect(outbound: &Outbound, port: u16) -> Result<Stream, (Failure, String)> {
    let destination = Destination::parse(&format!("nas.lan:{port}")).expect("a destination");
    let resolver = Resolver::new(DnsSettings::default());
    let addresses = Addresses::new(&resolver, &destination.host);
    let trail = Trail::default();
    let connecting = soon(outbound.connect(&destination, &addresses, &trail)).await;
    let connected = connecting.map_err(|error| (error.failure, error.detail))?;
    Ok(connected.stream)
}

/// Sends `text` through `stream`, and waits until it is back.
async fn echo(stream: &mut Stream, text: &str) {
    soon(async {
        stream.write_all(text.as_bytes()).await.expect("write");
        let mut read = vec![0; text.len()];
        stream.read_exact(&mut read).await.expect("an echo");
        assert_eq!(read, text.as_bytes());
    })
    .await;
}

/// Connections go through the machine that has signed in, which says why not if there are none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leads_to_machines() {
    for carrier in BOTH {
        let near = Near::start(&outbound("home")).await;
        let far = Far::come(&near, carrier, "one").await;
        let home = near.outbound("home");
        assert_eq!(home.kind(), Kind::Proxy);
        let mut stream = connect(&home, 80).await.expect("a connection");
        echo(&mut stream, "hello").await;
        stream.shutdown().await.expect("finish");
        let mut rest = Vec::new();
        soon(stream.read_to_end(&mut rest)).await.expect("the end");
        assert!(rest.is_empty());

        for (port, failure, detail) in [
            (REFUSES, Failure::Refused, "connection refused"),
            (FORBIDDEN, Failure::NotAllowed, "nas.lan:2 is not allowed"),
        ] {
            let denied = connect(&home, port).await.err().expect("a problem");
            assert_eq!(denied, (failure, format!("outbound \"home\": {detail}")));
        }

        let many = (0..100).map(|number| {
            let home = home.clone();
            tokio::spawn(async move {
                let mut stream = connect(&home, 80).await.expect("a connection");
                echo(&mut stream, &format!("number {number}")).await;
            })
        });
        for one in many.collect::<Vec<_>>() {
            soon(one).await.expect("no panic");
        }
        assert_eq!(far.count(), 103);

        let crews = near.server.agents();
        let [crew] = &crews[..] else {
            panic!("{crews:?}");
        };
        let [agent] = &crew.agents[..] else {
            panic!("{crew:?}");
        };
        let expected = match carrier {
            Transport::Quic => Carriage::Quic,
            Transport::Tcp => Carriage::Tls,
        };
        assert_eq!((crew.outbound.as_str(), &agent.id[..]), ("home", "one"));
        assert_eq!(
            (agent.host.as_deref(), &agent.version[..]),
            (Some("host-one"), "1.2.3")
        );
        assert_eq!((agent.carriage, agent.state), (expected, AgentState::There));
        assert_eq!(agent.offers, ["10.0.0.0/8"]);
        assert!(agent.address.ip().is_loopback() && agent.latency.is_some());
        assert!(agent.received > 1000 && agent.sent > 1000 && agent.takes_datagrams);
        near.server.shutdown().await;
    }
}

/// Sends `payload` through `exit`, and waits until it is back.
async fn echo_datagram(exit: &mut Exit, payload: &[u8]) {
    let written = [1, 10, 0, 0, 1, 0, 53];
    exit.reach(&written, &[], 53, payload).expect("a way");
    let mut scratch = vec![0; 65_536];
    let returned = poll_fn(|cx| {
        exit.flush(cx);
        exit.poll_receive(cx, &mut scratch).map(|received| {
            received.map(|received| (received.from.to_vec(), received.payload.to_vec()))
        })
    });
    let (from, returned) = soon(returned).await.expect("a way that is open");
    assert_eq!(from, written);
    assert!(returned == payload);
}

/// Waits for what happens next to `exit`, and returns whether that is its end.
async fn is_over(exit: &mut Exit) -> bool {
    let mut scratch = vec![0; 65_536];
    let next = poll_fn(|cx| {
        let received = exit.poll_receive(cx, &mut scratch);
        received.map(|received| received.is_none())
    });
    soon(next).await
}

/// Datagrams go through the machine too, however long they are, and the way ends with its link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passes_datagrams_on() {
    for carrier in BOTH {
        let near = Near::start(&outbound("home")).await;
        let far = Far::come(&near, carrier, "one").await;
        let home = near.outbound("home");
        assert!(home.takes_datagrams());
        let opening = async || home.open_datagrams(&Trail::default(), LIMIT).await;
        let mut exits = [
            opening().await.expect("a way"),
            opening().await.expect("a way"),
        ];
        for exit in &mut exits {
            for length in [1, 1000, 20_000] {
                echo_datagram(exit, &vec![length as u8; length]).await;
            }
        }
        until(|| near.server.agents()[0].agents[0].streams == 2).await;
        let [mut first, second] = exits;
        drop(second);
        until(|| near.server.agents()[0].agents[0].streams == 1).await;
        echo_datagram(&mut first, b"still there").await;
        far.vanish();
        assert!(is_over(&mut first).await, "{carrier:?}");
    }
}

/// A way for datagrams does not keep its machine: it is over soon after that has begun to leave.
/// What is on its way by then still gets there and back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ends_ways_of_machines_that_leave() {
    for carrier in BOTH {
        let near = Near::start(&outbound("home")).await;
        let mut far = Far::come(&near, carrier, "one").await;
        let home = near.outbound("home");
        let opened = home.open_datagrams(&Trail::default(), LIMIT).await;
        let mut exit = opened.expect("a way");
        echo_datagram(&mut exit, b"hello").await;
        far.link.leave();
        until(|| near.there() == [AgentState::Leaving]).await;
        let began = Instant::now();
        echo_datagram(&mut exit, b"still there").await;
        assert!(is_over(&mut exit).await, "{carrier:?}");
        let took = began.elapsed();
        let (least, most) = (Duration::from_millis(800), Duration::from_secs(3));
        assert!(took >= least && took < most, "{carrier:?}: {took:?}");
        assert!(is_over(&mut exit).await, "it stays over");
        drop(exit);
        far.hears_end().await;
    }
}

/// Machines that pass no datagrams on are asked for none, whatever the outbound would take, and the
/// other way round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn knows_who_takes_datagrams() {
    let near = Near::start(&outbound("home")).await;
    let shy = Introduction {
        datagrams: false,
        ..introduction("home", "shy")
    };
    let shy = Far::sign_in(near.address, Transport::Quic, PASSWORD, &shy).await;
    let shy = shy.expect("a sound password");
    let home = near.outbound("home");
    let began = Instant::now();
    let opened = home.open_datagrams(&Trail::default(), LIMIT).await;
    let error = opened.err().expect("nobody takes them");
    assert_eq!(error.failure, Failure::NoDatagrams);
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "nothing to wait for"
    );
    let _able = Far::come(&near, Transport::Tcp, "able").await;
    let mut exit = home
        .open_datagrams(&Trail::default(), LIMIT)
        .await
        .expect("a way");
    echo_datagram(&mut exit, b"hello").await;
    assert_eq!(shy.count(), 0);

    let without = format!("{}udp = false\n", outbound("home"));
    near.apply(&without).await;
    let home = near.outbound("home");
    assert!(!home.takes_datagrams());
    let opened = home.open_datagrams(&Trail::default(), LIMIT).await;
    let error = opened.err().expect("the outbound takes none");
    assert_eq!(error.failure, Failure::NoDatagrams);
    // The machines have nothing to do with that.
    assert_eq!(near.there(), [AgentState::There; 2]);
    connect(&home, 80).await.expect("a connection");
}

/// Whoever wants to connect just after a machine has left waits for it to come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waits_for_machines_that_come_back() {
    let near = Near::start(&outbound("home")).await;
    let home = near.outbound("home");
    // The process has just started, so there may be one any moment.
    for carrier in BOTH {
        let coming = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            Far::come(&near, carrier, "one").await
        };
        let (connected, far) = tokio::join!(connect(&home, 80), coming);
        echo(&mut connected.expect("a connection"), "hello").await;
        far.vanish();
        until(|| near.there().is_empty()).await;
    }
    let began = Instant::now();
    let (failure, detail) = connect(&home, 80).await.err().expect("nobody has come");
    assert_eq!(failure, Failure::Outbound);
    assert_eq!(detail, "outbound \"home\": no machine is signed in");
    let waited = began.elapsed();
    assert!((2900..5000).contains(&waited.as_millis()), "{waited:?}");
}

/// Of several machines, the one gets a connection that has the fewest, and if one leaves, the
/// others take over. A machine that makes another link has no use for the last one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spreads_connections() {
    let near = Near::start(&outbound("home")).await;
    let home = near.outbound("home");
    let one = Far::come(&near, Transport::Quic, "one").await;
    let mut two = Far::come(&near, Transport::Tcp, "two").await;
    let mut streams = Vec::new();
    for _ in 0..10 {
        streams.push(connect(&home, 80).await.expect("a connection"));
    }
    assert_eq!((one.count(), two.count()), (5, 5));
    // It says so before it goes, and what goes through it goes on.
    two.link.leave();
    until(|| near.there() == [AgentState::There, AgentState::Leaving]).await;
    for _ in 0..3 {
        connect(&home, 80).await.expect("a connection");
    }
    assert_eq!((one.count(), two.count()), (8, 5));
    for stream in &mut streams {
        echo(stream, "still there").await;
    }
    drop(streams);
    two.hears_end().await;
    until(|| near.there().len() == 1).await;

    let mut last = one;
    for carrier in [Transport::Tcp, Transport::Quic] {
        let next = Far::come(&near, carrier, "one").await;
        last.hears_leaving().await;
        connect(&home, 80).await.expect("a connection");
        assert_eq!(next.count(), 1);
        last.hears_end().await;
        last = next;
    }
    until(|| near.there() == [AgentState::There]).await;
    last.vanish();
}

/// Nobody signs in with the wrong password, or for something that there is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turns_strangers_away() {
    let more = format!(
        "{}[outbounds.own]\nprotocol = \"direct\"\n",
        outbound("home")
    );
    let near = Near::start(&more).await;
    for carrier in BOTH {
        for (name, password) in [
            ("home", "correct horse batterx"),
            ("own", PASSWORD),
            ("direct", PASSWORD),
            ("nobody", PASSWORD),
        ] {
            let introduction = introduction(name, "one");
            let signing_in = Far::sign_in(near.address, carrier, password, &introduction);
            let Err(error) = soon(signing_in).await else {
                panic!("{name} has signed in");
            };
            assert!(
                matches!(&error, SignInError::Refused(why) if why == "unknown name or password"),
                "{carrier:?} {name}: {error}"
            );
        }
        // Something else comes in from the internet all the time.
        let mut stranger = TcpStream::connect(near.address).await.expect("connect");
        stranger
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
            .await
            .expect("write");
        let mut answer = Vec::new();
        let _ = soon(stranger.read_to_end(&mut answer)).await;
        assert!(near.there().is_empty());
    }
    Far::come(&near, Transport::Quic, "one").await;
}

/// Machines stay for as long as their password is good, whatever else changes, and leave without
/// breaking anything off if it is not, or if their listener changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn follows_the_configuration() {
    for carrier in BOTH {
        let near = Near::start(&outbound("home")).await;
        let mut far = Far::come(&near, carrier, "one").await;
        let mut stream = connect(&near.outbound("home"), 80)
            .await
            .expect("a connection");
        near.apply(&format!(
            "{}udp = false\n{}",
            outbound("home"),
            outbound("other")
        ))
        .await;
        assert_eq!(near.there(), [AgentState::There]);
        connect(&near.outbound("home"), 80)
            .await
            .expect("a connection");

        // The listener has another service now, at the same address.
        near.apply(&format!("max_connections = 10\n{}", outbound("home")))
            .await;
        far.hears_leaving().await;
        let mut next = Far::come(&near, carrier, "one").await;
        connect(&near.outbound("home"), 80)
            .await
            .expect("a connection");
        assert_eq!((far.count(), next.count()), (2, 1));
        echo(&mut stream, "still there").await;
        drop(stream);
        far.hears_end().await;

        let mut stream = connect(&near.outbound("home"), 80)
            .await
            .expect("a connection");
        let last = near.outbound("home");
        let changed = outbound("home").replace("battery", "staple");
        near.apply(&format!("max_connections = 10\n{changed}"))
            .await;
        next.hears_leaving().await;
        echo(&mut stream, "still there").await;
        assert!(near.there().is_empty());
        // Those who still have the last one do not wait for somebody to come.
        let began = Instant::now();
        assert!(connect(&last, 80).await.is_err());
        assert!(began.elapsed() < Duration::from_secs(1));
        let same = introduction("home", "one");
        let old = Far::sign_in(near.address, carrier, PASSWORD, &same);
        assert!(matches!(soon(old).await, Err(SignInError::Refused(_))));
        drop(stream);
        next.hears_end().await;
    }
}

/// A machine that has fallen silent gets nothing new, and what it was asked for goes through
/// another one, or fails before anybody has lost patience.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passes_silent_machines_over() {
    let near = Near::start(&outbound("home")).await;
    let (is_cut, address) = (Arc::new(AtomicBool::new(false)), near.address);
    let between = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let on_the_way = between.local_addr().expect("local address");
    let is_lost = is_cut.clone();
    tokio::spawn(async move {
        let far = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let (mut up, mut down, mut agent) = ([0; 2048], [0; 2048], None);
        loop {
            let (socket, bytes, to) = tokio::select! {
                received = between.recv_from(&mut up) => {
                    let (length, from) = received.expect("receive");
                    agent = Some(from);
                    (&far, &up[..length], address)
                }
                received = far.recv_from(&mut down) => {
                    let (length, _) = received.expect("receive");
                    (&between, &down[..length], agent.expect("a machine"))
                }
            };
            if !is_lost.load(Ordering::Relaxed) {
                socket.send_to(bytes, to).await.expect("send");
            }
        }
    });
    let introduced = introduction("home", "far");
    let far = Far::sign_in(on_the_way, Transport::Quic, PASSWORD, &introduced).await;
    let far = far.expect("a sound password");
    let home = near.outbound("home");
    connect(&home, 80).await.expect("a connection");
    is_cut.store(true, Ordering::Relaxed);
    let began = Instant::now();
    let (failure, detail) = connect(&home, 80).await.err().expect("nobody answers");
    let waited = began.elapsed();
    assert_eq!(failure, Failure::Outbound);
    assert_eq!(detail, "outbound \"home\": the machine does not answer");
    assert!(waited < Duration::from_secs(8), "{waited:?}");
    assert_eq!(near.there(), [AgentState::Silent]);

    // It is all the same if it comes back while somebody waits.
    let back = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        is_cut.store(false, Ordering::Relaxed);
    };
    let (connected, ()) = tokio::join!(connect(&home, 80), back);
    echo(&mut connected.expect("a connection"), "hello").await;

    is_cut.store(true, Ordering::Relaxed);
    let coming = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        Far::come(&near, Transport::Tcp, "near").await
    };
    let (connected, other) = tokio::join!(connect(&home, 80), coming);
    echo(&mut connected.expect("a connection"), "hello").await;
    assert_eq!(other.count(), 1);
    far.vanish();
}

/// A group knows at once which of its tunnels there is a machine for, and that there is none for any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stands_in_groups() {
    let more = format!(
        "{}{}[outbounds.any]\nprotocol = \"group\"\ngroup = {{ members = [\"home\", \"office\"], pick = \"first\" }}\n",
        outbound("home"),
        outbound("office")
    );
    let near = Near::start(&more).await;
    let any = near.outbound("any");
    let states = || {
        let groups = near.server.groups();
        let members = groups[0].members.iter();
        let is_up = |state: &MemberState| matches!(state, MemberState::Up(_));
        members
            .map(|member| (is_up(&member.state), member.is_picked))
            .collect::<Vec<_>>()
    };
    assert_eq!(states(), [(false, false), (false, false)]);
    assert!(any.is_deserted());
    let office = introduction("office", "office");
    let office = Far::sign_in(near.address, Transport::Quic, PASSWORD, &office).await;
    let office = office.expect("a sound password");
    until(|| states() == [(false, false), (true, true)]).await;
    assert!(near.outbound("home").is_deserted() && !any.is_deserted());
    let began = Instant::now();
    connect(&any, 80).await.expect("a connection");
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "nothing to wait for"
    );
    assert_eq!(office.count(), 1);
    let home = Far::come(&near, Transport::Tcp, "home").await;
    until(|| states() == [(true, true), (true, false)]).await;
    connect(&any, 80).await.expect("a connection");
    assert_eq!((home.count(), office.count()), (1, 1));
    home.vanish();
    until(|| states() == [(false, false), (true, true)]).await;
    connect(&any, 80).await.expect("a connection");
    assert_eq!(office.count(), 2);
}
