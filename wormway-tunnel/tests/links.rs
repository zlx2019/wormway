//! Links between an agent and a server, over QUIC and over TLS, on real sockets of this machine.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wormway_quic::{Socket, Speed};
use wormway_tls::{ClientSettings, client_config, provider};
use wormway_tunnel::{
    Event, Introduction, Keeper, Key, Link, SignInError, Stream, Transport, admit_quic, admit_tls,
    sign_in_quic, sign_in_tls, transport,
};

/// How long anything may take.
const LIMIT: Duration = Duration::from_secs(10);
/// Both kinds of links.
const BOTH: [Transport; 2] = [Transport::Quic, Transport::Tcp];
/// The password of the tunnel.
const PASSWORD: &str = "open sesame, please";

/// Waits for `what`, but not for ever.
async fn soon<T>(what: impl Future<Output = T>) -> T {
    timeout(LIMIT, what).await.expect("in time")
}

/// Returns the TLS settings of a server with a certificate that it has made itself.
fn server_tls() -> Arc<rustls::ServerConfig> {
    server_tls_of(&rustls::version::TLS13)
}

/// Does that for a server that speaks this `version` only.
fn server_tls_of(version: &'static rustls::SupportedProtocolVersion) -> Arc<rustls::ServerConfig> {
    let made = rcgen::generate_simple_self_signed(["any.test".to_owned()]).expect("a certificate");
    let key = PrivateKeyDer::try_from(made.signing_key.serialize_der()).expect("a key");
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .expect("a known version")
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key);
    Arc::new(config.expect("a sound certificate"))
}

/// Returns the TLS settings of an agent, which takes any certificate.
fn agent_tls() -> Arc<rustls::ClientConfig> {
    let settings = ClientSettings {
        unchecked: true,
        ..ClientSettings::default()
    };
    client_config(&settings).expect("sound settings")
}

/// Returns the endpoint of QUIC on a socket of this machine.
fn endpoint() -> quinn::Endpoint {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).expect("a sound socket");
    let socket = Socket::new(socket).expect("a sound socket");
    Arc::new(socket).endpoint().expect("an endpoint")
}

/// Returns such an endpoint that agents can connect to, and that sends at `speed`.
fn quic_server(speed: &Arc<Speed>) -> quinn::Endpoint {
    let crypto = wormway_quic::server_crypto(server_tls()).expect("sound settings");
    let mut config = quinn::ServerConfig::with_crypto(crypto);
    config.transport_config(Arc::new(transport(speed.clone(), false)));
    let endpoint = endpoint();
    endpoint.set_server_config(Some(config));
    endpoint
}

/// Returns the settings of a connection of an agent over QUIC that sends at `speed`.
fn quic_agent(speed: &Arc<Speed>) -> quinn::ClientConfig {
    let crypto = QuicClientConfig::try_from(agent_tls()).expect("sound settings");
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport(speed.clone(), true)));
    config
}

/// Returns what an agent says about itself.
fn introduction() -> Introduction {
    Introduction {
        name: "home".to_owned(),
        agent: "one".to_owned(),
        version: "0".to_owned(),
        host: None,
        offers: vec!["127.0.0.1:80".to_owned()],
        datagrams: true,
    }
}

/// Something between two endpoints that passes their packets on.
#[derive(Default)]
struct Between(std::cell::RefCell<Vec<tokio::task::JoinHandle<()>>>);

impl Between {
    /// Passes packets on to `server`, and back to whoever sends some, unless it `is_cut`. Returns
    /// the address where it does.
    fn lead_to(&self, server: SocketAddr, is_cut: &Arc<AtomicBool>) -> SocketAddr {
        let bind = || {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            socket.set_nonblocking(true).expect("a sound socket");
            UdpSocket::from_std(socket).expect("a sound socket")
        };
        let (near, far) = (bind(), bind());
        let (address, is_cut) = (near.local_addr().expect("an address"), is_cut.clone());
        self.0.borrow_mut().push(tokio::spawn(async move {
            let (mut up, mut down) = ([0; 2048], [0; 2048]);
            let mut agent = None;
            loop {
                tokio::select! {
                    received = near.recv_from(&mut up) => {
                        let (length, from) = received.expect("receive");
                        agent = Some(from);
                        if !is_cut.load(Ordering::Relaxed) {
                            far.send_to(&up[..length], server).await.expect("send");
                        }
                    }
                    received = far.recv_from(&mut down) => {
                        let (length, _) = received.expect("receive");
                        let agent = agent.expect("an agent");
                        if !is_cut.load(Ordering::Relaxed) {
                            near.send_to(&down[..length], agent).await.expect("send");
                        }
                    }
                }
            }
        }));
        address
    }
}

impl Drop for Between {
    /// Passes nothing on any longer.
    fn drop(&mut self) {
        for task in self.0.take() {
            task.abort();
        }
    }
}

/// Has an agent with the password `shown` sign in over QUIC at a server that knows [`PASSWORD`].
async fn meet_over_quic(
    shown: &str,
) -> (
    Result<Keeper, SignInError>,
    Result<(Introduction, Keeper), SignInError>,
) {
    meet_over_quic_through(shown, |server| server).await
}

/// Does that at the address that `through` returns for the one of the server.
async fn meet_over_quic_through(
    shown: &str,
    through: impl FnOnce(SocketAddr) -> SocketAddr,
) -> (
    Result<Keeper, SignInError>,
    Result<(Introduction, Keeper), SignInError>,
) {
    let [theirs, ours] = [(); 2].map(|()| Arc::new(Speed::default()));
    let (accepting, connecting) = (quic_server(&theirs), endpoint());
    let address = through(accepting.local_addr().expect("an address"));
    let connected = connecting.connect_with(quic_agent(&ours), address, "any.test");
    let connected = connected.expect("sound settings");
    let accepted = async { accepting.accept().await.expect("an agent").await };
    let (connected, accepted) = tokio::join!(connected, accepted);
    let key = Key::new(shown);
    let introduction = introduction();
    tokio::join!(
        sign_in_quic(connected.expect("connect"), ours, &key, &introduction),
        admit_quic(accepted.expect("accept"), theirs, find)
    )
}

/// Returns the key of the tunnel called `name`, if there is one.
fn find(name: &str) -> Option<Key> {
    (name == "home").then(|| Key::new(PASSWORD))
}

/// Has an agent with the password `shown` sign in over TLS at `address`, where a server with the
/// settings `tls` that knows [`PASSWORD`] takes it from `listener`.
async fn meet_over_tls(
    shown: &str,
    address: SocketAddr,
    listener: &TcpListener,
    tls: Arc<rustls::ServerConfig>,
) -> (
    Result<Keeper, SignInError>,
    Result<(Introduction, Keeper), SignInError>,
) {
    let agent = async {
        let stream = TcpStream::connect(address).await?;
        let name = ServerName::try_from("any.test").expect("a sound name");
        let tls = TlsConnector::from(agent_tls())
            .connect(name, stream)
            .await?;
        sign_in_tls(tls, &Key::new(shown), &introduction()).await
    };
    let server = async {
        let (stream, _) = listener.accept().await?;
        let tls = TlsAcceptor::from(tls).accept(stream).await?;
        admit_tls(tls, find).await
    };
    tokio::join!(agent, server)
}

/// Has an agent sign in that shows the password `shown`.
async fn meet(
    transport: Transport,
    shown: &str,
) -> (
    Result<Keeper, SignInError>,
    Result<(Introduction, Keeper), SignInError>,
) {
    let meeting = async {
        match transport {
            Transport::Quic => meet_over_quic(shown).await,
            Transport::Tcp => {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let address = listener.local_addr().expect("an address");
                meet_over_tls(shown, address, &listener, server_tls()).await
            }
        }
    };
    soon(meeting).await
}

/// One end of a link that somebody looks after.
struct End {
    /// The link.
    link: Link,
    /// What happens there.
    events: mpsc::UnboundedReceiver<Event>,
    /// Looks after it.
    keeper: tokio::task::JoinHandle<()>,
}

impl End {
    /// Has somebody look after the link of `keeper`.
    fn new(mut keeper: Keeper) -> Self {
        let (sender, events) = mpsc::unbounded_channel();
        Self {
            link: keeper.link().clone(),
            events,
            keeper: tokio::spawn(async move {
                loop {
                    let event = keeper.next().await;
                    let is_over = matches!(event, Event::Ended(_));
                    if sender.send(event).is_err() || is_over {
                        return;
                    }
                }
            }),
        }
    }

    /// Returns what happens next.
    async fn next(&mut self) -> Event {
        soon(self.events.recv()).await.expect("something")
    }

    /// Returns the stream that comes next.
    async fn stream(&mut self) -> Stream {
        match self.next().await {
            Event::Stream(stream) => stream,
            Event::Ended(reason) => panic!("no stream: {reason}"),
            _ => panic!("no stream"),
        }
    }
}

/// Returns both ends of a link, that of the agent first.
async fn link(transport: Transport) -> (End, End) {
    let (agent, server) = meet(transport, PASSWORD).await;
    let (introduced, server) = server.expect("an agent");
    assert_eq!(introduced, introduction());
    let ends = (End::new(agent.expect("a server")), End::new(server));
    assert_eq!(ends.0.link.transport(), transport);
    assert_eq!(ends.1.link.transport(), transport);
    ends
}

/// Returns bytes that are not all the same.
fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at % 251) as u8).collect()
}

/// Streams go both ways, each until its end, however much goes over them, and many at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn carries_streams() {
    for transport in BOTH {
        let (mut agent, server) = link(transport).await;
        let answering = tokio::spawn(async move {
            while let Event::Stream(mut stream) = agent.next().await {
                tokio::spawn(async move {
                    // The number of bytes to send back, and then as many of its own.
                    let length = stream.read_u32().await.expect("a length");
                    let mut asked = Vec::new();
                    stream.read_to_end(&mut asked).await.expect("the end");
                    assert!(asked == pattern(asked.len()));
                    let answer = pattern(length as usize);
                    stream.write_all(&answer).await.expect("write");
                    stream.shutdown().await.expect("finish");
                });
            }
        });
        let asking = (0..100).map(|number| {
            let link = server.link.clone();
            tokio::spawn(async move {
                let (up, down) = match number {
                    0 => (20 << 20, 10),
                    1 => (10, 20 << 20),
                    _ => (number * 100, number * 1000),
                };
                let mut stream = link.open().await.expect("a stream");
                assert!(stream.link().takes_more());
                stream.write_u32(down as u32).await.expect("write");
                stream.write_all(&pattern(up)).await.expect("write");
                stream.shutdown().await.expect("finish");
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.expect("the end");
                assert!(answer == pattern(down), "{number}");
            })
        });
        for asked in asking.collect::<Vec<_>>() {
            soon(asked).await.expect("no panic");
        }
        assert_eq!(server.link.streams(), 0, "{transport:?}");
        let (received, sent) = server.link.traffic();
        assert!(received > 20 << 20 && sent > 20 << 20, "{transport:?}");
        let rtt = server.link.rtt().expect("known by now");
        assert!(rtt < Duration::from_secs(1), "{transport:?}: {rtt:?}");
        drop(server.link);
        answering.abort();
    }
}

/// A stream that is dropped breaks off: the other side notices that something is missing, and so
/// does whoever goes on to send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn breaks_off() {
    for transport in BOTH {
        let (mut agent, server) = link(transport).await;
        let mut stream = server.link.open().await.expect("a stream");
        stream.write_all(b"half of i").await.expect("write");
        let mut taken = agent.stream().await;
        let mut read = [0; 9];
        soon(taken.read_exact(&mut read)).await.expect("read");
        assert_eq!(&read, b"half of i");
        drop(stream);
        let error = soon(taken.read(&mut read)).await.expect_err("no end");
        assert_eq!(
            error.kind(),
            io::ErrorKind::ConnectionReset,
            "{transport:?}"
        );

        let mut stream = server.link.open().await.expect("a stream");
        stream.write_all(b"?").await.expect("write");
        drop(agent.stream().await);
        let error = soon(async {
            loop {
                if let Err(error) = stream.write_all(&[0; 1000]).await {
                    return error;
                }
                sleep(Duration::from_millis(5)).await;
            }
        });
        let error = error.await;
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ),
            "{transport:?}: {error:?}"
        );
        // Nor does it take an end, which nobody has to know over QUIC.
        if let Err(error) = stream.shutdown().await {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{transport:?}");
        }
    }
}

/// Whoever does not know the password hears that, and gets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turns_strangers_away() {
    for transport in BOTH {
        let (agent, server) = meet(transport, "open simsim, please").await;
        let refused = "unknown name or password";
        assert!(
            matches!(agent, Err(SignInError::Refused(reason)) if reason == refused),
            "{transport:?}"
        );
        assert!(matches!(server, Err(SignInError::Unknown(name)) if name == "home"));
    }
}

/// Somebody in between who has a certificate of its own, and passes on what both sides say, gets
/// nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn does_not_go_through_others() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let server = listener.local_addr().expect("an address");
    let between = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = between.local_addr().expect("an address");
    tokio::spawn(async move {
        let (near, _) = between.accept().await.expect("an agent");
        let accepted = TlsAcceptor::from(server_tls()).accept(near).await;
        let far = TcpStream::connect(server).await.expect("connect");
        let name = ServerName::try_from("any.test").expect("a sound name");
        let connected = TlsConnector::from(agent_tls()).connect(name, far).await;
        let (mut near, mut far) = (accepted.expect("TLS"), connected.expect("TLS"));
        let _ = copy_bidirectional(&mut near, &mut far).await;
    });
    let over_tls = soon(meet_over_tls(PASSWORD, address, &listener, server_tls())).await;
    let between = |server| {
        let speed = Arc::new(Speed::default());
        let (accepting, connecting) = (quic_server(&speed), endpoint());
        let address = accepting.local_addr().expect("an address");
        tokio::spawn(async move {
            let accepted = accepting.accept().await.expect("an agent").await;
            let connected = connecting.connect_with(quic_agent(&speed), server, "any.test");
            let connected = connected.expect("sound settings").await;
            let (near, far) = (accepted.expect("QUIC"), connected.expect("QUIC"));
            let (mut up, mut from_far) = far.open_bi().await.expect("a stream");
            let (mut down, mut from_near) = near.accept_bi().await.expect("a stream");
            let _ = tokio::join!(
                tokio::io::copy(&mut from_near, &mut up),
                tokio::io::copy(&mut from_far, &mut down)
            );
        });
        address
    };
    let over_quic = soon(meet_over_quic_through(PASSWORD, between)).await;
    for (agent, server) in [over_tls, over_quic] {
        assert!(matches!(agent, Err(SignInError::Refused(_))));
        assert!(matches!(server, Err(SignInError::Unknown(_))));
    }
}

/// Neither side shows anything on a connection that speaks an older version of TLS, where that may
/// be of use on others.
#[tokio::test]
async fn needs_the_latest_tls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("an address");
    let tls = server_tls_of(&rustls::version::TLS12);
    let (agent, server) = soon(meet_over_tls(PASSWORD, address, &listener, tls)).await;
    let is_refused = |error: Option<SignInError>| matches!(error, Some(SignInError::Broken(error)) if error.kind() == io::ErrorKind::Unsupported);
    assert!(is_refused(agent.err()));
    assert!(is_refused(server.err()));
}

/// Streams whose destination has stopped to read hold what they hold, and the others go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn goes_on_beside_streams_that_stand_still() {
    for transport in BOTH {
        let (mut agent, server) = link(transport).await;
        let mut stuck = Vec::new();
        for _ in 0..30 {
            let mut stream = server.link.open().await.expect("a stream");
            stream.write_all(b"?").await.expect("write");
            let taken = agent.stream().await;
            let filling = tokio::spawn(async move {
                let piece = vec![7; 64 << 10];
                while stream.write_all(&piece).await.is_ok() {}
            });
            stuck.push((taken, filling));
        }
        // Each of them gets to where nothing more goes in.
        sleep(Duration::from_secs(1)).await;
        assert!(stuck.iter().all(|(_, filling)| !filling.is_finished()));
        let asked = tokio::spawn(async move {
            let mut taken = agent.stream().await;
            let mut all = Vec::new();
            taken.read_to_end(&mut all).await.expect("the end");
            taken.write_all(&all).await.expect("write");
            taken.shutdown().await.expect("finish");
            agent
        });
        let began = Instant::now();
        let mut stream = server.link.open().await.expect("a stream");
        soon(stream.write_all(&pattern(2 << 20)))
            .await
            .expect("write");
        stream.shutdown().await.expect("finish");
        let mut all = Vec::new();
        soon(stream.read_to_end(&mut all)).await.expect("the end");
        assert!(all == pattern(2 << 20));
        assert!(began.elapsed() < Duration::from_secs(3), "{transport:?}");
        assert_eq!(server.link.streams(), 31, "{transport:?}");
        soon(asked).await.expect("no panic");
        for (_, filling) in stuck {
            filling.abort();
        }
    }
}

/// Either side can leave. What there is goes on to its end, there is nothing new, and the link ends
/// after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaves_when_all_is_done() {
    tokio::join!(
        leaves(Transport::Quic, true),
        leaves(Transport::Quic, false),
        leaves(Transport::Tcp, true),
        leaves(Transport::Tcp, false),
    );
}

/// Has the agent leave a link, or the server, while there is a stream.
async fn leaves(transport: Transport, agent_leaves: bool) {
    let (mut agent, mut server) = link(transport).await;
    let mut stream = server.link.open().await.expect("a stream");
    stream.write_all(b"before").await.expect("write");
    let mut taken = agent.stream().await;
    let (leaving, staying) = if agent_leaves {
        (&agent.link, &mut server)
    } else {
        (&server.link, &mut agent)
    };
    leaving.leave();
    leaving.leave();
    let staying = staying.next().await;
    assert!(
        matches!(staying, Event::Leaving),
        "{transport:?} {agent_leaves}"
    );
    assert!(!agent.link.takes_more() && !server.link.takes_more());
    let refused = server.link.open().await.err().expect("no stream");
    assert_eq!(refused.kind(), io::ErrorKind::NotConnected);

    // Longer than a link stays that nobody uses.
    sleep(Duration::from_millis(2600)).await;
    stream.write_all(b" and after").await.expect("write");
    stream.shutdown().await.expect("finish");
    let mut all = String::new();
    soon(taken.read_to_string(&mut all)).await.expect("the end");
    assert_eq!(all, "before and after", "{transport:?} {agent_leaves}");
    taken.shutdown().await.expect("finish");
    drop((stream, taken));
    for end in [&mut agent, &mut server] {
        let ended = end.next().await;
        assert!(
            matches!(ended, Event::Ended(_)),
            "{transport:?} {agent_leaves}"
        );
    }
}

/// A server notices over TLS that the agent has fallen silent, and ends the link after a while,
/// whether there is a stream on it or not.
#[tokio::test(start_paused = true)]
async fn notices_silence_over_tls() {
    for (is_used, silent) in [(true, 2.4..=6.0), (false, 10.0..=14.0)] {
        let (near, far) = tokio::io::duplex(1 << 20);
        let name = ServerName::try_from("any.test").expect("a sound name");
        let (key, introduction) = (Key::new(PASSWORD), introduction());
        let agent = async {
            let tls = TlsConnector::from(agent_tls()).connect(name, near).await?;
            sign_in_tls(tls, &key, &introduction).await
        };
        let server = async {
            let tls = TlsAcceptor::from(server_tls()).accept(far).await?;
            admit_tls(tls, find).await
        };
        let (agent, server) = tokio::join!(agent, server);
        let (_, server) = server.expect("an agent");
        let (mut agent, mut server) = (agent.expect("a server"), End::new(server));
        // Until everything is said that comes first.
        let _ = timeout(Duration::from_millis(1500), agent.next()).await;
        let stream = if is_used {
            Some(server.link.open().await.expect("a stream"))
        } else {
            None
        };
        // Nobody looks after the end of the agent any longer.
        let began = Instant::now();
        let limit = Duration::from_secs(60);
        let event = timeout(limit, server.events.recv()).await;
        assert!(matches!(event, Ok(Some(Event::Silent))));
        let took = began.elapsed().as_secs_f64();
        assert!(silent.contains(&took), "{is_used}: {took}");
        assert!(server.link.is_silent() && server.link.takes_more());
        let event = timeout(limit, server.events.recv()).await;
        assert!(matches!(event, Ok(Some(Event::Ended(_)))));
        let took = began.elapsed().as_secs_f64();
        let ended = silent.start() + 12.0..=silent.end() + 13.0;
        assert!(ended.contains(&took), "{is_used}: {took}");
        assert!(!server.link.takes_more());
        drop((agent, stream));
    }
}

/// So does one over QUIC, and it notices as well that the agent is there again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notices_silence_over_quic() {
    let (is_cut, between) = (Arc::new(AtomicBool::new(false)), Between::default());
    let meeting = meet_over_quic_through(PASSWORD, |server| between.lead_to(server, &is_cut));
    let (agent, server) = soon(meeting).await;
    let (_, server) = server.expect("an agent");
    let (_agent, mut server) = (End::new(agent.expect("a server")), End::new(server));
    let mut stream = server.link.open().await.expect("a stream");
    is_cut.store(true, Ordering::Relaxed);
    let began = Instant::now();
    stream.write_all(b"are you there?").await.expect("write");
    assert!(matches!(server.next().await, Event::Silent));
    let took = began.elapsed().as_secs_f64();
    assert!((2.4..6.0).contains(&took), "{took}");
    assert!(server.link.is_silent());
    is_cut.store(false, Ordering::Relaxed);
    let again = async {
        while server.link.is_silent() {
            sleep(Duration::from_millis(50)).await;
        }
    };
    soon(again).await;
    assert!(server.link.takes_more());
}

/// When one side ends a link, or is gone, the other one gets to know, and so does whoever uses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ends_at_once() {
    for transport in BOTH {
        let (mut agent, server) = link(transport).await;
        let mut stream = server.link.open().await.expect("a stream");
        stream.write_all(b"?").await.expect("write");
        let mut taken = agent.stream().await;
        server.link.end();
        let Event::Ended(reason) = agent.next().await else {
            panic!("{transport:?} goes on");
        };
        // Over TCP, it is whatever the system makes of that.
        if transport == Transport::Quic {
            assert_eq!(reason, "the other side has closed it");
        }
        assert!(soon(taken.read_to_end(&mut Vec::new())).await.is_err());
        assert!(soon(stream.read_to_end(&mut Vec::new())).await.is_err());
        assert!(server.link.open().await.is_err());

        let (agent, mut server) = link(transport).await;
        agent.keeper.abort();
        assert!(
            matches!(server.next().await, Event::Ended(_)),
            "{transport:?}"
        );
        assert!(!server.link.takes_more());
    }
}

/// There are no more streams on a link as soon as whoever looks after it knows that it has ended.
#[tokio::test]
async fn takes_nothing_after_its_end() {
    for transport in BOTH {
        let (agent, server) = meet(transport, PASSWORD).await;
        let (_, mut server) = server.expect("an agent");
        drop(agent);
        while !matches!(soon(server.next()).await, Event::Ended(_)) {}
        assert!(!server.link().takes_more(), "{transport:?}");
    }
}

/// Datagrams go both ways over QUIC.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn carries_datagrams() {
    let (mut agent, mut server) = link(Transport::Quic).await;
    for (from, to) in [(0, 1), (1, 0)] {
        let ends = [&mut agent, &mut server];
        let connection = ends[from].link.quic().expect("QUIC").clone();
        let datagram = Bytes::from(pattern(1000));
        connection.send_datagram(datagram.clone()).expect("send");
        let event = ends.into_iter().nth(to).expect("an end").next().await;
        assert!(matches!(event, Event::Datagram(received) if received == datagram));
    }
    assert!(link(Transport::Tcp).await.0.link.quic().is_none());
}

/// Prints how fast links are, next to a connection over TLS for each stream: `cargo test --release
/// -p wormway-tunnel --test links measure -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "it only prints"]
async fn measure() {
    const EACH: usize = 1 << 30;
    for transport in BOTH {
        let (mut agent, server) = link(transport).await;
        // Sends as many bytes back as it is asked for.
        tokio::spawn(async move {
            while let Event::Stream(mut stream) = agent.next().await {
                tokio::spawn(async move {
                    let piece = vec![7; 256 << 10];
                    while let Ok(length) = stream.read_u32().await {
                        let mut left = length as usize;
                        while left > 0 {
                            let length = left.min(piece.len());
                            if stream.write_all(&piece[..length]).await.is_err() {
                                return;
                            }
                            left -= length;
                        }
                    }
                });
            }
        });
        println!("{transport:?}");
        for streams in [1, 16] {
            let began = Instant::now();
            let reading = (0..streams).map(|_| {
                let link = server.link.clone();
                tokio::spawn(async move {
                    let mut stream = link.open().await.expect("a stream");
                    stream
                        .write_u32((EACH / streams) as u32)
                        .await
                        .expect("write");
                    let (mut left, mut room) = (EACH / streams, vec![0; 256 << 10]);
                    while left > 0 {
                        left -= stream.read(&mut room).await.expect("read");
                    }
                })
            });
            for reading in reading.collect::<Vec<_>>() {
                reading.await.expect("no panic");
            }
            let speed = (EACH >> 20) as f64 / began.elapsed().as_secs_f64();
            println!("  {streams:>2} streams: {speed:.0} MiB/s");
        }
        for at_once in [1, 64] {
            let began = Instant::now();
            let asking = (0..at_once).map(|_| {
                let link = server.link.clone();
                tokio::spawn(async move {
                    for _ in 0..20_000 / at_once {
                        let mut stream = link.open().await.expect("a stream");
                        stream.write_all(&[0, 0, 0, 64]).await.expect("write");
                        stream.read_exact(&mut [0; 64]).await.expect("read");
                    }
                })
            });
            for asking in asking.collect::<Vec<_>>() {
                asking.await.expect("no panic");
            }
            let rate = 20_000.0 / began.elapsed().as_secs_f64();
            println!(
                "  new streams, {at_once:>2} at once: {rate:.0}/s, {:.0} us each",
                1e6 / rate * f64::from(at_once)
            );
        }
    }
}
