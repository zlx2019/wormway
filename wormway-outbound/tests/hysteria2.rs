//! Integration tests of the outbounds that speak Hysteria 2: how everything shares a connection,
//! and what happens when that is of no use any longer.

use std::any::Any;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Response, StatusCode};
use quinn::{Connection, ConnectionError, Endpoint, ServerConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use wormway_core::config::{Config, DnsSettings, Transport};
use wormway_dns::Resolver;
use wormway_outbound::{Addresses, Connected, Destination, Exit, Outbound, Outbounds, Trail};
use wormway_protocols::hysteria2::{Answer, Request, SignIn, Welcome};
use wormway_quic::{Speed, Stream};
use wormway_runtime::Engine;
use wormway_tls::Certificates;

/// How long any exchange may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(20);
/// The code of a connection that ends with nothing wrong.
const NO_ERROR: u32 = 0x100;

/// Returns what comes of `work`, which has to be in time.
async fn soon<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, work).await.expect("in time")
}

/// Locks something that nobody has broken.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("no panic")
}

/// How a server treats its clients.
#[derive(Clone, Copy)]
struct Manner {
    /// The status that they get for signing in.
    status: u16,
    /// What it tells them besides.
    welcome: Welcome,
    /// How many streams they may have open.
    streams: u32,
}

impl Default for Manner {
    /// It lets everyone in.
    fn default() -> Self {
        Self {
            status: 233,
            welcome: Welcome {
                datagrams: true,
                receives: Some(0),
            },
            streams: 1000,
        }
    }
}

/// A server that sends back whatever it gets.
#[derive(Clone)]
struct Far {
    /// Where it is.
    address: SocketAddr,
    /// The connections that it has had, those that are over included.
    connections: Arc<Mutex<Vec<Connection>>>,
    /// What clients have shown it.
    sign_ins: Arc<Mutex<Vec<SignIn>>>,
    /// Their HTTP/3, which would close the connections if it were dropped.
    kept: Arc<Mutex<Vec<Box<dyn Any + Send>>>>,
}

impl Far {
    /// Starts one that treats its clients in this `manner`, with the certificate in `dir`.
    fn start(dir: &Path, manner: Manner) -> Self {
        let made = rcgen::generate_simple_self_signed(["site.test".to_owned()]);
        let made = made.expect("a certificate");
        let file = dir.join("site.pem");
        let mut known = std::fs::read_to_string(&file).unwrap_or_default();
        known.push_str(&made.cert.pem());
        std::fs::write(file, known).expect("write");
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
        let tls = rustls::ServerConfig::builder_with_provider(wormway_tls::provider());
        let mut tls = tls
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key)
            .expect("a certificate");
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = wormway_quic::server_crypto(Arc::new(tls)).expect("a suite");
        let mut config = ServerConfig::with_crypto(crypto);
        let mut transport = wormway_quic::transport(Arc::new(Speed::default()));
        transport.max_concurrent_bidi_streams(manner.streams.into());
        config.transport_config(Arc::new(transport));
        let here = "127.0.0.1:0".parse().expect("an address");
        let endpoint = Endpoint::server(config, here).expect("endpoint");
        let far = Self {
            address: endpoint.local_addr().expect("local address"),
            connections: Arc::default(),
            sign_ins: Arc::default(),
            kept: Arc::default(),
        };
        let server = far.clone();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let server = server.clone();
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    lock(&server.connections).push(connection.clone());
                    server.serve(connection, manner).await;
                });
            }
        });
        far
    }

    /// Serves a client.
    async fn serve(&self, connection: Connection, manner: Manner) -> Option<()> {
        let carrier = h3_quinn::Connection::new(connection.clone());
        let mut http = h3::server::builder().build(carrier).await.ok()?;
        let resolver = http.accept().await.ok()??;
        let (request, mut exchange) = resolver.resolve_request().await.ok()?;
        assert_eq!(request.uri(), "https://hysteria/auth");
        lock(&self.sign_ins).push(SignIn::read(request.headers()));
        let mut response = Response::new(());
        *response.status_mut() = StatusCode::from_u16(manner.status).expect("a status");
        *response.headers_mut() = manner.welcome.write();
        exchange.send_response(response).await.ok()?;
        exchange.finish().await.ok()?;
        drop(exchange);
        let http: h3::server::Connection<_, Bytes> = http;
        lock(&self.kept).push(Box::new(http));
        loop {
            tokio::select! {
                accepted = connection.accept_bi() => {
                    let (send, receive) = accepted.ok()?;
                    tokio::spawn(answer(Stream::new(send, receive)));
                }
                received = connection.read_datagram() => {
                    connection.send_datagram(received.ok()?).ok()?;
                }
            }
        }
    }

    /// Returns how many connections it has had.
    fn count(&self) -> usize {
        lock(&self.connections).len()
    }

    /// Returns its connection number `index`.
    fn connection(&self, index: usize) -> Connection {
        lock(&self.connections)[index].clone()
    }
}

/// Answers a request on `stream`, and sends back what comes behind it. Nobody listens at the port 1.
async fn answer(mut stream: Stream) -> io::Result<()> {
    let mut read = Vec::new();
    let (Request(destination), taken) = loop {
        match Request::read(&read).expect("a request") {
            Some(request) => break request,
            None => read.push(stream.read_u8().await?),
        }
    };
    if destination.port == 1 {
        let refused = Answer::Refused("connection refused".to_owned());
        stream.write_all(&refused.write()).await?;
        return stream.shutdown().await;
    }
    stream.write_all(&Answer::Connected.write()).await?;
    stream.write_all(&read[taken..]).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    tokio::io::copy(&mut reader, &mut writer).await?;
    writer.shutdown().await
}

/// What lies between an outbound and a server.
struct Way {
    /// Where the outbound gets to it.
    address: SocketAddr,
    /// Where it leads. Without that, everything gets lost.
    to: Arc<Mutex<Option<SocketAddr>>>,
}

impl Way {
    /// One that leads to `far`.
    async fn to(far: SocketAddr) -> Self {
        let bind = async || Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
        let near = bind().await;
        let way = Self {
            address: near.local_addr().expect("local address"),
            to: Arc::new(Mutex::new(Some(far))),
        };
        let to = way.to.clone();
        tokio::spawn(async move {
            let mut clients: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buffer = vec![0; 65_535];
            while let Ok((length, client)) = near.recv_from(&mut buffer).await {
                if let Entry::Vacant(place) = clients.entry(client) {
                    let socket = bind().await;
                    place.insert(socket.clone());
                    let (near, to) = (near.clone(), to.clone());
                    tokio::spawn(async move {
                        let mut buffer = vec![0; 65_535];
                        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                            let is_there = *lock(&to) == Some(from);
                            if is_there {
                                let _ = near.send_to(&buffer[..length], client).await;
                            }
                        }
                    });
                }
                let far = *lock(&to);
                if let Some(far) = far {
                    let _ = clients[&client].send_to(&buffer[..length], far).await;
                }
            }
        });
        way
    }

    /// Changes where it leads.
    fn turn(&self, to: Option<SocketAddr>) {
        *lock(&self.to) = to;
    }
}

/// The outbounds of a configuration.
struct Near {
    /// They.
    outbounds: Outbounds,
    /// Where the certificates of servers are.
    dir: TempDir,
}

impl Near {
    /// None so far.
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("directory");
        let outbounds = Outbounds::new(
            Resolver::new(DnsSettings::default()),
            Certificates::new(dir.path()),
        );
        Self { outbounds, dir }
    }

    /// Returns the outbound that leads to `address`, with the settings `more`.
    async fn outbound(&self, address: SocketAddr, more: &str) -> Arc<Outbound> {
        let config = Config::from_toml(&format!(
            "version = 1\n[outbounds.office]\nprotocol = \"hysteria2\"\naddress = \"{address}\"\n\
             password = \"me:through\"\ntls = {{ sni = \"site.test\", ca = \"site.pem\" }}\n{more}\n"
        ));
        let prepared = self
            .outbounds
            .prepare(&config.expect("a configuration"))
            .await;
        prepared.expect("sound").commit();
        self.outbounds.find("office").expect("the outbound")
    }

    /// Has no outbounds any longer.
    async fn forget(&self) {
        let config = Config::from_toml("version = 1\n").expect("a configuration");
        let prepared = self.outbounds.prepare(&config).await;
        prepared.expect("sound").commit();
    }
}

/// Connects through `outbound`, or returns why that is not possible.
async fn connect(outbound: &Outbound) -> Result<Connected, String> {
    connect_after(outbound, 80, &Trail::default()).await
}

/// Does the same with this `port`, for something that has gone through `trail` already.
async fn connect_after(outbound: &Outbound, port: u16, trail: &Trail) -> Result<Connected, String> {
    let destination = Destination::parse(&format!("site.test:{port}")).expect("a destination");
    // Nobody looks it up here.
    let resolver = Resolver::new(DnsSettings::default());
    let addresses = Addresses::new(&resolver, &destination.host);
    let connecting = soon(outbound.connect(&destination, &addresses, trail)).await;
    connecting.map_err(|error| error.to_string())
}

/// Sends `bytes` over a connection, and checks that they come back.
async fn echo(connected: &mut Connected, bytes: &[u8]) -> io::Result<()> {
    let exchange = async {
        connected.stream.write_all(bytes).await?;
        let mut answer = vec![0; bytes.len()];
        connected.stream.read_exact(&mut answer).await?;
        assert!(answer == bytes);
        Ok(())
    };
    soon(exchange).await
}

/// Opens the way for the datagrams of a client through `outbound`.
async fn open_datagrams(outbound: &Outbound) -> Result<Exit, String> {
    let opened = outbound.open_datagrams(&Trail::default(), LIMIT).await;
    opened.map_err(|error| error.to_string())
}

/// Where datagrams go, as SOCKS5 writes it.
const DNS: [u8; 7] = [1, 192, 0, 2, 1, 0, 53];

/// Sends `payload` over the way of a client, and checks that it comes back.
async fn echo_datagram(exit: &mut Exit, payload: &[u8]) {
    exit.reach(&DNS, &[], 53, payload).expect("sent");
    let received = soon(receive(exit)).await;
    assert!(received.expect("an answer") == payload);
}

/// Returns what comes in next over the way of a client. It is `None` once that is closed.
async fn receive(exit: &mut Exit) -> Option<Vec<u8>> {
    let mut scratch = vec![0; 70_000];
    let receiving = poll_fn(|cx| {
        exit.poll_receive(cx, &mut scratch).map(|received| {
            received.map(|received| {
                assert_eq!(received.from, DNS);
                received.payload.to_vec()
            })
        })
    });
    receiving.await
}

/// Everything shares one connection, however many ask at the same time, and whoever gives up does
/// not spoil it for the others. The server hears who that is, and how much it may send.
#[tokio::test]
async fn shares_a_connection() {
    let near = Near::new();
    let far = Far::start(near.dir.path(), Manner::default());
    let more = "hysteria2 = { receive = \"1MiB\" }";
    let outbound = near.outbound(far.address, more).await;
    let impatient = tokio::time::timeout(Duration::ZERO, connect(&outbound));
    assert!(impatient.await.is_err(), "it takes a moment");
    let mut clients = JoinSet::new();
    for index in 0..50 {
        let outbound = outbound.clone();
        clients.spawn(async move {
            let mut connected = connect(&outbound).await.expect("connected");
            let echoed = echo(&mut connected, &[index; 50_000]).await;
            echoed.expect("echo");
            connected.peer
        });
    }
    while let Some(peer) = clients.join_next().await {
        assert_eq!(peer.expect("no panic"), far.address);
    }
    let mut exits = Vec::new();
    for _ in 0..3 {
        exits.push(open_datagrams(&outbound).await.expect("open"));
    }
    for (exit, number) in exits.iter_mut().zip(1..) {
        exit.reach(&DNS, &[], 53, &[number]).expect("sent");
    }
    for (exit, number) in exits.iter_mut().zip(1..) {
        assert_eq!(soon(receive(exit)).await, Some(vec![number]));
    }
    for length in [0, 1, 1200, 9000, 60_000] {
        echo_datagram(&mut exits[0], &vec![7; length]).await;
    }
    assert_eq!(far.count(), 1);
    let sign_ins = lock(&far.sign_ins);
    let sign_ins: Vec<_> = sign_ins
        .iter()
        .map(|sign_in| (sign_in.credentials.as_str(), sign_in.receives))
        .collect();
    assert_eq!(sign_ins, [("me:through", 1 << 20)]);
}

/// Whoever wants to connect hears why that is not possible, or finds out as soon as there would be
/// something to read. A server that does not let anybody in is not asked again at once.
#[tokio::test]
async fn says_what_is_wrong() {
    let near = Near::new();
    let dir = near.dir.path();
    let far = Far::start(
        dir,
        Manner {
            status: 404,
            ..Manner::default()
        },
    );
    let outbound = near.outbound(far.address, "").await;
    let problem = connect(&outbound).await.err().expect("no way in");
    let expected = format!(
        "outbound \"office\": cannot sign in to the proxy {}: it answers with status 404,",
        far.address
    );
    assert!(problem.starts_with(&expected), "{problem}");
    assert_eq!(connect(&outbound).await.err(), Some(problem));
    assert_eq!(far.count(), 1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(connect(&outbound).await.is_err());
    assert_eq!(far.count(), 2);

    let mut manner = Manner::default();
    manner.welcome.datagrams = false;
    let far = Far::start(dir, manner);
    let outbound = near.outbound(far.address, "").await;
    let problem = open_datagrams(&outbound).await.err().expect("no datagrams");
    assert!(problem.ends_with("takes no datagrams"), "{problem}");
    let connected = connect_after(&outbound, 1, &Trail::default()).await;
    let mut connected = connected.expect("nobody knows yet");
    let reading = soon(connected.stream.read_u8()).await;
    let problem = reading.expect_err("no connection").to_string();
    assert_eq!(problem, "the proxy says: connection refused");

    let elsewhere = tempfile::tempdir().expect("directory");
    let far = Far::start(elsewhere.path(), Manner::default());
    let outbound = near.outbound(far.address, "").await;
    let problem = connect(&outbound).await.err().expect("another one");
    let expected = format!("cannot reach the proxy {}: ", far.address);
    assert!(
        problem.contains(&expected) && problem.contains("certificate"),
        "{problem}"
    );
}

/// All who wait for a server that does not answer hear so after a while, and at the same time.
#[tokio::test]
async fn gives_up_in_time() {
    let near = Near::new();
    let far = Far::start(near.dir.path(), Manner::default());
    let way = Way::to(far.address).await;
    way.turn(None);
    let outbound = near.outbound(way.address, "").await;
    let began = Instant::now();
    let (one, two) = tokio::join!(connect(&outbound), async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        connect(&outbound).await
    });
    let passed = began.elapsed();
    let expected = format!(
        "outbound \"office\": cannot reach the proxy {}: it does not answer",
        way.address
    );
    assert_eq!(
        [one.err(), two.err()],
        [Some(expected.clone()), Some(expected)]
    );
    assert!(
        passed > Duration::from_secs(7) && passed < Duration::from_secs(10),
        "{passed:?}"
    );
}

/// Once the server has ended the connection, those who come get another one.
#[tokio::test]
async fn connects_again() {
    let near = Near::new();
    let far = Far::start(near.dir.path(), Manner::default());
    let outbound = near.outbound(far.address, "").await;
    let mut connected = connect(&outbound).await.expect("connected");
    echo(&mut connected, b"hello").await.expect("echo");
    let mut exit = open_datagrams(&outbound).await.expect("open");
    echo_datagram(&mut exit, b"hello").await;
    far.connection(0).close(NO_ERROR.into(), b"");
    assert!(echo(&mut connected, b"hello").await.is_err());
    for _ in 0..2 {
        assert_eq!(soon(receive(&mut exit)).await, None);
    }

    let mut connected = connect(&outbound).await.expect("connected");
    echo(&mut connected, b"hello").await.expect("echo");
    let mut exit = open_datagrams(&outbound).await.expect("open");
    echo_datagram(&mut exit, b"hello").await;
    assert_eq!(far.count(), 2);
}

/// A server that lets clients have only so many streams gets more connections, for those that find
/// no room on the first one.
#[tokio::test]
async fn finds_room_for_more() {
    let near = Near::new();
    let manner = Manner {
        streams: 3,
        ..Manner::default()
    };
    let far = Far::start(near.dir.path(), manner);
    let outbound = near.outbound(far.address, "").await;
    let mut all = Vec::new();
    for _ in 0..5 {
        let mut connected = connect(&outbound).await.expect("connected");
        echo(&mut connected, b"hello").await.expect("echo");
        all.push(connected);
    }
    assert_eq!(far.count(), 2);
    for connected in &mut all {
        echo(connected, b"hello again").await.expect("echo");
    }
}

/// A server that has started anew knows nothing of the connections from before. Soon, there is
/// another one for those who come, and later on, those who used the old one hear about it.
#[tokio::test]
async fn leaves_what_the_server_has_forgotten() {
    let near = Near::new();
    let [far, anew] = [(); 2].map(|()| Far::start(near.dir.path(), Manner::default()));
    let way = Way::to(far.address).await;
    let outbound = near.outbound(way.address, "").await;
    let mut old = connect(&outbound).await.expect("connected");
    echo(&mut old, b"hello").await.expect("echo");
    let mut exit = open_datagrams(&outbound).await.expect("open");
    echo_datagram(&mut exit, b"hello").await;

    way.turn(Some(anew.address));
    let began = Instant::now();
    loop {
        let mut connected = connect(&outbound).await.expect("connected");
        let exchange = echo(&mut connected, b"hello");
        let echoed = tokio::time::timeout(Duration::from_millis(200), exchange).await;
        if matches!(echoed, Ok(Ok(()))) {
            break;
        }
        assert!(began.elapsed() < Duration::from_secs(6));
    }
    assert!(began.elapsed() > Duration::from_secs(2));
    assert_eq!((far.count(), anew.count()), (1, 1));
    assert!(soon(old.stream.read_u8()).await.is_err());
    assert_eq!(soon(receive(&mut exit)).await, None);
    let passed = began.elapsed();
    assert!(
        passed > Duration::from_secs(8) && passed < Duration::from_secs(14),
        "{passed:?}"
    );
}

/// While a server is silent, nobody gets a connection that may lead nowhere, but for those who come
/// before anybody can know: the others wait for a sign of it.
#[tokio::test]
async fn waits_for_a_sign_of_the_server() {
    let near = Near::new();
    let far = Far::start(near.dir.path(), Manner::default());
    let way = Way::to(far.address).await;
    let outbound = near.outbound(way.address, "").await;
    let mut before = connect(&outbound).await.expect("connected");
    echo(&mut before, b"hello").await.expect("echo");
    way.turn(None);
    let began = Instant::now();
    connect(&outbound).await.expect("nobody knows yet");
    // How soon somebody does depends on how fast the server has answered before.
    let waiting = loop {
        assert!(began.elapsed() < Duration::from_secs(2), "nobody waits");
        let outbound = outbound.clone();
        let mut waiting = tokio::spawn(async move { connect(&outbound).await });
        let pause = Duration::from_millis(200);
        match tokio::time::timeout(pause, &mut waiting).await {
            Ok(connected) => drop(connected.expect("no panic").expect("connected")),
            Err(_) => break waiting,
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    way.turn(Some(far.address));
    let connected = soon(waiting).await.expect("no panic");
    let mut connected = connected.expect("connected");
    echo(&mut connected, b"hello").await.expect("echo");
}

/// What is on a connection goes on after there was no way to the server for a while, even though
/// others have another one since.
#[tokio::test]
async fn outlasts_a_pause() {
    let near = Near::new();
    let far = Far::start(near.dir.path(), Manner::default());
    let way = Way::to(far.address).await;
    let outbound = near.outbound(way.address, "").await;
    let mut old = connect(&outbound).await.expect("connected");
    echo(&mut old, b"hello").await.expect("echo");
    way.turn(None);
    old.stream.write_all(b"are you there").await.expect("sent");
    tokio::time::sleep(Duration::from_secs(5)).await;
    way.turn(Some(far.address));
    let mut new = connect(&outbound).await.expect("connected");
    echo(&mut new, b"hello").await.expect("echo");
    assert_eq!(far.count(), 2);
    let mut answer = [0; 13];
    let reading = soon(old.stream.read_exact(&mut answer)).await;
    reading.expect("an answer");
    assert_eq!(&answer, b"are you there");
    tokio::time::sleep(Duration::from_secs(3)).await;
    echo(&mut old, b"hello").await.expect("echo");
}

/// A connection ends once nobody uses it and nobody else can get it.
#[tokio::test]
async fn ends_when_nobody_needs_it() {
    let near = Near::new();
    let far = Far::start(near.dir.path(), Manner::default());
    let outbound = near.outbound(far.address, "").await;
    let mut connected = connect(&outbound).await.expect("connected");
    near.forget().await;
    drop(outbound);
    tokio::time::sleep(Duration::from_secs(5)).await;
    echo(&mut connected, b"hello").await.expect("still there");
    drop(connected);
    let began = Instant::now();
    match soon(far.connection(0).closed()).await {
        ConnectionError::ApplicationClosed(closed) => {
            assert_eq!(closed.error_code, NO_ERROR.into());
        }
        other => panic!("{other}"),
    }
    assert!(began.elapsed() > Duration::from_secs(2), "it lingers");
}

/// What has gone through other outbounds does not share a connection with what has not, so that this
/// process knows by the connection where something was that comes back to it.
#[tokio::test]
async fn knows_where_things_have_been() {
    let near = Near::new();
    let far = Far::start(near.dir.path(), Manner::default());
    let outbound = near.outbound(far.address, "").await;
    let (mut all, own) = (Vec::new(), outbound.id());
    for trail in [vec![], vec![own + 7], vec![], vec![own + 7]] {
        let connected = connect_after(&outbound, 80, &trail.into()).await;
        let mut connected = connected.expect("connected");
        echo(&mut connected, b"hello").await.expect("echo");
        all.push(connected);
    }
    assert_eq!(far.count(), 2);
    for (index, expected) in [(0, vec![own]), (1, vec![own + 7, own])] {
        let from = far.connection(index).remote_address();
        let trail = near.outbounds.trails();
        let trail = trail.of(Transport::Udp, from, far.address);
        assert_eq!(trail[..], expected);
    }
    let problem = connect_after(&outbound, 80, &[own].into()).await.err();
    let problem = problem.expect("a circle");
    assert!(problem.contains("leads back here"), "{problem}");
}

/// A server that takes only so much gets no more, whatever there is room for here.
#[tokio::test]
async fn keeps_to_the_speed_of_the_server() {
    let near = Near::new();
    let mut manner = Manner::default();
    manner.welcome.receives = Some(2 << 20);
    let far = Far::start(near.dir.path(), manner);
    let more = "hysteria2 = { send = \"1GiB\" }";
    let outbound = near.outbound(far.address, more).await;
    let connected = connect(&outbound).await.expect("connected");
    let (mut reader, mut writer) = tokio::io::split(connected.stream);
    let (began, much) = (Instant::now(), vec![7; 3 << 20]);
    let mut answer = vec![0; much.len()];
    let both = async { tokio::join!(writer.write_all(&much), reader.read_exact(&mut answer)) };
    let (written, read) = soon(both).await;
    assert!(written.is_ok() && read.is_ok() && answer == much);
    // Not the second and a half that it takes at that speed: some may leave at once.
    assert!(
        began.elapsed() > Duration::from_secs(1),
        "{:?}",
        began.elapsed()
    );
}
