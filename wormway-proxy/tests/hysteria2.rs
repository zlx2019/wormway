//! Integration tests of the listeners that speak Hysteria 2: who gets in, where connections and
//! datagrams go, what those get to see who do not sign in, and how connections end.

mod common;
#[path = "common/datagrams.rs"]
#[allow(dead_code, reason = "these datagrams are written in another form")]
mod datagrams;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;
#[path = "common/quic.rs"]
mod quic;
#[path = "common/tls.rs"]
#[allow(dead_code, reason = "these clients come over QUIC")]
mod tls;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Request;
use quinn::ConnectionError;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use wormway_protocols::hysteria2::{Answer, Assembly, Piece, Welcome};
use wormway_runtime::{ConnectionFilter, Server};

use crate::common::{LIMIT, addr, apply, closed, consumer, echo, exchange, parse, rest, start};
use crate::datagrams::{MOMENT, mirror};
use crate::log_file::LogFile;
use crate::quic::Visitor;
use crate::tls::certificate;

/// A server with a listener `proxy`.
struct Place {
    /// The server.
    server: Server,
    /// Where the listener is.
    address: SocketAddr,
    /// The certificates that clients take.
    roots: tokio_rustls::rustls::RootCertStore,
    /// Its configuration.
    text: String,
    /// The log that it writes.
    file: LogFile,
    /// Where its files are.
    dir: tempfile::TempDir,
}

impl Place {
    /// Starts a server whose listener has the settings `more`, and `proxy` for the proxy. Alice and
    /// bob have their name as the password, and of erin's only the hash is known.
    async fn new(proxy: &str, more: &str) -> Self {
        let dir = tempfile::tempdir().expect("directory");
        let file = LogFile::open(dir.path());
        std::fs::write(dir.path().join("noise.txt"), "first\n").expect("write");
        let (certificates, roots) = certificate(dir.path());
        let port = std::net::UdpSocket::bind("127.0.0.1:0").and_then(|socket| socket.local_addr());
        let text = format!(
            "{certificates}[server]\nshutdown_timeout = \"3s\"\n[listeners.proxy]\n\
             listen = [\"{}\"]\nprotocol = \"hysteria2\"\ntls = {{ certificates = [\"site\"] }}\n\
             proxy = {{ private_networks = true, {proxy} }}\n{more}\n\
             [consumers.alice]\npassword = \"alice\"\n[consumers.bob]\npassword = \"bob\"\n{}",
            port.expect("a free port"),
            consumer("erin", "")
        );
        let server = start(&text, dir.path(), Some(file.log.clone())).await;
        Self {
            address: addr(&server, "proxy").await,
            server,
            roots,
            text,
            file,
            dir,
        }
    }

    /// Changes `old` in the configuration to `new`.
    async fn change(&mut self, old: &str, new: &str) {
        assert!(self.text.contains(old), "{old}");
        self.text = self.text.replace(old, new);
        apply(&self.server, &self.text).await;
    }

    /// Connects.
    async fn connect(&self) -> Visitor {
        let connecting = Visitor::connect(self.address, &self.roots, "");
        connecting.await.expect("connect")
    }

    /// Connects and signs in with `credentials`.
    async fn sign_in(&self, credentials: &str) -> Visitor {
        let client = self.connect().await;
        client.sign_in(credentials, 0).await.expect("signed in");
        client
    }

    /// Connects as somebody who counts as lost after a second of silence, and signs in with
    /// `credentials`.
    async fn dial_briefly(&self, credentials: &str) -> Visitor {
        let connecting = Visitor::connect_briefly(self.address, &self.roots);
        let client = connecting.await.expect("connect");
        client.sign_in(credentials, 0).await.expect("signed in");
        client
    }

    /// Returns how many connections are open.
    fn connections(&self) -> usize {
        let everything = ConnectionFilter::default();
        self.server.connections().report(&everything, 100).1.len()
    }

    /// Returns line `count` of the log, which is the last one, with its status and its consumer.
    async fn line(&self, count: usize) -> (Value, Value, Value) {
        let mut lines = self.file.lines(count).await;
        assert_eq!(lines.len(), count, "{lines:?}");
        let line = lines.pop().expect("a line");
        (line["status"].clone(), line["consumer"].clone(), line)
    }
}

/// Waits until the server has closed the connection of `client`, and returns the code that it did
/// so with.
async fn code(client: &Visitor) -> u64 {
    let ended = tokio::time::timeout(LIMIT, client.connection.closed());
    match ended.await.expect("in time") {
        ConnectionError::ApplicationClosed(closed) => closed.error_code.into(),
        other => panic!("{other}"),
    }
}

/// Consumers get to where they want to go, with their name and their password or the latter alone,
/// many at once on one connection. The access log has a line for each.
#[tokio::test]
async fn passes_connections_on() {
    let echo = echo().await;
    let destination = format!("Site.Test:{}", echo.port());
    let place = Place::new("", "").await;
    let mut count = 0;
    for (credentials, name) in [
        ("alice", "alice"),
        ("alice:alice", "alice"),
        ("erin:secret", "erin"),
    ] {
        let client = place.sign_in(credentials).await;
        for first in [&b"hello"[..], b""] {
            let (answer, mut stream) = client.ask(&destination, first).await;
            assert_eq!(answer, Answer::Connected);
            let later = &b"hello"[first.len()..];
            assert_eq!(exchange(&mut stream, later, 5).await, b"hello");
            let everything = ConnectionFilter::default();
            let (_, open) = place.server.connections().report(&everything, 10);
            assert_eq!((open.len(), open[0].protocol), (1, "Hysteria2"));
            stream.shutdown().await.expect("finish");
            let mut last = Vec::new();
            stream.read_to_end(&mut last).await.expect("a proper end");
            assert!(last.is_empty());

            count += 1;
            let (status, consumer, line) = place.line(count).await;
            assert_eq!((status, consumer), (200.into(), name.into()));
            assert_eq!(
                (&line["protocol"], &line["method"], &line["tls"]),
                (&"Hysteria2".into(), &"CONNECT".into(), &"TLSv1.3".into())
            );
            assert_eq!(line["uri"], destination.to_lowercase());
            assert_eq!(
                (&line["request_bytes"], &line["response_bytes"]),
                (&5.into(), &5.into())
            );
            assert_eq!(line["error"], Value::Null);
            let port = client.endpoint.local_addr().expect("address").port();
            assert_eq!(line["client_port"], port);
        }
    }

    let client = Arc::new(place.sign_in("alice").await);
    // More streams than a visitor of the web server may have, which have nothing to say yet.
    let mut silent = Vec::new();
    for _ in 0..200 {
        silent.push(client.open(b"\x44").await);
    }
    let much: Arc<[u8]> = (0..1_000_000).map(|at| (at % 251) as u8).collect();
    let mut exchanges = JoinSet::new();
    for _ in 0..20 {
        let (client, much, destination) = (client.clone(), much.clone(), destination.clone());
        exchanges.spawn(async move {
            let (answer, stream) = client.ask(&destination, b"").await;
            assert_eq!(answer, Answer::Connected);
            let (mut reader, mut writer) = tokio::io::split(stream);
            let mut back = vec![0; much.len()];
            let receiving = reader.read_exact(&mut back);
            let (received, sent) = tokio::join!(receiving, writer.write_all(&much));
            received.expect("receive");
            sent.expect("send");
            assert!(back[..] == much[..]);
        });
    }
    let all = exchanges.join_all();
    tokio::time::timeout(LIMIT, all).await.expect("in time");
}

/// Clients hear why they do not get to a destination, and those who ask for nothing that makes sense
/// are cut off. Neither disturbs what else goes over the connection.
#[tokio::test]
async fn tells_why_not() {
    let echo = echo().await;
    let nowhere = format!("site.test:{}", closed().await.port());
    let place = Place::new(
        "",
        "[rules.mail]\nmatch = { ports = [25] }\noutbound = \"block\"",
    )
    .await;
    let client = place.sign_in("alice").await;
    let there = format!("site.test:{}", echo.port());
    let (_, mut stays) = client.ask(&there, b"").await;
    for (count, (destination, reason, status)) in [
        (nowhere.as_str(), "connection refused", 502),
        ("nowhere.test:80", "no such host", 502),
        ("site.test:25", "blocked by a rule", 403),
    ]
    .into_iter()
    .enumerate()
    {
        let (answer, mut stream) = client.ask(destination, b"hello").await;
        assert_eq!(answer, Answer::Refused(reason.to_owned()));
        assert_eq!(stream.read(&mut [0]).await.expect("a proper end"), 0);
        let line = place.line(count + 1).await;
        assert_eq!((line.0, line.1), (status.into(), "alice".into()));
    }
    for bytes in [&b"\x01\x04abcd"[..], b"\x44\x01\x05hello\x00"] {
        let mut stream = client.open(bytes).await;
        assert!(stream.read(&mut [0]).await.is_err());
    }
    assert_eq!(place.line(5).await.0, 400);
    // Whoever says nothing at all has asked for nothing.
    client.open(b"").await.shutdown().await.expect("finish");
    let mut stream = client.open(b"\x44\x01\x05he").await;
    stream.shutdown().await.expect("finish");
    assert!(stream.read(&mut [0]).await.is_err());
    assert_eq!(place.line(6).await.0, 499);
    assert_eq!(exchange(&mut stays, b"hello", 5).await, b"hello");
}

/// Whoever does not sign in gets the answers of a web server without any pages. The log tells about
/// credentials that are wrong.
#[tokio::test]
async fn is_a_web_server_to_strangers() {
    let place = Place::new("consumers = [\"alice\", \"erin\"]", "").await;
    let client = place.connect().await;
    for (count, (credentials, status, consumer)) in [
        ("mallory", 407, Value::Null),
        ("", 407, Value::Null),
        ("alice:wrong", 407, Value::Null),
        ("mallory:secret", 407, Value::Null),
        ("bob", 403, "bob".into()),
        ("bob:bob", 403, "bob".into()),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(client.sign_in(credentials, 0).await, Err(404));
        let line = place.line(count + 1).await;
        assert_eq!((line.0, line.1), (status.into(), consumer), "{credentials}");
        assert_eq!(line.2["protocol"], "Hysteria2");
    }
    for (method, url, status) in [
        ("GET", "https://site.test/", 404),
        ("GET", "https://hysteria/auth", 404),
        ("POST", "https://site.test/auth", 404),
        ("CONNECT", "site.test:443", 405),
    ] {
        let request = Request::builder().method(method).uri(url);
        let request = request.header("Hysteria-Auth", "alice").body(());
        let answered = client.send(request.expect("a request"), Bytes::from("body"));
        let (response, body) = answered.await.expect("an answer");
        assert_eq!(response.status(), status, "{method} {url}");
        assert_eq!(
            (&response.headers()["content-length"], body.len()),
            (&"0".parse().unwrap(), 0)
        );
    }
    assert_eq!(place.file.lines(6).await.len(), 6);
    // All of it was on one connection, on which somebody signs in at last.
    client.sign_in("alice", 0).await.expect("signed in");
    let echo = echo().await;
    let (answer, _) = client.ask(&echo.to_string(), b"").await;
    assert_eq!(answer, Answer::Connected);
}

/// Consumers stay for as long as they would be let in: a connection may last for days.
#[tokio::test]
async fn goes_by_the_consumers() {
    let echo = echo().await.to_string();
    let mut place = Place::new("", "").await;
    let (alice, bob) = (place.sign_in("alice").await, place.sign_in("bob:bob").await);
    let (answer, mut open) = alice.ask(&echo, b"").await;
    assert_eq!(answer, Answer::Connected);

    // Nothing changes for those whose password is the same.
    place
        .change("password = \"bob\"", "password = \"new\"")
        .await;
    assert_eq!(alice.ask(&echo, b"").await.0, Answer::Connected);
    let mut late = bob.open(b"\x44\x01").await;
    assert!(late.read(&mut [0]).await.is_err());
    assert_eq!(code(&bob).await, 0x100);
    let line = place.line(2).await;
    assert_eq!((line.0, line.1), (407.into(), Value::Null));
    assert_eq!(place.connect().await.sign_in("bob", 0).await, Err(404));
    place.sign_in("new").await;

    // Whoever is turned off is gone at once.
    assert_eq!(exchange(&mut open, b"hello", 5).await, b"hello");
    let turned_off = "password = \"alice\"\nenabled = false";
    place.change("password = \"alice\"", turned_off).await;
    assert_eq!(code(&alice).await, 0x100);
    let lines = place.file.lines(4).await;
    let of_alice = lines.iter().filter(|line| line["consumer"] == "alice");
    let errors: Vec<_> = of_alice.map(|line| &line["error"]).collect();
    let (left, gone) = (
        "client: stream reset by peer: error 0",
        "the consumer may not be connected any longer",
    );
    assert_eq!(errors, [left, gone]);
    assert_eq!(place.connect().await.sign_in("alice", 0).await, Err(404));
}

/// Whoever is turned off loses everything that is open for that reason, however much that is,
/// and not because the connection that carries it has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turns_consumers_away() {
    const MANY: usize = 200;
    let echo = echo().await.to_string();
    let mut place = Place::new("", "").await;
    let alice = place.sign_in("alice").await;
    let mut open = Vec::new();
    for _ in 0..MANY {
        let (answer, stream) = alice.ask(&echo, b"").await;
        assert_eq!(answer, Answer::Connected);
        open.push(stream);
    }
    let turned_off = "password = \"alice\"\nenabled = false";
    place.change("password = \"alice\"", turned_off).await;
    assert_eq!(code(&alice).await, 0x100);
    for line in place.file.lines(MANY).await {
        let gone = "the consumer may not be connected any longer";
        assert_eq!(line["error"], gone);
    }
}

/// The log tells whether a client has left by itself or got lost, whatever it still had open.
#[tokio::test]
async fn tells_how_clients_leave() {
    let echo = echo().await.to_string();
    let mirror = mirror("127.0.0.1:0").await;
    let place = Place::new("", "").await;
    let (alice, bob) = (
        place.sign_in("alice").await,
        place.dial_briefly("bob").await,
    );
    let mut open = Vec::new();
    for client in [&alice, &bob] {
        let (_, stream) = client.ask(&echo, b"").await;
        let mut datagrams = Sender::new(client);
        datagrams
            .ask(1, &mirror.to_string(), mirror, b"hello")
            .await;
        open.push(stream);
    }
    alice.connection.close(0_u32.into(), b"");
    let lines = place.file.lines(4).await;
    let error = |consumer: &str, method: &str| {
        let mut lines = lines.iter();
        let line = lines.find(|line| line["consumer"] == consumer && line["method"] == method);
        line.expect("a line")["error"].clone()
    };
    assert_eq!(error("alice", "CONNECT"), Value::Null);
    assert_eq!(error("alice", "UDP"), Value::Null);
    assert_eq!(error("bob", "CONNECT"), "client: timed out");
    assert_eq!(error("bob", "UDP"), Value::Null);
}

/// The datagrams of a client.
struct Sender<'a> {
    /// The client.
    client: &'a Visitor,
    /// Those that came in pieces, by their session.
    assemblies: HashMap<u32, Assembly>,
    /// How many there were.
    packets: u16,
}

impl<'a> Sender<'a> {
    /// Those of `client`.
    fn new(client: &'a Visitor) -> Self {
        Self {
            client,
            assemblies: HashMap::new(),
            packets: 0,
        }
    }

    /// Sends `payload` to `address` in this `session`, in pieces of at most `most` bytes.
    fn send(&mut self, session: u32, address: &str, payload: &[u8], most: usize) {
        self.packets += 1;
        let whole = Piece {
            session,
            packet: self.packets,
            number: 0,
            count: 1,
            address: address.as_bytes(),
            payload,
        };
        whole.write(most, |piece| {
            self.client.connection.send_datagram(piece).expect("send");
        });
    }

    /// Returns the next datagram that is whole: its session, where it comes from, and what is in it.
    /// It is `None` if there is none within `limit`.
    async fn receive(&mut self, limit: Duration) -> Option<(u32, String, Vec<u8>)> {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let reading = self.client.connection.read_datagram();
            let bytes = tokio::time::timeout_at(deadline, reading).await.ok()?;
            let bytes = bytes.expect("a connection");
            let piece = Piece::read(&bytes).expect("sound");
            let from = String::from_utf8(piece.address.to_vec()).expect("text");
            if piece.count <= 1 {
                return Some((piece.session, from, piece.payload.to_vec()));
            }
            let assembly = self.assemblies.entry(piece.session).or_default();
            if assembly.add(&piece) {
                return Some((piece.session, from, assembly.whole().to_vec()));
            }
        }
    }

    /// Sends `payload` to `address` in this `session`, and returns the port that `at`, a
    /// [`mirror`], saw it come from.
    async fn ask(&mut self, session: u32, address: &str, at: SocketAddr, payload: &[u8]) -> u16 {
        self.send(session, address, payload, 1100);
        let (answered, from, answer) = self.receive(LIMIT).await.expect("an answer");
        assert_eq!((answered, from), (session, at.to_string()));
        let text = answer.strip_suffix(payload).expect("the payload");
        let port = std::str::from_utf8(text).expect("text").trim();
        port.parse().expect("a port")
    }
}

/// Datagrams go to where each says, and what comes back tells where from, however long they are.
/// Each session is like a port, and each destination has its line in the access log.
#[tokio::test]
async fn passes_datagrams_on() {
    let (one, two) = (mirror("127.0.0.1:0").await, mirror("127.0.0.1:0").await);
    let place = Place::new("", "").await;
    let client = place.connect().await;
    let welcome = client.sign_in("alice", 0).await.expect("signed in");
    assert!(welcome.datagrams);
    let mut alice = Sender::new(&client);
    let named = format!("site.test:{}", one.port());
    let seen = alice.ask(7, &named, one, b"hello").await;
    assert_eq!(alice.ask(7, &two.to_string(), two, &[7; 8000]).await, seen);
    assert_eq!(alice.ask(7, &one.to_string(), one, b"").await, seen);
    assert_ne!(alice.ask(8, &one.to_string(), one, b"other").await, seen);
    // What makes no sense is nobody's.
    for bytes in [&b""[..], b"\0\0\0\x07", b"\0\0\0\x07\0\0\0\x01\x05hello"] {
        let bytes = Bytes::copy_from_slice(bytes);
        client.connection.send_datagram(bytes).expect("send");
    }
    assert_eq!(alice.receive(MOMENT).await, None);
    assert_eq!(place.connections(), 3);

    client.connection.close(0_u32.into(), b"");
    let lines = place.file.lines(3).await;
    for line in &lines {
        let told = (&line["protocol"], &line["method"], &line["status"]);
        assert_eq!(told, (&"Hysteria2".into(), &"UDP".into(), &200.into()));
        assert_eq!(
            (&line["consumer"], &line["error"]),
            (&"alice".into(), &Value::Null)
        );
    }
    let count = |uri: &str| lines.iter().filter(|line| line["uri"] == uri).count();
    assert_eq!((count(&named), count(&two.to_string())), (1, 1));
}

/// Clients are told that there are no datagrams, and those that send some anyway get nothing.
#[tokio::test]
async fn refuses_datagrams() {
    let mirror = mirror("127.0.0.1:0").await;
    let place = Place::new("udp = false", "").await;
    let client = place.connect().await;
    let welcome = client.sign_in("alice", 0).await.expect("signed in");
    let expected = Welcome {
        datagrams: false,
        receives: Some(0),
    };
    assert_eq!(welcome, expected);
    let mut alice = Sender::new(&client);
    alice.send(1, &mirror.to_string(), b"hello", 1100);
    assert_eq!(alice.receive(MOMENT).await, None);
}

/// Starts a server that sends `length` bytes to whoever connects, once that has sent one.
async fn source(length: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.read_u8().await;
                let _ = stream.write_all(&vec![7; length]).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    address
}

/// Clients get everything as fast as they say, within the limit, and hear how much they may send.
#[tokio::test]
async fn keeps_to_speeds() {
    let source = source(600_000).await.to_string();
    let limits = "hysteria2 = { max_send = \"2MiB\", max_receive = \"3MiB\" }";
    let mut place = Place::new("", limits).await;
    for (receives, least) in [(1 << 20, 400), (100 << 20, 200)] {
        let client = place.connect().await;
        let welcome = client.sign_in("alice", receives).await.expect("signed in");
        assert_eq!(welcome.receives, Some(3 << 20));
        let (_, mut stream) = client.ask(&source, b"x").await;
        let started = Instant::now();
        assert_eq!(rest(&mut stream).await.len(), 600_000);
        let took = started.elapsed();
        let (least, most) = (
            Duration::from_millis(least),
            Duration::from_millis(3 * least),
        );
        assert!(least < took && took < most, "{took:?}");
    }
    let finds_out = "ignore_client_bandwidth = true, max_send";
    place.change("max_send", finds_out).await;
    let client = place.connect().await;
    let welcome = client.sign_in("alice", 1000).await.expect("signed in");
    assert_eq!(welcome.receives, None);
    let (_, mut stream) = client.ask(&source, b"x").await;
    assert_eq!(rest(&mut stream).await.len(), 600_000);
}

/// When the listener changes, clients stay until nothing is under way any longer, and lose nothing of
/// what is. Others get to the new one meanwhile. What takes too long is cut off.
#[tokio::test]
async fn drains() {
    let (echo, source) = (
        echo().await.to_string(),
        source(3_000_000).await.to_string(),
    );
    let mirror = mirror("127.0.0.1:0").await;
    let mut place = Place::new("", "").await;
    let idle = place.connect().await;
    let (alice, bob) = (place.sign_in("alice").await, place.sign_in("bob").await);
    let erin = place.sign_in("erin:secret").await;
    let (_, mut stream) = alice.ask(&source, b"").await;
    let (_, _endless) = erin.ask(&echo, b"").await;
    let mut datagrams = Sender::new(&bob);
    datagrams
        .ask(1, &mirror.to_string(), mirror, b"hello")
        .await;

    let protocol = "protocol = \"hysteria2\"";
    place
        .change(protocol, &format!("{protocol}\nmax_connections = 9"))
        .await;
    let changed = Instant::now();
    // Visitors hear that there is no use in asking here any longer.
    let asks = || {
        Request::get("https://site.test/")
            .body(())
            .expect("a request")
    };
    let told = async {
        // One that is sent in the same moment gets no answer.
        let ask = || tokio::time::timeout(MOMENT, idle.send(asks(), Bytes::new()));
        while !matches!(ask().await, Ok(Err(_))) {}
    };
    let told = tokio::time::timeout(Duration::from_secs(1), told).await;
    told.expect("in time");
    place.sign_in("alice").await;
    datagrams
        .ask(1, &mirror.to_string(), mirror, b"hello")
        .await;
    let (answer, mut other) = alice.ask(&echo, b"hello").await;
    assert_eq!(answer, Answer::Connected);
    assert_eq!(exchange(&mut other, b"", 5).await, b"hello");
    drop(other);
    stream.write_all(b"x").await.expect("send");
    stream.shutdown().await.expect("finish");
    assert_eq!(rest(&mut stream).await.len(), 3_000_000);
    assert_eq!(code(&alice).await, 0x100);
    assert_eq!(code(&bob).await, 0x100);
    assert_eq!(code(&idle).await, 0x100);
    assert!(changed.elapsed() < Duration::from_secs(3));

    code(&erin).await;
    assert!(changed.elapsed() >= Duration::from_secs(3));
    let lines = place.file.lines(4).await;
    let cut = lines.iter().find(|line| line["consumer"] == "erin");
    let error = &cut.expect("a line")["error"];
    assert_eq!(error, "closed at the shutdown timeout");
}

/// A listener that hides what it is lets those in that know how, and takes another password as soon
/// as it is there. Others hear nothing.
#[tokio::test]
async fn hides() {
    let echo = echo().await.to_string();
    let settings = "hysteria2 = { salamander = { file = \"noise.txt\" } }";
    let place = Place::new("", settings).await;
    let noise = place.dir.path().join("noise.txt");
    for (password, wrong) in [("first", ["", "next"]), ("next", ["", "first"])] {
        std::fs::write(&noise, password).expect("write");
        place.server.reapply().await.expect("apply");
        for wrong in wrong {
            let connecting = Visitor::connect(place.address, &place.roots, wrong);
            assert!(tokio::time::timeout(MOMENT, connecting).await.is_err());
        }
        let client = Visitor::connect(place.address, &place.roots, password).await;
        let client = client.expect("connect");
        client.sign_in("alice", 0).await.expect("signed in");
        let (answer, mut stream) = client.ask(&echo, b"hello").await;
        assert_eq!(answer, Answer::Connected);
        assert_eq!(exchange(&mut stream, b"", 5).await, b"hello");
    }
    // Clients of others would not take that one, and there is none in the other file.
    std::fs::write(place.dir.path().join("short.txt"), "abc").expect("write");
    for (file, problem) in [("short.txt", "too short"), ("none.txt", "none.txt")] {
        let refused = parse(&place.text.replace("noise.txt", file));
        let refused = place.server.apply(refused).await;
        let refused = refused.expect_err("no password").to_string();
        let at = "listeners.proxy.hysteria2.salamander";
        assert!(
            refused.contains(at) && refused.contains(problem),
            "{refused}"
        );
    }
}
