//! Integration tests of the listeners that look like a web server, with protocols `trojan` and
//! `vless`: who gets in, where connections and datagrams go, and what those get to see who know no
//! password.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;
#[path = "common/tls.rs"]
mod tls;

use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Buf, BytesMut};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use wormway_core::config::Protocol;
use wormway_protocols::{Destination, Framing, Host, trojan, vless};
use wormway_runtime::{ConnectionFilter, Duplex, Server};
use wormway_testing::closed_port;

use crate::common::{LIMIT, addr, apply, echo, exchange, rest, start};
use crate::datagrams::{MOMENT, mirror, named, written};
use crate::log_file::LogFile;
use crate::tls::{certificate, connect_tls};

/// The protocols, with what the logs call them.
const PROTOCOLS: [(Protocol, &str); 2] = [(Protocol::Trojan, "Trojan"), (Protocol::Vless, "VLESS")];

/// The connection of a client.
type Stream = Box<dyn Duplex>;

/// What a client asks for.
#[derive(Clone)]
enum Wish {
    /// A connection to this destination.
    Connect(Destination),
    /// To send datagrams.
    Associate,
}

/// Wishes for a connection to `host` at `port`.
fn to((host, port): (&str, u16)) -> Wish {
    let host = Host::parse(host).expect("a host");
    Wish::Connect(Destination::new(host, port).expect("a destination"))
}

/// Sends `bytes` over `stream`, all the way, unless the other side has gone.
async fn say(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) {
    let _ = stream.write_all(bytes).await;
    let _ = stream.flush().await;
}

/// A server with a listener `proxy` that looks like a web server.
struct Place {
    /// The server.
    server: Server,
    /// What the listener speaks.
    protocol: Protocol,
    /// Where it is.
    address: SocketAddr,
    /// The certificates that clients take.
    roots: tokio_rustls::rustls::RootCertStore,
    /// Its configuration.
    text: String,
    /// The log that it writes.
    file: LogFile,
    /// Where its files are.
    _dir: tempfile::TempDir,
}

impl Place {
    /// Starts a server for `protocol` with the settings `proxy`. Alice and bob have their name as the
    /// password, and dave has a UUID only.
    async fn new(protocol: Protocol, proxy: &str) -> Self {
        let dir = tempfile::tempdir().expect("directory");
        let file = LogFile::open(dir.path());
        let (certificates, roots) = certificate(dir.path());
        let text = format!(
            "{certificates}[listeners.proxy]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"{protocol}\"\n\
             tls = {{ certificates = [\"site\"] }}\nproxy = {{ private_networks = true, {proxy} }}\n\
             [consumers.alice]\npassword = \"alice\"\n[consumers.bob]\npassword = \"bob\"\n\
             [consumers.dave]\nuuid = \"{}\"\n",
            vless::uuid_of("dave")
        );
        let server = start(&text, dir.path(), Some(file.log.clone())).await;
        Self {
            protocol,
            address: addr(&server, "proxy").await,
            server,
            roots,
            text,
            file,
            _dir: dir,
        }
    }

    /// Changes the configuration to `text`.
    async fn change(&mut self, text: &str) {
        apply(&self.server, text).await;
        text.clone_into(&mut self.text);
        self.address = addr(&self.server, "proxy").await;
    }

    /// Connects, as a browser would.
    async fn connect(&self) -> Stream {
        let alpn: [&[u8]; 2] = [b"h2", b"http/1.1"];
        Box::new(connect_tls(self.address, self.roots.clone(), &alpn).await)
    }

    /// Connects, and sends `opening`.
    async fn open(&self, opening: &[u8]) -> Stream {
        let mut stream = self.connect().await;
        say(&mut stream, opening).await;
        stream
    }

    /// Returns what a client with `password` starts with that has this `wish`.
    fn opening(&self, password: &str, wish: &Wish) -> Vec<u8> {
        match self.protocol {
            Protocol::Vless => vless_request(wish).write(&vless::uuid_of(password)),
            _ => trojan_request(wish).write(&trojan::hash(password)),
        }
    }

    /// Asks for `wish` with `password`, and sends `first` along.
    async fn ask(&self, password: &str, wish: &Wish, first: &[u8]) -> Stream {
        let stream = self.connect().await;
        let mut stream: Stream = match self.protocol {
            Protocol::Vless => {
                let uuid = vless::uuid_of(password);
                Box::new(vless::ask(stream, &uuid, &vless_request(wish)))
            }
            _ => {
                let hash = trojan::hash(password);
                Box::new(trojan::ask(stream, &hash, &trojan_request(wish)))
            }
        };
        say(&mut stream, first).await;
        stream
    }

    /// Returns a client with `password` that sends datagrams.
    async fn associate(&self, password: &str) -> Sender {
        Sender {
            stream: self.ask(password, &Wish::Associate, b"").await,
            framing: match self.protocol {
                Protocol::Vless => Box::new(vless::Frames::to_many()),
                _ => Box::new(trojan::Frames::default()),
            },
            received: BytesMut::new(),
        }
    }

    /// Checks that a client with `password` does not get its `wish`, and that the log has this
    /// `status` for it on line `count`. Returns that line.
    async fn refuses(&self, password: &str, wish: &Wish, status: u16, count: usize) -> Value {
        let mut client = match wish {
            Wish::Connect(_) => self.ask(password, wish, b"hello").await,
            // The first datagram shows that they are datagrams.
            Wish::Associate => {
                let mut sender = self.associate(password).await;
                sender.send(&named("site.test", 53), b"hello").await;
                sender.stream
            }
        };
        let _ = client.shutdown().await;
        assert!(rest(&mut client).await.is_empty());
        let line = self.file.lines(count).await.pop().expect("a line");
        assert_eq!(line["status"], status, "{line}");
        line
    }

    /// Returns how many connections are open.
    fn connections(&self) -> usize {
        let everything = ConnectionFilter::default();
        self.server.connections().report(&everything, 100).1.len()
    }
}

/// Returns the request of Trojan for `wish`.
fn trojan_request(wish: &Wish) -> trojan::Request {
    match wish.clone() {
        Wish::Connect(destination) => trojan::Request::Connect(destination),
        Wish::Associate => trojan::Request::Associate,
    }
}

/// Returns the request of VLESS for `wish`.
fn vless_request(wish: &Wish) -> vless::Request {
    match wish.clone() {
        Wish::Connect(destination) => vless::Request::Connect(destination),
        Wish::Associate => vless::Request::Associate,
    }
}

/// A client that sends datagrams.
struct Sender {
    /// Its connection.
    stream: Stream,
    /// How they lie on it.
    framing: Box<dyn Framing>,
    /// What has come back.
    received: BytesMut,
}

impl Sender {
    /// Sends `payload` to the destination that is written as `to`.
    async fn send(&mut self, to: &[u8], payload: &[u8]) {
        let mut out = BytesMut::new();
        self.framing.write(to, payload, &mut out);
        say(&mut self.stream, &out).await;
    }

    /// Returns what comes next, with where it comes from in front, or `None` if nothing does within
    /// `limit`, or the connection has ended.
    async fn receive(&mut self, limit: Duration) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            if let Some(payload) = self.framing.find(&self.received).expect("sound") {
                let from = self.framing.address(&self.received);
                let got = [from, &self.received[payload.clone()]].concat();
                self.received.advance(payload.end);
                return Some(got);
            }
            let read = self.stream.read_buf(&mut self.received);
            let read = tokio::time::timeout_at(deadline, read).await.ok()?;
            if !matches!(read, Ok(1..)) {
                return None;
            }
        }
    }

    /// Sends `payload` to `to`, and returns the port that `at`, a [`mirror`], saw it come from.
    async fn ask(&mut self, to: &[u8], at: SocketAddr, payload: &[u8]) -> u16 {
        self.send(to, payload).await;
        let answer = self.receive(LIMIT).await.expect("an answer");
        let answer = answer.strip_prefix(&written(at)[..]).expect("its address");
        let text = answer.strip_suffix(payload).expect("the payload");
        let port = std::str::from_utf8(text).expect("text").trim();
        port.parse().expect("a port")
    }
}

/// Consumers get to where they want to go, whether the first bytes for that come along or later.
/// The access log has a line for each connection.
#[tokio::test]
async fn passes_connections_on() {
    let echo = echo().await;
    let wish = to(("Site.Test", echo.port()));
    for (protocol, name) in PROTOCOLS {
        let place = Place::new(protocol, "").await;
        for (count, first) in [&b"hello"[..], b""].into_iter().enumerate() {
            let mut alice = place.ask("alice", &wish, first).await;
            let later = &b"hello"[first.len()..];
            assert_eq!(exchange(&mut alice, later, 5).await, b"hello");
            let everything = ConnectionFilter::default();
            let (_, open) = place.server.connections().report(&everything, 10);
            assert_eq!((open.len(), open[0].protocol), (1, name));
            let much = vec![7; 200_000];
            assert!(exchange(&mut alice, &much, much.len()).await == much);
            alice.shutdown().await.expect("finish");
            let mut last = Vec::new();
            alice.read_to_end(&mut last).await.expect("a proper end");
            assert!(last.is_empty());

            let line = &place.file.lines(count + 1).await[count];
            assert_eq!(
                (&line["protocol"], &line["method"]),
                (&name.into(), &"CONNECT".into())
            );
            assert_eq!(
                (&line["status"], &line["tls"]),
                (&200.into(), &"TLSv1.3".into())
            );
            assert_eq!(line["consumer"], "alice");
            assert_eq!(line["uri"], format!("site.test:{}", echo.port()));
            assert_eq!(
                (&line["request_bytes"], &line["response_bytes"]),
                (&200_005.into(), &200_005.into())
            );
            assert_eq!(line["error"], Value::Null);
        }
    }
}

/// Requests may come in pieces, wherever they are cut.
#[tokio::test]
async fn puts_requests_together() {
    let echo = echo().await;
    let wish = to(("site.test", echo.port()));
    for (protocol, _) in PROTOCOLS {
        let place = Place::new(protocol, "").await;
        let opening = [&place.opening("alice", &wish)[..], b"hello"].concat();
        let cuts: Vec<_> = [1, 17, 18, 21, 30, 57, 58, 59, 62]
            .into_iter()
            .filter(|cut| *cut < opening.len())
            .collect();
        for cut in cuts {
            let (start, end) = opening.split_at(cut);
            let mut alice = place.open(start).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            say(&mut alice, end).await;
            let length = if protocol == Protocol::Vless { 7 } else { 5 };
            let answer = exchange(&mut alice, b"", length).await;
            assert!(answer.ends_with(b"hello"), "{cut}");
        }
    }
}

/// Without a web server behind the listener, whoever knows no password has the connection closed
/// without a word. What looks like a password is told in the log.
#[tokio::test]
async fn tells_strangers_nothing() {
    for (protocol, _) in PROTOCOLS {
        let place = Place::new(protocol, "").await;
        let wish = to(("site.test", 80));
        for opening in [
            b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n".to_vec(),
            place.opening("alice", &wish)[1..].to_vec(),
            place.opening("mallory", &wish),
            b"\r\n\r\n".to_vec(),
        ] {
            let mut stranger = place.open(&opening).await;
            assert!(rest(&mut stranger).await.is_empty(), "{opening:?}");
        }
        // Somebody who knows one, and asks for nothing that makes sense.
        let mut malformed = place.opening("alice", &wish);
        let command =
            malformed.len() - (1 + 1 + 1 + 9 + 2) - usize::from(protocol == Protocol::Trojan) * 2;
        malformed[command] = 7;
        malformed[command..].fill(9);
        let mut alice = place.open(&malformed).await;
        let mut last = Vec::new();
        alice.read_to_end(&mut last).await.expect("a proper end");
        assert!(last.is_empty());
        let lines = place.file.lines(2).await;
        let told = |line: &Value| (line["status"].clone(), line["consumer"].clone());
        assert_eq!(told(&lines[0]), (407.into(), Value::Null));
        let unknown = lines[0]["error"].as_str().expect("why");
        assert!(unknown.starts_with("unknown "), "{unknown}");
        assert_eq!(told(&lines[1]), (400.into(), "alice".into()));
        assert_eq!(lines.len(), 2);
    }
}

/// Consumers get in only where they may, while they may, and the log tells who it was. Others get
/// in with a new password as soon as they have one.
#[tokio::test]
async fn goes_by_the_consumers() {
    let echo = echo().await;
    let there = to(("site.test", echo.port()));
    let nowhere = to(("site.test", closed_port().port()));
    for (protocol, _) in PROTOCOLS {
        let mut place = Place::new(protocol, "consumers = [\"alice\"]").await;
        let mut client = place.ask("alice", &there, b"hello").await;
        assert_eq!(exchange(&mut client, b"", 5).await, b"hello");
        drop(client);
        place.file.lines(1).await;
        let refused = [
            place.refuses("bob", &there, 403, 2).await,
            place.refuses("bob", &Wish::Associate, 403, 3).await,
            place.refuses("alice", &nowhere, 502, 4).await,
        ];
        let consumers = refused.map(|line| line["consumer"].clone());
        assert_eq!(consumers, ["bob", "bob", "alice"]);

        let text = place
            .text
            .replace("password = \"alice\"", "password = \"new\"");
        place.change(&text).await;
        let line = place.refuses("alice", &there, 407, 5).await;
        assert_eq!(line["consumer"], Value::Null);
        let mut client = place.ask("new", &there, b"hello").await;
        assert_eq!(exchange(&mut client, b"", 5).await, b"hello");
        let text = text.replace("password = \"new\"", "password = \"new\"\nenabled = false");
        place.change(&text).await;
        assert!(rest(&mut client).await.is_empty());
        let line = place.refuses("new", &there, 403, 7).await;
        assert_eq!(line["consumer"], "alice");
    }
}

/// Consumers may have a UUID and nothing else, or one in place of that which stands for their
/// password.
#[tokio::test]
async fn knows_consumers_by_their_uuids() {
    let echo = echo().await;
    let there = to(("site.test", echo.port()));
    let mut place = Place::new(Protocol::Vless, "").await;
    let mut dave = place.ask("dave", &there, b"hello").await;
    assert_eq!(exchange(&mut dave, b"", 5).await, b"hello");
    drop(dave);
    assert_eq!(place.file.lines(1).await[0]["consumer"], "dave");
    let uuid = vless::uuid_of("something else");
    let text = place.text.replace(
        "password = \"alice\"",
        &format!("password = \"alice\"\nuuid = \"{uuid}\""),
    );
    place.change(&text).await;
    let mut alice = place.ask(&uuid.to_string(), &there, b"hello").await;
    assert_eq!(exchange(&mut alice, b"", 5).await, b"hello");
    drop(alice);
    assert_eq!(place.file.lines(2).await[1]["consumer"], "alice");
    place.refuses("alice", &there, 407, 3).await;
}

/// Datagrams go to where each says, and what comes back tells where from, however they are cut or
/// put together on the way. Each destination has its line in the access log.
#[tokio::test]
async fn passes_datagrams_on() {
    let (one, two) = (mirror("127.0.0.1:0").await, mirror("127.0.0.1:0").await);
    for (protocol, name) in PROTOCOLS {
        let place = Place::new(protocol, "").await;
        let mut alice = place.associate("alice").await;
        let to = named("site.test", one.port());
        let seen = alice.ask(&to, one, b"hello").await;
        assert_eq!(alice.ask(&written(two), two, &[7; 8000]).await, seen);
        assert_eq!(alice.ask(&to, one, b"").await, seen);

        // Several at once, and one in pieces.
        let mut burst = BytesMut::new();
        for payload in [&b"a"[..], &[8; 3000], b"c"] {
            alice.framing.write(&written(one), payload, &mut burst);
        }
        let (begin, end) = burst.split_at(2000);
        say(&mut alice.stream, begin).await;
        tokio::time::sleep(MOMENT).await;
        say(&mut alice.stream, end).await;
        let mut lengths = Vec::new();
        for _ in 0..3 {
            lengths.push(alice.receive(LIMIT).await.expect("an answer").len());
        }
        lengths.sort_unstable();
        let front = written(one).len() + seen.to_string().len() + 1;
        assert_eq!(lengths, [front + 1, front + 1, front + 3000]);

        // The first one is the same by its name and by its address.
        assert_eq!(place.connections(), 2);
        drop(alice);
        let lines = place.file.lines(2).await;
        for line in &lines {
            let told = (&line["protocol"], &line["method"], &line["status"]);
            assert_eq!(told, (&name.into(), &"UDP".into(), &200.into()));
            assert_eq!(
                (&line["consumer"], &line["error"]),
                (&"alice".into(), &Value::Null)
            );
        }
        let named = format!("site.test:{}", one.port());
        let mut told = lines.iter().map(|line| &line["uri"]);
        assert!(told.clone().any(|uri| *uri == named) && told.any(|uri| *uri == two.to_string()));
    }
}

/// Some clients of VLESS send the datagrams for each destination over a connection of its own.
#[tokio::test]
async fn passes_datagrams_on_to_one() {
    let one = mirror("127.0.0.1:0").await;
    let place = Place::new(Protocol::Vless, "").await;
    let host = Host::parse("site.test").expect("a host");
    let destination = Destination::new(host, one.port()).expect("a destination");
    let request = vless::Request::Datagrams(destination.clone());
    let stream = place.connect().await;
    let mut alice = Sender {
        stream: Box::new(vless::ask(stream, &vless::uuid_of("alice"), &request)),
        framing: Box::new(vless::Frames::of_one(&destination)),
        received: BytesMut::new(),
    };
    for payload in [&b"hello"[..], &[7; 8000]] {
        alice.send(&[], payload).await;
        let answer = alice.receive(LIMIT).await.expect("an answer");
        assert!(answer.ends_with(payload));
    }
    drop(alice);
    let line = &place.file.lines(1).await[0];
    assert_eq!(line["uri"], format!("site.test:{}", one.port()));
}

/// Listeners without datagrams say so in the log, and a client that sends anything else than
/// datagrams on such a connection is let go.
#[tokio::test]
async fn refuses_datagrams() {
    let mirror = mirror("127.0.0.1:0").await;
    for (protocol, _) in PROTOCOLS {
        let mut place = Place::new(protocol, "").await;
        let mut alice = place.associate("alice").await;
        alice.ask(&written(mirror), mirror, b"ping").await;
        say(&mut alice.stream, b"\0\x05/ HTTP/1.1\r\n\r\n").await;
        assert_eq!(alice.receive(LIMIT).await, None);
        assert_eq!(place.file.lines(1).await[0]["status"], 200);

        let text = place.text.replace("proxy = { ", "proxy = { udp = false, ");
        place.change(&text).await;
        let line = place.refuses("alice", &Wish::Associate, 501, 2).await;
        assert_eq!(line["method"], "UDP");
    }
}

/// The log tells what a client has turned on that is not there.
#[tokio::test]
async fn tells_what_vless_cannot_do() {
    let place = Place::new(Protocol::Vless, "").await;
    let uuid = vless::uuid_of("alice");
    let start = [&[0], &uuid.bytes()[..]].concat();
    for (count, (request, told)) in [
        (&b"\x12\x0a\x10xtls-rprx-vision\x01"[..], "xtls-rprx-vision"),
        (
            b"\0\x03\0\x0c\0\x01\x01\x01\x01\x01\xbb\x01\x01\x01\x01\x01",
            "mux",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut client = place.open(&[&start[..], request].concat()).await;
        assert!(rest(&mut client).await.is_empty());
        let line = &place.file.lines(count + 1).await[count];
        assert_eq!(
            (&line["status"], &line["consumer"]),
            (&501.into(), &"alice".into())
        );
        let error = line["error"].as_str().expect("why");
        assert!(error.contains(told), "{error}");
    }
}
