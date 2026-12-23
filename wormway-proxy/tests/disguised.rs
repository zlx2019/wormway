//! Integration tests of the listeners that speak Trojan: who gets in, where connections and
//! datagrams go, and what those get to see who know no password.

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
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::RootCertStore;
use wormway_protocols::trojan::{Datagram, Request, hash};
use wormway_protocols::{Destination, Host};
use wormway_runtime::ConnectionFilter;

use crate::common::{LIMIT, addr, apply, closed, echo, exchange, rest, start};
use crate::datagrams::{MOMENT, mirror, named, written};
use crate::log_file::LogFile;
use crate::tls::{certificate, connect_tls};

/// The settings of a listener `trojan` for consumers, with the settings `proxy`, and what else is
/// in `more`. Alice and bob have their name as the password.
fn config(certificates: &str, proxy: &str, more: &str) -> String {
    format!(
        "{certificates}[listeners.trojan]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"trojan\"\n\
         tls = {{ certificates = [\"site\"] }}\nproxy = {{ private_networks = true, {proxy} }}\n\
         [consumers.alice]\npassword = \"alice\"\n[consumers.bob]\npassword = \"bob\"\n{more}"
    )
}

/// Asks for a connection to `host` at `port`.
fn request((host, port): (&str, u16)) -> Request {
    let host = Host::parse(host).expect("a host");
    Request::Connect(Destination::new(host, port).expect("a destination"))
}

/// Sends `bytes` over `stream`, all the way, unless the other side has gone.
async fn say(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) {
    let _ = stream.write_all(bytes).await;
    let _ = stream.flush().await;
}

/// A server, and what its clients trust.
struct Place {
    /// Where the listener is.
    address: SocketAddr,
    /// The certificates that clients take.
    roots: RootCertStore,
}

impl Place {
    /// Connects, and sends `opening`.
    async fn open(&self, opening: &[u8]) -> TlsStream<TcpStream> {
        let alpn: [&[u8]; 2] = [b"h2", b"http/1.1"];
        let mut stream = connect_tls(self.address, self.roots.clone(), &alpn).await;
        say(&mut stream, opening).await;
        stream
    }

    /// Asks for `request` with `password`, and sends `first` along.
    async fn ask(&self, password: &str, request: &Request, first: &[u8]) -> TlsStream<TcpStream> {
        let opening = [&request.write(&hash(password))[..], first].concat();
        self.open(&opening).await
    }

    /// Returns a client with `password` that sends datagrams.
    async fn associate(&self, password: &str) -> Sender {
        Sender {
            stream: self.ask(password, &Request::Associate, b"").await,
            received: BytesMut::new(),
        }
    }
}

/// A client that sends datagrams.
struct Sender {
    /// Its connection.
    stream: TlsStream<TcpStream>,
    /// What has come back.
    received: BytesMut,
}

impl Sender {
    /// Sends `payload` to the destination that is written as `to`.
    async fn send(&mut self, to: &[u8], payload: &[u8]) {
        let mut out = BytesMut::new();
        Datagram::write(to, payload, &mut out);
        say(&mut self.stream, &out).await;
    }

    /// Returns what comes next, with where it comes from in front, or `None` if nothing does within
    /// `limit`, or the connection has ended.
    async fn receive(&mut self, limit: Duration) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            if let Some(datagram) = Datagram::read(&self.received).expect("sound") {
                let received = &self.received;
                let got = [
                    &received[datagram.address],
                    &received[datagram.payload.clone()],
                ];
                let got = got.concat();
                self.received.advance(datagram.payload.end);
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

/// Consumers get to where they want to go, whether the first bytes for that come along or later,
/// and however the request is cut. The access log has a line for each connection.
#[tokio::test]
async fn passes_connections_on() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let (certificates, roots) = certificate(dir.path());
    let text = config(&certificates, "", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let place = Place {
        address: addr(&server, "trojan").await,
        roots,
    };
    let wish = request(("Site.Test", echo.port()));
    let opening = wish.write(&hash("alice"));
    for (count, pieces) in [
        vec![[&opening[..], b"hello"].concat()],
        vec![opening.clone(), b"hello".to_vec()],
        vec![
            opening[..20].to_vec(),
            opening[20..57].to_vec(),
            opening[57..61].to_vec(),
            [&opening[61..], b"he"].concat(),
            b"llo".to_vec(),
        ],
    ]
    .iter()
    .enumerate()
    {
        let mut alice = place.open(b"").await;
        for piece in pieces {
            say(&mut alice, piece).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(exchange(&mut alice, b"", 5).await, b"hello");
        let reported = server
            .connections()
            .report(&ConnectionFilter::default(), 10);
        let (_, connections) = reported;
        assert_eq!(connections.len(), 1);
        assert_eq!(connections[0].protocol, "Trojan");
        let much = vec![7; 200_000];
        assert!(exchange(&mut alice, &much, much.len()).await == much);
        alice.shutdown().await.expect("finish");
        assert!(rest(&mut alice).await.is_empty());

        let lines = file.lines(count + 1).await;
        let line = &lines[count];
        assert_eq!(line["protocol"], "Trojan", "{line}");
        assert_eq!(
            (&line["method"], &line["status"], &line["tls"]),
            (&"CONNECT".into(), &200.into(), &"TLSv1.3".into())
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

/// Without a web server behind the listener, whoever knows no password has the connection closed
/// without a word. Wrong passwords are told in the log.
#[tokio::test]
async fn tells_strangers_nothing() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (certificates, roots) = certificate(dir.path());
    let text = config(&certificates, "", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let place = Place {
        address: addr(&server, "trojan").await,
        roots,
    };
    let wish = request(("site.test", 80));
    for opening in [
        b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n".to_vec(),
        wish.write(&hash("alice"))[1..].to_vec(),
        wish.write(&hash("mallory")),
        b"\r\n\r\n".to_vec(),
    ] {
        let mut stranger = place.open(&opening).await;
        assert!(rest(&mut stranger).await.is_empty(), "{opening:?}");
    }
    // Somebody who knows one, and asks for nothing that makes sense.
    let malformed = [&hash("alice")[..], b"\r\n\x07\x01"].concat();
    let mut alice = place.open(&malformed).await;
    assert!(rest(&mut alice).await.is_empty());
    let lines = file.lines(2).await;
    let told = |line: &Value| (line["status"].clone(), line["consumer"].clone());
    assert_eq!(told(&lines[0]), (407.into(), Value::Null));
    assert_eq!(lines[0]["error"], "unknown password");
    assert_eq!(told(&lines[1]), (400.into(), "alice".into()));
    assert_eq!(lines.len(), 2);
}

/// Consumers get in only where they may, while they may, and the log tells who it was. Others get
/// in with a new password as soon as they have one.
#[tokio::test]
async fn goes_by_the_consumers() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let (certificates, roots) = certificate(dir.path());
    let text = config(&certificates, "consumers = [\"alice\"]", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let place = Place {
        address: addr(&server, "trojan").await,
        roots,
    };
    let (there, nowhere) = (
        request(("site.test", echo.port())),
        request(("site.test", closed().await.port())),
    );
    let refused = async |password: &str, request: &Request, status: u16, count: usize| {
        let mut client = place.ask(password, request, b"hello").await;
        assert!(rest(&mut client).await.is_empty());
        let line = file.lines(count).await.pop().expect("a line");
        assert_eq!(line["status"], status, "{line}");
        line["consumer"].clone()
    };
    let mut client = place.ask("alice", &there, b"hello").await;
    assert_eq!(exchange(&mut client, b"", 5).await, b"hello");
    drop(client);
    assert_eq!(refused("bob", &there, 403, 2).await, "bob");
    assert_eq!(refused("bob", &Request::Associate, 403, 3).await, "bob");
    assert_eq!(refused("alice", &nowhere, 502, 4).await, "alice");

    let changed = text.replace("password = \"alice\"", "password = \"new\"");
    apply(&server, &changed).await;
    assert_eq!(refused("alice", &there, 407, 5).await, Value::Null);
    let mut client = place.ask("new", &there, b"hello").await;
    assert_eq!(exchange(&mut client, b"", 5).await, b"hello");
    let changed = changed.replace("password = \"new\"", "password = \"new\"\nenabled = false");
    apply(&server, &changed).await;
    assert!(rest(&mut client).await.is_empty());
    assert_eq!(refused("new", &there, 403, 7).await, "alice");
}

/// Datagrams go to where each says, and what comes back tells where from, however they are cut or
/// put together on the way. Each destination has its line in the access log.
#[tokio::test]
async fn passes_datagrams_on() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (one, two) = (mirror("127.0.0.1:0").await, mirror("127.0.0.1:0").await);
    let (certificates, roots) = certificate(dir.path());
    let text = config(&certificates, "", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let place = Place {
        address: addr(&server, "trojan").await,
        roots,
    };
    let mut alice = place.associate("alice").await;
    let to = named("site.test", one.port());
    let seen = alice.ask(&to, one, b"hello").await;
    assert_eq!(alice.ask(&written(two), two, &[7; 8000]).await, seen);
    assert_eq!(alice.ask(&to, one, b"").await, seen);

    // Several at once, and one in pieces.
    let mut burst = BytesMut::new();
    for payload in [&b"a"[..], &[8; 3000], b"c"] {
        Datagram::write(&written(one), payload, &mut burst);
    }
    let (start_of, end_of) = burst.split_at(2000);
    say(&mut alice.stream, start_of).await;
    tokio::time::sleep(MOMENT).await;
    say(&mut alice.stream, end_of).await;
    let mut lengths = Vec::new();
    for _ in 0..3 {
        lengths.push(alice.receive(LIMIT).await.expect("an answer").len());
    }
    lengths.sort_unstable();
    let front = written(one).len() + seen.to_string().len() + 1;
    assert_eq!(lengths, [front + 1, front + 1, front + 3000]);

    // The first one is the same by its name and by its address.
    let reported = server
        .connections()
        .report(&ConnectionFilter::default(), 10);
    assert_eq!(reported.1.len(), 2);
    drop(alice);
    let lines = file.lines(2).await;
    for line in &lines {
        let told = (&line["protocol"], &line["method"], &line["status"]);
        assert_eq!(told, (&"Trojan".into(), &"UDP".into(), &200.into()));
        assert_eq!(
            (&line["consumer"], &line["error"]),
            (&"alice".into(), &Value::Null)
        );
    }
    let named = format!("site.test:{}", one.port());
    let mut told = lines.iter().map(|line| &line["uri"]);
    assert!(told.clone().any(|uri| *uri == named) && told.any(|uri| *uri == two.to_string()));
}

/// Listeners without datagrams say so in the log, and a client that sends anything else than
/// datagrams on such a connection is let go.
#[tokio::test]
async fn refuses_datagrams() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mirror = mirror("127.0.0.1:0").await;
    let (certificates, roots) = certificate(dir.path());
    let text = config(&certificates, "", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let place = Place {
        address: addr(&server, "trojan").await,
        roots,
    };
    let mut alice = place.associate("alice").await;
    alice.ask(&written(mirror), mirror, b"ping").await;
    say(&mut alice.stream, b"GET / HTTP/1.1\r\n\r\n").await;
    assert_eq!(alice.receive(LIMIT).await, None);
    assert_eq!(file.lines(1).await[0]["status"], 200);

    let text = config(&certificates, "udp = false", "");
    apply(&server, &text).await;
    let address = addr(&server, "trojan").await;
    let place = Place { address, ..place };
    let mut alice = place.associate("alice").await;
    alice.send(&written(mirror), b"ping").await;
    assert_eq!(alice.receive(LIMIT).await, None);
    let line = file.lines(2).await.pop().expect("a line");
    assert_eq!(
        (&line["status"], &line["method"]),
        (&501.into(), &"UDP".into())
    );
}
