//! Integration tests of the listeners that speak Shadowsocks: who gets in, where connections and
//! datagrams go, and what those get to see who do not know a key.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use wormway_protocols::shadowsocks::{self, ClientSession, Key, Method, Password};
use wormway_protocols::{Destination, Host};
use wormway_runtime::ConnectionFilter;

use crate::common::{LIMIT, addr, apply, closed, connect, echo, exchange, parse, rest, start};
use crate::datagrams::{MOMENT, mirror, named, written};
use crate::log_file::LogFile;

/// Every method.
const METHODS: [Method; 5] = [
    Method::Blake3Aes128Gcm,
    Method::Blake3Aes256Gcm,
    Method::Aes128Gcm,
    Method::Aes256Gcm,
    Method::ChaCha20Poly1305,
];
/// The method of most tests.
const METHOD: Method = Method::Blake3Aes128Gcm;

/// The settings of a listener `ss` with `method` for consumers, with the settings `proxy`, and what
/// else is in `more`. Alice and bob have their name as the password.
fn config(method: Method, proxy: &str, more: &str) -> String {
    let key = method
        .is_2022()
        .then(|| format!(", key = \"{}\"", Key::of_user(method, "server")));
    format!(
        "[listeners.ss]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"shadowsocks\"\n\
         shadowsocks = {{ method = \"{method}\"{} }}\n\
         proxy = {{ private_networks = true, {proxy} }}\n\
         [consumers.alice]\npassword = \"alice\"\n[consumers.bob]\npassword = \"bob\"\n{more}",
        key.unwrap_or_default()
    )
}

/// The password that clients need for `method` whose own is `own`, as they have it.
fn password(method: Method, own: &str) -> Password {
    let text = if method.is_2022() {
        let server = Key::of_user(method, "server");
        format!("{server}:{}", Key::of_user(method, own))
    } else {
        own.to_owned()
    };
    Password::read(method, &text).expect("a password")
}

/// Asks the listener at `address` for a connection to `host` at `port`, as the consumer with the
/// password `own`.
async fn ask(
    address: SocketAddr,
    password: Password,
    (host, port): (&str, u16),
) -> shadowsocks::Stream<TcpStream> {
    let host = Host::parse(host).expect("a host");
    let destination = Destination::new(host, port).expect("a destination");
    let stream = connect(address).await;
    shadowsocks::connect(stream, password, &destination).expect("a request")
}

/// Sends `bytes` over `stream`, all the way, unless the other side has gone.
async fn say(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) {
    let _ = stream.write_all(bytes).await;
    let _ = stream.flush().await;
}

/// A client that sends datagrams.
struct Sender {
    /// Seals and opens them.
    session: ClientSession,
    /// What it sends from.
    socket: UdpSocket,
}

impl Sender {
    /// Sends to the listener at `address`.
    async fn new(address: SocketAddr, password: Password) -> Self {
        Self {
            session: ClientSession::new(password).expect("a session"),
            socket: socket(address).await,
        }
    }

    /// Seals `payload` for the destination that is written as `to`.
    fn seal(&mut self, to: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.session.seal(to, payload, &mut out).expect("sealed");
        out
    }

    /// Sends `payload` to the destination that is written as `to`.
    async fn send(&mut self, to: &[u8], payload: &[u8]) {
        let datagram = self.seal(to, payload);
        self.socket.send(&datagram).await.expect("send");
    }

    /// Returns what comes next, with where it comes from in front, or `None` if nothing does within
    /// `limit`.
    async fn receive(&mut self, limit: Duration) -> Option<Vec<u8>> {
        let mut buffer = vec![0; 65536];
        let received = tokio::time::timeout(limit, self.socket.recv(&mut buffer)).await;
        let length = received.ok()?.expect("receive");
        let datagram = &mut buffer[..length];
        let parts = self.session.open(datagram).expect("sound");
        let (from, payload) = parts.of(datagram);
        Some([from, payload].concat())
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

/// A socket that sends to `address`.
async fn socket(address: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    socket.connect(address).await.expect("connect");
    socket
}

/// Consumers get to where they want to go, whatever the method, and the access log has a line for
/// each connection.
#[tokio::test]
async fn passes_connections_on() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let server = start("", dir.path(), Some(file.log.clone())).await;
    for (count, method) in METHODS.into_iter().enumerate() {
        apply(&server, &config(method, "", "")).await;
        let at = addr(&server, "ss").await;
        let mut alice = ask(at, password(method, "alice"), ("Site.Test", echo.port())).await;
        assert_eq!(exchange(&mut alice, b"hello", 5).await, b"hello");
        let much = vec![7; 200_000];
        assert!(exchange(&mut alice, &much, much.len()).await == much);
        alice.shutdown().await.expect("finish");
        assert!(rest(&mut alice).await.is_empty());

        let lines = file.lines(count + 1).await;
        let line = &lines[count];
        assert_eq!(line["protocol"], "Shadowsocks", "{line}");
        assert_eq!(
            (&line["method"], &line["status"]),
            (&"CONNECT".into(), &200.into())
        );
        assert_eq!(line["consumer"], "alice");
        assert_eq!(line["uri"], format!("site.test:{}", echo.port()));
        assert_eq!(
            (&line["request_bytes"], &line["response_bytes"]),
            (&200_005.into(), &200_005.into())
        );
        assert_eq!(line["error"], serde_json::Value::Null);
    }
}

/// A listener can have one key for everyone.
#[tokio::test]
async fn takes_everyone_with_the_key() {
    let dir = tempfile::tempdir().expect("directory");
    let (echo, mirror) = (echo().await, mirror("127.0.0.1:0").await);
    let server = start("", dir.path(), None).await;
    for method in METHODS {
        let key = Key::of_user(method, "everyone");
        let text = if method.is_2022() {
            key.to_string()
        } else {
            "everyone".to_owned()
        };
        let settings = format!(
            "[listeners.ss]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"shadowsocks\"\n\
             shadowsocks = {{ method = \"{method}\", key = \"{text}\" }}\n\
             proxy = {{ private_networks = true, auth = false }}\n"
        );
        apply(&server, &settings).await;
        let at = addr(&server, "ss").await;
        let key = Password::read(method, &text).expect("a password");
        let mut client = ask(at, key.clone(), ("127.0.0.1", echo.port())).await;
        assert_eq!(exchange(&mut client, b"hello", 5).await, b"hello");
        let mut sender = Sender::new(at, key).await;
        sender.ask(&written(mirror), mirror, b"ping").await;
    }
}

/// Whoever knows no key learns nothing: with the methods of 2022, the connection breaks off with
/// the first bytes, however many they are, and with the others, nothing happens at all.
#[tokio::test]
async fn tells_strangers_nothing() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let server = start("", dir.path(), Some(file.log.clone())).await;
    for (round, method) in [METHOD, Method::Aes256Gcm].into_iter().enumerate() {
        apply(&server, &config(method, "", "")).await;
        let at = addr(&server, "ss").await;
        // One that only looks whether somebody listens gets no line.
        drop(connect(at).await);
        for length in [1, 40, 75, 500] {
            let mut stranger = connect(at).await;
            stranger.write_all(&vec![b'x'; length]).await.expect("send");
            let mut answer = [0; 10];
            let read = tokio::time::timeout(MOMENT, stranger.read(&mut answer)).await;
            if method.is_2022() {
                let error = read.expect("in time").expect_err("broken off");
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset,
                    "{length}"
                );
            } else {
                assert!(read.is_err(), "{length}");
            }
        }
        let mut mallory = ask(at, password(method, "mallory"), ("site.test", echo.port())).await;
        say(&mut mallory, b"hello").await;
        drop(mallory);
        for line in &file.lines(5 * (round + 1)).await[5 * round..] {
            assert_eq!(line["consumer"], serde_json::Value::Null, "{line}");
            let left = line["status"] == 499 && !method.is_2022();
            assert!(line["status"] == 407 || left, "{line}");
        }
    }
}

/// A request that was seen before gets no further, whatever listener it goes to, and one from a
/// clock that is off tells so in the log.
#[tokio::test]
async fn takes_requests_once() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    for method in [METHOD, Method::Aes256Gcm] {
        let text = config(method, "", "");
        let second = text.split("[consumers").next().expect("a listener");
        let second = second.replace("listeners.ss", "listeners.other");
        let server = start(
            &format!("{text}{second}"),
            dir.path(),
            Some(file.log.clone()),
        )
        .await;
        // What a client sends, as somebody on the way sees it.
        let tap = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let through = tap.local_addr().expect("address");
        let mut client = ask(
            through,
            password(method, "alice"),
            ("site.test", echo.port()),
        )
        .await;
        say(&mut client, b"hello").await;
        client.shutdown().await.expect("finish");
        let (mut seen, _) = tap.accept().await.expect("accept");
        let request = rest(&mut seen).await;

        let mut first = connect(addr(&server, "ss").await).await;
        first.write_all(&request).await.expect("send");
        assert!(!rest_after_half(&mut first).await.is_empty());
        for listener in ["ss", "other"] {
            let mut again = connect(addr(&server, listener).await).await;
            again.write_all(&request).await.expect("send again");
            assert!(rest_after_half(&mut again).await.is_empty(), "{method}");
        }
        server.shutdown().await;
    }
    let lines = file.lines(6).await;
    let statuses: Vec<_> = lines.iter().map(|line| line["status"].clone()).collect();
    assert_eq!(statuses, [200, 403, 403, 200, 403, 403]);
    assert_eq!(lines[1]["consumer"], "alice");
    assert_eq!(lines[1]["error"], "sent again by someone who has seen it");
}

/// Finishes sending, and returns what still comes.
async fn rest_after_half(stream: &mut TcpStream) -> Vec<u8> {
    let _ = stream.shutdown().await;
    rest(stream).await
}

/// Consumers get in only where they may, while they may, and the log tells who it was. Others get
/// in with a new password as soon as they have one.
#[tokio::test]
async fn goes_by_the_consumers() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (echo, mirror) = (echo().await, mirror("127.0.0.1:0").await);
    let server = start(&config(METHOD, "", ""), dir.path(), Some(file.log.clone())).await;
    let at = addr(&server, "ss").await;
    let to = ("site.test", echo.port());
    let refused = async |own: &str, status: u16, count: usize| {
        let mut client = ask(at, password(METHOD, own), to).await;
        say(&mut client, b"hello").await;
        assert!(rest(&mut client).await.is_empty());
        let line = file.lines(count).await.pop().expect("a line");
        assert_eq!(line["status"], status, "{line}");
        line["consumer"].clone()
    };
    let text = config(METHOD, "", "").replace(
        "password = \"alice\"",
        "password = \"alice\"\nenabled = false",
    );
    apply(&server, &text).await;
    assert_eq!(refused("alice", 403, 1).await, "alice");
    let mut alice = Sender::new(at, password(METHOD, "alice")).await;
    alice.send(&written(mirror), b"ping").await;
    assert_eq!(alice.receive(MOMENT).await, None);

    let text = config(METHOD, "", "").replace("password = \"alice\"", "password = \"new\"");
    apply(&server, &text).await;
    assert_eq!(refused("alice", 407, 2).await, serde_json::Value::Null);
    let mut client = ask(at, password(METHOD, "new"), to).await;
    assert_eq!(exchange(&mut client, b"hello", 5).await, b"hello");
    drop(client);
    file.lines(3).await;

    let text = config(METHOD, "consumers = [\"bob\"]", "");
    apply(&server, &text).await;
    let at = addr(&server, "ss").await;
    let mut client = ask(at, password(METHOD, "alice"), to).await;
    say(&mut client, b"hello").await;
    assert!(rest(&mut client).await.is_empty());
    let line = file.lines(4).await.remove(3);
    assert_eq!(
        (&line["status"], &line["consumer"]),
        (&403.into(), &"alice".into())
    );
    let mut alice = Sender::new(at, password(METHOD, "alice")).await;
    alice.send(&written(mirror), b"ping").await;
    assert_eq!(alice.receive(MOMENT).await, None);
    let mut bob = Sender::new(at, password(METHOD, "bob")).await;
    bob.ask(&written(mirror), mirror, b"ping").await;
}

/// Destinations that cannot be reached, or that clients may not reach, end the connection.
#[tokio::test]
async fn ends_connections_that_lead_nowhere() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (echo, nobody) = (echo().await, closed().await);
    let rules = "[rules.no]\nmatch = { ports = [25] }\noutbound = \"block\"\n";
    let text = config(METHOD, "", rules).replace("private_networks = true", "");
    let server = start(
        &config(METHOD, "", rules),
        dir.path(),
        Some(file.log.clone()),
    )
    .await;
    let at = addr(&server, "ss").await;
    let refused = async |at, host: &str, port: u16| {
        let mut client = ask(at, password(METHOD, "alice"), (host, port)).await;
        say(&mut client, b"hello").await;
        assert!(rest(&mut client).await.is_empty());
    };
    refused(at, "site.test", nobody.port()).await;
    refused(at, "nowhere.test", 80).await;
    refused(at, "site.test", 25).await;
    apply(&server, &text.replace("proxy = { ,", "proxy = {")).await;
    refused(addr(&server, "ss").await, "site.test", echo.port()).await;
    let lines = file.lines(4).await;
    let told: Vec<_> = lines
        .iter()
        .map(|line| {
            (
                line["status"].as_u64().expect("a status"),
                line["error"].as_str().expect("an error"),
            )
        })
        .collect();
    assert_eq!(told[0].0, 502);
    assert_eq!(told[1], (502, "no such host"));
    assert_eq!(told[2], (403, "blocked by a rule"));
    assert_eq!(told[3], (403, "the destination is not on the internet"));
}

/// Keys that are kept in files are read again with the configuration, and one that is none keeps
/// it from taking effect.
#[tokio::test]
async fn reads_keys_from_files() {
    let dir = tempfile::tempdir().expect("directory");
    let echo = echo().await;
    let write = |key: &str| std::fs::write(dir.path().join("key"), key).expect("write");
    let server_key = Key::of_user(METHOD, "server").to_string();
    write(&server_key);
    let text = config(METHOD, "", "");
    let text = text.replace(&format!("\"{server_key}\""), "{ file = \"key\" }");
    let server = start(&text, dir.path(), None).await;
    let at = addr(&server, "ss").await;
    let works = async || {
        let mut client = ask(at, password(METHOD, "alice"), ("site.test", echo.port())).await;
        say(&mut client, b"hello").await;
        let mut answer = [0; 5];
        let read = tokio::time::timeout(LIMIT, client.read_exact(&mut answer)).await;
        read.expect("in time").is_ok()
    };
    assert!(works().await);
    write("no key");
    let error = server.reapply().await.expect_err("no key").to_string();
    assert!(error.contains("listeners.ss.shadowsocks.key"), "{error}");
    assert!(works().await);
    write(&Key::of_user(METHOD, "other").to_string());
    server.reapply().await.expect("another key");
    assert!(!works().await);
    write(&server_key);
    server.reapply().await.expect("the first key");
    assert!(works().await);
}

/// Datagrams get to names and addresses, whatever the method, and what comes back is told from
/// where. Each destination has its line in the access log.
#[tokio::test]
async fn passes_datagrams_on() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (one, two) = (mirror("127.0.0.1:0").await, mirror("[::1]:0").await);
    let server = start("", dir.path(), Some(file.log.clone())).await;
    for (count, method) in METHODS.into_iter().enumerate() {
        apply(&server, &config(method, "", "")).await;
        let at = addr(&server, "ss").await;
        let mut alice = Sender::new(at, password(method, "alice")).await;
        let seen = alice
            .ask(&named("site.test", one.port()), one, b"ping")
            .await;
        assert_eq!(alice.ask(&written(one), one, b"pong").await, seen);
        alice.ask(&written(two), two, &[7; 9000]).await;
        // Others can reach the client at the port that it seems to have.
        let stranger = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        stranger
            .send_to(b"hello", ("127.0.0.1", seen))
            .await
            .expect("send");
        let from = written(stranger.local_addr().expect("address"));
        let got = alice.receive(LIMIT).await.expect("a datagram");
        assert_eq!(got, [&from[..], b"hello"].concat());

        let ended = server.connections().close_all(&ConnectionFilter::default());
        assert_eq!(ended, 2);
        let lines = file.lines(3 * count + 2).await;
        for line in &lines[3 * count..] {
            assert_eq!(
                (&line["protocol"], &line["method"], &line["consumer"]),
                (&"Shadowsocks".into(), &"UDP".into(), &"alice".into()),
                "{line}"
            );
            let bytes = line["request_bytes"].as_u64().expect("bytes");
            assert!(bytes == 8 || bytes == 9000, "{line}");
        }
        // They go on in another session.
        alice.ask(&written(one), one, b"again").await;
        server.connections().close_all(&ConnectionFilter::default());
        file.lines(3 * count + 3).await;
    }
}

/// With the methods of 2022, a client that has got another address goes on where it was, and gets
/// its answers there.
#[tokio::test]
async fn follows_clients_to_other_addresses() {
    let dir = tempfile::tempdir().expect("directory");
    let mirror = mirror("127.0.0.1:0").await;
    let server = start(&config(METHOD, "", ""), dir.path(), None).await;
    let at = addr(&server, "ss").await;
    let mut alice = Sender::new(at, password(METHOD, "alice")).await;
    let seen = alice.ask(&written(mirror), mirror, b"here").await;
    let old = std::mem::replace(&mut alice.socket, socket(at).await);
    assert_eq!(alice.ask(&written(mirror), mirror, b"there").await, seen);
    // Whoever has seen a datagram and sends it again from elsewhere gets nothing.
    let datagram = alice.seal(&written(mirror), b"seen");
    alice.socket.send(&datagram).await.expect("send");
    alice.receive(LIMIT).await.expect("an answer");
    let thief = socket(at).await;
    for _ in 0..3 {
        thief.send(&datagram).await.expect("send again");
    }
    // Not even what others send to the client.
    tokio::time::sleep(MOMENT).await;
    let other = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    other
        .send_to(b"hello", ("127.0.0.1", seen))
        .await
        .expect("send");
    let got = alice.receive(LIMIT).await.expect("a datagram");
    assert!(got.ends_with(b"hello"));
    assert_eq!(alice.ask(&written(mirror), mirror, b"still").await, seen);
    for other in [&thief, &old] {
        let mut buffer = [0; 100];
        let received = tokio::time::timeout(MOMENT, other.recv(&mut buffer)).await;
        assert!(received.is_err(), "nothing for others");
    }
}

/// Datagrams that are from nobody are dropped, and do not keep others from getting through.
#[tokio::test]
async fn drops_datagrams_of_strangers() {
    let dir = tempfile::tempdir().expect("directory");
    let mirror = mirror("127.0.0.1:0").await;
    let server = start("", dir.path(), None).await;
    for method in [METHOD, Method::ChaCha20Poly1305] {
        apply(&server, &config(method, "", "")).await;
        let at = addr(&server, "ss").await;
        let mut alice = Sender::new(at, password(method, "alice")).await;
        for length in [0, 1, 15, 16, 31, 32, 60, 100, 1400] {
            alice.socket.send(&vec![7; length]).await.expect("send");
        }
        let mut mallory = Sender::new(at, password(method, "mallory")).await;
        mallory.send(&written(mirror), b"ping").await;
        alice.ask(&written(mirror), mirror, b"ping").await;
        assert_eq!(mallory.receive(MOMENT).await, None);
        // Those of the session itself have to be sound as well.
        let mut broken = alice.seal(&written(mirror), b"broken");
        let last = broken.len() - 1;
        broken[last] ^= 1;
        alice.socket.send(&broken).await.expect("send");
        alice.ask(&written(mirror), mirror, b"pong").await;
    }
}

/// Without `udp`, only connections come in. The limits of consumers hold for datagrams, whose
/// sessions do not count as connections.
#[tokio::test]
async fn keeps_to_the_settings() {
    let dir = tempfile::tempdir().expect("directory");
    let (echo, mirror) = (echo().await, mirror("127.0.0.1:0").await);
    let text = config(METHOD, "udp = false", "");
    let mut tries = 0;
    let (server, at) = loop {
        let server = start(&text, dir.path(), None).await;
        let at = addr(&server, "ss").await;
        if UdpSocket::bind(at).await.is_ok() {
            break (server, at);
        }
        // Another test may have the port by chance.
        tries += 1;
        assert!(tries < 5, "the listener has the port over UDP too");
    };
    let mut client = ask(at, password(METHOD, "alice"), ("site.test", echo.port())).await;
    assert_eq!(exchange(&mut client, b"hello", 5).await, b"hello");
    drop(client);

    let text = config(METHOD, "", "").replace(
        "password = \"alice\"",
        "password = \"alice\"\nlimits = { connections = 1 }\nquota = { traffic = \"1KiB\" }",
    );
    apply(&server, &text).await;
    let at = addr(&server, "ss").await;
    let mut one = Sender::new(at, password(METHOD, "alice")).await;
    let mut two = Sender::new(at, password(METHOD, "alice")).await;
    one.ask(&written(mirror), mirror, b"ping").await;
    two.ask(&written(mirror), mirror, b"ping").await;
    let mut client = ask(at, password(METHOD, "alice"), ("site.test", echo.port())).await;
    assert_eq!(exchange(&mut client, b"hello", 5).await, b"hello");
    let alice = |server: &wormway_runtime::Server| {
        let mut consumers = server.consumers().into_iter();
        let alice = consumers.find(|consumer| consumer.name.as_str() == "alice");
        alice.expect("alice").connections
    };
    assert_eq!(alice(&server), 1);
    // That is the last that the quota allows, and there is nothing left for the answer.
    one.send(&written(mirror), &[0; 1000]).await;
    assert_eq!(one.receive(MOMENT).await, None);
    two.send(&written(mirror), b"more").await;
    assert_eq!(two.receive(MOMENT).await, None);
}

/// When the settings of the listener change, sessions go on until they end, and new ones start at
/// the new settings.
#[tokio::test]
async fn keeps_sessions_while_listeners_change() {
    let dir = tempfile::tempdir().expect("directory");
    let mirror = mirror("127.0.0.1:0").await;
    // One that is free over TCP as well.
    let at = loop {
        let port = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let at = port.local_addr().expect("address");
        if std::net::TcpListener::bind(at).is_ok() {
            break at;
        }
    };
    let with = |proxy: &str| config(METHOD, proxy, "").replace("127.0.0.1:0", &at.to_string());
    let server = start(&with(""), dir.path(), None).await;
    let mut alice = Sender::new(at, password(METHOD, "alice")).await;
    let seen = alice.ask(&written(mirror), mirror, b"before").await;
    apply(&server, &with("consumers = [\"bob\"]")).await;
    assert_eq!(alice.ask(&written(mirror), mirror, b"after").await, seen);
    let mut other = Sender::new(at, password(METHOD, "alice")).await;
    other.send(&written(mirror), b"new").await;
    assert_eq!(other.receive(MOMENT).await, None);
    let mut bob = Sender::new(at, password(METHOD, "bob")).await;
    bob.ask(&written(mirror), mirror, b"new").await;
}

/// Nobody tells when a session is over, so a listener that drains waits only for those that are
/// not silent.
#[tokio::test]
async fn does_not_wait_for_silent_sessions() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mirror = mirror("127.0.0.1:0").await;
    let server = start(&config(METHOD, "", ""), dir.path(), Some(file.log.clone())).await;
    let at = addr(&server, "ss").await;
    let mut alice = Sender::new(at, password(METHOD, "alice")).await;
    alice.ask(&written(mirror), mirror, b"ping").await;
    // Less than the shutdown timeout of 30 seconds.
    let stopped = tokio::time::timeout(LIMIT, server.shutdown()).await;
    stopped.expect("in time");
    assert_eq!(file.lines(1).await[0]["error"], serde_json::Value::Null);
}

/// Keys that are none are told by the setting that they are in.
#[tokio::test]
async fn refuses_keys_that_are_none() {
    let dir = tempfile::tempdir().expect("directory");
    let server = start("", dir.path(), None).await;
    let text = config(METHOD, "", "");
    let key = Key::of_user(METHOD, "server").to_string();
    for (wrong, told) in [
        ("\"short\"", "openssl rand -base64 16"),
        ("{ env = \"WORMWAY_TEST_SURELY_UNSET\" }", "is not set"),
    ] {
        let text = text.replace(&format!("\"{key}\""), wrong);
        let applied = server.apply(parse(&text)).await.map(drop);
        let error = applied.expect_err("no key").to_string();
        assert!(
            error.contains("listeners.ss.shadowsocks.key") && error.contains(told),
            "{error}"
        );
    }
}
