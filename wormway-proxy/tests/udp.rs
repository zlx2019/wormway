//! Integration tests of the datagrams that clients send with SOCKS5: where they get, what comes
//! back, and what the access log says about it.

mod common;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};

use crate::common::{LIMIT, addr, apply, connect, consumer, exchange, rest, start};
use crate::log_file::LogFile;

/// How long nothing is waited for.
const MOMENT: Duration = Duration::from_millis(150);

/// A SOCKS5 proxy with the settings `proxy`, and with what else is in `more`.
fn config(proxy: &str, more: &str) -> String {
    format!(
        "[listeners.socks]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"socks5\"\n\
         proxy = {{ {proxy} }}\n{}\n{more}",
        consumer("alice", "")
    )
}

/// Starts a server that answers every datagram with the port that it comes from, a space, and
/// what it holds.
async fn mirror(address: &str) -> SocketAddr {
    let socket = UdpSocket::bind(address).await.expect("bind");
    let address = socket.local_addr().expect("local address");
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let answer = [from.port().to_string().as_bytes(), b" ", &buffer[..length]].concat();
            let _ = socket.send_to(&answer, from).await;
        }
    });
    address
}

/// An IP address with its port, as SOCKS5 writes them.
fn written(address: SocketAddr) -> Vec<u8> {
    let mut written = match address.ip() {
        IpAddr::V4(ip) => [&[1], &ip.octets()[..]].concat(),
        IpAddr::V6(ip) => [&[4], &ip.octets()[..]].concat(),
    };
    written.extend_from_slice(&address.port().to_be_bytes());
    written
}

/// A name with a port, as SOCKS5 writes them.
fn named(host: &str, port: u16) -> Vec<u8> {
    let length = u8::try_from(host.len()).expect("a name that fits");
    [&[3, length], host.as_bytes(), &port.to_be_bytes()].concat()
}

/// A client that has a port for its datagrams.
struct Client {
    /// The connection that it keeps open.
    control: TcpStream,
    /// The port, as the proxy tells it.
    port: SocketAddr,
    /// What it sends from.
    socket: UdpSocket,
}

/// Asks `proxy` for a port as alice, and returns the connection with the reply.
async fn ask(proxy: SocketAddr) -> (TcpStream, Vec<u8>) {
    let mut control = connect(proxy).await;
    assert_eq!(exchange(&mut control, &[5, 1, 2], 2).await, [5, 2]);
    let sign_in = b"\x01\x05alice\x06secret";
    assert_eq!(exchange(&mut control, sign_in, 2).await, [1, 0]);
    let request = [&[5, 3, 0][..], &written(([0, 0, 0, 0], 0).into())].concat();
    let reply = exchange(&mut control, &request, 10).await;
    (control, reply)
}

impl Client {
    /// Gets a port at `proxy`.
    async fn new(proxy: SocketAddr) -> Self {
        let (control, reply) = ask(proxy).await;
        assert_eq!(reply[..4], [5, 0, 0, 1]);
        let ip = <[u8; 4]>::try_from(&reply[4..8]).expect("an address");
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        Self {
            control,
            port: (ip, port).into(),
            socket: UdpSocket::bind("127.0.0.1:0").await.expect("bind"),
        }
    }

    /// Sends `payload` to the destination `to`.
    async fn send(&self, to: &[u8], payload: &[u8]) {
        let datagram = [&[0, 0, 0], to, payload].concat();
        let sent = self.socket.send_to(&datagram, self.port).await;
        sent.expect("send");
    }

    /// Returns what comes next, with where it comes from in front, or `None` if nothing does
    /// within `limit`.
    async fn receive(&self, limit: Duration) -> Option<Vec<u8>> {
        let mut buffer = vec![0; 65536];
        let received = tokio::time::timeout(limit, self.socket.recv_from(&mut buffer));
        let (length, from) = received.await.ok()?.expect("receive");
        assert_eq!(from, self.port);
        assert_eq!(buffer[..3], [0, 0, 0]);
        Some(buffer[3..length].to_vec())
    }

    /// Sends `payload` to `to` and returns the port that `at`, a [`mirror`], saw it come from.
    async fn ask(&self, to: &[u8], at: SocketAddr, payload: &[u8]) -> u16 {
        self.send(to, payload).await;
        let answer = self.receive(LIMIT).await.expect("an answer");
        let answer = answer.strip_prefix(&written(at)[..]).expect("its address");
        let space = answer
            .iter()
            .position(|&byte| byte == b' ')
            .expect("a port");
        assert_eq!(&answer[space + 1..], payload);
        let port = std::str::from_utf8(&answer[..space]).expect("text");
        port.parse().expect("a port")
    }
}

/// Datagrams get to names and addresses, all from the same port, where others can reach the
/// client too. Each destination has its line in the access log.
#[tokio::test]
async fn passes_datagrams_on() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (one, two) = (mirror("127.0.0.1:0").await, mirror("127.0.0.1:0").await);
    let six = mirror("[::1]:0").await;
    let text = config("private_networks = true", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let client = Client::new(addr(&server, "socks").await).await;
    assert_eq!(client.port.ip(), IpAddr::from([127, 0, 0, 1]));
    let seen = client.ask(&written(one), one, b"ping").await;
    assert_eq!(
        client.ask(&named("Site.Test", two.port()), two, b"").await,
        seen
    );
    client.ask(&written(six), six, &[7; 9000]).await;
    // The same destination by another name is no other destination.
    assert_eq!(
        client
            .ask(&named("127.0.0.1", one.port()), one, b"pong")
            .await,
        seen
    );

    let stranger = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let sent = stranger.send_to(b"hello", ("127.0.0.1", seen)).await;
    sent.expect("send");
    let from = written(stranger.local_addr().expect("local address"));
    let got = client.receive(LIMIT).await.expect("a datagram");
    assert_eq!(got, [&from[..], b"hello"].concat());

    drop(client);
    let mut lines = file.lines(3).await;
    lines.sort_by_key(|line| line["request_bytes"].as_u64());
    let uris = [
        format!("site.test:{}", two.port()),
        one.to_string(),
        six.to_string(),
    ];
    let targets = [two, one, six].map(|target| target.to_string());
    let prefix = seen.to_string().len() + 1;
    let bytes = [(0, prefix), (8, 8 + 2 * prefix), (9000, 9000 + prefix)];
    for (index, line) in lines.iter().enumerate() {
        assert_eq!(
            (&line["protocol"], &line["method"]),
            (&"SOCKS5".into(), &"UDP".into())
        );
        assert_eq!(
            (&line["uri"], &line["target"]),
            (
                &uris[index].as_str().into(),
                &targets[index].as_str().into()
            )
        );
        assert_eq!(
            (&line["status"], &line["consumer"]),
            (&200.into(), &"alice".into())
        );
        assert_eq!(
            (&line["upstream"], &line["error"]),
            (&"direct".into(), &serde_json::Value::Null)
        );
        assert_eq!(line["request_bytes"], bytes[index].0, "{line}");
        let down = line["response_bytes"].as_u64().expect("bytes");
        // The port may have a digit more or less for IPv6.
        assert!(down.abs_diff(bytes[index].1 as u64) <= 2, "{line}");
    }
}

/// What may not go somewhere is dropped, with one line for each destination that says why, and
/// what is no datagram for anyone without a word.
#[tokio::test]
async fn drops_what_may_not_go() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mirror = mirror("127.0.0.1:0").await;
    let rules = "[rules.no-quic]\nmatch = { transports = [\"udp\"], ports = [443] }\n\
         outbound = \"block\"\n";
    let text = config("private_networks = true", rules);
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let client = Client::new(addr(&server, "socks").await).await;
    for _ in 0..3 {
        client.send(&named("site.test", 443), b"quic").await;
        client.send(&named("nowhere.test", 53), b"?").await;
    }
    let to = written(mirror);
    for broken in [
        [&[0, 0, 1], &to[..], b"fragment"].concat(),
        b"\0\0\0\x09what".to_vec(),
        b"\0\0\0\x01\x7f\0\0\x01\0\0port 0".to_vec(),
        Vec::new(),
    ] {
        client
            .socket
            .send_to(&broken, client.port)
            .await
            .expect("send");
    }
    // Everything before it has been looked at once this one is back.
    client.ask(&to, mirror, b"last").await;
    let lines = file.lines(2).await;
    let told: Vec<_> = lines
        .iter()
        .map(|line| {
            (
                line["uri"].clone(),
                line["status"].clone(),
                line["error"].clone(),
            )
        })
        .collect();
    assert_eq!(
        told,
        [
            (
                "site.test:443".into(),
                403.into(),
                "blocked by a rule".into()
            ),
            ("nowhere.test:53".into(), 502.into(), "no such host".into()),
        ]
    );
    assert_eq!(
        (&lines[0]["route"], &lines[0]["method"]),
        (&"no-quic".into(), &"UDP".into())
    );

    // Without private networks, this machine is out of reach.
    apply(&server, &config("", "")).await;
    let client = Client::new(addr(&server, "socks").await).await;
    client.send(&to, b"ping").await;
    client
        .send(&named("site.test", mirror.port()), b"ping")
        .await;
    assert_eq!(client.receive(MOMENT).await, None);
    let lines = file.lines(4).await;
    assert!(
        lines[2..].iter().all(|line| line["status"] == 403),
        "{lines:?}"
    );
}

/// Rules that change hold for the next datagram, also to a destination that got some before.
#[tokio::test]
async fn follows_new_rules() {
    let dir = tempfile::tempdir().expect("directory");
    let mirror = mirror("127.0.0.1:0").await;
    let text = config("private_networks = true", "");
    let server = start(&text, dir.path(), None).await;
    let client = Client::new(addr(&server, "socks").await).await;
    let to = named("site.test", mirror.port());
    client.ask(&to, mirror, b"ping").await;
    let blocked = "[rules.a]\nmatch = { domains = [\"site.test\"] }\noutbound = \"block\"\n";
    apply(&server, &format!("{text}{blocked}")).await;
    client.send(&to, b"ping").await;
    assert_eq!(client.receive(MOMENT).await, None);
    apply(&server, &text).await;
    client.ask(&to, mirror, b"ping").await;
}

/// The port is for the client only, and only for as long as it keeps its connection.
#[tokio::test]
async fn is_there_for_its_client_only() {
    let dir = tempfile::tempdir().expect("directory");
    let mirror = mirror("127.0.0.1:0").await;
    let server = start(&config("private_networks = true", ""), dir.path(), None).await;
    let client = Client::new(addr(&server, "socks").await).await;
    client.ask(&written(mirror), mirror, b"ping").await;
    let other = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let datagram = [&[0, 0, 0], &written(mirror)[..], b"mine"].concat();
    other.send_to(&datagram, client.port).await.expect("send");
    let mut buffer = [0; 64];
    let answer = tokio::time::timeout(MOMENT, other.recv_from(&mut buffer));
    assert!(answer.await.is_err());
    client.ask(&written(mirror), mirror, b"ping").await;

    let port = client.port;
    drop(client);
    let free = async {
        while UdpSocket::bind(port).await.is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(LIMIT, free)
        .await
        .expect("the port is free");
}

/// The proxy tells the port that its settings say, or that there is none.
#[tokio::test]
async fn keeps_to_the_settings() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let free = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = free.local_addr().expect("local address").port();
    drop(free);
    let told = "udp_address = \"203.0.113.5\"";
    let text = config(&format!("udp_ports = {port}, {told}"), "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let proxy = addr(&server, "socks").await;
    let (_first, reply) = ask(proxy).await;
    let expected = [&[5, 0, 0], &written(([203, 0, 113, 5], port).into())[..]].concat();
    assert_eq!(reply, expected);
    let (mut second, reply) = ask(proxy).await;
    assert_eq!(reply[..2], [5, 1]);
    assert!(rest(&mut second).await.is_empty());

    apply(&server, &config("udp = false", "")).await;
    let (_, reply) = ask(addr(&server, "socks").await).await;
    assert_eq!(reply[..2], [5, 7]);
    let lines = file.lines(2).await;
    let told: Vec<_> = lines
        .iter()
        .map(|line| (line["method"].clone(), line["status"].clone()))
        .collect();
    assert_eq!(
        told,
        [("UDP".into(), 503.into()), ("UDP".into(), 501.into())]
    );
}

/// The quota of a consumer holds for datagrams, silence ends an association, and so does the end
/// of the consumer.
#[tokio::test]
async fn ends_when_it_may_not_go_on() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mirror = mirror("127.0.0.1:0").await;
    let with = |settings: &str, more: &str| {
        let alice = format!("[consumers.alice]\n{more}");
        config(&format!("private_networks = true, {settings}"), "")
            .replace("[consumers.alice]", &alice)
    };
    let quota = with("udp = true", "quota = { traffic = \"1000B\" }");
    let server = start(&quota, dir.path(), Some(file.log.clone())).await;
    let mut client = Client::new(addr(&server, "socks").await).await;
    client.ask(&written(mirror), mirror, &[7; 500]).await;
    client.send(&written(mirror), b"more").await;
    assert!(rest(&mut client.control).await.is_empty());

    // It holds for what others send as well.
    apply(
        &server,
        &with("udp = true", "quota = { traffic = \"3000B\" }"),
    )
    .await;
    let mut client = Client::new(addr(&server, "socks").await).await;
    let seen = client.ask(&written(mirror), mirror, b"ping").await;
    for _ in 0..3 {
        let sent = client.socket.send_to(&[7; 1500], ("127.0.0.1", seen)).await;
        sent.expect("send");
    }
    assert!(rest(&mut client.control).await.is_empty());

    apply(&server, &with("udp = true", "")).await;
    let mut client = Client::new(addr(&server, "socks").await).await;
    client.ask(&written(mirror), mirror, b"ping").await;
    apply(&server, &with("udp = true", "enabled = false")).await;
    assert!(rest(&mut client.control).await.is_empty());

    apply(&server, &with("idle_timeout = \"1s\"", "")).await;
    let mut client = Client::new(addr(&server, "socks").await).await;
    client.ask(&written(mirror), mirror, b"ping").await;
    assert!(rest(&mut client.control).await.is_empty());

    let lines = file.lines(4).await;
    let errors: Vec<_> = lines.iter().map(|line| line["error"].clone()).collect();
    assert_eq!(
        errors,
        [
            "traffic quota used up".into(),
            "traffic quota used up".into(),
            "the consumer may not be connected any longer".into(),
            serde_json::Value::Null,
        ]
    );
}

/// Datagrams wait while the name of their destination is looked up.
#[tokio::test]
async fn waits_for_names() {
    let dir = tempfile::tempdir().expect("directory");
    let mirror = mirror("127.0.0.1:0").await;
    // A DNS server that takes its time, and knows one address for every name.
    let dns = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let server = dns.local_addr().expect("local address");
    tokio::spawn(async move {
        let mut buffer = [0; 512];
        while let Ok((length, from)) = dns.recv_from(&mut buffer).await {
            let question = &buffer[12..length];
            let end = question.iter().position(|&byte| byte == 0).expect("a name") + 5;
            let four = question[end - 3] == 1;
            let mut answer = [
                &buffer[..2],
                &[0x81, 0x80, 0, 1, 0, u8::from(four), 0, 0, 0, 0],
            ]
            .concat();
            answer.extend_from_slice(&question[..end]);
            if four {
                answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            dns.send_to(&answer, from).await.expect("answer");
        }
    });
    let text = config("private_networks = true", "");
    let dns = format!("[dns]\nservers = [\"{server}\"]\n{text}");
    let server = start(&dns, dir.path(), None).await;
    let client = Client::new(addr(&server, "socks").await).await;
    let to = named("late.test", mirror.port());
    for payload in [b"one", b"two", b"six"] {
        client.send(&to, payload).await;
    }
    for payload in [b"one", b"two", b"six"] {
        let answer = client.receive(LIMIT).await.expect("an answer");
        assert!(answer.ends_with(payload), "{answer:?}");
    }
    client.ask(&to, mirror, b"more").await;
}

/// Many destinations at once are kept track of, and beyond that those that have been silent for
/// longest make room.
#[tokio::test]
async fn keeps_track_of_many_destinations() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mirror = mirror("127.0.0.1:0").await;
    let text = config("private_networks = true", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let client = Client::new(addr(&server, "socks").await).await;
    client.ask(&written(mirror), mirror, b"first").await;
    // Ports that none of the other tests uses: they run at the same time.
    let ports = (1..=1023).map(|port| ([127, 0, 0, 1], port).into());
    for to in ports.chain(["[::1]:1".parse().expect("address")]) {
        client.send(&written(to), b"x").await;
        tokio::task::yield_now().await;
    }
    let lines = file.lines(1).await;
    assert_eq!(lines[0]["uri"], mirror.to_string());
    client.ask(&written(mirror), mirror, b"again").await;
}
