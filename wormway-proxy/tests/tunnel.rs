//! Integration tests of tunnels from one end to the other: a Wormway that everybody can connect to,
//! with a proxy whose clients go through the tunnel, and one that nobody can connect to, which
//! makes it.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{ServerConfig, pki_types::PrivateKeyDer, version::TLS13};
use wormway_protocols::{Destination, Host};
use wormway_runtime::{AccessLog, Carriage, Server, TunnelState, UplinkReport};
use wormway_tls::provider;
use wormway_tunnel::{Answer, Event, Key, Problem, Request, admit_tls};

use crate::common::{LIMIT, addr, apply, closed, connect, echo, exchange, parse, rest, start};
use crate::datagrams::{Client, MOMENT, mirror, named, written};
use crate::log_file::LogFile;

/// What both ends know.
const PASSWORD: &str = "correct horse battery";
/// The replies of SOCKS5.
const SUCCEEDED: u8 = 0;
/// The proxy could not connect, and there is no reply that says why.
const FAILED: u8 = 1;
/// The other side does not allow it.
const NOT_ALLOWED: u8 = 2;
/// There is no such host.
const UNREACHABLE: u8 = 4;
/// The destination has refused.
const REFUSED: u8 = 5;

/// Returns an address of this machine that nobody listens on, over TCP or over UDP.
async fn free_address() -> SocketAddr {
    for _ in 0..100 {
        let address = closed().await;
        if UdpSocket::bind(address).await.is_ok() {
            return address;
        }
    }
    panic!("no port is free");
}

/// The configuration of the end that everybody can connect to: machines sign in at `address`, and
/// a proxy that lets everyone in sends everything there.
fn near(address: SocketAddr, more: &str) -> String {
    format!(
        r#"
        [listeners.socks]
        listen = ["127.0.0.1:0"]
        protocol = "socks5"
        proxy = {{ auth = false }}
        [listeners.tunnel]
        listen = ["{address}"]
        protocol = "tunnel"
        {more}
        [outbounds.home]
        protocol = "tunnel"
        password = "{PASSWORD}"
        [rules.home]
        outbound = "home"
        "#
    )
}

/// The configuration of the other end, which connects to `address`, and lets the first one get to
/// what is in `allow`.
fn far(address: SocketAddr, allow: &str, more: &str) -> String {
    let port = address.port();
    format!(
        r#"
        [tunnels.vps]
        address = "site.test:{port}"
        name = "home"
        password = "{PASSWORD}"
        allow = {allow}
        {more}
        "#
    )
}

/// Both ends of a tunnel.
struct Ends {
    /// The one that everybody can connect to.
    near: Server,
    /// Where machines connect to it.
    address: SocketAddr,
    /// The other one.
    far: Server,
    /// Where their files are.
    _dir: TempDir,
}

/// Waits until the tunnel of `far` is up, and returns how it is doing.
async fn up(far: &Server) -> UplinkReport {
    state(far, |state| match state {
        TunnelState::Up(up) => Some(up),
        _ => None,
    })
    .await
}

/// Waits until the tunnel of `far` is down, and returns why.
async fn down(far: &Server) -> String {
    state(far, |state| match state {
        TunnelState::Down { problem, .. } => Some(problem),
        _ => None,
    })
    .await
}

/// Waits until `pick` finds something in how the tunnel of `far` is doing, and returns that.
async fn state<T>(far: &Server, pick: impl Fn(TunnelState) -> Option<T>) -> T {
    let waiting = async {
        loop {
            let reports = far.tunnels().await;
            let [report] = &reports[..] else {
                panic!("{reports:?}");
            };
            assert_eq!(report.name.as_str(), "vps");
            if let Some(picked) = pick(report.state.clone()) {
                return picked;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(LIMIT, waiting).await.expect("in time")
}

impl Ends {
    /// Starts both of them, and waits until the tunnel is up.
    async fn start(allow: &str, more: &str) -> Self {
        Self::start_with(allow, more, None).await
    }

    /// Does the same, and has the second one write to `access_log`.
    async fn start_with(allow: &str, more: &str, access_log: Option<AccessLog>) -> Self {
        let dir = tempfile::tempdir().expect("a directory");
        let address = free_address().await;
        let near = start(&near(address, ""), dir.path(), None).await;
        let far = start(&far(address, allow, more), dir.path(), access_log).await;
        up(&far).await;
        Self {
            near,
            address,
            far,
            _dir: dir,
        }
    }

    /// Asks the proxy for a connection to the destination that is `written`, and returns it with
    /// the reply.
    async fn ask(&self, written: &[u8]) -> (TcpStream, u8) {
        ask(&self.near, written).await
    }
}

/// Asks the proxy of `near` for a connection to the destination that is `written`.
async fn ask(near: &Server, written: &[u8]) -> (TcpStream, u8) {
    let mut stream = connect(addr(near, "socks").await).await;
    assert_eq!(exchange(&mut stream, &[5, 1, 0], 2).await, [5, 0]);
    let request = [&[5, 1, 0][..], written].concat();
    let reply = exchange(&mut stream, &request, 10).await;
    (stream, reply[1])
}

/// Passes on to `address` whatever comes in over TCP, but nothing more of that once `is_cut` says so.
/// Returns where it does.
async fn relay(address: SocketAddr, is_cut: Arc<Notify>) -> SocketAddr {
    let relay = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let relayed = relay.local_addr().expect("local address");
    tokio::spawn(async move {
        while let Ok((mut client, _)) = relay.accept().await {
            let is_cut = is_cut.clone();
            tokio::spawn(async move {
                let mut server = TcpStream::connect(address).await.expect("connect");
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                    // Both connections stay open, and nobody gets to know.
                    () = is_cut.notified() => std::future::pending().await,
                }
            });
        }
    });
    relayed
}

/// Clients of the first end get to what only the second one can reach, by its address and by its
/// name, or hear why not. Rules of the second one are for its own clients.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leads_to_the_other_end() {
    for (transport, carriage) in [
        ("quic", Carriage::Quic),
        ("tcp", Carriage::Tls),
        ("auto", Carriage::Quic),
    ] {
        let more = format!("transport = \"{transport}\"\n[rules.nothing]\noutbound = \"block\"");
        let ends = Ends::start("[\"127.0.0.0/8\", \"nowhere.test\"]", &more).await;
        assert_eq!(up(&ends.far).await.carriage, carriage);
        let (echo, closed) = (echo().await, closed().await);
        for destination in [written(echo), named("site.test", echo.port())] {
            let (mut stream, reply) = ends.ask(&destination).await;
            assert_eq!(reply, SUCCEEDED);
            let many: Vec<u8> = (0..3_000_000).map(|at| (at % 251) as u8).collect();
            let (mut reader, mut writer) = stream.split();
            let sending = async {
                writer.write_all(&many).await.expect("send");
                writer.shutdown().await.expect("finish");
            };
            let ((), back) = tokio::join!(sending, rest(&mut reader));
            assert!(back == many, "{transport}: {}", back.len());
        }
        for (destination, expected) in [
            (written(closed), REFUSED),
            (named("site.test", closed.port()), REFUSED),
            (named("nowhere.test", 80), UNREACHABLE),
            (named("nobody.test", 80), UNREACHABLE),
            (
                written("192.0.2.1:80".parse().expect("an address")),
                NOT_ALLOWED,
            ),
        ] {
            assert_eq!(
                ends.ask(&destination).await.1,
                expected,
                "{transport} {destination:?}"
            );
        }
        let report = up(&ends.far).await;
        assert!(
            report.received > 6_000_000 && report.sent > 6_000_000,
            "{report:?}"
        );
        assert!(
            report
                .latency
                .is_some_and(|latency| latency < Duration::from_secs(1))
        );
        let crews = ends.near.agents();
        let agent = &crews[0].agents[0];
        assert_eq!(agent.offers, ["127.0.0.0/8", "nowhere.test"]);
        assert_eq!(
            (agent.carriage, agent.version.is_empty()),
            (carriage, false)
        );
        ends.far.shutdown().await;
        ends.near.shutdown().await;
    }
}

/// Datagrams get there too, as long as the tunnel takes any, and what comes back says where it is
/// from.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passes_datagrams_on() {
    for transport in ["quic", "tcp"] {
        let more = format!("transport = \"{transport}\"");
        let ends = Ends::start("[\"127.0.0.1\", \"site.test\"]", &more).await;
        let mirror = mirror("127.0.0.1:0").await;
        let client = Client::open(addr(&ends.near, "socks").await).await;
        let large = vec![b'x'; 8000];
        for payload in [&b"hello"[..], &large] {
            client.send(&written(mirror), payload).await;
            let answer = client.receive(LIMIT).await.expect("an answer");
            assert!(answer.starts_with(&written(mirror)), "{transport}");
            assert!(answer.ends_with(payload), "{transport}");
        }
        client
            .send(&named("site.test", mirror.port()), b"by name")
            .await;
        let answer = client.receive(LIMIT).await.expect("an answer");
        assert!(answer.ends_with(b" by name"), "{transport}");
        // It is not one of those that are allowed.
        client
            .send(&written(([127, 0, 0, 2], mirror.port()).into()), b"no")
            .await;
        assert_eq!(client.receive(MOMENT).await, None);
        drop(client);

        let without = far(
            ends.address,
            "[\"127.0.0.1\"]",
            &format!("{more}\nudp = false"),
        );
        apply(&ends.far, &without).await;
        up(&ends.far).await;
        let client = Client::open(addr(&ends.near, "socks").await).await;
        client.send(&written(mirror), b"hello").await;
        assert_eq!(client.receive(MOMENT).await, None);
    }
}

/// The other side gets to what it is allowed to, whether that is named by its name, its address or
/// its network, and at no other port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keeps_to_what_is_allowed() {
    let (one, two) = (echo().await, echo().await);
    let (first, second) = (one.port(), two.port());
    let allow = format!("[\"site.test:{first}\", \"127.0.0.0/24:{second}\"]");
    let ends = Ends::start(&allow, "").await;
    for (destination, expected) in [
        (named("site.test", first), SUCCEEDED),
        // A name that is not on the list, at an address that is.
        (named("other.test", second), SUCCEEDED),
        (written(two), SUCCEEDED),
        (named("site.test", second), SUCCEEDED),
        // The name is allowed there, and not whatever has the same address.
        (written(one), NOT_ALLOWED),
        (named("other.test", first), NOT_ALLOWED),
        (named("sub.site.test", first), UNREACHABLE),
    ] {
        assert_eq!(ends.ask(&destination).await.1, expected, "{destination:?}");
    }
}

/// When the first end is gone and comes back, the second one connects again, and those who have
/// connected meanwhile only have to wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn comes_back() {
    let ends = Ends::start("[\"127.0.0.1\"]", "").await;
    let echo = echo().await;
    let (mut stream, reply) = ends.ask(&written(echo)).await;
    assert_eq!(reply, SUCCEEDED);
    let Ends {
        near: last,
        address,
        far,
        _dir: dir,
    } = ends;
    // It ends what goes through it in time.
    let (_, rest) = tokio::join!(last.shutdown(), async {
        exchange(&mut stream, b"still there", 11).await;
        stream.shutdown().await.expect("finish");
        rest(&mut stream).await
    });
    assert!(rest.is_empty());
    let problem = down(&far).await;
    assert!(!problem.is_empty());
    let next = start(&near(address, ""), dir.path(), None).await;
    let began = Instant::now();
    let (mut stream, reply) = ask(&next, &written(echo)).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(exchange(&mut stream, b"hello", 5).await, b"hello");
    assert!(
        began.elapsed() < Duration::from_secs(4),
        "{:?}",
        began.elapsed()
    );
    up(&far).await;
}

/// When the first end has to change its listener, there is another link at once, however long
/// something goes on over the last one. Datagrams change over by themselves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaces_links_in_use() {
    let (echo, mirror) = (echo().await, mirror("127.0.0.1:0").await);
    for transport in ["quic", "tcp"] {
        let more = format!("transport = \"{transport}\"");
        let ends = Ends::start("[\"127.0.0.1\"]", &more).await;
        let (mut last, reply) = ends.ask(&written(echo)).await;
        assert_eq!(reply, SUCCEEDED);
        let client = Client::open(addr(&ends.near, "socks").await).await;
        let answers = async || {
            client.send(&written(mirror), b"datagram").await;
            client.receive(LIMIT).await.is_some()
        };
        assert!(answers().await);
        apply(&ends.near, &near(ends.address, "max_connections = 100")).await;
        assert!(answers().await, "{transport}");
        let (mut next, reply) = ends.ask(&written(echo)).await;
        assert_eq!(reply, SUCCEEDED, "{transport}");
        for stream in [&mut last, &mut next] {
            assert_eq!(exchange(stream, b"hello", 5).await, b"hello");
        }
        drop(last);
        let waiting = async {
            while ends.near.agents()[0].agents.len() > 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let waited = tokio::time::timeout(LIMIT, waiting).await;
        waited.expect("nothing keeps the last link");
        assert!(answers().await, "{transport}");
    }
}

/// So there is when nothing comes from the other side any longer, before anybody knows whether that
/// is for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaces_links_that_fall_silent() {
    let dir = tempfile::tempdir().expect("a directory");
    let address = free_address().await;
    let near = start(&near(address, ""), dir.path(), None).await;
    let is_cut = Arc::new(Notify::new());
    let relayed = relay(address, is_cut.clone()).await;
    let text = far(relayed, "[\"127.0.0.1\"]", "transport = \"tcp\"");
    let far = start(&text, dir.path(), None).await;
    up(&far).await;
    let echo = echo().await;
    // While something goes on, both sides find out sooner.
    let (_last, reply) = ask(&near, &written(echo)).await;
    assert_eq!(reply, SUCCEEDED);
    is_cut.notify_waiters();
    let waiting = async {
        while near.agents()[0].agents.len() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(LIMIT, waiting).await.expect("in time");
    let (mut next, reply) = ask(&near, &written(echo)).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(exchange(&mut next, b"hello", 5).await, b"hello");
}

/// The second end itself sees to it that the first one gets nowhere else, whatever that asks for.
#[tokio::test]
async fn does_not_rely_on_the_other_side() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    let dir = tempfile::tempdir().expect("a directory");
    let more = "transport = \"tcp\"\nudp = false";
    let _far = start(&far(address, "[\"127.0.0.1\"]", more), dir.path(), None).await;
    let made = rcgen::generate_simple_self_signed(["any.test".to_owned()]).expect("certificate");
    let key = PrivateKeyDer::try_from(made.signing_key.serialize_der()).expect("a key");
    let tls = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key);
    let acceptor = TlsAcceptor::from(Arc::new(tls.expect("a sound certificate")));
    let admitting = async {
        let (stream, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(stream).await.expect("TLS");
        admit_tls(tls, |_| Some(Key::new(PASSWORD))).await
    };
    let admitted = tokio::time::timeout(LIMIT, admitting).await;
    let (introduction, mut keeper) = admitted.expect("in time").expect("a machine");
    assert!(!introduction.datagrams);
    let link = keeper.link().clone();
    tokio::spawn(async move { while !matches!(keeper.next().await, Event::Ended(_)) {} });
    let to = |host: &str, port| {
        let destination = Destination::new(Host::parse(host).expect("a host"), port);
        Request::Connect(destination.expect("a destination"))
    };
    for (request, expected) in [
        (Request::Datagrams(1), Problem::NotAllowed),
        (to("192.0.2.1", 80), Problem::NotAllowed),
        (to("127.0.0.1", closed().await.port()), Problem::Refused),
        (to("nobody.test", 80), Problem::NoSuchHost),
    ] {
        let asking = async {
            let mut stream = link.open().await?;
            stream.write_all(&request.write()).await?;
            Answer::read(&mut stream).await
        };
        let answer = tokio::time::timeout(LIMIT, asking).await.expect("in time");
        let answer = answer.expect("an answer");
        assert!(
            matches!(answer, Answer::Denied(problem, _) if problem == expected),
            "{request:?}: {answer:?}"
        );
    }
}

/// Where no datagrams get through, the tunnel goes over TLS, unless it is to go over QUIC only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn does_without_datagrams() {
    let dir = tempfile::tempdir().expect("a directory");
    let address = free_address().await;
    let _near = start(&near(address, ""), dir.path(), None).await;
    // Only what goes over TCP gets from here to there.
    let relayed = relay(address, Arc::default()).await;
    let silent = UdpSocket::bind(relayed).await.expect("bind");
    let began = Instant::now();
    let far = start(&self::far(relayed, "[\"127.0.0.1\"]", ""), dir.path(), None).await;
    assert_eq!(up(&far).await.carriage, Carriage::Tls);
    let took = began.elapsed();
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_secs(4),
        "{took:?}"
    );
    // If the system knows that nobody is there, there is nothing to wait for.
    drop(silent);
    apply(
        &far,
        &self::far(relayed, "[\"127.0.0.1\", \"127.0.0.2\"]", ""),
    )
    .await;
    let began = Instant::now();
    assert_eq!(up(&far).await.carriage, Carriage::Tls);
    assert!(began.elapsed() < Duration::from_secs(4));
    let only = self::far(relayed, "[\"127.0.0.1\"]", "transport = \"quic\"");
    apply(&far, &only).await;
    let problem = down(&far).await;
    assert!(problem.starts_with("cannot reach site.test:"), "{problem}");
}

/// The logs and the Admin API tell why there is no tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn says_what_is_wrong() {
    let dir = tempfile::tempdir().expect("a directory");
    let address = free_address().await;
    let nobody = start(&far(address, "[\"127.0.0.1\"]", ""), dir.path(), None).await;
    let problem = down(&nobody).await;
    assert!(problem.starts_with("cannot reach site.test:"), "{problem}");
    let _near = start(&near(address, ""), dir.path(), None).await;
    let wrong = far(address, "[\"127.0.0.1\"]", "").replace(PASSWORD, "incorrect horse battery");
    let wrong = start(&wrong, dir.path(), None).await;
    let problem = down(&wrong).await;
    assert!(
        problem.ends_with("the server refuses: unknown name or password"),
        "{problem}"
    );
    // It is found out before anything changes that a file is not there, and that one is no good.
    let short = dir.path().join("short");
    std::fs::write(short, "too short\n").expect("write");
    for file in ["none", "short"] {
        let text = far(address, "[\"127.0.0.1\"]", "");
        let text = text.replace(
            &format!("\"{PASSWORD}\""),
            &format!("{{ file = \"{file}\" }}"),
        );
        let error = wrong
            .apply(parse(&text))
            .await
            .expect_err("no such password");
        assert!(
            format!("{error:?}").contains("tunnels.vps.password"),
            "{error:?}"
        );
    }
}

/// What goes through a tunnel goes on when its settings change, and new things go by the new ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn follows_the_configuration() {
    let (one, two) = (echo().await, echo().await);
    let only = |port: u16| format!("[\"127.0.0.1:{port}\"]");
    let ends = Ends::start(&only(one.port()), "").await;
    let (mut stream, reply) = ends.ask(&written(one)).await;
    assert_eq!(reply, SUCCEEDED);
    assert_eq!(ends.ask(&written(two)).await.1, NOT_ALLOWED);
    apply(&ends.far, &far(ends.address, &only(two.port()), "")).await;
    up(&ends.far).await;
    // The first one leaves as soon as the second one is there.
    let waiting = async {
        while ends.ask(&written(two)).await.1 != SUCCEEDED {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(LIMIT, waiting).await.expect("in time");
    assert_eq!(ends.ask(&written(one)).await.1, NOT_ALLOWED);
    assert_eq!(
        exchange(&mut stream, b"still there", 11).await,
        b"still there"
    );

    apply(&ends.far, "").await;
    assert!(ends.far.tunnels().await.is_empty());
    let (_, reply) = ends.ask(&written(two)).await;
    assert_eq!(reply, FAILED);
    assert_eq!(
        exchange(&mut stream, b"still there", 11).await,
        b"still there"
    );
    drop(stream);
    let waiting = async {
        while !ends.near.agents()[0].agents.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(LIMIT, waiting).await.expect("in time");
}

/// Everything that goes through a tunnel has a line in the access log of the second end too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_lines() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = LogFile::open(dir.path());
    let ends = Ends::start_with("[\"127.0.0.1\"]", "", Some(file.log.clone())).await;
    let (echo, mirror) = (echo().await, mirror("127.0.0.1:0").await);
    let (mut stream, _) = ends.ask(&written(echo)).await;
    exchange(&mut stream, b"hello", 5).await;
    drop(stream);
    let outside = "192.0.2.1:80".parse().expect("an address");
    ends.ask(&written(outside)).await;
    let client = Client::open(addr(&ends.near, "socks").await).await;
    client.send(&written(mirror), b"hello").await;
    client.receive(LIMIT).await.expect("an answer");
    drop(client);
    ends.near.shutdown().await;
    ends.far.shutdown().await;
    let lines = file.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    for (method, uri, status, error) in [
        ("CONNECT", echo, 200, None),
        ("UDP", mirror, 200, None),
        (
            "CONNECT",
            outside,
            403,
            Some("the tunnel does not allow the destination"),
        ),
    ] {
        let mut lines = lines.iter();
        let line = lines.find(|line| line["uri"] == uri.to_string());
        let line = line.expect("a line");
        assert_eq!(
            (&line["listener"], &line["protocol"]),
            (&"vps".into(), &"Tunnel".into())
        );
        assert_eq!(
            (&line["method"], &line["status"]),
            (&method.into(), &status.into())
        );
        assert_eq!(line["error"].as_str(), error, "{line}");
    }
}
