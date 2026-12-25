//! Integration tests of what tunnels are mostly for: a gateway that everybody can connect to
//! publishes a website and other services of a machine that nobody can connect to. The names of
//! those are only known there.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;
#[path = "common/log_file.rs"]
mod log_file;
#[allow(dead_code, reason = "the only client with TLS is a tunnel here")]
#[path = "../../wormway-proxy/tests/common/tls.rs"]
mod tls;

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use axum::extract::ConnectInfo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wormway_runtime::{Carriage, Server, TargetState, TunnelState};
use wormway_testing::free_port;

use crate::common::{addr, start_logged};
use crate::datagrams::{ask, ask_within, client, echo};
use crate::log_file::LogFile;
use crate::tls::certificate;

/// How long any exchange may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);
/// What both ends know.
const PASSWORD: &str = "correct horse battery";

/// Returns what comes of `work`, which has to be in time.
async fn soon<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, work).await.expect("in time")
}

/// Starts a web server that answers with the port that the request came from, and with the host and
/// the path that it is for. It takes a moment for `/slow`.
async fn web() -> SocketAddr {
    let answer = |ConnectInfo(from): ConnectInfo<SocketAddr>, request: axum::extract::Request| {
        let host = request.headers()["host"].to_str().expect("text").to_owned();
        async move {
            if request.uri().path() == "/slow" {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            format!("{} {host} {}", from.port(), request.uri().path())
        }
    };
    let app = axum::Router::new().fallback(answer);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    address
}

/// The gateway, with its files in `dir`. Machines sign in at `tunnel`, or at `/agents` of the
/// website with TLS, and the site `nas.test` is at these `targets` near them.
async fn gateway(dir: &Path, file: &LogFile, targets: &str) -> Server {
    let (certificates, _) = certificate(dir);
    let text = format!(
        r#"
        {certificates}
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        [listeners.secure]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        tls = {{ certificates = ["site"] }}
        [listeners.raw]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.udp]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [listeners.proxy]
        listen = ["127.0.0.1:0"]
        protocol = "http_proxy"
        proxy = {{ auth = false, private_networks = true }}
        [listeners.tunnel]
        listen = ["127.0.0.1:0"]
        protocol = "tunnel"
        [listeners.agents]
        protocol = "tunnel"
        [routes.agents]
        listeners = ["secure"]
        match = {{ paths = ["/agents"] }}
        proxy = "agents"
        [routes.nas]
        match = {{ hosts = ["nas.test"] }}
        upstream = "nas"
        [routes.raw]
        listeners = ["raw", "udp"]
        upstream = "nas"
        [upstreams.nas]
        targets = {targets}
        outbound = "home"
        [outbounds.home]
        protocol = "tunnel"
        password = "{PASSWORD}"
        "#
    );
    start_logged(&text, dir, Some(file.log.clone())).await
}

/// Starts the machine, which connects to `address` as `more` says, and lets others get to what is
/// called `nas.inside` there.
async fn machine(dir: &Path, address: SocketAddr, more: &str) -> Server {
    let text = format!(
        r#"
        [dns.hosts]
        "nas.inside" = ["127.0.0.1"]
        [tunnels.vps]
        address = "{address}"
        name = "home"
        password = "{PASSWORD}"
        allow = ["nas.inside"]
        {more}
        "#
    );
    start_logged(&text, dir, None).await
}

/// Waits until the tunnel of `machine` is up, and returns what it goes over.
async fn up(machine: &Server) -> Carriage {
    soon(async {
        loop {
            if let TunnelState::Up(up) = &machine.tunnels().await[0].state {
                return up.carriage;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
}

/// Asks the `gateway` for `path` of `nas.test`, and returns the status and the body.
async fn get(gateway: &Server, path: &str) -> (u16, String) {
    let at = addr(gateway, "web").await;
    let client = reqwest::Client::builder().no_proxy().build();
    let client = client.expect("a client");
    let request = client
        .get(format!("http://{at}{path}"))
        .header("host", "nas.test");
    soon(async {
        let answer = request.send().await.expect("an answer");
        (
            answer.status().as_u16(),
            answer.text().await.expect("a body"),
        )
    })
    .await
}

/// A website near the machine is there for everybody, whichever way the machine gets to the
/// gateway, and so is anything else that goes over TCP. Requests share a connection to the website.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publishes_websites() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = LogFile::open(dir.path());
    let web = web().await;
    let near = gateway(
        dir.path(),
        &file,
        &format!("[\"nas.inside:{}\"]", web.port()),
    )
    .await;
    let (direct, secure) = (addr(&near, "tunnel").await, addr(&near, "secure").await);
    let through = format!(
        "outbound = \"office\"\n[outbounds.office]\nprotocol = \"http_proxy\"\naddress = \"{}\"\n",
        addr(&near, "proxy").await
    );
    let over_websocket =
        "websocket = { path = \"/agents\" }\ntls = { ca = \"site.pem\", sni = \"site.test\" }\n";
    for (address, more, carriage) in [
        (direct, "transport = \"quic\"\n".to_owned(), Carriage::Quic),
        (direct, "transport = \"tcp\"\n".to_owned(), Carriage::Tls),
        (secure, over_websocket.to_owned(), Carriage::WebSocket),
        (direct, through.clone(), Carriage::Tls),
        (
            secure,
            format!("{over_websocket}{through}"),
            Carriage::WebSocket,
        ),
    ] {
        let machine = machine(dir.path(), address, &more).await;
        assert_eq!(up(&machine).await, carriage, "{more}");
        let mut from = Vec::new();
        for number in 0..10 {
            let (status, body) = get(&near, &format!("/{number}")).await;
            assert_eq!(status, 200, "{body}");
            let (port, rest) = body.split_once(' ').expect("a port");
            assert_eq!(rest, format!("nas.test /{number}"));
            from.push(port.to_owned());
        }
        // A request that comes at once may find the connection of the last one still busy.
        from.sort();
        from.dedup();
        assert!(from.len() <= 3, "{more}: {from:?}");
        let mut raw = TcpStream::connect(addr(&near, "raw").await)
            .await
            .expect("connect");
        let request = b"GET /raw HTTP/1.1\r\nHost: raw.test\r\nConnection: close\r\n\r\n";
        let mut answer = String::new();
        soon(async {
            raw.write_all(request).await.expect("send");
            raw.read_to_string(&mut answer).await.expect("an answer");
        })
        .await;
        assert!(answer.ends_with(" raw.test /raw"), "{answer}");
        drop(raw);
        let crews = near.agents();
        let agents = &crews[0].agents;
        assert_eq!(agents.last().expect("the machine").carriage, carriage);
        machine.shutdown().await;
    }
}

/// Requests wait for a machine that may come any moment, and hear soon that there is none if none
/// has been there for a while.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waits_for_the_machine() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = LogFile::open(dir.path());
    let web = web().await;
    let near = gateway(
        dir.path(),
        &file,
        &format!("[\"nas.inside:{}\"]", web.port()),
    )
    .await;
    assert_eq!(get(&near, "/early").await.0, 502);
    let at = addr(&near, "tunnel").await;
    let coming = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        machine(dir.path(), at, "").await
    };
    let ((status, body), first) = tokio::join!(get(&near, "/"), coming);
    assert_eq!(status, 200, "{body}");
    // The next process takes over, and what is asked meanwhile only takes longer.
    let restarting = async {
        first.shutdown().await;
        machine(dir.path(), at, "").await
    };
    let (statuses, _next) = tokio::join!(
        async {
            let mut statuses = Vec::new();
            for _ in 0..50 {
                statuses.push(get(&near, "/").await.0);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            statuses
        },
        restarting
    );
    assert_eq!(statuses, [200; 50]);
    let lines = file.lines(52).await;
    let early = lines.iter().find(|line| line["uri"] == "/early");
    let error = early.expect("a line")["error"].as_str().expect("an error");
    assert!(error.contains("no machine is signed in"), "{error}");
}

/// Targets that are checked get requests as soon as the machine is there, however long it takes
/// until the next check and however many they have to pass otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checks_targets_once_the_machine_is_there() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = LogFile::open(dir.path());
    let web = web().await.port();
    let checked = format!(
        "[\"nas.inside:{web}\"]\nhealth_check = {{ kind = \"tcp\", interval = \"1h\", \
         timeout = \"100ms\", healthy = 3 }}"
    );
    let near = gateway(dir.path(), &file, &checked).await;
    let (status, body) = get(&near, "/").await;
    assert_eq!(status, 503, "{body}");
    let target = &near.upstreams()[0].targets[0];
    let TargetState::Unhealthy = target.state else {
        panic!("{:?}", target.state);
    };
    let _machine = machine(dir.path(), addr(&near, "tunnel").await, "").await;
    soon(async {
        while get(&near, "/").await.0 != 200 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// A service on UDP near the machine is there for everybody too, with a flow for each client. The
/// flows wait for the machine to come, do not keep it from leaving, and go on with the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publishes_datagrams() {
    let port = echo("nas").await.port();
    let publish = async |transport: &str, carriage: Carriage| {
        let dir = tempfile::tempdir().expect("a directory");
        let file = LogFile::open(dir.path());
        let near = gateway(dir.path(), &file, &format!("[\"nas.inside:{port}\"]")).await;
        let (tunnel, udp) = (addr(&near, "tunnel").await, addr(&near, "udp").await);
        let more = format!("transport = \"{transport}\"");
        let start = || machine(dir.path(), tunnel, &more);
        let (one, two) = (client(udp).await, client(udp).await);
        // The first datagram is there before the machine.
        let (answer, first) = tokio::join!(ask(&one, "early"), start());
        assert_eq!((&*answer.0, &*answer.2), ("nas", "early"), "{transport}");
        assert_eq!(up(&first).await, carriage);
        for text in ["", "a", &"x".repeat(8000)] {
            assert_eq!(
                ask(&one, text).await,
                ("nas".to_owned(), answer.1, text.to_owned())
            );
        }
        assert_ne!(ask(&two, "b").await.1, answer.1, "{transport}");

        let next = start().await;
        up(&next).await;
        let began = Instant::now();
        first.shutdown().await;
        let took = began.elapsed();
        assert!(took < Duration::from_secs(5), "{transport}: {took:?}");
        let (name, other, text) = ask(&one, "still there").await;
        assert_eq!((&*name, &*text), ("nas", "still there"), "{transport}");
        assert_ne!(other, answer.1, "{transport}");
        next.shutdown().await;
        // Nobody comes back: what the client sends is lost, and it may try again later.
        assert_eq!(
            ask_within(&one, "lost", Duration::from_millis(200)).await,
            None
        );
        near.shutdown().await;
        let client = one.local_addr().expect("an address").port();
        let lines = file.lines(4).await;
        let mut lines = lines.iter().filter(|line| line["client_port"] == client);
        let mut next = || lines.next().expect("a line").clone();
        let (moved, ended) = (next(), next());
        for line in [&moved, &ended] {
            assert_eq!(line["target"], format!("nas.inside:{port}"), "{line}");
            assert_eq!(
                (&line["status"], &line["error"]),
                (&200.into(), &().into()),
                "{line}"
            );
        }
    };
    tokio::join!(
        publish("quic", Carriage::Quic),
        publish("tcp", Carriage::Tls)
    );
}

/// Nothing that a machine is asked for breaks off when it leaves, and it does not stay for
/// connections that nobody uses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finishes_requests() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = LogFile::open(dir.path());
    let targets = format!("[\"nas.inside:{}\"]", web().await.port());
    let near = gateway(dir.path(), &file, &targets).await;
    let machine = machine(dir.path(), addr(&near, "tunnel").await, "").await;
    up(&machine).await;
    // There is a connection for each, one of which nobody uses after that.
    let ((one, _), (two, _)) = tokio::join!(get(&near, "/slow"), get(&near, "/slow"));
    assert_eq!((one, two), (200, 200));
    let leaving = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let began = Instant::now();
        machine.shutdown().await;
        began.elapsed()
    };
    let ((status, body), took) = tokio::join!(get(&near, "/slow"), leaving);
    assert_eq!(status, 200, "{body}");
    let (least, most) = (Duration::from_millis(300), Duration::from_secs(5));
    assert!(took >= least && took < most, "{took:?}");
}

/// Where one target does not work, or may not be reached, another one does, and health checks go
/// through the tunnel as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tells_targets_apart() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = LogFile::open(dir.path());
    let web = web().await.port();
    let closed = free_port();
    let targets = format!("[\"nas.inside:{closed}\", \"127.0.0.1:{web}\", \"nas.inside:{web}\"]");
    let near = gateway(dir.path(), &file, &format!("{targets}\nretries = 2")).await;
    let machine_there = machine(dir.path(), addr(&near, "tunnel").await, "").await;
    up(&machine_there).await;
    for _ in 0..10 {
        let (status, body) = get(&near, "/").await;
        assert_eq!(status, 200, "{body}");
    }
    let checked = format!(
        "{targets}\nretries = 0\nhealth_check = {{ kind = \"tcp\", interval = \"100ms\", \
         timeout = \"1s\", unhealthy = 1, healthy = 1 }}"
    );
    let near = gateway(dir.path(), &file, &checked).await;
    let _machine = machine(dir.path(), addr(&near, "tunnel").await, "").await;
    let healthy = format!("nas.inside:{web}");
    soon(async {
        loop {
            let upstreams = near.upstreams();
            let mut targets = upstreams[0].targets.iter();
            let is_as_expected = targets.all(|target| {
                let is_healthy = target.state == TargetState::Healthy;
                is_healthy == (target.address == healthy)
            });
            if is_as_expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    for _ in 0..10 {
        let (status, body) = get(&near, "/").await;
        assert_eq!(status, 200, "{body}");
    }
}
