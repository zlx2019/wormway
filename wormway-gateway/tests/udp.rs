//! Integration tests of the listeners that pass datagrams on: a flow for each client, targets that
//! are not there, when flows end, limits, the PROXY protocol and the access log.

#[allow(dead_code, reason = "these tests need no HTTP upstreams")]
mod common;
#[path = "common/log_file.rs"]
mod log_file;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use wormway_runtime::Server;

use crate::common::addr;
use crate::log_file::LogFile;

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);
/// How long to wait for an answer that must not come.
const SILENCE: Duration = Duration::from_millis(200);

/// Starts a server with `text`.
async fn start(text: &str) -> Server {
    common::start(text, Path::new(".")).await
}

/// Starts an upstream that answers every datagram with `<name> <port of the sender> <datagram>`.
async fn echo(name: &'static str) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = socket.local_addr().expect("address");
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let answer = [
                format!("{name} {} ", peer.port()).as_bytes(),
                &buffer[..len],
            ]
            .concat();
            let _ = socket.send_to(&answer, peer).await;
        }
    });
    addr
}

/// An address where nothing listens, so that the system refuses datagrams.
async fn closed_port() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    socket.local_addr().expect("address")
}

/// A client that sends to `addr` and takes answers from there only.
async fn client(addr: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = SocketAddr::new([127, 0, 0, 1].into(), addr.port());
    socket.connect(addr).await.expect("connect");
    socket
}

/// Sends `text` and returns the answer, or `None` if there is none within `limit`.
async fn ask_within(client: &UdpSocket, text: &str, limit: Duration) -> Option<String> {
    client.send(text.as_bytes()).await.ok()?;
    let mut answer = vec![0; 65536];
    let read = tokio::time::timeout(limit, client.recv(&mut answer)).await;
    let len = read.ok()?.ok()?;
    Some(String::from_utf8_lossy(&answer[..len]).into_owned())
}

/// Sends `text` and returns the name of the upstream that answers, the port that it saw and what
/// it got.
async fn ask(client: &UdpSocket, text: &str) -> (String, u16, String) {
    let answer = ask_within(client, text, LIMIT).await.expect("an answer");
    let mut parts = answer.splitn(3, ' ');
    let mut next = || parts.next().expect("a part").to_owned();
    (next(), next().parse().expect("a port"), next())
}

/// Each client gets a flow of its own to the upstream, which lasts, and its answers come from the
/// address that it sent to; a route serves TCP and UDP on the same port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passes_datagrams_on() {
    let up = echo("up").await;
    // The upstream answers on TCP on the same port as well, as DNS servers do.
    let tcp = TcpListener::bind(up).await.expect("bind");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let _ = stream.write_all(b"over TCP").await;
        }
    });
    let port = closed_port().await.port();
    let server = start(&format!(
        r#"
        [listeners.udp]
        listen = ["0.0.0.0:{port}"]
        protocol = "udp"
        [listeners.tcp]
        listen = ["0.0.0.0:{port}"]
        protocol = "tcp"
        [routes.dns]
        listeners = ["udp", "tcp"]
        upstream = "up"
        [upstreams.up]
        targets = ["{up}"]
        "#
    ))
    .await;
    let udp = addr(&server, "udp").await;
    let (one, two) = (client(udp).await, client(udp).await);
    let (name, first, text) = ask(&one, "a").await;
    assert_eq!((&*name, &*text), ("up", "a"));
    let (_, second, _) = ask(&two, "b").await;
    assert_ne!(first, second);
    assert_eq!(
        ask(&one, "c").await,
        ("up".to_owned(), first, "c".to_owned())
    );
    // Empty datagrams and long ones, which come in several packets.
    assert_eq!(ask(&one, "").await.2, "");
    let long = "x".repeat(8000);
    assert_eq!(ask(&one, &long).await.2, long);

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let mut answer = String::new();
    tokio::time::timeout(LIMIT, stream.read_to_string(&mut answer))
        .await
        .expect("in time")
        .expect("answer");
    assert_eq!(answer, "over TCP");
}

/// When nobody listens at a target, another one gets the first datagram without the client
/// sending it again; without another one, the client gets nothing, and may try again later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tries_another_target() {
    let (up, closed) = (echo("up").await, closed_port().await);
    let server = start(&format!(
        r#"
        [listeners.both]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [listeners.down]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [routes.both]
        listeners = ["both"]
        upstream = "both"
        [routes.down]
        listeners = ["down"]
        upstream = "down"
        [upstreams.both]
        targets = ["{closed}", "{up}"]
        [upstreams.down]
        targets = ["{closed}"]
        "#
    ))
    .await;
    let both = addr(&server, "both").await;
    for text in ["a", "b", "c", "d"] {
        assert_eq!(ask(&client(both).await, text).await.2, text);
    }
    let down = client(addr(&server, "down").await).await;
    assert_eq!(ask_within(&down, "a", SILENCE).await, None);
    let _late = echo_at(closed).await;
    assert_eq!(ask(&down, "b").await.2, "b");
}

/// Starts an upstream at `addr` that sends back what it gets with a port in front.
async fn echo_at(addr: SocketAddr) -> tokio::task::JoinHandle<()> {
    let socket = UdpSocket::bind(addr).await.expect("bind");
    tokio::spawn(async move {
        let mut buffer = vec![0; 1024];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let answer = [b"late 1 ", &buffer[..len]].concat();
            let _ = socket.send_to(&answer, peer).await;
        }
    })
}

/// Flows end when both sides have been silent, or once every answer has come if the route tells
/// how many there are: then the upstream sees another port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ends_flows() {
    let up = echo("up").await;
    let server = start(&format!(
        r#"
        [listeners.idle]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [listeners.dns]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [routes.idle]
        listeners = ["idle"]
        upstream = "up"
        timeouts = {{ idle = "300ms" }}
        [routes.dns]
        listeners = ["dns"]
        upstream = "up"
        responses = 1
        [upstreams.up]
        targets = ["{up}"]
        "#
    ))
    .await;
    let idle = client(addr(&server, "idle").await).await;
    let (_, port, _) = ask(&idle, "a").await;
    // Goes on for as long as something comes.
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(ask(&idle, "b").await.1, port);
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_ne!(ask(&idle, "c").await.1, port);

    let dns = client(addr(&server, "dns").await).await;
    let mut ports = Vec::new();
    for _ in 0..3 {
        ports.push(ask(&dns, "a").await.1);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ports.dedup();
    assert_eq!(ports.len(), 3, "{ports:?}");
}

/// Nothing is lost between a flow that ends with its last answer and the next one, however soon
/// the client goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loses_nothing_between_flows() {
    let up = echo("up").await;
    let server = start(&format!(
        r#"
        [listeners.dns]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [routes.dns]
        listeners = ["dns"]
        upstream = "up"
        responses = 1
        [upstreams.up]
        targets = ["{up}"]
        "#
    ))
    .await;
    let dns = addr(&server, "dns").await;
    let clients = (0..4).map(|_| async move {
        let client = client(dns).await;
        for number in 0..500 {
            let text = number.to_string();
            assert_eq!(ask(&client, &text).await.2, text);
        }
    });
    let clients: Vec<_> = clients.map(tokio::spawn).collect();
    for client in clients {
        client.await.expect("a client");
    }
}

/// A flow stays at its target when the configuration changes, as long as the client still
/// belongs there; otherwise its next datagram goes where the client belongs now, or nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moves_flows_with_the_configuration() {
    let (one, two) = (echo("one").await, echo("two").await);
    let port = closed_port().await.port();
    let config = |route: &str, targets: &[SocketAddr]| {
        let targets: Vec<String> = targets.iter().map(SocketAddr::to_string).collect();
        format!(
            "[listeners.udp]\nlisten = [\"127.0.0.1:{port}\"]\nprotocol = \"udp\"\n\
             [routes.udp]\nlisteners = [\"udp\"]\nupstream = \"up\"\n{route}\n\
             [upstreams.up]\ntargets = {targets:?}\n"
        )
    };
    let server = start(&config("", &[one])).await;
    let client = client(addr(&server, "udp").await).await;
    let (name, first, _) = ask(&client, "a").await;
    assert_eq!(name, "one");
    let apply = async |route: &str, targets: &[SocketAddr]| {
        let config = common::parse(&config(route, targets));
        server.apply(config).await.expect("apply");
    };
    // The same target, next to another one, and with other settings of the route.
    apply("", &[one, two]).await;
    for _ in 0..3 {
        assert_eq!(ask(&client, "b").await.1, first);
    }
    apply("timeouts = { idle = \"5s\" }", &[one, two]).await;
    assert_eq!(ask(&client, "c").await.1, first);

    apply("", &[two]).await;
    assert_eq!(ask(&client, "d").await.0, "two");
    apply("access = { deny = [\"127.0.0.1\"] }", &[two]).await;
    for _ in 0..3 {
        assert_eq!(ask_within(&client, "e", SILENCE).await, None);
    }
    apply("", &[two]).await;
    assert_eq!(ask(&client, "f").await.0, "two");
}

/// Flows leave a target whose health checks fail, here on a TCP port next to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moves_flows_away_from_unhealthy_targets() {
    let beside = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = beside.local_addr().expect("address").port();
    let main = echo("main").await;
    let server = start(&format!(
        r#"
        [listeners.udp]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [routes.udp]
        listeners = ["udp"]
        upstream = "main"
        [upstreams.main]
        targets = ["{main}"]
        health_check = {{ kind = "tcp", port = {port}, interval = "50ms", unhealthy = 1, healthy = 1 }}
        "#
    ))
    .await;
    let client = client(addr(&server, "udp").await).await;
    let (name, first, _) = ask(&client, "a").await;
    assert_eq!(name, "main");
    drop(beside);
    // Nothing else is left for it, so what it sends is dropped once the check has failed.
    let gone = async {
        while ask_within(&client, "b", SILENCE).await.is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(LIMIT, gone).await.expect("in time");
    let _back = TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
    let back = async {
        loop {
            if let Some(answer) = ask_within(&client, "c", SILENCE).await {
                break answer;
            }
        }
    };
    let answer = tokio::time::timeout(LIMIT, back).await.expect("in time");
    assert!(answer.starts_with("main "), "{answer}");
    assert_ne!(answer.split(' ').nth(1), Some(&*first.to_string()));
}

/// A client that goes on asking a target that answers nothing gets to another one, once the
/// target has owed answers for the idle time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moves_flows_away_from_silent_targets() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let up = echo("up").await;
    let server = start(&format!(
        r#"
        [listeners.udp]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [routes.udp]
        listeners = ["udp"]
        upstream = "both"
        responses = 1
        timeouts = {{ idle = "300ms" }}
        [upstreams.both]
        targets = ["{}", {{ address = "{up}", backup = true }}]
        passive = {{ max_fails = 1, fail_timeout = "1h" }}
        "#,
        silent.local_addr().expect("address")
    ))
    .await;
    let client = client(addr(&server, "udp").await).await;
    let started = std::time::Instant::now();
    let answer = async {
        loop {
            // Sooner than the idle time, so that the client is never silent.
            if let Some(answer) = ask_within(&client, "a", Duration::from_millis(50)).await {
                break answer;
            }
        }
    };
    let answer = tokio::time::timeout(LIMIT, answer).await.expect("in time");
    assert!(answer.starts_with("up "), "{answer}");
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

/// Routes limit the flows of each client address and how many come, and let only some addresses
/// through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_to_the_limits_of_routes() {
    let up = echo("up").await;
    let listeners = ["places", "rate", "denied", "nowhere"].map(|name| {
        format!("[listeners.{name}]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"udp\"\n")
    });
    let server = start(&format!(
        r#"
        {}
        [routes.places]
        listeners = ["places"]
        upstream = "up"
        concurrency_limit = {{ requests = 1, key = "client_ip" }}
        responses = 1
        [routes.rate]
        listeners = ["rate"]
        upstream = "up"
        rate_limit = {{ requests = 1, per = "1m", burst = 2 }}
        [routes.denied]
        listeners = ["denied"]
        upstream = "up"
        access = {{ deny = ["127.0.0.1"] }}
        [routes.nowhere]
        listeners = ["nowhere"]
        match = {{ client_ips = ["192.0.2.0/24"] }}
        upstream = "up"
        [upstreams.up]
        targets = ["{up}"]
        "#,
        listeners.concat()
    ))
    .await;
    // One flow after the other, each of which ends with its answer.
    let places = addr(&server, "places").await;
    for _ in 0..3 {
        ask(&client(places).await, "a").await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let rate = addr(&server, "rate").await;
    let first = client(rate).await;
    ask(&first, "a").await;
    ask(&client(rate).await, "b").await;
    assert_eq!(ask_within(&client(rate).await, "c", SILENCE).await, None);
    // Flows that go on do not count again.
    ask(&first, "d").await;
    for listener in ["denied", "nowhere"] {
        let client = client(addr(&server, listener).await).await;
        assert_eq!(ask_within(&client, "a", SILENCE).await, None, "{listener}");
    }
}

/// The upstream learns the client from a PROXY header in front of every datagram.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tells_upstreams_about_clients() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let server = start(&format!(
        r#"
        [listeners.dns]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [routes.dns]
        listeners = ["dns"]
        upstream = "up"
        proxy_protocol = "v2"
        [upstreams.up]
        targets = ["{}"]
        "#,
        upstream.local_addr().expect("address")
    ))
    .await;
    let dns = addr(&server, "dns").await;
    let client = client(dns).await;
    let mut expected = b"\r\n\r\n\0\r\nQUIT\n\x21\x12\0\x0c\x7f\0\0\x01\x7f\0\0\x01".to_vec();
    expected.extend(client.local_addr().expect("address").port().to_be_bytes());
    expected.extend(dns.port().to_be_bytes());
    for text in ["one", "two"] {
        client.send(text.as_bytes()).await.expect("send");
        let mut buffer = [0; 1024];
        let read = tokio::time::timeout(LIMIT, upstream.recv(&mut buffer)).await;
        let len = read.expect("in time").expect("a datagram");
        assert_eq!(buffer[..len], [&expected, text.as_bytes()].concat());
    }
}

/// Every flow gets a line in the access log once it has ended, with where it went and how; a
/// target that does not answer in time is one that failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writes_a_line_per_flow() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let (up, closed) = (echo("up").await, closed_port().await);
    let listeners = ["dns", "silent", "down", "denied"].map(|name| {
        format!("[listeners.{name}]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"udp\"\n")
    });
    let text = format!(
        r#"
        {}
        [routes.dns]
        listeners = ["dns"]
        upstream = "up"
        responses = 1
        [routes.silent]
        listeners = ["silent"]
        upstream = "silent"
        responses = 1
        timeouts = {{ idle = "100ms" }}
        [routes.down]
        listeners = ["down"]
        upstream = "down"
        [routes.denied]
        listeners = ["denied"]
        upstream = "up"
        access = {{ deny = ["127.0.0.1"] }}
        [upstreams.up]
        targets = ["{up}"]
        [upstreams.silent]
        targets = ["{}"]
        passive = {{}}
        [upstreams.down]
        targets = ["{closed}"]
        "#,
        listeners.concat(),
        silent.local_addr().expect("address")
    );
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let server = common::start_logged(&text, dir.path(), Some(file.log.clone())).await;

    ask(&client(addr(&server, "dns").await).await, "12345").await;
    for listener in ["silent", "down", "denied"] {
        let client = client(addr(&server, listener).await).await;
        assert_eq!(ask_within(&client, "a", SILENCE).await, None, "{listener}");
    }
    let lines = file.lines(3).await;
    let of = |listener: &str| {
        let found = lines.iter().find(|line| line["listener"] == listener);
        found.unwrap_or_else(|| panic!("no line for {listener}: {lines:?}"))
    };
    assert_eq!(lines.len(), 3, "{lines:?}");
    let dns = of("dns");
    assert_eq!(dns["protocol"], "UDP");
    assert_eq!(dns["status"], 200);
    assert_eq!(dns["target"], up.to_string());
    assert_eq!(dns["request_bytes"], 5);
    assert!(dns["response_bytes"].as_u64() > Some(10), "{dns}");
    assert!(dns["upstream_duration"].is_number(), "{dns}");
    assert!(dns["error"].is_null(), "{dns}");
    let silent = of("silent");
    assert_eq!(silent["status"], 504);
    assert_eq!(silent["error"], "no answer in time");
    let down = of("down");
    assert_eq!(down["status"], 502);
    assert_eq!(down["error"], "connection refused");
    let health = server.upstreams();
    let state = |name: &str| {
        let upstream = health
            .iter()
            .find(|upstream| upstream.name.as_str() == name);
        format!("{:?}", upstream.expect("upstream").targets[0].state)
    };
    assert!(
        state("silent").starts_with("Ejected"),
        "{}",
        state("silent")
    );
    assert_eq!(state("up"), "Healthy");
}

/// Flows that outlast the shutdown timeout are cut, and get their line as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_flows_that_are_cut() {
    let up = echo("up").await;
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let text = format!(
        r#"
        [server]
        shutdown_timeout = "100ms"
        [listeners.udp]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        [routes.udp]
        listeners = ["udp"]
        upstream = "up"
        [upstreams.up]
        targets = ["{up}"]
        "#
    );
    let server = common::start_logged(&text, dir.path(), Some(file.log.clone())).await;
    ask(&client(addr(&server, "udp").await).await, "12345").await;
    tokio::time::timeout(LIMIT, server.shutdown())
        .await
        .expect("in time");
    let lines = file.lines(1).await;
    assert_eq!(lines[0]["status"], 200);
    assert_eq!(lines[0]["error"], "cut at the shutdown timeout");
    assert_eq!(lines[0]["request_bytes"], 5);
}
