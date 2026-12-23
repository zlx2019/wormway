//! Integration tests of the list of open connections: what it has about those that go through the
//! proxies, and what happens when somebody ends them.

mod common;
#[path = "common/datagrams.rs"]
#[allow(dead_code, reason = "these tests do not wait for silence")]
mod datagrams;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;

use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wormway_core::config::Transport;
use wormway_runtime::{ConnectionFilter, ConnectionReport, Server, Way};

use crate::common::{LIMIT, addr, connect, consumer, echo, exchange, rest, serve, start};
use crate::datagrams::{Client, mirror, named, written};
use crate::log_file::LogFile;

/// A listener called `proxy` for SOCKS5 and HTTP, for alice, and a rule called `known` for what
/// goes to `site.test`.
fn config() -> String {
    format!(
        "[listeners.proxy]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"mixed\"\n\
         proxy = {{ private_networks = true }}\n{}\n\
         [rules.known]\nmatch = {{ domains = [\"site.test\"] }}\noutbound = \"direct\"\n",
        consumer("alice", "")
    )
}

/// Alice's credentials as a header line.
fn alice() -> String {
    let credentials = BASE64.encode("alice:secret");
    format!("Proxy-Authorization: Basic {credentials}\r\n")
}

/// Returns the open connections, once there are as many as `count` says.
async fn list(server: &Server, count: usize) -> Vec<ConnectionReport> {
    let deadline = tokio::time::Instant::now() + LIMIT;
    loop {
        let (total, connections) = server.connections().report(&everything(), 100);
        assert_eq!(total, connections.len());
        if total == count {
            return connections;
        }
        assert!(tokio::time::Instant::now() < deadline, "{connections:?}");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// Asks for every connection.
fn everything() -> ConnectionFilter {
    ConnectionFilter::default()
}

/// The way through outbound `direct`, which `rule` leads to, unless none matches.
fn direct(rule: Option<&str>) -> Way {
    Way::Proxy {
        rule: rule.map(|rule| rule.parse().expect("name")),
        outbound: "direct".parse().expect("name"),
    }
}

/// Opens a tunnel to `site.test` at `port` with SOCKS5.
async fn tunnel(proxy: SocketAddr, port: u16) -> TcpStream {
    let mut stream = connect(proxy).await;
    assert_eq!(exchange(&mut stream, &[5, 1, 2], 2).await, [5, 2]);
    let sign_in = b"\x01\x05alice\x06secret";
    assert_eq!(exchange(&mut stream, sign_in, 2).await, [1, 0]);
    let request = [&[5, 1, 0][..], &named("site.test", port)].concat();
    assert_eq!(exchange(&mut stream, &request, 10).await[1], 0);
    stream
}

/// Tunnels are in the list while they are open, with where they go and why, and with what has
/// gone through. They end on request, one or all.
#[tokio::test]
async fn lists_and_ends_tunnels() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let server = start(&config(), dir.path(), Some(file.log.clone())).await;
    let proxy = addr(&server, "proxy").await;
    let mut first = tunnel(proxy, echo.port()).await;
    assert_eq!(exchange(&mut first, b"four", 4).await, b"four");
    let mut second = connect(proxy).await;
    let request = format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n{}\r\n", alice());
    second.write_all(request.as_bytes()).await.expect("send");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let next = tokio::time::timeout(LIMIT, second.read_u8()).await;
        head.push(next.expect("in time").expect("more of the head"));
    }
    assert!(head.starts_with(b"HTTP/1.1 200 "));
    assert_eq!(exchange(&mut second, b"three", 5).await, b"three");

    let listed = list(&server, 2).await;
    let report = |index: usize, client: &TcpStream| ConnectionReport {
        id: listed[index].id,
        since: listed[index].since,
        listener: "proxy".parse().expect("name"),
        protocol: "SOCKS5",
        transport: Transport::Tcp,
        client: client.local_addr().expect("address"),
        consumer: "alice".parse().ok(),
        destination: Some(format!("site.test:{}", echo.port())),
        way: direct(Some("known")),
        target: Some(echo.to_string()),
        up: 4,
        down: 4,
    };
    let expected = [
        ConnectionReport {
            protocol: "HTTP/1.1",
            destination: Some(echo.to_string()),
            way: direct(None),
            up: 5,
            down: 5,
            ..report(0, &second)
        },
        report(1, &first),
    ];
    assert_eq!(listed, expected);

    assert!(server.connections().close(listed[1].id));
    assert!(rest(&mut first).await.is_empty());
    assert_eq!(exchange(&mut second, b"still", 5).await, b"still");
    assert_eq!(list(&server, 1).await[0].id, listed[0].id);
    assert!(!server.connections().close(listed[1].id));
    assert_eq!(server.connections().close_all(&everything()), 1);
    assert!(rest(&mut second).await.is_empty());
    list(&server, 0).await;
    let lines = file.lines(2).await;
    for (line, bytes) in lines.iter().zip([4, 10]) {
        assert_eq!(line["error"], "closed on request", "{line}");
        assert_eq!(line["request_bytes"], bytes, "{line}");
        assert_eq!(line["status"], 200, "{line}");
    }
    assert_eq!(server.consumers()[0].connections, 0);
}

/// Each destination of datagrams is in the list, and ending one ends them all, with the
/// connection that the client keeps open for them.
#[tokio::test]
async fn lists_and_ends_datagrams() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (one, two) = (mirror("127.0.0.1:0").await, mirror("127.0.0.1:0").await);
    let server = start(&config(), dir.path(), Some(file.log.clone())).await;
    let mut client = Client::new(addr(&server, "proxy").await).await;
    let other = Client::new(addr(&server, "proxy").await).await;
    list(&server, 0).await;
    client
        .ask(&named("site.test", one.port()), one, b"ping")
        .await;
    client.ask(&written(two), two, b"pong!").await;
    other.ask(&written(two), two, b"").await;

    let listed = list(&server, 3).await;
    let told: Vec<_> = listed
        .iter()
        .map(|report| (report.destination.clone(), report.way.clone(), report.up))
        .collect();
    let expected = [
        (Some(two.to_string()), direct(None), 0),
        (Some(two.to_string()), direct(None), 5),
        (
            Some(format!("site.test:{}", one.port())),
            direct(Some("known")),
            4,
        ),
    ];
    assert_eq!(told, expected);
    for report in &listed {
        assert_eq!(report.transport, Transport::Udp);
        assert_eq!(report.protocol, "SOCKS5");
        // The answer has the port of the proxy in front.
        assert!(report.down > report.up, "{report:?}");
    }
    assert_eq!(
        listed[1].client,
        client.control.local_addr().expect("address")
    );

    assert!(server.connections().close(listed[2].id));
    assert!(rest(&mut client.control).await.is_empty());
    assert_eq!(list(&server, 1).await[0].id, listed[0].id);
    for line in file.lines(2).await {
        assert_eq!(line["error"], "closed on request", "{line}");
    }
    other.ask(&written(two), two, b"still").await;
}

/// The connections to the servers of plain requests are in the list, also while they wait for the
/// next request. When one ends, the next request gets another.
#[tokio::test]
async fn lists_and_ends_connections_to_servers() {
    let dir = tempfile::tempdir().expect("directory");
    let app = serve(axum::Router::new().fallback(|| async { "hello" })).await;
    let server = start(&config(), dir.path(), None).await;
    let mut client = connect(addr(&server, "proxy").await).await;
    let request = format!(
        "GET http://site.test:{0}/ HTTP/1.1\r\nHost: site.test:{0}\r\n{1}\r\n",
        app.port(),
        alice()
    );
    let mut ask = async || {
        client.write_all(request.as_bytes()).await.expect("send");
        let mut answer = Vec::new();
        while !answer.ends_with(b"hello") {
            let next = tokio::time::timeout(LIMIT, client.read_u8()).await;
            answer.push(next.expect("in time").expect("more of the answer"));
        }
        assert!(answer.starts_with(b"HTTP/1.1 200 "));
    };
    ask().await;
    let first = list(&server, 1).await.remove(0);
    assert_eq!(first.protocol, "HTTP/1.1");
    let destination = format!("site.test:{}", app.port());
    assert_eq!(first.destination, Some(destination));
    assert_eq!(first.way, direct(Some("known")));
    assert!(first.up > 0 && first.down > 5, "{first:?}");
    ask().await;
    let same = list(&server, 1).await.remove(0);
    assert_eq!(same.id, first.id);
    assert!(same.up > first.up);

    assert!(server.connections().close(first.id));
    list(&server, 0).await;
    ask().await;
    assert_ne!(list(&server, 1).await[0].id, first.id);
}
