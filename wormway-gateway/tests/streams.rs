//! Integration tests of what the gateway passes on as it comes rather than as whole messages:
//! upgraded connections such as WebSocket, and streams of server-sent events over HTTP/1.1 and
//! HTTP/2. The upstreams are raw TCP servers, so that each test decides when every byte leaves.

#[allow(
    dead_code,
    reason = "these tests need upstreams that decide when each byte leaves, not the shared ones"
)]
mod common;
#[path = "common/websocket.rs"]
mod websocket;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use wormway_runtime::Server;

use crate::common::addr;
use crate::websocket::{GREETING, UPGRADE, header, read_head, websocket_upstream};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// A listener on any free loopback port, which also accepts HTTP/2 without TLS.
const WEB: &str =
    "[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\nhttp = { h2c = true }\n";

/// The events of [`events_upstream`]: the first leaves at once, the second when the test says.
const EVENTS: [&str; 2] = ["data: first\n\n", "data: second\n\n"];

/// Starts a server with the gateway on the test runtime and two routes to `upstream`: one that
/// compresses what it can, for the host `compressed`, and one for every other host.
async fn start(upstream: SocketAddr) -> Server {
    let text = format!(
        r#"{WEB}
        [routes.compressed]
        match = {{ hosts = ["compressed"] }}
        upstream = "app"
        compress = true
        [routes.plain]
        upstream = "app"
        [upstreams.app]
        targets = ["{upstream}"]
        "#
    );
    common::start(&text, Path::new(".")).await
}

/// Starts an upstream that answers each request with a stream of server-sent events in
/// chunks, then closes the connection: the first of [`EVENTS`] at once, the second once the
/// returned [`Notify`] lets it.
async fn events_upstream() -> (SocketAddr, Arc<Notify>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local address");
    let next = Arc::new(Notify::new());
    let gate = next.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let gate = gate.clone();
            tokio::spawn(async move {
                if read_head(&mut stream).await.is_err() {
                    return;
                }
                let chunk = |event: &str| format!("{:x}\r\n{event}\r\n", event.len());
                let first = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                    Cache-Control: no-cache\r\nConnection: close\r\n\
                    Transfer-Encoding: chunked\r\n\r\n{}",
                    chunk(EVENTS[0])
                );
                if stream.write_all(first.as_bytes()).await.is_err() {
                    return;
                }
                gate.notified().await;
                let rest = format!("{}0\r\n\r\n", chunk(EVENTS[1]));
                let _ = stream.write_all(rest.as_bytes()).await;
            });
        }
    });
    (addr, next)
}

/// Adds `chunk` to `body`, and lets the upstream send its second event once the first is in.
fn take(body: &mut Vec<u8>, chunk: &[u8], next: &Notify) {
    let had_first = body.starts_with(EVENTS[0].as_bytes());
    body.extend_from_slice(chunk);
    if !had_first && body.starts_with(EVENTS[0].as_bytes()) {
        next.notify_one();
    }
}

/// Asks `web` for events as `host` over HTTP/1.1, accepting gzip, and returns the body, which
/// must not be compressed.
async fn events_over_http1(web: SocketAddr, host: &str, next: &Notify) -> String {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let mut response = client
        .get(format!("http://{web}/events"))
        .header("host", host)
        .header("accept-encoding", "gzip")
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), 200);
    assert!(response.headers().get("content-encoding").is_none());
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.expect("body") {
        take(&mut body, &chunk, next);
    }
    String::from_utf8(body).expect("text")
}

/// Like [`events_over_http1`], over HTTP/2 without TLS.
async fn events_over_h2c(web: SocketAddr, host: &str, next: &Notify) -> String {
    let stream = TcpStream::connect(web).await.expect("connect");
    let (client, connection) = h2::client::handshake(stream).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::get(format!("http://{host}/events"))
        .header("accept-encoding", "gzip")
        .body(())
        .expect("request");
    let mut client = client.ready().await.expect("ready");
    let (response, _) = client.send_request(request, true).expect("send");
    let (head, mut body) = response.await.expect("response").into_parts();
    assert_eq!(head.status, 200);
    assert!(head.headers.get("content-encoding").is_none());
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("body");
        let _ = body.flow_control().release_capacity(chunk.len());
        take(&mut bytes, &chunk, next);
    }
    String::from_utf8(bytes).expect("text")
}

/// A WebSocket request switches protocols through the gateway, with the headers that ask for
/// it; then bytes pass both ways as they come, more than the buffers of the gateway hold, and
/// once the client closes its side, the gateway closes both connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_upgraded_connections_both_ways() {
    let mut echo = websocket_upstream().await;
    let server = start(echo.addr).await;
    let web = addr(&server, "web").await;
    let mut client = TcpStream::connect(web).await.expect("connect");
    let request = format!("{UPGRADE}\r\n");
    client.write_all(request.as_bytes()).await.expect("send");

    let exchange = async {
        let head = read_head(&mut client).await.expect("response head");
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        assert_eq!(header(&head, "upgrade"), Some("websocket"), "{head}");
        let mut greeting = vec![0; GREETING.len()];
        client.read_exact(&mut greeting).await.expect("greeting");
        assert_eq!(greeting, GREETING);

        let sent: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let mut echoed = vec![0; sent.len()];
        let (mut reader, mut writer) = client.into_split();
        let (written, read) = tokio::join!(writer.write_all(&sent), reader.read_exact(&mut echoed));
        written.expect("send");
        read.expect("echo");
        assert!(echoed == sent, "the echo differs from what was sent");

        writer.shutdown().await.expect("close the client side");
        echo.ends
            .recv()
            .await
            .expect("the upstream connection ends");
        let mut rest = Vec::new();
        reader
            .read_to_end(&mut rest)
            .await
            .expect("read to the end");
        assert!(rest.is_empty(), "{} more bytes", rest.len());
    };
    tokio::time::timeout(LIMIT, exchange)
        .await
        .expect("the exchange ends in time");

    let head = echo.heads.recv().await.expect("request head");
    assert_eq!(header(&head, "upgrade"), Some("websocket"), "{head}");
    assert!(
        header(&head, "connection").is_some_and(|value| value.eq_ignore_ascii_case("upgrade")),
        "{head}"
    );
    assert_eq!(
        header(&head, "sec-websocket-key"),
        Some("dGhlIHNhbXBsZSBub25jZQ=="),
        "{head}"
    );
}

/// Server-sent events reach the client as the upstream sends them, over HTTP/1.1 and HTTP/2,
/// also on routes that compress, which leave streams of events alone: the upstream sends its
/// second event only after the client got the first, so a gateway that held the first back
/// would wait forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passes_events_on_as_they_come() {
    let (upstream, next) = events_upstream().await;
    let server = start(upstream).await;
    let web = addr(&server, "web").await;
    for host in ["plain", "compressed"] {
        let body = tokio::time::timeout(LIMIT, events_over_http1(web, host, &next))
            .await
            .unwrap_or_else(|_| panic!("the events for {host} come in time over HTTP/1.1"));
        assert_eq!(body, EVENTS.concat(), "{host}");
    }
    let body = tokio::time::timeout(LIMIT, events_over_h2c(web, "compressed", &next))
        .await
        .expect("the events come in time over HTTP/2");
    assert_eq!(body, EVENTS.concat());
}
