//! Integration tests of the time limits: clients that stop in the middle of a request or a
//! response are let go, while uploads that take long and upgraded connections that are silent
//! on one side go on.

#[allow(
    dead_code,
    reason = "these tests write their own upstreams and start servers without an access log"
)]
mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use axum::body::Body;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wormway_runtime::Server;

use crate::common::{addr, serve};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// Starts a server whose listener has the HTTP settings `http` and whose only route goes to
/// `upstream` with the time limits `timeouts`.
async fn start(http: &str, timeouts: &str, upstream: SocketAddr) -> (Server, SocketAddr) {
    let text = format!(
        r#"
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        http = {{ {http} }}
        [routes.app]
        upstream = "app"
        [upstreams.app]
        targets = ["{upstream}"]
        timeouts = {{ {timeouts} }}
        "#
    );
    let server = common::start(&text, Path::new(".")).await;
    let web = addr(&server, "web").await;
    (server, web)
}

/// Starts an upstream that answers with the length of the content it got, once it has all of
/// it.
async fn length_upstream() -> SocketAddr {
    let app = axum::Router::new()
        .fallback(|content: axum::body::Bytes| async move { content.len().to_string() });
    serve(app).await
}

/// Reads what comes from `stream` until it ends, within [`LIMIT`]. A reset ends it too.
async fn read_all(stream: &mut TcpStream) -> Vec<u8> {
    let mut all = Vec::new();
    let _ = tokio::time::timeout(LIMIT, stream.read_to_end(&mut all))
        .await
        .expect("the connection ends in time");
    all
}

/// A client that stops sending the content of its request gets 408, and its connection closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lets_clients_go_that_stop_sending() {
    let (_server, web) = start("body_timeout = \"300ms\"", "", length_upstream().await).await;
    let mut client = TcpStream::connect(web).await.expect("connect");
    let request = "POST / HTTP/1.1\r\nHost: app\r\nContent-Length: 10\r\n\r\n1234";
    client.write_all(request.as_bytes()).await.expect("send");
    let answer = String::from_utf8(read_all(&mut client).await).expect("text");
    assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
}

/// A client that takes in nothing of a response is let go, rather than holding its connection
/// and that of the upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lets_clients_go_that_stop_reading() {
    const LENGTH: usize = 64 * 1024 * 1024;
    let app = axum::Router::new().fallback(|| async { Body::from(vec![b'x'; LENGTH]) });
    let (_server, web) = start("send_timeout = \"300ms\"", "", serve(app).await).await;
    let mut client = TcpStream::connect(web).await.expect("connect");
    let request = "GET / HTTP/1.1\r\nHost: app\r\n\r\n";
    client.write_all(request.as_bytes()).await.expect("send");
    // Only the buffers of the system fill up meanwhile.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let got = read_all(&mut client).await.len();
    assert!(got < LENGTH, "the whole response came: {got} bytes");
}

/// The time limits are for pauses: an upload whose pieces keep coming goes on for longer than
/// any of them, although the upstream says nothing until it has all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lets_uploads_take_their_time() {
    let upstream = length_upstream().await;
    let limits = "read = \"400ms\", write = \"400ms\"";
    let (_server, web) = start("body_timeout = \"400ms\"", limits, upstream).await;
    let mut client = TcpStream::connect(web).await.expect("connect");
    let head = "POST / HTTP/1.1\r\nHost: app\r\nConnection: close\r\nContent-Length: 80\r\n\r\n";
    client.write_all(head.as_bytes()).await.expect("send");
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        client.write_all(b"0123456789").await.expect("send");
    }
    let answer = String::from_utf8(read_all(&mut client).await).expect("text");
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.ends_with("\r\n\r\n80"), "{answer}");
}

/// Starts an upstream that switches each connection to WebSocket and then sends back what it
/// gets.
async fn echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                read_head(&mut stream).await;
                let switch = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                              Upgrade: websocket\r\n\r\n";
                stream.write_all(switch.as_bytes()).await.expect("switch");
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    address
}

/// Reads the head of a message from `stream`.
async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.expect("head"));
    }
    String::from_utf8(head).expect("text")
}

/// On an upgraded connection, a client may say nothing for longer than it may pause within a
/// request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lets_upgraded_connections_be_silent() {
    let (_server, web) = start("body_timeout = \"300ms\"", "", echo_upstream().await).await;
    let mut client = TcpStream::connect(web).await.expect("connect");
    let request =
        "GET / HTTP/1.1\r\nHost: app\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    client.write_all(request.as_bytes()).await.expect("send");
    let exchange = async {
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_millis(800)).await;
            client.write_all(b"ping").await.expect("send");
            let mut echo = [0; 4];
            client.read_exact(&mut echo).await.expect("the echo");
            assert_eq!(&echo, b"ping");
        }
    };
    tokio::time::timeout(LIMIT, exchange)
        .await
        .expect("the echo comes in time");
}
