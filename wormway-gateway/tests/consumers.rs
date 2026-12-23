//! Integration tests of what consumers may use on routes: their traffic, for as long as their
//! quota lasts, and their connections, for as long as they may come in.

#[allow(
    dead_code,
    reason = "these tests start their servers with an access log"
)]
mod common;
#[path = "common/log_file.rs"]
mod log_file;
#[allow(dead_code, reason = "these tests do not look at what the upstream saw")]
#[path = "common/websocket.rs"]
mod websocket;

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wormway_runtime::Server;

use crate::common::{addr, parse, start_logged, upstream};
use crate::log_file::LogFile;
use crate::websocket::{GREETING, UPGRADE, header, read_head, websocket_upstream};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// The SHA-256 of `alice-key`.
const KEY: &str = "sha256:72ee9d4355ccb9d3a4c9dbf37382e38e75c1b1a225b5bd1f729ee91bbda30c20";

/// A configuration with a route to `upstream` for consumer `alice`, who has the key `alice-key`
/// and the settings `alice`; `route` holds more settings of the route.
fn config(upstream: SocketAddr, alice: &str, route: &str) -> String {
    format!(
        r#"
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        [routes.app]
        upstream = "app"
        auth = {{ api_key = true }}
        {route}
        [upstreams.app]
        targets = ["{upstream}"]
        [consumers.alice]
        api_keys = ["{KEY}"]
        {alice}
        "#
    )
}

/// Puts `config` in effect.
async fn apply(server: &Server, config: &str) {
    if let Err(error) = server.apply(parse(config)).await {
        panic!("cannot apply: {error:?}");
    }
}

/// Sends a request of alice and returns the status.
async fn status(web: SocketAddr) -> u16 {
    let request = reqwest::Client::builder()
        .no_proxy()
        .timeout(LIMIT)
        .build()
        .expect("client")
        .get(format!("http://{web}/"))
        .header("X-API-Key", "alice-key");
    let response = request.send().await.expect("send");
    let status = response.status().as_u16();
    response.bytes().await.expect("body");
    status
}

/// Requests count for the quota of their consumer, with what they send and get. Once it is used
/// up, they get 429, until there is more; consumers that may not come in get 401.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_consumers_to_their_quota() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    // It answers with `app <host> /`, 21 to 23 bytes.
    let app = upstream("app").await;
    let with = |alice: &str| config(app, alice, "");
    let quota = |bytes: u32| {
        with(&format!(
            "quota = {{ traffic = \"{bytes}B\", per = \"day\" }}"
        ))
    };
    let server = start_logged(&quota(40), dir.path(), Some(file.log.clone())).await;
    let web = addr(&server, "web").await;
    let mut statuses = Vec::new();
    for _ in 0..4 {
        statuses.push(status(web).await);
        // The traffic counts once the request has been logged.
        file.lines(statuses.len()).await;
    }
    assert_eq!(statuses, [200, 200, 429, 429]);
    apply(&server, &quota(60)).await;
    assert_eq!((status(web).await, file.lines(5).await.len()), (200, 5));
    assert_eq!(status(web).await, 429);
    apply(&server, &with("enabled = false")).await;
    assert_eq!(status(web).await, 401);
    apply(&server, &with("expires_at = 2026-01-01T00:00:00Z")).await;
    assert_eq!(status(web).await, 401);
    apply(&server, &with("expires_at = 2999-01-01T00:00:00Z")).await;
    assert_eq!(status(web).await, 200);

    let lines = file.lines(9).await;
    let errors: Vec<&str> = lines
        .iter()
        .map(|line| line["error"].as_str().unwrap_or("-"))
        .collect();
    let used_up = "traffic quota used up";
    assert_eq!(
        errors,
        [
            "-",
            "-",
            used_up,
            used_up,
            "-",
            used_up,
            "consumer turned off",
            "consumer expired",
            "-"
        ]
    );
}

/// An upgraded connection of alice, once it has got the greeting of the upstream.
async fn upgraded(web: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(web).await.expect("connect");
    let request = format!("{UPGRADE}X-API-Key: alice-key\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("send");
    let head = read_head(&mut stream).await.expect("response head");
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    assert_eq!(header(&head, "upgrade"), Some("websocket"), "{head}");
    let mut greeting = vec![0; GREETING.len()];
    stream.read_exact(&mut greeting).await.expect("greeting");
    stream
}

/// Sends `bytes` over `stream`, and returns whether they come back.
async fn echoes(stream: &mut TcpStream, bytes: usize) -> bool {
    let sent = vec![7; bytes];
    let (mut reader, mut writer) = stream.split();
    let mut echoed = vec![0; bytes];
    let exchange = async { tokio::join!(writer.write_all(&sent), reader.read_exact(&mut echoed)) };
    let done = tokio::time::timeout(LIMIT, exchange).await;
    let (written, read) = done.expect("in time");
    written.is_ok() && read.is_ok()
}

/// Upgraded connections are not held to the size of request bodies, count for the quota while
/// they last, and end when their consumer may not come in any longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ends_upgraded_connections() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = websocket_upstream().await;
    let with = |alice: &str| config(echo.addr, alice, "max_body_size = \"1KiB\"");
    let server = start_logged(&with(""), dir.path(), Some(file.log.clone())).await;
    let web = addr(&server, "web").await;
    let mut stream = upgraded(web).await;
    assert!(echoes(&mut stream, 10_000).await);
    apply(&server, &with("enabled = false")).await;
    assert!(!echoes(&mut stream, 10).await);

    apply(&server, &with("quota = { traffic = \"25000B\" }")).await;
    let mut stream = upgraded(web).await;
    // About 20,000 bytes are used by now.
    assert!(echoes(&mut stream, 1000).await);
    assert!(!echoes(&mut stream, 10_000).await);
    let lines = file.lines(2).await;
    let errors: Vec<&str> = lines
        .iter()
        .filter_map(|line| line["error"].as_str())
        .collect();
    assert_eq!(errors, ["consumer turned off", "traffic quota used up"]);
}
