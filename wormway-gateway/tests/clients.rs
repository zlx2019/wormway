//! Integration tests of who the gateway takes for the client of a request, behind trusted
//! proxies and without, and of what depends on it: the headers for the upstream, rate limits,
//! access rules and the access log.

#[allow(
    dead_code,
    reason = "these tests start their servers with an access log"
)]
mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use axum::extract::Request;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wormway_core::config::{AccessLogFormat, AccessLogSettings};
use wormway_core::time::LogTime;
use wormway_gateway::AccessLog;
use wormway_runtime::Server;

use crate::common::{addr, serve, start_logged};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// Starts a server with a listener `web` on any free loopback port that has `settings`, and
/// `routes`, writing JSON lines to the access log in `dir`.
async fn start(settings: &str, routes: &str, dir: &Path) -> Server {
    let log = AccessLogSettings {
        format: AccessLogFormat::Json,
        path: Some(dir.join("access.log")),
        ..AccessLogSettings::default()
    };
    let access_log = AccessLog::open(&log, LogTime::default(), dir).expect("access log");
    let config = format!(
        "[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n{settings}\n{routes}"
    );
    start_logged(&config, dir, Some(access_log)).await
}

/// Starts an upstream that answers with the headers that tell about the client, in one line.
async fn told() -> SocketAddr {
    serve(axum::Router::new().fallback(|request: Request| async move {
        let names = [
            "x-real-ip",
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
        ];
        names
            .map(|name| {
                let values = request.headers().get_all(name);
                let values: Vec<_> = values.iter().map(|v| v.to_str().unwrap_or("?")).collect();
                values.join("|")
            })
            .join("; ")
    }))
    .await
}

/// Sends `prefix`, then `GET path` for example.com with `headers`, on a new connection, and
/// returns the status and the body.
async fn get(web: SocketAddr, prefix: &str, path: &str, headers: &str) -> (u16, String) {
    let exchange = async {
        let mut stream = TcpStream::connect(web).await.expect("connect");
        let request = format!(
            "{prefix}GET {path} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n{headers}\r\n"
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("read");
        response
    };
    let response = tokio::time::timeout(LIMIT, exchange)
        .await
        .expect("in time");
    let (head, body) = response.split_once("\r\n\r\n").expect("a response");
    let status = head.split(' ').nth(1).and_then(|code| code.parse().ok());
    // The upstream answers with a length, so the body comes as it is.
    (status.expect("a status"), body.to_owned())
}

/// Waits up to [`LIMIT`] for `count` lines in the access log in `dir`, and returns them.
async fn lines(dir: &Path, count: usize) -> Vec<String> {
    let deadline = tokio::time::Instant::now() + LIMIT;
    loop {
        let text = std::fs::read_to_string(dir.join("access.log")).unwrap_or_default();
        let lines: Vec<String> = text.lines().map(str::to_owned).collect();
        if lines.len() >= count {
            return lines;
        }
        assert!(tokio::time::Instant::now() < deadline, "{lines:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Behind a trusted proxy the client is the one in the header, for the upstream, the rate
/// limit, the access rules and the access log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn believes_trusted_proxies() {
    let dir = tempfile::tempdir().expect("directory");
    let app = told().await;
    let server = start(
        r#"trusted_proxies = ["127.0.0.0/8", "10.0.0.0/8"]"#,
        &format!(
            r#"
            [routes.app]
            upstream = "app"
            [routes.limited]
            match = {{ paths = ["/limited"] }}
            respond = {{ status = 204 }}
            rate_limit = {{ requests = 1, per = "1h" }}
            [routes.office]
            match = {{ paths = ["/office"] }}
            respond = {{ status = 204 }}
            access = {{ allow = ["192.0.2.0/24"], deny = ["192.0.2.66"] }}
            [upstreams.app]
            targets = ["{app}"]
            "#
        ),
        dir.path(),
    )
    .await;
    let web = addr(&server, "web").await;

    let headers = "X-Forwarded-For: 6.6.6.6, 192.0.2.1, 10.0.0.5\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: shop.example\r\n";
    let (status, body) = get(web, "", "/", headers).await;
    assert_eq!(status, 200);
    assert_eq!(
        body,
        "192.0.2.1; 192.0.2.1, 10.0.0.5, 127.0.0.1; https; shop.example"
    );
    // Without the headers, what Wormway sees.
    let (_, body) = get(web, "", "/", "").await;
    assert_eq!(body, "127.0.0.1; 127.0.0.1; http; example.com");

    let from = |ip: &str| format!("X-Forwarded-For: {ip}\r\n");
    assert_eq!(get(web, "", "/limited", &from("192.0.2.1")).await.0, 204);
    assert_eq!(get(web, "", "/limited", &from("192.0.2.1")).await.0, 429);
    assert_eq!(get(web, "", "/limited", &from("192.0.2.2")).await.0, 204);

    assert_eq!(get(web, "", "/office", &from("192.0.2.1")).await.0, 204);
    assert_eq!(get(web, "", "/office", &from("192.0.2.66")).await.0, 403);
    assert_eq!(get(web, "", "/office", &from("203.0.113.1")).await.0, 403);

    let lines = lines(dir.path(), 8).await;
    let first = r#""client_ip":"192.0.2.1","client_port":null,"proxy_ip":"127.0.0.1""#;
    assert!(lines[0].contains(first), "{}", lines[0]);
    assert!(
        lines[1].contains(r#""client_ip":"127.0.0.1""#)
            && lines[1].contains(r#""proxy_ip":"127.0.0.1""#),
        "{}",
        lines[1]
    );
    assert!(
        lines[6].contains(r#""error":"address not allowed""#),
        "{}",
        lines[6]
    );
}

/// Clients that are not trusted proxies cannot pass for others, whatever headers they send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn believes_no_one_else() {
    let dir = tempfile::tempdir().expect("directory");
    let app = told().await;
    let routes = format!(
        r#"
        [routes.app]
        upstream = "app"
        [routes.office]
        match = {{ paths = ["/office"] }}
        respond = {{ status = 204 }}
        access = {{ allow = ["192.0.2.0/24"] }}
        [upstreams.app]
        targets = ["{app}"]
        "#
    );
    let server = start(r#"trusted_proxies = ["10.0.0.0/8"]"#, &routes, dir.path()).await;
    let web = addr(&server, "web").await;
    let headers = "X-Forwarded-For: 192.0.2.1\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: shop.example\r\nX-Real-IP: 192.0.2.1\r\n";
    let (_, body) = get(web, "", "/", headers).await;
    assert_eq!(body, "127.0.0.1; 127.0.0.1; http; example.com");
    assert_eq!(get(web, "", "/office", headers).await.0, 403);
    let lines = lines(dir.path(), 2).await;
    assert!(
        lines[0].contains(r#""client_ip":"127.0.0.1""#) && lines[0].contains(r#""proxy_ip":null"#),
        "{}",
        lines[0]
    );
}

/// The PROXY protocol tells the client of the connection, and the header the one behind it if
/// that is a trusted proxy too, as with a CDN in front of a load balancer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn combines_the_proxy_protocol_with_headers() {
    let dir = tempfile::tempdir().expect("directory");
    let app = told().await;
    let routes =
        format!("[routes.app]\nupstream = \"app\"\n[upstreams.app]\ntargets = [\"{app}\"]\n");
    let settings = "trusted_proxies = [\"127.0.0.1\", \"203.0.113.0/24\"]\nproxy_protocol = true\nhttp = { client_ip_header = \"CF-Connecting-IP\" }";
    let server = start(settings, &routes, dir.path()).await;
    let web = addr(&server, "web").await;

    let direct = "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n";
    let (_, body) = get(web, direct, "/", "CF-Connecting-IP: 6.6.6.6\r\n").await;
    assert_eq!(body, "192.0.2.1; 192.0.2.1; http; example.com");
    let cdn = "PROXY TCP4 203.0.113.7 198.51.100.1 56324 443\r\n";
    let (_, body) = get(web, cdn, "/", "CF-Connecting-IP: 192.0.2.7\r\n").await;
    assert_eq!(body, "192.0.2.7; 192.0.2.7, 203.0.113.7; http; example.com");
    let lines = lines(dir.path(), 2).await;
    assert!(
        lines[0].contains(r#""client_ip":"192.0.2.1","client_port":56324,"proxy_ip":null"#),
        "{}",
        lines[0]
    );
}
