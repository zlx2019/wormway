//! Integration tests of what targets can be and of how requests are shared among them beyond
//! balancing: Unix sockets, backups, limits, retries by status, source addresses, and routes
//! that split requests between upstreams.

#[allow(dead_code, reason = "these tests need no TLS and no access log")]
mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::Request;
use axum::http::StatusCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use wormway_runtime::Server;
use wormway_testing::closed_port;

use crate::common::{addr, serve, upstream};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// Starts a server with the gateway on the test runtime and a listener `web` on any free
/// loopback port.
async fn start(text: &str) -> Server {
    let config =
        format!("[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n{text}");
    common::start(&config, Path::new(".")).await
}

/// A client that ignores the proxy settings of the environment and gives up after [`LIMIT`].
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(LIMIT)
        .build()
        .expect("client")
}

/// Sends a request with `method` for `path`, and `cookie` if set, and returns the status and
/// the body.
async fn send(
    web: SocketAddr,
    method: reqwest::Method,
    path: &str,
    cookie: Option<&str>,
) -> (u16, String) {
    let mut request = client().request(method, format!("http://{web}{path}"));
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let response = request.send().await.expect("send");
    let status = response.status().as_u16();
    (status, response.text().await.expect("body"))
}

/// Sends `GET path` and returns the status and the body.
async fn get(web: SocketAddr, path: &str) -> (u16, String) {
    send(web, reqwest::Method::GET, path, None).await
}

/// Starts an upstream that answers with `status` and the name `name`, and counts its requests.
async fn answering(name: &'static str, status: u16) -> (SocketAddr, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = requests.clone();
    let app = axum::Router::new().fallback(move || async move {
        counted.fetch_add(1, Ordering::SeqCst);
        (StatusCode::from_u16(status).expect("status"), name)
    });
    (serve(app).await, requests)
}

/// Requests reach an application on a Unix socket, over connections that are used again, and
/// its health checks do too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reaches_unix_sockets() {
    let dir = tempfile::tempdir().expect("directory");
    let path = dir.path().join("app.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = connections.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut request = Vec::new();
                while stream.read_buf(&mut request).await.is_ok_and(|n| n > 0) {
                    if request.ends_with(b"\r\n\r\n") {
                        let text = String::from_utf8_lossy(&request);
                        let line = text.lines().next().unwrap_or_default().to_owned();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{line}",
                            line.len()
                        );
                        request.clear();
                        if stream.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    let server = start(&format!(
        r#"
        [routes.app]
        upstream = "app"
        [upstreams.app]
        targets = ["unix:{}"]
        health_check = {{ kind = "http", path = "/health", interval = "1h" }}
        "#,
        path.display()
    ))
    .await;
    let web = addr(&server, "web").await;
    // The first probe made one connection of its own.
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    for _ in 0..4 {
        let (status, body) = get(web, "/a?b=1").await;
        assert_eq!((status, &*body), (200, "GET /a?b=1 HTTP/1.1"));
    }
    // The requests share one, but the next may come before the last one is quite done with it.
    let opened = connections.load(Ordering::SeqCst) - 1;
    assert!(opened <= 2, "{opened} connections for 4 requests");
    let report = server.upstreams().remove(0).targets.remove(0);
    assert_eq!(report.address, format!("unix:{}", path.display()));
    assert_eq!(report.state, wormway_runtime::TargetState::Healthy);
}

/// A status in `retry_on_status` sends idempotent requests on to the next target, and the last
/// answer goes to the client; other requests and statuses stay with the first one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retries_by_status() {
    let (busy, asked) = answering("busy", 503).await;
    let (also_busy, _) = answering("also busy", 503).await;
    let (fine, _) = answering("fine", 200).await;
    let (missing, missed) = answering("missing", 404).await;
    let server = start(&format!(
        r#"
        [routes.retry]
        match = {{ paths = ["/retry"] }}
        upstream = "retry"
        [routes.worn]
        match = {{ paths = ["/worn"] }}
        upstream = "worn"
        [routes.missing]
        match = {{ paths = ["/missing"] }}
        upstream = "missing"
        [upstreams.retry]
        targets = ["{busy}", {{ address = "{fine}", backup = true }}]
        retry_on_status = [502, 503]
        [upstreams.worn]
        targets = ["{also_busy}", {{ address = "{busy}", backup = true }}, {{ address = "{fine}", backup = true }}]
        retry_on_status = [503]
        [upstreams.missing]
        targets = ["{missing}", {{ address = "{fine}", backup = true }}]
        retry_on_status = [503]
        "#
    ))
    .await;
    let web = addr(&server, "web").await;
    assert_eq!(get(web, "/retry").await, (200, "fine".to_owned()));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let post = send(web, reqwest::Method::POST, "/retry", None).await;
    assert_eq!(post, (503, "busy".to_owned()));
    assert_eq!(get(web, "/missing").await, (404, "missing".to_owned()));
    assert_eq!(missed.load(Ordering::SeqCst), 1);
    // One retry by default: the answer of the second target counts, whatever it is.
    let (status, body) = get(web, "/worn").await;
    assert!(
        (status, &*body) == (503, "busy") || (status, &*body) == (200, "fine"),
        "{status} {body}"
    );
}

/// Backups step in while the other targets are unhealthy, and connections that fail move on to
/// them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn falls_back_to_backups() {
    let (closed, spare) = (closed_port(), upstream("spare").await);
    let server = start(&format!(
        r#"
        [routes.checked]
        match = {{ paths = ["/checked"] }}
        upstream = "checked"
        [routes.plain]
        upstream = "plain"
        [upstreams.checked]
        targets = ["{closed}", {{ address = "{spare}", backup = true }}]
        retries = 0
        health_check = {{ kind = "tcp", interval = "1h" }}
        [upstreams.plain]
        targets = ["{closed}", {{ address = "{spare}", backup = true }}]
        "#
    ))
    .await;
    let web = addr(&server, "web").await;
    for path in ["/checked", "/plain"] {
        for _ in 0..3 {
            let (status, body) = get(web, path).await;
            assert_eq!(status, 200);
            assert!(body.starts_with("spare "), "{body}");
        }
    }
}

/// When every target has as many requests as it may, more get 503 at once, until one ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turns_requests_away_at_the_limit() {
    let (started, gate) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
    let (begun, held) = (started.clone(), gate.clone());
    let app = axum::Router::new().fallback(move |request: Request| async move {
        if request.uri().path() == "/slow" {
            begun.add_permits(1);
            held.acquire().await.expect("gate").forget();
        }
        "done"
    });
    let app = serve(app).await;
    let server = start(&format!(
        "[routes.app]\nupstream = \"app\"\n[upstreams.app]\ntargets = [{{ address = \"{app}\", concurrency_limit = 1 }}]\n"
    ))
    .await;
    let web = addr(&server, "web").await;
    let slow = tokio::spawn(async move { get(web, "/slow").await });
    let begun = tokio::time::timeout(LIMIT, started.acquire()).await;
    begun
        .expect("the first request arrives")
        .expect("open")
        .forget();
    assert_eq!(get(web, "/").await.0, 503);
    gate.add_permits(1);
    assert_eq!(slow.await.expect("task"), (200, "done".to_owned()));
    // The request ends at the client before it does at the gateway.
    let deadline = tokio::time::Instant::now() + LIMIT;
    while get(web, "/").await.0 != 200 {
        assert!(tokio::time::Instant::now() < deadline, "still at the limit");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Connections to targets come from the addresses set for that. Linux only: elsewhere loopback
/// has a single IPv4 address.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connects_from_other_addresses() {
    use axum::extract::ConnectInfo;
    use tokio::net::TcpListener;

    let answer = |ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() };
    let app = axum::Router::new().fallback(answer);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let app_addr = listener.local_addr().expect("address");
    let service = app.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.expect("serve") });
    let server = start(&format!(
        "[routes.app]\nupstream = \"app\"\n[upstreams.app]\ntargets = [\"{app_addr}\"]\nbind = [\"127.0.0.7\"]\n"
    ))
    .await;
    let web = addr(&server, "web").await;
    assert_eq!(get(web, "/").await, (200, "127.0.0.7".to_owned()));
}

/// Requests are shared between upstreams by weight; those with the same key stay on one side.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn splits_requests_between_upstreams() {
    let (canary, stable) = (upstream("canary").await, upstream("stable").await);
    let server = start(&format!(
        r#"
        [routes.app]
        split = [{{ upstream = "canary", weight = 50 }}, {{ upstream = "stable", weight = 50 }}]
        [routes.sticky]
        match = {{ paths = ["/sticky"] }}
        split = [{{ upstream = "canary", weight = 50 }}, {{ upstream = "stable", weight = 50 }}]
        split_key = {{ cookie = "session" }}
        [upstreams.canary]
        targets = ["{canary}"]
        [upstreams.stable]
        targets = ["{stable}"]
        "#
    ))
    .await;
    let web = addr(&server, "web").await;
    let side = async |path: &str, cookie: Option<&str>| {
        let (status, body) = send(web, reqwest::Method::GET, path, cookie).await;
        assert_eq!(status, 200, "{body}");
        body.split(' ').next().unwrap_or_default().to_owned()
    };
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..60 {
        *tally.entry(side("/", None).await).or_default() += 1;
    }
    // Half of 60, with a chance of less than one in a million to be this far off.
    assert!(tally.values().all(|count| *count > 10), "{tally:?}");
    assert_eq!(tally.len(), 2);

    let mut sides = BTreeMap::new();
    for user in 0..20 {
        let cookie = format!("a=1; session=user-{user}");
        let first = side("/sticky", Some(&cookie)).await;
        for _ in 0..2 {
            assert_eq!(side("/sticky", Some(&cookie)).await, first);
        }
        *sides.entry(first).or_insert(0) += 1;
    }
    assert_eq!(sides.len(), 2, "{sides:?}");
    // Without the cookie, the client address decides.
    let first = side("/sticky", None).await;
    assert_eq!(side("/sticky", None).await, first);
}
