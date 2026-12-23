//! Integration tests of the limits of routes: the rate of requests by key, the requests in
//! progress, the size of request bodies, and how fast responses are sent.

#[allow(
    dead_code,
    reason = "these tests start their servers with an access log"
)]
mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use wormway_core::config::{AccessLogFormat, AccessLogSettings};
use wormway_core::time::LogTime;
use wormway_gateway::AccessLog;
use wormway_runtime::Server;

use crate::common::{addr, serve, start_logged, upstream};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// Starts a server with the gateway on the test runtime and a listener on any free loopback
/// port, writing JSON lines to the access log at `log` if set.
async fn start(text: &str, log: Option<&Path>) -> Server {
    let config =
        format!("[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n{text}");
    let access_log = log.map(|path| {
        let settings = AccessLogSettings {
            format: AccessLogFormat::Json,
            path: Some(path.to_owned()),
            ..AccessLogSettings::default()
        };
        AccessLog::open(&settings, LogTime::default(), Path::new(".")).expect("access log")
    });
    start_logged(&config, Path::new("."), access_log).await
}

/// A client that ignores the proxy settings of the environment and gives up after [`LIMIT`].
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(LIMIT)
        .build()
        .expect("client")
}

/// Sends `GET path` to `web`, with header `X-Tenant` if set, and returns the status and the
/// `Retry-After` and `Access-Control-Allow-Origin` headers.
async fn get(web: SocketAddr, path: &str, tenant: Option<&str>) -> (u16, String, String) {
    let mut request = client().get(format!("http://{web}{path}"));
    if let Some(tenant) = tenant {
        request = request.header("X-Tenant", tenant);
    }
    let response = request.send().await.expect("send");
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("-")
            .to_owned()
    };
    let (retry_after, origin) = (header("retry-after"), header("access-control-allow-origin"));
    (response.status().as_u16(), retry_after, origin)
}

/// Each client gets `requests` at once, then 429 with the seconds to wait and the headers of
/// the route; a header key counts each value apart, and requests without the header by client.
/// The access log tells why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_the_rate_of_requests() {
    let dir = tempfile::tempdir().expect("directory");
    let log = dir.path().join("access.log");
    let app = upstream("app").await;
    let server = start(
        &format!(
            r#"
            [routes.api]
            match = {{ paths = ["/api"] }}
            upstream = "app"
            rate_limit = {{ requests = 2, per = "1m" }}
            response_headers = {{ set = {{ "Access-Control-Allow-Origin" = "*" }} }}
            [routes.tenant]
            match = {{ paths = ["/tenant"] }}
            upstream = "app"
            rate_limit = {{ requests = 1, per = "1m", key = {{ header = "X-Tenant" }} }}
            [upstreams.app]
            targets = ["{app}"]
            "#
        ),
        Some(&log),
    )
    .await;
    let web = addr(&server, "web").await;

    assert_eq!(get(web, "/api", None).await.0, 200);
    assert_eq!(get(web, "/api", None).await.0, 200);
    // Two requests per minute: the next one comes back in half a minute.
    let limited = (429, "30".to_owned(), "*".to_owned());
    assert_eq!(get(web, "/api", None).await, limited);

    assert_eq!(get(web, "/tenant", Some("a")).await.0, 200);
    assert_eq!(get(web, "/tenant", Some("a")).await.0, 429);
    assert_eq!(get(web, "/tenant", Some("b")).await.0, 200);
    assert_eq!(get(web, "/tenant", None).await.0, 200);
    assert_eq!(get(web, "/tenant", None).await.0, 429);

    let lines = logged(&log, 8).await;
    let turned_away: Vec<&str> = lines
        .lines()
        .filter(|line| line.contains("\"status\":429"))
        .collect();
    assert_eq!(turned_away.len(), 3, "{lines}");
    for line in turned_away {
        assert!(line.contains("\"error\":\"rate limit reached\""), "{line}");
    }
}

/// Waits up to [`LIMIT`] for `count` lines in the access log at `path`, and returns them.
async fn logged(path: &Path, count: usize) -> String {
    let deadline = tokio::time::Instant::now() + LIMIT;
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.lines().count() >= count {
            return text;
        }
        assert!(tokio::time::Instant::now() < deadline, "{text}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Starts an upstream whose requests report on `arrived` and then wait for a permit of the
/// returned semaphore.
async fn held_upstream(arrived: mpsc::UnboundedSender<()>) -> (SocketAddr, Arc<Semaphore>) {
    let gate = Arc::new(Semaphore::new(0));
    let permits = gate.clone();
    let app = axum::Router::new().fallback(move || {
        let (arrived, permits) = (arrived.clone(), permits.clone());
        async move {
            let _ = arrived.send(());
            let _permit = permits.acquire().await.expect("permit");
            "done"
        }
    });
    (serve(app).await, gate)
}

/// Beyond the requests in progress that the route allows, requests get 503 right away; once
/// one ends, the next goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_requests_in_progress() {
    let (arrived, mut arrivals) = mpsc::unbounded_channel();
    let (app, gate) = held_upstream(arrived).await;
    let server = start(
        &format!(
            "[routes.app]\nupstream = \"app\"\nconcurrency_limit = 1\n[upstreams.app]\ntargets = [\"{app}\"]\n"
        ),
        None,
    )
    .await;
    let web = addr(&server, "web").await;

    let first = tokio::spawn(get(web, "/first", None));
    tokio::time::timeout(LIMIT, arrivals.recv())
        .await
        .expect("the first request reaches the upstream");
    assert_eq!(get(web, "/second", None).await.0, 503);

    gate.add_permits(1);
    assert_eq!(first.await.expect("first request").0, 200);
    // The first request leaves the count when it is logged, just after its response.
    gate.add_permits(10);
    let deadline = tokio::time::Instant::now() + LIMIT;
    loop {
        let status = get(web, "/third", None).await.0;
        if status == 200 {
            break;
        }
        assert_eq!(status, 503);
        assert!(tokio::time::Instant::now() < deadline, "still 503");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A limit by key holds each value of it to its own requests in progress, and one by consumer
/// counts once the request is authenticated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_requests_in_progress_by_key() {
    /// The SHA-256 of `alice-key`.
    const KEY: &str = "sha256:72ee9d4355ccb9d3a4c9dbf37382e38e75c1b1a225b5bd1f729ee91bbda30c20";
    let (arrived, mut arrivals) = mpsc::unbounded_channel();
    let (app, gate) = held_upstream(arrived).await;
    let server = start(
        &format!(
            r#"
            [routes.tenants]
            upstream = "app"
            concurrency_limit = {{ requests = 1, key = {{ header = "X-Tenant" }} }}
            [routes.consumers]
            match = {{ paths = ["/consumers"] }}
            upstream = "app"
            concurrency_limit = {{ requests = 1, key = "consumer" }}
            auth = {{ api_key = {{ header = "X-Tenant" }} }}
            [upstreams.app]
            targets = ["{app}"]
            [consumers.alice]
            api_keys = ["{KEY}"]
            "#
        ),
        None,
    )
    .await;
    let web = addr(&server, "web").await;
    let mut held = Vec::new();
    for (path, tenant) in [("/", "a"), ("/", "b"), ("/consumers", "alice-key")] {
        held.push(tokio::spawn(get(web, path, Some(tenant))));
        tokio::time::timeout(LIMIT, arrivals.recv())
            .await
            .expect("the request reaches the upstream");
    }
    assert_eq!(get(web, "/", Some("a")).await.0, 503);
    assert_eq!(get(web, "/consumers", Some("alice-key")).await.0, 503);
    assert_eq!(get(web, "/consumers", Some("wrong")).await.0, 401);
    gate.add_permits(10);
    for request in held {
        assert_eq!(request.await.expect("request").0, 200);
    }
}

/// A burst holds fewer requests at once than the period allows, and every answer of the route
/// tells the client where it stands, in place of what the upstream says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tells_clients_where_they_stand() {
    let app = serve(axum::Router::new().fallback(|| async { [("x-ratelimit-limit", "999")] }));
    let server = start(
        &format!(
            "[routes.app]\nupstream = \"app\"\n\
             rate_limit = {{ requests = 60, per = \"1h\", burst = 2, headers = true }}\n\
             [upstreams.app]\ntargets = [\"{}\"]\n",
            app.await
        ),
        None,
    )
    .await;
    let web = addr(&server, "web").await;
    for (status, remaining, reset) in [(200, "1", "60"), (200, "0", "120"), (429, "0", "120")] {
        let url = format!("http://{web}/");
        let response = client().get(url).send().await.expect("send");
        assert_eq!(response.status().as_u16(), status);
        let header = |name: &str| {
            let mut values = response.headers().get_all(name).iter();
            let value = values
                .next()
                .expect(name)
                .to_str()
                .expect("text")
                .to_owned();
            assert!(values.next().is_none(), "more than one {name}");
            value
        };
        assert_eq!(header("x-ratelimit-limit"), "2");
        assert_eq!(header("x-ratelimit-remaining"), remaining);
        assert_eq!(header("x-ratelimit-reset"), reset);
    }
}

/// Content of an upstream and of files goes out no faster than the route allows, after what goes
/// out at full speed, and comes whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_the_speed_of_responses() {
    const LENGTH: usize = 300 * 1024;
    let dir = tempfile::tempdir().expect("directory");
    let content: Vec<u8> = (0..LENGTH).map(|i| (i % 251) as u8).collect();
    std::fs::create_dir(dir.path().join("site")).expect("directory");
    std::fs::write(dir.path().join("site/large"), &content).expect("write");
    std::fs::write(dir.path().join("site/small"), &content[..50 * 1024]).expect("write");
    let sent = content.clone();
    let app = serve(axum::Router::new().fallback(move || async move { sent }));
    let config = format!(
        r#"
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        [routes.app]
        upstream = "app"
        bandwidth_limit = {{ rate = "200KiB", after = "100KiB" }}
        [routes.files]
        match = {{ paths = ["/large"] }}
        files = {{ root = "site" }}
        bandwidth_limit = {{ rate = "200KiB", after = "100KiB" }}
        [routes.slow-files]
        match = {{ paths = ["/small"] }}
        files = {{ root = "site" }}
        bandwidth_limit = {{ rate = "40KiB" }}
        [upstreams.app]
        targets = ["{}"]
        "#,
        app.await
    );
    let server = start_logged(&config, dir.path(), None).await;
    let web = addr(&server, "web").await;
    let fetch = |path: &'static str| async move {
        let started = std::time::Instant::now();
        let url = format!("http://{web}{path}");
        let response = client().get(url).send().await.expect("send");
        let content = response.bytes().await.expect("content");
        (content, started.elapsed())
    };
    let (upstream, large, small) = tokio::join!(fetch("/"), fetch("/large"), fetch("/small"));
    for (name, (got, took), expected) in [
        ("upstream", upstream, &content[..]),
        ("large", large, &content[..]),
        ("small", small, &content[..50 * 1024]),
    ] {
        assert!(got == expected, "{name} came out different");
        // The last piece, of up to 64 KiB, leaves once those before it had their time.
        assert!(took > Duration::from_millis(500), "{name} took {took:?}");
        assert!(took < Duration::from_secs(4), "{name} took {took:?}");
    }
}

/// Starts an upstream that answers with the length of the request body.
async fn length_upstream() -> SocketAddr {
    serve(
        axum::Router::new()
            .fallback(|body: axum::body::Bytes| async move { body.len().to_string() }),
    )
    .await
}

/// Sends `request` over a new connection to `web` and returns everything that comes back
/// until the connection closes.
async fn exchange(web: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(web).await.expect("connect");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut answer = Vec::new();
    tokio::time::timeout(LIMIT, stream.read_to_end(&mut answer))
        .await
        .expect("the connection closes")
        .expect("read");
    String::from_utf8_lossy(&answer).into_owned()
}

/// Bodies up to the limit go through; a longer announced length gets 413 before the body is
/// read, and the connection closes rather than reading it; a streamed body gets 413 once it
/// grows past the limit. The access log tells why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_the_size_of_request_bodies() {
    let dir = tempfile::tempdir().expect("directory");
    let log = dir.path().join("access.log");
    let app = length_upstream().await;
    let server = start(
        &format!(
            "[routes.app]\nupstream = \"app\"\nmax_body_size = \"10B\"\n[upstreams.app]\ntargets = [\"{app}\"]\n"
        ),
        Some(&log),
    )
    .await;
    let web = addr(&server, "web").await;
    let post = |body: &'static str| client().post(format!("http://{web}/")).body(body).send();

    let fits = post("0123456789").await.expect("send");
    assert_eq!(fits.status().as_u16(), 200);
    assert_eq!(fits.text().await.expect("body"), "10");
    assert_eq!(
        post("0123456789A").await.expect("send").status().as_u16(),
        413
    );

    // The body never comes: the answer must not wait for it.
    let announced = exchange(
        web,
        "POST / HTTP/1.1\r\nHost: app\r\nContent-Length: 1000000\r\n\r\n",
    )
    .await;
    assert!(announced.starts_with("HTTP/1.1 413 "), "{announced}");

    let streamed = exchange(
        web,
        "POST / HTTP/1.1\r\nHost: app\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
         8\r\n01234567\r\n8\r\n01234567\r\n0\r\n\r\n",
    )
    .await;
    assert!(streamed.starts_with("HTTP/1.1 413 "), "{streamed}");

    let lines = logged(&log, 4).await;
    let turned_away: Vec<&str> = lines
        .lines()
        .filter(|line| line.contains("\"status\":413"))
        .collect();
    assert_eq!(turned_away.len(), 3, "{lines}");
    for line in turned_away {
        let reason = "\"error\":\"request body larger than max_body_size\"";
        assert!(line.contains(reason), "{line}");
    }
}
