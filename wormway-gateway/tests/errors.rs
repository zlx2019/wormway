//! Integration tests of the errors that the gateway answers with: the plain pages, those that
//! routes and listeners set, and the ones put in place of the errors of upstreams.

#[allow(dead_code, reason = "these tests need no TLS and no access log")]
mod common;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{ConnectInfo, Request};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wormway_runtime::Server;
use wormway_testing::closed_port;

use crate::common::addr;

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// Starts a server with `routes` and a listener `web` on any free loopback port, which has
/// `http` settings. Error pages are in `dir`.
async fn start(http: &str, routes: &str, dir: &Path) -> Server {
    let config = format!(
        "[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\nhttp = {{ {http} }}\n{routes}"
    );
    common::start(&config, dir).await
}

/// A directory with error pages.
fn pages() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("directory");
    for (name, text) in [
        ("site-404.html", "<p>site 404</p>"),
        ("site-5xx.html", "<p>site 5xx</p>"),
        ("app-404.html", "<p>app 404</p>"),
        ("app-502.json", r#"{"app":502}"#),
    ] {
        std::fs::write(dir.path().join(name), text).expect("page");
    }
    dir
}

/// A client that ignores the proxy settings of the environment and gives up after [`LIMIT`].
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(LIMIT)
        .build()
        .expect("client")
}

/// Sends `GET url`, accepting `accept`, and returns the status, the content type and the body.
async fn get(client: &reqwest::Client, url: &str, accept: &str) -> (u16, String, String) {
    let response = client.get(url).header("accept", accept).send();
    let response = response.await.expect("send");
    let status = response.status().as_u16();
    assert!(response.headers().get("server").is_none(), "{response:?}");
    let content_type = response.headers()["content-type"].to_str().expect("text");
    let content_type = content_type.to_owned();
    (status, content_type, response.text().await.expect("body"))
}

/// Starts an upstream that answers `/status/<code>` with that status and a text, which is empty
/// for paths that end with `/empty`, and other paths with 200. Returns the addresses that
/// connected as well.
async fn failing_upstream() -> (SocketAddr, Arc<Mutex<HashSet<SocketAddr>>>) {
    let connected = Arc::new(Mutex::new(HashSet::new()));
    let seen = connected.clone();
    let app = axum::Router::new().fallback(
        move |ConnectInfo(peer): ConnectInfo<SocketAddr>, request: Request| async move {
            seen.lock().expect("peers").insert(peer);
            let path = request.uri().path().to_owned();
            let status = path
                .strip_prefix("/status/")
                .and_then(|rest| rest.split('/').next())
                .and_then(|code| code.parse().ok())
                .unwrap_or(200);
            let status = StatusCode::from_u16(status).expect("status");
            let body = if path.ends_with("/empty") {
                String::new()
            } else {
                "from the upstream ".repeat(100)
            };
            let headers = [
                ("etag", "\"1\""),
                ("content-language", "en"),
                ("x-upstream", "app"),
                ("content-type", "text/plain"),
            ];
            (status, headers, body).into_response()
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let service = app.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.expect("serve") });
    (addr, connected)
}

/// Starts an upstream that speaks HTTP/2 without TLS and answers like [`failing_upstream`],
/// ending the stream with the header where there is no content, and with trailers for paths that
/// end with `/trailers`.
async fn failing_h2_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut connection) = h2::server::handshake(stream).await else {
                    return;
                };
                while let Some(Ok((request, respond))) = connection.accept().await {
                    let head = request.method() == axum::http::Method::HEAD;
                    answer_h2(request.uri().path(), head, respond);
                }
            });
        }
    });
    addr
}

/// Answers a request for `path` as [`failing_h2_upstream`] says, without content if it is a HEAD
/// request.
fn answer_h2(path: &str, head: bool, mut respond: h2::server::SendResponse<Bytes>) {
    let code = path
        .strip_prefix("/status/")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("200");
    let response = axum::http::Response::builder()
        .status(code)
        .header("etag", "\"1\"")
        .header("content-language", "en")
        .body(())
        .expect("response");
    let empty = head || path.ends_with("/empty");
    let Ok(mut send) = respond.send_response(response, empty) else {
        return;
    };
    if empty {
        return;
    }
    let body = Bytes::from("from the upstream ".repeat(100));
    if path.ends_with("/trailers") {
        let _ = send.send_data(body, false);
        let mut trailers = axum::http::HeaderMap::new();
        trailers.insert("x-end", axum::http::HeaderValue::from_static("1"));
        let _ = send.send_trailers(trailers);
    } else {
        let _ = send.send_data(body, true);
    }
}

/// Errors without a page come in the form the client asks for, with the ID of the request and
/// without a word about the software; the connection stays usable where the request ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_with_plain_pages() {
    let closed = closed_port();
    let server = start(
        "",
        &format!(
            r#"
            [routes.down]
            match = {{ paths = ["/down"] }}
            upstream = "down"
            response_headers = {{ set = {{ "Access-Control-Allow-Origin" = "*" }} }}
            [upstreams.down]
            targets = ["{closed}"]
            retries = 0
            "#
        ),
        Path::new("."),
    )
    .await;
    let web = addr(&server, "web").await;
    let client = client();
    let url = format!("http://{web}/none");
    let (status, content_type, body) = get(&client, &url, "text/html,*/*").await;
    assert_eq!((status, &*content_type), (404, "text/html; charset=utf-8"));
    assert!(body.contains("<h1>404 Not Found</h1>"), "{body}");
    let (status, content_type, body) = get(&client, &url, "application/json").await;
    assert_eq!((status, &*content_type), (404, "application/json"));
    assert!(body.starts_with("{\"status\":404,\"error\":\"Not Found\",\"request_id\":\""));
    let (_, content_type, body) = get(&client, &url, "*/*").await;
    assert_eq!(content_type, "text/plain; charset=utf-8");
    assert!(body.starts_with("404 Not Found\nrequest id: "), "{body}");

    // The header changes of the route apply to its errors too.
    let response = client.get(format!("http://{web}/down")).send().await;
    let response = response.expect("send");
    assert_eq!(response.status(), 502);
    assert_eq!(response.headers()["access-control-allow-origin"], "*");
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = response.text().await.expect("body");
    assert!(body.starts_with("502 Bad Gateway\n"), "{body}");

    let head = client.head(&url).send().await.expect("send");
    assert_eq!(head.status(), 404);
    assert_ne!(head.headers()["content-length"], "0");

    // Two requests on one connection.
    let exchange = async {
        let mut stream = TcpStream::connect(web).await.expect("connect");
        let request = "GET /none HTTP/1.1\r\nHost: a\r\n\r\n";
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut first = [0; 1024];
        let length = stream.read(&mut first).await.expect("read");
        let last = "GET /none HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        stream.write_all(last.as_bytes()).await.expect("write");
        let mut second = String::new();
        stream.read_to_string(&mut second).await.expect("read");
        [
            String::from_utf8_lossy(&first[..length]).into_owned(),
            second,
        ]
    };
    let answers = tokio::time::timeout(LIMIT, exchange).await;
    for answer in answers.expect("in time") {
        assert!(answer.starts_with("HTTP/1.1 404 Not Found"), "{answer}");
    }
}

/// The page of the route comes before that of the listener, and that of the status before that
/// of its class; they are read again with every change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_the_pages_of_routes_and_listeners() {
    let dir = pages();
    let closed = closed_port();
    let http = r#"error_pages = { 404 = "site-404.html", 5xx = "site-5xx.html" }"#;
    let routes = format!(
        r#"
        [routes.app]
        match = {{ paths = ["/app"] }}
        upstream = "down"
        error_pages = {{ 502 = "app-502.json" }}
        [routes.files]
        match = {{ paths = ["/files"] }}
        files = {{ root = "files" }}
        error_pages = {{ 404 = "app-404.html" }}
        response_headers = {{ set = {{ "Cache-Control" = "max-age=60" }} }}
        [routes.other]
        match = {{ paths = ["/other"] }}
        upstream = "down"
        [upstreams.down]
        targets = ["{closed}"]
        retries = 0
        "#
    );
    std::fs::create_dir(dir.path().join("files")).expect("directory");
    let server = start(http, &routes, dir.path()).await;
    let web = addr(&server, "web").await;
    let client = client();
    let html = "text/html; charset=utf-8";
    for (path, expected) in [
        ("/none", (404, html, "<p>site 404</p>")),
        ("/app", (502, "application/json", r#"{"app":502}"#)),
        ("/other", (502, html, "<p>site 5xx</p>")),
        ("/files/none", (404, html, "<p>app 404</p>")),
    ] {
        let (status, content_type, body) =
            get(&client, &format!("http://{web}{path}"), "application/json").await;
        assert_eq!((status, &*content_type, &*body), expected, "{path}");
    }
    let missing = client.get(format!("http://{web}/files/none")).send().await;
    assert_eq!(
        missing.expect("send").headers()["cache-control"],
        "no-store"
    );

    std::fs::write(dir.path().join("site-404.html"), "<p>new</p>").expect("page");
    server.reapply().await.expect("reapply");
    let (_, _, body) = get(&client, &format!("http://{web}/none"), "*/*").await;
    assert_eq!(body, "<p>new</p>");

    std::fs::remove_file(dir.path().join("site-404.html")).expect("remove");
    let error = server.reapply().await.expect_err("a missing page");
    let error = format!("{error}");
    assert!(
        error.contains("listeners.web.http.error_pages.404"),
        "{error}"
    );
}

/// Error pages take the place of the errors of the upstream when the route asks for it, whether
/// they have content or not, over HTTP/1.1 and HTTP/2; statuses without a page and other routes
/// keep what the upstream says. Connections to the upstream stay in use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replaces_the_errors_of_upstreams() {
    let dir = pages();
    let (app, connected) = failing_upstream().await;
    let h2 = failing_h2_upstream().await;
    let routes = format!(
        r#"
        [routes.app]
        match = {{ hosts = ["h1.test"] }}
        upstream = "h1"
        intercept_errors = true
        error_pages = {{ 404 = "app-404.html" }}
        response_headers = {{ set = {{ "X-Route" = "app" }} }}
        compress = true
        [routes.app-h2]
        match = {{ hosts = ["h2.test"] }}
        upstream = "h2"
        intercept_errors = true
        error_pages = {{ 404 = "app-404.html" }}
        [routes.plain]
        upstream = "h1"
        [upstreams.h1]
        targets = ["{app}"]
        [upstreams.h2]
        targets = ["{h2}"]
        protocol = "h2c"
        "#
    );
    let http = r#"error_pages = { 404 = "site-404.html", 503 = "site-5xx.html" }"#;
    let server = start(http, &routes, dir.path()).await;
    let web = addr(&server, "web").await;
    let client = client();
    let send = |method: reqwest::Method, host: &'static str, path: &str| {
        let request = client
            .request(method, format!("http://{web}{path}"))
            .header("host", host);
        async move { request.send().await.expect("send") }
    };
    for host in ["h1.test", "h2.test"] {
        for (path, status, page) in [
            ("/status/404", 404, "<p>app 404</p>"),
            ("/status/404/empty", 404, "<p>app 404</p>"),
            ("/status/404/trailers", 404, "<p>app 404</p>"),
            ("/status/503", 503, "<p>site 5xx</p>"),
        ] {
            let response = send(reqwest::Method::GET, host, path).await;
            assert_eq!(response.status(), status, "{host}{path}");
            let headers = response.headers().clone();
            assert_eq!(headers["content-type"], "text/html; charset=utf-8");
            assert!(!headers.contains_key("etag"), "{headers:?}");
            assert!(!headers.contains_key("content-language"), "{headers:?}");
            assert_eq!(response.text().await.expect("body"), page, "{host}{path}");
        }
        for path in ["/status/500", "/ok"] {
            let response = send(reqwest::Method::GET, host, path).await;
            let body = response.text().await.expect("body");
            assert!(body.starts_with("from the upstream "), "{host}{path}");
        }
        let head = send(reqwest::Method::HEAD, host, "/status/404").await;
        assert_eq!(head.status(), 404);
        assert_eq!(head.headers()["content-type"], "text/html; charset=utf-8");
    }
    let response = send(reqwest::Method::GET, "h1.test", "/status/404").await;
    assert_eq!(response.headers()["x-route"], "app");
    let plain = send(reqwest::Method::GET, "plain.test", "/status/404").await;
    assert_eq!(plain.headers()["x-upstream"], "app");
    let body = plain.text().await.expect("body");
    assert!(body.starts_with("from the upstream "), "{body}");

    // Errors with content leave the connection to the upstream open. The next request may come
    // before the last one is quite done with it, though, and opens another one then.
    let before = connected.lock().expect("peers").len();
    for _ in 0..5 {
        let response = send(reqwest::Method::GET, "h1.test", "/status/404").await;
        assert_eq!(response.text().await.expect("body"), "<p>app 404</p>");
    }
    let opened = connected.lock().expect("peers").len() - before;
    assert!(opened <= 1, "{opened} connections for 5 requests");
}
