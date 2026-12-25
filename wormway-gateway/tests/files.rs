//! Integration tests of routes that answer with files: index files and redirects for
//! directories, extensions left out, pages for paths without a file, hidden files and paths outside the root,
//! conditional and range requests, copies compressed ahead of time and compression on the fly,
//! large files over HTTP/1.1 and HTTP/2, and the checks of the roots when a configuration is
//! applied.

#[allow(
    dead_code,
    reason = "these tests serve files, so they need none of the shared upstreams"
)]
mod common;

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use reqwest::header::HeaderMap;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wormway_core::config::ConfigError;
use wormway_runtime::{ApplyError, Server};

use crate::common::{addr, parse};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// A listener on any free loopback port, which also accepts HTTP/2 without TLS.
const WEB: &str =
    "[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\nhttp = { h2c = true }\n";

/// The routes of the tests, all on the files of `site/`: `plain` for any host, `app` with the
/// page of a single-page application and copies compressed ahead of time, `pages` with a page
/// for paths without a file, `compressed` with compression on the fly, and `/static` for the
/// assets alone, with a header of its own.
const ROUTES: &str = r#"
[routes.plain]
files = { root = "site" }
[routes.app]
match = { hosts = ["app"] }
files = { root = "site", fallback = "/index.html", precompressed = true }
[routes.pages]
match = { hosts = ["pages"] }
files = { root = "site", not_found = "/404.html" }
[routes.compressed]
match = { hosts = ["compressed"] }
files = { root = "site" }
compress = true
[routes.asked]
match = { hosts = ["asked"] }
files = { root = "site" }
rewrite = { path = "/assets/{query.file}" }
[routes.static]
match = { paths = ["/static"] }
files = { root = "site/assets" }
rewrite = { strip_prefix = "/static" }
response_headers = { set = { "Cache-Control" = "max-age=60" } }
"#;

/// The home page.
const HOME: &str = "<!doctype html><title>home</title>";

/// The script, and its copies compressed ahead of time, which only need to differ.
const SCRIPT: &str = "console.log('app')";

/// The style sheet: text that compresses well.
fn css() -> String {
    "body { color: black; }\n".repeat(200)
}

/// The length of the large file: more than a chunk, and not a whole number of them.
const LARGE: usize = 1024 * 1024 + 123;

/// The content of the large file.
fn large() -> Vec<u8> {
    (0..LARGE).map(|i| (i * 7 % 251) as u8).collect()
}

/// A temporary directory with the files of a site in `site/`, which serves as the directory
/// of the configuration.
fn site() -> TempDir {
    let dir = tempfile::tempdir().expect("temporary directory");
    let css = css();
    let files: [(&str, &[u8]); 11] = [
        ("index.html", HOME.as_bytes()),
        ("about/index.html", b"about"),
        ("docs/readme.txt", b"no index here"),
        ("404.html", b"not here"),
        ("empty.txt", b""),
        ("assets/app.js", SCRIPT.as_bytes()),
        ("assets/app.js.br", b"brotli copy"),
        ("assets/app.js.gz", b"gzip copy"),
        ("assets/site.css", css.as_bytes()),
        (".env", b"SECRET=1"),
        (
            ".well-known/security.txt",
            b"Contact: https://example.com/security",
        ),
    ];
    for (path, content) in files {
        write(&dir.path().join("site").join(path), content);
    }
    write(&dir.path().join("site/assets/large.bin"), &large());
    dir
}

/// Writes `content` to the file at `path`, making its directories.
fn write(path: &Path, content: &[u8]) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("directories");
    std::fs::write(path, content).expect("write");
}

/// Returns what `compressed` was before gzip.
fn unzip(compressed: &[u8]) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("content.gz");
    write(&path, compressed);
    let unzipped = std::process::Command::new("gzip")
        .arg("-dc")
        .arg(&path)
        .output()
        .expect("gzip");
    assert!(unzipped.status.success(), "no gzip");
    unzipped.stdout
}

/// Starts a server with [`ROUTES`] on the files of `site`, and returns it with its address.
async fn start(site: &TempDir) -> (Server, SocketAddr) {
    let server = common::start(&format!("{WEB}{ROUTES}"), site.path()).await;
    let web = addr(&server, "web").await;
    (server, web)
}

/// A response with its content.
struct Fetched {
    /// The status code.
    status: u16,
    /// The headers.
    headers: HeaderMap,
    /// The content.
    body: Vec<u8>,
}

impl Fetched {
    /// The value of header `name`, if it is there.
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    /// The content as text.
    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).expect("text")
    }
}

/// Sends a request with `method` for `path` to `host` through the gateway at `web`, with
/// `headers`, over HTTP/1.1. The client neither follows redirects nor asks for compression.
async fn fetch(
    web: SocketAddr,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Fetched {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(LIMIT)
        .build()
        .expect("client");
    let method = reqwest::Method::from_bytes(method.as_bytes()).expect("method");
    let mut request = client
        .request(method, format!("http://{web}{path}"))
        .header("host", host);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request.send().await.expect("send");
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.bytes().await.expect("content").to_vec();
    Fetched {
        status,
        headers,
        body,
    }
}

/// Gets `path` from `host` through the gateway at `web`.
async fn get(web: SocketAddr, host: &str, path: &str) -> Fetched {
    fetch(web, "GET", host, path, &[]).await
}

/// Sends `head`, a request line and headers without the empty line that ends them, on a new
/// connection to `web`, and returns the response head and the content, read until the gateway
/// closes the connection. For paths that a client would change before it sends them.
async fn raw(web: SocketAddr, head: &str) -> (String, Vec<u8>) {
    let exchange = async {
        let mut stream = TcpStream::connect(web).await.expect("connect");
        let request = format!("{head}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.expect("send");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.expect("read");
        let end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("response head")
            + 4;
        let head = String::from_utf8_lossy(&response[..end]).into_owned();
        (head, response[end..].to_vec())
    };
    tokio::time::timeout(LIMIT, exchange)
        .await
        .expect("the exchange ends in time")
}

/// Gets `path` from `host` through the gateway at `web` over HTTP/2 without TLS, and returns
/// the status and the content.
async fn get_over_h2c(web: SocketAddr, host: &str, path: &str) -> (u16, Vec<u8>) {
    let exchange = async {
        let stream = TcpStream::connect(web).await.expect("connect");
        let (client, connection) = h2::client::handshake(stream).await.expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::get(format!("http://{host}{path}"))
            .body(())
            .expect("request");
        let mut client = client.ready().await.expect("ready");
        let (response, _) = client.send_request(request, true).expect("send");
        let (head, mut body) = response.await.expect("response").into_parts();
        let mut content = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("content");
            let _ = body.flow_control().release_capacity(chunk.len());
            content.extend_from_slice(&chunk);
        }
        (head.status.as_u16(), content)
    };
    tokio::time::timeout(LIMIT, exchange)
        .await
        .expect("the exchange ends in time")
}

/// Files come with their type, length and validators; directories named with `/` get their
/// index file; HEAD gets the headers alone, and other methods get 405.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_files_and_index_files() {
    let site = site();
    let (_server, web) = start(&site).await;

    let page = get(web, "any", "/index.html").await;
    assert_eq!((page.status, page.text()), (200, HOME));
    assert_eq!(
        page.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(page.header("content-length"), Some("34"));
    assert_eq!(page.header("accept-ranges"), Some("bytes"));
    let tag = page.header("etag").expect("entity tag");
    assert!(tag.starts_with('"') && tag.ends_with('"'), "{tag}");
    assert!(
        page.header("last-modified")
            .is_some_and(|date| date.ends_with(" GMT"))
    );
    assert!(page.header("vary").is_none());

    let head = fetch(web, "HEAD", "any", "/index.html", &[]).await;
    assert_eq!(head.status, 200);
    assert_eq!(head.header("content-length"), Some("34"));
    assert_eq!(head.header("etag"), Some(tag));
    assert!(head.body.is_empty());

    assert_eq!(get(web, "any", "/").await.text(), HOME);
    assert_eq!(get(web, "any", "/about/").await.text(), "about");
    let script = get(web, "any", "/assets/app.js").await;
    assert_eq!(
        script.header("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    let empty = get(web, "any", "/empty.txt").await;
    assert_eq!((empty.status, empty.body.len()), (200, 0));
    assert_eq!(empty.header("content-length"), Some("0"));

    let post = fetch(web, "POST", "any", "/index.html", &[]).await;
    assert_eq!(post.status, 405);
    assert_eq!(post.header("allow"), Some("GET, HEAD"));
}

/// A directory named without `/` at the end is redirected to the path with it, keeping the
/// query; the location is a plain path even when the request starts with `//`. With a rewrite,
/// the location is the path of the request, not that of the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_directories_to_their_slash() {
    let site = site();
    let (_server, web) = start(&site).await;

    let moved = get(web, "any", "/about").await;
    assert_eq!(moved.status, 301);
    assert_eq!(moved.header("location"), Some("/about/"));
    assert_eq!(moved.header("content-length"), Some("0"));
    let moved = get(web, "any", "/about?tab=1").await;
    assert_eq!(moved.header("location"), Some("/about/?tab=1"));

    let (head, _) = raw(web, "GET //about HTTP/1.1\r\nHost: any").await;
    assert!(head.starts_with("HTTP/1.1 301 "), "{head}");
    assert!(head.contains("\r\nLocation: /about/\r\n"), "{head}");

    let moved = get(web, "any", "/static").await;
    assert_eq!(moved.status, 301);
    assert_eq!(moved.header("location"), Some("/static/"));
    // No index file in assets/.
    assert_eq!(get(web, "any", "/static/").await.status, 404);
    let script = get(web, "any", "/static/app.js").await;
    assert_eq!((script.status, script.text()), (200, SCRIPT));

    // A directory that only lets through to what is in it.
    let about = site.path().join("site/about");
    let mode = |mode| {
        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&about, permissions).expect("mode");
    };
    mode(0o311);
    let moved = get(web, "any", "/about").await;
    let index = get(web, "any", "/about/").await;
    mode(0o755);
    assert_eq!(moved.header("location"), Some("/about/"));
    assert_eq!((index.status, index.text()), (200, "about"));
}

/// A request of [`keeps_route_headers_to_files`], by method, path and headers, then the status of
/// its answer and whether the answer has the headers of the route.
type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], u16, bool);

/// The response headers of a route with files go to the responses with a file, to 304 and to
/// the redirects of directories, but not to errors, so that a cache time set for the files does
/// not keep a 404; neither to the pages for 404, nor to the answers of limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_route_headers_to_files() {
    let site = site();
    let routes = r#"
        [routes.site]
        files = { root = "site", not_found = "/404.html" }
        response_headers = { set = { "Cache-Control" = "max-age=60" } }
        rate_limit = { requests = 7, per = "1h" }
    "#;
    let server = common::start(&format!("{WEB}{routes}"), site.path()).await;
    let web = addr(&server, "web").await;
    let page = get(web, "any", "/index.html").await;
    let tag = page.header("etag").expect("entity tag");
    let cases: [Case<'_>; 6] = [
        ("GET", "/index.html", &[("if-none-match", tag)], 304, true),
        ("GET", "/index.html", &[("range", "bytes=0-1")], 206, true),
        ("GET", "/about", &[], 301, true),
        ("GET", "/missing", &[], 404, false),
        ("POST", "/index.html", &[], 405, false),
        ("GET", "/index.html", &[("range", "bytes=999-")], 416, false),
    ];
    assert_eq!(page.header("cache-control"), Some("max-age=60"));
    for (method, path, headers, status, cached) in cases {
        let response = fetch(web, method, "any", path, headers).await;
        assert_eq!(response.status, status, "{method} {path}");
        assert_eq!(
            response.header("cache-control") == Some("max-age=60"),
            cached,
            "{method} {path}"
        );
    }
    // The eighth request is over the limit.
    let limited = get(web, "any", "/index.html").await;
    assert_eq!(limited.status, 429);
    assert_eq!(limited.header("cache-control"), Some("no-store"));
}

/// Files under a segment that starts with `.` are never sent, except under `.well-known`; dot
/// segments and escapes stay in the root, and none come out of a new path that the route sets;
/// names too long or with a NUL byte name no file.
/// Symbolic links are followed, and FIFOs are not opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_to_the_files_it_may_send() {
    let site = site();
    let outside = tempfile::tempdir().expect("temporary directory");
    write(&outside.path().join("shared.txt"), b"shared");
    std::os::unix::fs::symlink(outside.path(), site.path().join("site/linked")).expect("link");
    write(&site.path().join("site/assets/more/index.html"), b"more");
    let fifo = site.path().join("site/pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(made.success());
    let (_server, web) = start(&site).await;

    assert_eq!(get(web, "any", "/.env").await.status, 404);
    let (head, _) = raw(web, "GET /assets/%2e%2e/.env HTTP/1.1\r\nHost: any").await;
    assert!(head.starts_with("HTTP/1.1 404 "), "{head}");
    let (head, body) = raw(web, "GET /../../index.html HTTP/1.1\r\nHost: any").await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert_eq!(body, HOME.as_bytes());
    let known = get(web, "any", "/.well-known/security.txt").await;
    assert_eq!(known.status, 200);

    assert_eq!(get(web, "any", "/index.html%00.txt").await.status, 404);
    let long = format!("/{}", "a".repeat(300));
    assert_eq!(get(web, "any", &long).await.status, 404);
    // A file is no directory.
    assert_eq!(get(web, "any", "/index.html/").await.status, 404);
    assert_eq!(get(web, "any", "/index.html/more").await.status, 404);

    assert_eq!(get(web, "asked", "/?file=app.js").await.status, 200);
    // The path of the request ends with a slash, that of the directory does not.
    let index = get(web, "asked", "/?file=more").await;
    assert_eq!((index.status, index.text()), (200, "more"));
    let above = get(web, "asked", "/?file=../index.html").await;
    assert_eq!(above.status, 400);

    let shared = get(web, "any", "/linked/shared.txt").await;
    assert_eq!((shared.status, shared.text()), (200, "shared"));
    assert_eq!(get(web, "any", "/pipe").await.status, 404);
}

/// Paths without a file get the page of the single-page application with 200, or the page for
/// them with 404, or else an empty 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_paths_without_files() {
    let site = site();
    let (_server, web) = start(&site).await;

    for path in [
        "/dashboard/settings",
        "/docs/",
        "/assets/missing.js",
        "/.env",
    ] {
        let page = get(web, "app", path).await;
        assert_eq!((page.status, page.text()), (200, HOME), "{path}");
        assert_eq!(
            page.header("content-type"),
            Some("text/html; charset=utf-8")
        );
    }

    let missing = get(web, "pages", "/missing").await;
    assert_eq!((missing.status, missing.text()), (404, "not here"));
    assert_eq!(
        missing.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert!(missing.header("accept-ranges").is_none());
    let head = fetch(web, "HEAD", "pages", "/missing", &[]).await;
    assert_eq!(head.status, 404);
    assert_eq!(head.header("content-length"), Some("8"));
    assert!(head.body.is_empty());
    // The page for 404 takes no conditions.
    let tag = missing.header("etag").expect("entity tag");
    let again = fetch(web, "GET", "pages", "/missing", &[("if-none-match", tag)]).await;
    assert_eq!(again.status, 404);

    let missing = get(web, "any", "/missing").await;
    assert_eq!(missing.status, 404);
    let text = missing.text();
    assert!(text.starts_with("404 Not Found\n"), "{text}");
}

/// The entity tag and the date of a file answer conditional requests with 304 or 412.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_conditional_requests() {
    let site = site();
    let (_server, web) = start(&site).await;
    let page = get(web, "any", "/index.html").await;
    let tag = page.header("etag").expect("entity tag");
    let date = page.header("last-modified").expect("date");
    let weak = format!("W/{tag}");

    let cases: [(&str, &str, u16); 8] = [
        ("if-none-match", tag, 304),
        ("if-none-match", &weak, 304),
        ("if-none-match", "\"other\"", 200),
        ("if-modified-since", date, 304),
        ("if-modified-since", "Thu, 01 Jan 1970 00:00:00 GMT", 200),
        ("if-match", tag, 200),
        ("if-match", "\"other\"", 412),
        ("if-unmodified-since", "Thu, 01 Jan 1970 00:00:00 GMT", 412),
    ];
    for (name, value, status) in cases {
        let response = fetch(web, "GET", "any", "/index.html", &[(name, value)]).await;
        assert_eq!(response.status, status, "{name}: {value}");
        if status == 304 {
            assert!(response.body.is_empty());
            assert_eq!(response.header("etag"), Some(tag));
        }
    }
}

/// One range of bytes gets that part, read in chunks when it is large; a range outside the
/// file gets 416; more than one range, a stale `If-Range` or a HEAD request get the whole file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_ranges() {
    let site = site();
    let (_server, web) = start(&site).await;
    let large = large();
    let len = large.len();
    let path = "/assets/large.bin";
    let ranged =
        |range: String| async move { fetch(web, "GET", "any", path, &[("range", &range)]).await };

    let part = ranged("bytes=0-9".to_owned()).await;
    assert_eq!(part.status, 206);
    assert_eq!(
        part.header("content-range"),
        Some(format!("bytes 0-9/{len}").as_str())
    );
    assert_eq!(part.body, large[..10]);
    let part = ranged("bytes=65000-200000".to_owned()).await;
    assert_eq!(part.status, 206);
    assert_eq!(part.body, large[65000..=200_000]);
    let part = ranged("bytes=-10".to_owned()).await;
    assert_eq!(part.body, large[len - 10..]);

    let outside = ranged(format!("bytes={len}-")).await;
    assert_eq!(outside.status, 416);
    assert_eq!(
        outside.header("content-range"),
        Some(format!("bytes */{len}").as_str())
    );
    assert!(outside.body.is_empty());

    let whole = ranged("bytes=0-1, 5-6".to_owned()).await;
    assert_eq!((whole.status, whole.body.len()), (200, len));
    let stale = [("range", "bytes=0-9"), ("if-range", "\"stale\"")];
    let whole = fetch(web, "GET", "any", path, &stale).await;
    assert_eq!((whole.status, whole.body.len()), (200, len));
    let head = fetch(web, "HEAD", "any", path, &[("range", "bytes=0-9")]).await;
    assert_eq!(head.status, 200);
    assert_eq!(
        head.header("content-length"),
        Some(len.to_string().as_str())
    );
}

/// Files larger than a chunk arrive whole over HTTP/1.1 and HTTP/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streams_large_files() {
    let site = site();
    let (_server, web) = start(&site).await;
    let large = large();

    let file = get(web, "any", "/assets/large.bin").await;
    assert_eq!(file.status, 200);
    assert!(file.body == large, "the file differs over HTTP/1.1");
    let (status, content) = get_over_h2c(web, "any", "/assets/large.bin").await;
    assert_eq!(status, 200);
    assert!(content == large, "the file differs over HTTP/2");
    assert_eq!(
        get_over_h2c(web, "any", "/").await,
        (200, HOME.as_bytes().to_vec())
    );

    // One after the other on one connection, and parts of it.
    let mut client = TcpStream::connect(web).await.expect("connect");
    for (path, range, expected) in [
        ("/assets/large.bin", "", &large[..]),
        ("/", "", HOME.as_bytes()),
        ("/assets/large.bin", "bytes=5-", &large[5..]),
        (
            "/assets/large.bin",
            "bytes=70000-1000000",
            &large[70_000..1_000_001],
        ),
        ("/assets/app.js", "", SCRIPT.as_bytes()),
    ] {
        let (head, content) = ask(&mut client, path, range).await;
        let status = if range.is_empty() { "200" } else { "206" };
        assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
        assert!(content == expected, "{path} differs for {range:?}");
    }

    // One that asks for the headers alone leaves nothing behind for the next one.
    let request = b"HEAD /assets/large.bin HTTP/1.1\r\nHost: any\r\n\r\n";
    client.write_all(request).await.expect("send");
    let head = read_head(&mut client).await;
    let length = format!("\r\nContent-Length: {LARGE}\r\n");
    assert!(head.contains(&length), "{head}");
    let (_, content) = ask(&mut client, "/", "").await;
    assert_eq!(content, HOME.as_bytes());
}

/// Reads the head of a response from `client`.
async fn read_head(client: &mut TcpStream) -> String {
    let reading = async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.expect("head"));
        }
        String::from_utf8(head).expect("text")
    };
    tokio::time::timeout(LIMIT, reading)
        .await
        .expect("the head comes in time")
}

/// Asks for `range` of `path`, or for all of it, over the connection `client`, and returns the head
/// and the content of the response.
async fn ask(client: &mut TcpStream, path: &str, range: &str) -> (String, Vec<u8>) {
    let exchange = async {
        let mut request = format!("GET {path} HTTP/1.1\r\nHost: any\r\n");
        if !range.is_empty() {
            request += &format!("Range: {range}\r\n");
        }
        request += "\r\n";
        client.write_all(request.as_bytes()).await.expect("send");
        let head = read_head(client).await;
        let length = head
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")?
                    .parse()
                    .ok()
            })
            .expect("length");
        let mut content = vec![0; length];
        client.read_exact(&mut content).await.expect("content");
        (head, content)
    };
    tokio::time::timeout(LIMIT, exchange)
        .await
        .expect("the exchange ends in time")
}

/// A client that takes in nothing of a file is let go, rather than holding its connection and the
/// file. One that is slow gets all of it, however long that takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lets_clients_go_that_stop_reading() {
    const LENGTH: usize = 64 * 1024 * 1024;
    const LESS: usize = 3 * 1024 * 1024;
    let site = site();
    for (name, length) in [("huge.bin", LENGTH), ("less.bin", LESS)] {
        let file = std::fs::File::create(site.path().join("site").join(name)).expect("create");
        file.set_len(length as u64).expect("length");
    }
    let listener = WEB.replace("h2c = true", "send_timeout = \"1s\"");
    let server = common::start(&format!("{listener}{ROUTES}"), site.path()).await;
    let web = addr(&server, "web").await;
    let ask = async |name: &str| {
        let mut client = TcpStream::connect(web).await.expect("connect");
        let request = format!("GET /{name} HTTP/1.1\r\nHost: any\r\nConnection: close\r\n\r\n");
        client.write_all(request.as_bytes()).await.expect("send");
        client
    };
    let stops = async {
        let mut client = ask("huge.bin").await;
        // Only the buffers of the system fill up meanwhile.
        tokio::time::sleep(Duration::from_millis(3500)).await;
        let mut got = Vec::new();
        let _ = client.read_to_end(&mut got).await;
        assert!(got.len() < LENGTH, "all of it came: {} bytes", got.len());
    };
    let slow = async {
        let mut client = ask("less.bin").await;
        let (mut piece, mut got) = (vec![0; 256 * 1024], 0);
        loop {
            match client.read(&mut piece).await.expect("read") {
                0 => break,
                read => got += read,
            }
            // A mebibyte takes longer than the limit.
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!(got > LESS, "only {got} bytes came");
    };
    let both = async { tokio::join!(stops, slow) };
    tokio::time::timeout(2 * LIMIT, both)
        .await
        .expect("the connections end in time");
}

/// Changes to the files count from the next request on: a new content, another release behind a
/// symbolic link, a file that was not there before and one that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notices_changes() {
    let site = site();
    let (_server, web) = start(&site).await;
    let root = site.path().join("site");
    let link = |release: &str| {
        let next = root.join("next");
        std::os::unix::fs::symlink(release, &next).expect("link");
        std::fs::rename(&next, root.join("current")).expect("rename");
    };
    write(&root.join("v1/page.txt"), b"one");
    write(&root.join("v2/page.txt"), b"two!");
    link("v1");
    // Asked for more than once, so that it is known by then.
    for _ in 0..3 {
        assert_eq!(get(web, "any", "/current/page.txt").await.text(), "one");
        assert_eq!(get(web, "any", "/new.txt").await.status, 404);
    }
    link("v2");
    assert_eq!(get(web, "any", "/current/page.txt").await.text(), "two!");
    write(&root.join("v2/page.txt"), b"three");
    assert_eq!(get(web, "any", "/current/page.txt").await.text(), "three");
    write(&root.join("new.txt"), b"new");
    assert_eq!(get(web, "any", "/new.txt").await.text(), "new");
    std::fs::remove_file(root.join("v2/page.txt")).expect("remove");
    assert_eq!(get(web, "any", "/current/page.txt").await.status, 404);
}

/// The copy of a file compressed ahead of time goes to clients that accept its coding, with
/// its own entity tag; requests for a range get the file itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sends_copies_compressed_ahead_of_time() {
    let site = site();
    let (_server, web) = start(&site).await;
    let path = "/assets/app.js";
    let accepting = |codings: &'static str| async move {
        fetch(web, "GET", "app", path, &[("accept-encoding", codings)]).await
    };

    let brotli = accepting("gzip, deflate, br").await;
    assert_eq!((brotli.status, brotli.text()), (200, "brotli copy"));
    assert_eq!(brotli.header("content-encoding"), Some("br"));
    assert_eq!(
        brotli.header("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(brotli.header("vary"), Some("Accept-Encoding"));
    assert!(
        brotli
            .header("etag")
            .is_some_and(|tag| tag.ends_with("-br\""))
    );
    let gzip = accepting("gzip").await;
    assert_eq!(gzip.text(), "gzip copy");
    assert_eq!(gzip.header("content-encoding"), Some("gzip"));
    let plain = accepting("zstd").await;
    assert_eq!(plain.text(), SCRIPT);
    assert!(plain.header("content-encoding").is_none());
    assert_eq!(plain.header("vary"), Some("Accept-Encoding"));

    let part = fetch(
        web,
        "GET",
        "app",
        path,
        &[("accept-encoding", "br"), ("range", "bytes=0-6")],
    )
    .await;
    assert_eq!((part.status, part.text()), (206, "console"));
    assert!(part.header("content-encoding").is_none());

    let elsewhere = fetch(web, "GET", "any", path, &[("accept-encoding", "br")]).await;
    assert_eq!(elsewhere.text(), SCRIPT);
    assert!(elsewhere.header("vary").is_none());
}

/// Routes that compress do so for text files, with a weak entity tag that still answers
/// conditional requests; ranges stay uncompressed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compresses_text_files_on_the_fly() {
    let site = site();
    let (_server, web) = start(&site).await;
    let path = "/assets/site.css";
    let gzip = ("accept-encoding", "gzip");

    let compressed = fetch(web, "GET", "compressed", path, &[gzip]).await;
    assert_eq!(compressed.status, 200);
    assert_eq!(compressed.header("content-encoding"), Some("gzip"));
    assert!(
        compressed.body.len() < 4600,
        "{} bytes",
        compressed.body.len()
    );
    let tag = compressed.header("etag").expect("entity tag");
    assert!(tag.starts_with("W/\""), "{tag}");
    let again = fetch(
        web,
        "GET",
        "compressed",
        path,
        &[gzip, ("if-none-match", tag)],
    )
    .await;
    assert_eq!(again.status, 304);

    // More than is read at once.
    let text = css().repeat(100);
    write(&site.path().join("site/assets/large.css"), text.as_bytes());
    let path_of_large = "/assets/large.css";
    let compressed = fetch(web, "GET", "compressed", path_of_large, &[gzip]).await;
    assert_eq!(compressed.header("content-encoding"), Some("gzip"));
    assert!(unzip(&compressed.body) == text.as_bytes(), "it differs");
    let plain = get(web, "compressed", path_of_large).await;
    assert!(plain.body == text.as_bytes(), "it differs");
    // Not worth it for this type.
    let same = fetch(web, "GET", "compressed", "/assets/large.bin", &[gzip]).await;
    assert!(same.header("content-encoding").is_none());
    assert!(same.body == large(), "it differs");

    // Long enough to compress, were it not a part.
    let part = fetch(
        web,
        "GET",
        "compressed",
        path,
        &[gzip, ("range", "bytes=0-99")],
    )
    .await;
    assert_eq!((part.status, part.text()), (206, &css()[..100]));
    assert!(part.header("content-encoding").is_none());
}

/// A configuration whose root is missing, is a file, or holds the configuration file or the
/// data directory is turned down, and the one in effect stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checks_roots_when_applying() {
    let site = site();
    let (server, web) = start(&site).await;
    let cases = [
        ("files = { root = \"missing\" }", "cannot read "),
        (
            "files = { root = \"site/index.html\" }",
            "is not a directory",
        ),
        (
            "files = { root = \".\" }",
            "holds the directory of the configuration file, ",
        ),
        (
            "files = { root = \"site\" }\n[storage]\ndata_dir = \"site/data\"",
            "holds the data directory, ",
        ),
    ];
    for (route, problem) in cases {
        let text = format!("{WEB}[routes.bad]\n{route}\n");
        match server.apply(parse(&text)).await {
            Err(ApplyError::Config(ConfigError::Invalid(issues))) => {
                assert_eq!(issues.len(), 1, "{issues:?}");
                assert_eq!(issues[0].path, "routes.bad.files.root");
                assert!(issues[0].message.contains(problem), "{}", issues[0]);
            }
            other => panic!("expected the root to be turned down, got {other:?}"),
        }
    }
    assert_eq!(get(web, "any", "/").await.text(), HOME);
}

/// Paths that name no file get the first one there with an extension of the route, also when a
/// directory has the same name, and never a hidden file or one past a `/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finds_files_by_their_name_without_the_extension() {
    let site = site();
    for (path, content) in [
        ("about.html", "about page"),
        ("blog.html", "blog page"),
        ("blog/first.html", "first post"),
        ("feed.xml", "feed"),
        ("feed.html", "not the feed"),
        (".hidden.html", "hidden"),
    ] {
        write(&site.path().join("site").join(path), content.as_bytes());
    }
    let route = r#"
        [routes.pages]
        files = { root = "site", extensions = ["xml", "html"] }
        "#;
    let server = common::start(&format!("{WEB}{route}"), site.path()).await;
    let web = addr(&server, "web").await;
    for (path, status, content) in [
        ("/about", 200, "about page"),
        ("/about.html", 200, "about page"),
        ("/about/", 200, "about"),
        ("/blog", 200, "blog page"),
        ("/blog/first", 200, "first post"),
        ("/feed", 200, "feed"),
        ("/assets/app.js", 200, SCRIPT),
        ("/", 200, HOME),
    ] {
        let got = get(web, "any", path).await;
        assert_eq!((got.status, got.text()), (status, content), "{path}");
    }
    let page = get(web, "any", "/about").await;
    assert_eq!(
        page.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    for path in ["/none", "/.hidden", "/blog/", "/about.html/"] {
        assert_eq!(get(web, "any", path).await.status, 404, "{path}");
    }
    assert_eq!(get(web, "any", "/docs").await.status, 301);
}
