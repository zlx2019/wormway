//! Integration tests of the gateway with clients that say anything at all: none of them brings
//! anything down, or is served for longer than it is there.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use wormway_testing::garbled;

use crate::common::{addr, start, upstream};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);
/// How long clients wait for an answer.
const PATIENCE: Duration = Duration::from_millis(20);
/// How many clients there are at once.
const CLIENTS: usize = 64;
/// How many tasks have panicked.
static PANICS: AtomicUsize = AtomicUsize::new(0);

/// Listeners of every kind, and routes that look at every part of a request. The rest comes with
/// the test: what is at `127.0.0.1:1` answers nothing.
const CONFIG: &str = r#"
[listeners.web]
listen = ["127.0.0.1:0"]
protocol = "http"
http = { h2c = true }
[listeners.behind]
listen = ["127.0.0.1:0"]
protocol = "http"
trusted_proxies = ["127.0.0.0/8"]
proxy_protocol = true
[listeners.names]
listen = ["127.0.0.1:0"]
protocol = "tls"
[routes.names]
listeners = ["names"]
match = { hosts = ["*.test"] }
upstream = "none"
[routes.below]
match = { paths = [{ regex = "^/below(.*)$" }], query = { of = true } }
upstream = "app"
rewrite = { path = "/public{1}?of={query.of}&x={cookie.x}" }
request_headers = { set = { "X-Asked" = "{method} {uri}" }, replace = { "User-Agent" = { regex = "a+", with = "b" } } }
[routes.files]
match = { paths = ["/files/"] }
files = { root = "site", precompressed = true, extensions = ["txt"] }
rewrite = { strip_prefix = "/files" }
[routes.moved]
match = { paths = ["/moved"], headers = { "X-Moved" = { regex = "^y" } } }
redirect = { to = "{scheme}://{host}{uri}#{header.X-Moved}" }
[routes.known]
match = { paths = ["/known"] }
upstream = "app"
auth = { basic = true, api_key = true }
rate_limit = { requests = 1000, per = "1s", key = { header = "X-Key" } }
[routes.app]
upstream = "app"
compress = true
max_body_size = "1KiB"
[upstreams.none]
targets = ["127.0.0.1:1"]
"#;

/// Counts the panics from now on, of whatever thread.
fn count_panics() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        report(panic);
    }));
}

/// What clients of listener `web` ask for, one request at least in each message.
fn requests() -> Vec<Vec<u8>> {
    let http = |start: &str, headers: &str| {
        format!("{start} HTTP/1.1\r\nHost: a.test:80\r\n{headers}\r\n").into_bytes()
    };
    let with_bodies = [
        http(
            "POST /",
            "Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n",
        ),
        b"5\r\nhello\r\n0\r\n\r\n".to_vec(),
        http(
            "PUT /",
            "Content-Length: 5\r\nConnection: X, close\r\nX: y\r\n",
        ),
        b"hello".to_vec(),
    ];
    let http_2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0\
        \0\0\x05\x01\x05\0\0\0\x01\x82\x86\x84\x41\0";
    vec![
        http("GET /app/a?b=c", "Accept-Encoding: gzip, br;q=0\r\n"),
        http(
            "GET /below/x%20y?of=%2e",
            "Cookie: a=b; x=y\r\nUser-Agent: aaa\r\n",
        ),
        http(
            "GET /files/a.txt",
            "Range: bytes=2-4\r\nIf-None-Match: \"x\"\r\n",
        ),
        http(
            "HEAD /files/a",
            "If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT\r\n",
        ),
        http("GET /moved//b/../c?d", "X-Moved: yes\r\n"),
        http(
            "GET /known",
            "Authorization: Basic YTpi\r\nX-Api-Key: a\r\nX-Key: b\r\n",
        ),
        http(
            "GET /chat",
            "Connection: Upgrade\r\nUpgrade: websocket\r\nVia: 1.0 x\r\n",
        ),
        b"OPTIONS * HTTP/1.0\r\nX-Forwarded-For: 192.0.2.1, [2001:db8::1]:80\r\n\r\n".to_vec(),
        with_bodies.concat(),
        http_2.to_vec(),
    ]
}

/// What clients of listener `behind` send: a request with the header of a proxy in front.
fn proxied() -> Vec<Vec<u8>> {
    let request = b"GET /app HTTP/1.1\r\nHost: a.test\r\n\r\n";
    vec![
        [&b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n"[..], request].concat(),
        [
            &b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\xc0\0\x02\x01\xc6\x33\x64\x01\xdc\x04\x01\xbb"[..],
            request,
        ]
        .concat(),
    ]
}

/// What clients of listener `names` send: a ClientHello for a.test.
fn hellos() -> Vec<Vec<u8>> {
    let hello = b"\x16\x03\x01\0\x3e\x01\0\0\x3a\x03\x03aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
        \0\0\x02\x13\x01\x01\0\0\x0f\0\0\0\x0b\0\x09\0\0\x06a.test";
    vec![hello.to_vec()]
}

/// Sends `message` to `listener` and returns what comes back. After `patience` without an answer
/// the client leaves: without a word if it `breaks_off`, otherwise it has nothing more to say and
/// waits until the gateway lets go as well.
async fn talk(
    listener: SocketAddr,
    message: Vec<u8>,
    patience: Duration,
    breaks_off: bool,
) -> Vec<u8> {
    let mut answer = Vec::new();
    let talk = async {
        let mut stream = TcpStream::connect(listener).await.expect("connect");
        // It may let go before all of it is there.
        let _ = stream.write_all(&message).await;
        let _ = tokio::time::timeout(patience, stream.read_buf(&mut answer)).await;
        if breaks_off {
            // Nor does the system keep the port of the client for a while then.
            let _ = stream.set_zero_linger();
            return;
        }
        let _ = stream.shutdown().await;
        let _ = stream.read_to_end(&mut answer).await;
    };
    let done = tokio::time::timeout(LIMIT, talk).await;
    done.unwrap_or_else(|_| panic!("still there: {}", message.escape_ascii()));
    answer
}

/// Clients may send anything: each one that has nothing more to say is let go, and the next one
/// gets its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn puts_up_with_any_client() {
    count_panics();
    let dir = tempfile::tempdir().expect("directory");
    let site = dir.path().join("site");
    std::fs::create_dir(&site).expect("directory");
    std::fs::write(site.join("a.txt"), "0123456789").expect("file");
    let app = upstream("app").await;
    let text = CONFIG.replace("\"site\"", &format!("{:?}", site.display().to_string()));
    let text = format!("{text}[upstreams.app]\ntargets = [\"{app}\"]\n");
    let server = start(&text, dir.path()).await;
    for (listener, messages, count) in [
        ("web", requests(), 2000),
        ("behind", proxied(), 400),
        ("names", hellos(), 400),
    ] {
        let to = addr(&server, listener).await;
        let (mut clients, mut answered) = (JoinSet::new(), 0);
        let mut messages = garbled(&messages, count).enumerate();
        loop {
            if clients.len() < CLIENTS
                && let Some((index, message)) = messages.next()
            {
                clients.spawn(talk(to, message, PATIENCE, index % 4 > 0));
            } else if let Some(answer) = clients.join_next().await {
                let answer = answer.expect("done");
                // Alerts of TLS say that nobody is there.
                let known = answer.starts_with(b"HTTP/1.1 ") || answer.starts_with(b"\x15\x03");
                answered += usize::from(known);
            } else {
                break;
            }
        }
        assert!(answered > count / 5, "{listener}: {answered}");
    }
    let last = b"GET /last HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n".to_vec();
    let answer = talk(addr(&server, "web").await, last, LIMIT, false).await;
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.ends_with("app a.test /last"), "{answer}");
    assert_eq!(PANICS.load(Ordering::Relaxed), 0);
}
