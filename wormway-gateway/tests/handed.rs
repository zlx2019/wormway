//! Integration tests of connections that a proxy has accepted, and that a listener of the gateway
//! serves: a proxy that looks like a web server has a real one behind it for whoever does not know
//! a password.

#[allow(dead_code, reason = "these tests have an upstream of their own")]
mod common;
#[path = "common/log_file.rs"]
mod log_file;
#[path = "../../wormway-proxy/tests/common/quic.rs"]
mod quic;
#[path = "../../wormway-proxy/tests/common/tls.rs"]
mod tls;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::http::HeaderMap;
use axum::routing::get;
use bytes::Bytes;
use http::Request;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::RootCertStore;
use wormway_protocols::trojan::hash;
use wormway_runtime::Server;

use crate::common::{addr, parse, serve, start_logged};
use crate::log_file::LogFile;
use crate::quic::Visitor;
use crate::tls::{certificate, connect_tls};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(20);

/// A server whose listeners `trojan` and `hysteria` have `web` answer strangers, and what clients
/// trust.
struct Place {
    /// The server.
    server: Server,
    /// Where the proxy is.
    proxy: SocketAddr,
    /// Where the one over QUIC is.
    quic: SocketAddr,
    /// The certificates that clients take.
    roots: RootCertStore,
    /// Its configuration.
    text: String,
}

impl Place {
    /// Starts the server, which writes to `file`, with its certificate in `dir`.
    async fn new(dir: &std::path::Path, file: &LogFile) -> Self {
        let app = axum::Router::new().route("/framing", get(framing));
        let app = serve(app.fallback(answer)).await;
        let (certificates, roots) = certificate(dir);
        let text = format!(
            r#"
            {certificates}
            [listeners.trojan]
            listen = ["127.0.0.1:0"]
            protocol = "trojan"
            tls = {{ certificates = ["site"] }}
            fallback = "web"
            [listeners.hysteria]
            listen = ["127.0.0.1:0"]
            protocol = "hysteria2"
            tls = {{ certificates = ["site"] }}
            fallback = "web"
            [listeners.web]
            listen = ["127.0.0.1:0"]
            protocol = "http"
            [consumers.alice]
            password = "alice"
            [routes.app]
            listeners = ["web"]
            upstream = "app"
            [upstreams.app]
            targets = ["{app}"]
            "#
        );
        let server = start_logged(&text, dir, Some(file.log.clone())).await;
        Self {
            proxy: addr(&server, "trojan").await,
            quic: addr(&server, "hysteria").await,
            server,
            roots,
            text,
        }
    }

    /// Returns the configuration with a listener `other` in place of `web`, and no fallback.
    fn without_web(&self) -> String {
        let text = self.text.replace("fallback = \"web\"\n", "");
        let text = text.replace("[listeners.web]", "[listeners.other]");
        text.replace("[\"web\"]", "[\"other\"]")
    }

    /// Connects as a browser does over QUIC.
    async fn visit(&self) -> Visitor {
        let connecting = Visitor::connect(self.quic, &self.roots, "");
        connecting.await.expect("connect")
    }

    /// Connects to the proxy as a browser does that offers `alpn`.
    async fn connect(&self, alpn: &[&[u8]]) -> TlsStream<TcpStream> {
        connect_tls(self.proxy, self.roots.clone(), alpn).await
    }
}

/// Tells what a request says about its body.
async fn framing(headers: HeaderMap) -> String {
    let length = headers.contains_key("content-length");
    format!("{length} {}", headers.contains_key("transfer-encoding"))
}

/// Tells what the request says about its client, and sends its body back.
async fn answer(headers: HeaderMap, body: String) -> String {
    let header = |name: &str| {
        let value = headers.get(name).map(|value| value.to_str());
        value.map_or("-", |value| value.expect("text"))
    };
    let (client, scheme) = (header("x-forwarded-for"), header("x-forwarded-proto"));
    format!("{client} {scheme} {body}")
}

/// Sends `request`, and returns the head and the body of the answer, whose length its head has to
/// tell.
async fn send(stream: &mut TlsStream<TcpStream>, request: &[u8]) -> (String, String) {
    let exchange = async {
        stream.write_all(request).await.expect("send");
        stream.flush().await.expect("flush");
        read_answer(stream).await
    };
    tokio::time::timeout(LIMIT, exchange)
        .await
        .expect("in time")
}

/// Reads an answer, see [`send`].
async fn read_answer(stream: &mut (impl AsyncRead + Unpin)) -> (String, String) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.expect("more of the head"));
    }
    let head = String::from_utf8(head).expect("text").to_lowercase();
    let length = head.split("content-length: ").nth(1).expect("a length");
    let length = length
        .split("\r\n")
        .next()
        .and_then(|length| length.parse().ok());
    let mut body = vec![0; length.expect("a number")];
    stream.read_exact(&mut body).await.expect("the body");
    (head, String::from_utf8(body).expect("text"))
}

/// Browsers get answers as from any other listener with TLS: request after request on the same
/// connection, and many at once with HTTP/2. The log has their requests with the web server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_browsers() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file).await;

    let mut stream = place.connect(&[b"http/1.1"]).await;
    for body in ["first".to_owned(), "x".repeat(300_000)] {
        let length = body.len();
        let request =
            format!("POST / HTTP/1.1\r\nHost: site.test\r\nContent-Length: {length}\r\n\r\n{body}");
        let (head, answer) = send(&mut stream, request.as_bytes()).await;
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert!(answer == format!("127.0.0.1 https {body}"));
    }

    let stream = place.connect(&[b"h2", b"http/1.1"]).await;
    let (client, connection) = h2::client::handshake(stream).await.expect("handshake");
    tokio::spawn(connection);
    let requests = (0..10).map(|number| {
        let client = client.clone().ready();
        let exchange = async move {
            let mut client = client.await.expect("ready");
            let request = http::Request::post("https://site.test/");
            let request = request.body(()).expect("a request");
            let (response, mut body) = client.send_request(request, false).expect("send");
            let number = Bytes::from(number.to_string());
            body.send_data(number.clone(), true).expect("send");
            let response = response.await.expect("an answer");
            assert_eq!(response.status(), 200);
            let mut body = response.into_body();
            let mut answer = Vec::new();
            while let Some(data) = body.data().await {
                let data = data.expect("more");
                let _ = body.flow_control().release_capacity(data.len());
                answer.extend_from_slice(&data);
            }
            assert_eq!(answer, [&b"127.0.0.1 https "[..], &number].concat());
        };
        tokio::spawn(tokio::time::timeout(LIMIT, exchange))
    });
    for request in requests.collect::<Vec<_>>() {
        request.await.expect("no panic").expect("in time");
    }

    let lines = file.lines(12).await;
    for (count, line) in lines.iter().enumerate() {
        let version = if count < 2 { "HTTP/1.1" } else { "HTTP/2.0" };
        assert_eq!(line["protocol"], version, "{line}");
        assert_eq!(
            (&line["listener"], &line["tls"]),
            (&"web".into(), &"TLSv1.3".into())
        );
        assert_eq!(line["client_ip"], "127.0.0.1");
    }
    assert_eq!(lines.len(), 12);
}

/// Whoever shows a wrong password gets what a web server says to that, as does whoever starts with
/// something else that makes no sense there. Those that say nothing are for the web server as well
/// after a while.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_strangers() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file).await;
    let wrong = [&hash("mallory")[..], b"\r\n\x01\x01\x7f\0\0\x01\0\x50\r\n"].concat();
    let nonsense = b"something else\r\n\r\n".to_vec();
    for opening in [&wrong, &nonsense] {
        let mut stream = place.connect(&[b"http/1.1"]).await;
        let (head, _) = send(&mut stream, opening).await;
        assert!(head.starts_with("http/1.1 400"), "{head}");
    }
    let lines = file.lines(1).await;
    assert_eq!(
        (&lines[0]["listener"], &lines[0]["status"]),
        (&"trojan".into(), &407.into())
    );

    // It could still be the start of a password, or anything else.
    let mut slow = place.connect(&[b"http/1.1"]).await;
    slow.write_all(b"d").await.expect("send");
    slow.flush().await.expect("flush");
    let mut silent = place.connect(&[b"http/1.1"]).await;
    let mut byte = [0];
    let silence = Duration::from_secs(11);
    let read = tokio::time::timeout(silence, slow.read(&mut byte)).await;
    assert!(read.is_err(), "{read:?}");
    let (head, _) = send(&mut slow, b"\r\n\r\n").await;
    assert!(head.starts_with("http/1.1 400"), "{head}");
    // The web server closes the connections that wait for a request when it goes.
    place
        .server
        .apply(parse(&place.without_web()))
        .await
        .expect("apply");
    let read = tokio::time::timeout(LIMIT, silent.read(&mut byte)).await;
    assert!(matches!(read.expect("in time"), Ok(0) | Err(_)));
}

/// Connections are the business of the web server once it has them: they stay while the proxy
/// changes, and end when the web server does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follows_changes() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file).await;
    let request = b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n";
    let mut stream = place.connect(&[b"http/1.1"]).await;
    assert_eq!(send(&mut stream, request).await.1, "127.0.0.1 https ");
    let changed = place.text.replace(
        "fallback = \"web\"",
        "fallback = \"web\"\nmax_connections = 100",
    );
    place.server.apply(parse(&changed)).await.expect("apply");
    assert_eq!(send(&mut stream, request).await.1, "127.0.0.1 https ");
    place
        .server
        .apply(parse(&place.without_web()))
        .await
        .expect("apply");
    let mut rest = Vec::new();
    let read = tokio::time::timeout(LIMIT, stream.read_to_end(&mut rest)).await;
    assert!(read.is_ok() && rest.is_empty());
}

/// Returns a request to `path` with this `method`.
fn request(method: &str, path: &str) -> Request<()> {
    let request = Request::builder().method(method);
    let request = request.uri(format!("https://site.test{path}"));
    request.body(()).expect("a request")
}

/// Visitors over QUIC get answers as well: many at once on the same connection, with bodies of any
/// length or without. Whoever shows a wrong password gets what the web server says to that, and may
/// still sign in with the right one. The log has the requests with the web server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_visitors_over_quic() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file).await;
    let visitor = Arc::new(place.visit().await);
    let mut exchanges = tokio::task::JoinSet::new();
    for (count, length) in [0, 1, 300_000].into_iter().cycle().take(15).enumerate() {
        let visitor = visitor.clone();
        let body = count.to_string().repeat(length);
        exchanges.spawn(async move {
            let method = if length == 0 { "GET" } else { "POST" };
            let sending = visitor.send(request(method, "/"), body.clone().into());
            let (response, answer) = sending.await.expect("an answer");
            assert_eq!(response.status(), 200);
            assert!(answer == format!("127.0.0.1 https {body}").into_bytes());
        });
    }
    exchanges.join_all().await;
    // Upstreams see that there is no body, or how long it is if the client says so.
    let mut told = request("GET", "/framing");
    let (_, answer) = visitor
        .send(told.clone(), Bytes::new())
        .await
        .expect("send");
    assert_eq!(answer, b"false false");
    told.headers_mut().insert("content-length", 4.into());
    let (_, answer) = visitor.send(told, "body".into()).await.expect("send");
    assert_eq!(answer, b"true false");

    assert_eq!(visitor.sign_in("mallory", 0).await, Err(200));
    visitor.sign_in("alice", 0).await.expect("signed in");
    let lines = file.lines(19).await;
    let port = visitor.endpoint.local_addr().expect("address").port();
    let mut own = lines.iter().filter(|line| line["listener"] == "hysteria");
    assert_eq!(own.next().expect("a line")["status"], 407);
    assert!(own.next().is_none());
    for line in lines.iter().filter(|line| line["listener"] == "web") {
        assert_eq!(
            (&line["protocol"], &line["tls"]),
            (&"HTTP/2.0".into(), &"TLSv1.3".into())
        );
        assert_eq!(
            (&line["client_ip"], &line["client_port"]),
            (&"127.0.0.1".into(), &port.into())
        );
    }
}

/// Starts an upstream for HTTP/2 without TLS that answers every request with `body`, and with a
/// trailer behind that.
async fn with_trailers() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let connection = h2::server::handshake(stream).await;
                let mut connection = connection.expect("handshake");
                while let Some(Ok((_, mut respond))) = connection.accept().await {
                    let response = http::Response::new(());
                    let mut send = respond.send_response(response, false).expect("send");
                    send.send_data("body".into(), false).expect("send");
                    let mut trailers = HeaderMap::new();
                    trailers.insert("grpc-status", "0".parse().expect("a value"));
                    send.send_trailers(trailers).expect("send");
                }
            });
        }
    });
    address
}

/// What comes behind the body of an answer gets to visitors over QUIC as well, as clients of gRPC
/// need it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passes_trailers_over_quic() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file).await;
    let (first, _) = place.text.split_once("targets = ").expect("targets");
    let upstream = with_trailers().await;
    let text = format!("{first}targets = [\"{upstream}\"]\nprotocol = \"h2c\"\n");
    place.server.apply(parse(&text)).await.expect("apply");
    let visitor = place.visit().await;
    let answered = visitor.send_for_trailers(request("GET", "/"), Bytes::new());
    let (response, body, trailers) = answered.await.expect("an answer");
    assert_eq!((response.status().as_u16(), &body[..]), (200, &b"body"[..]));
    assert_eq!(trailers.expect("trailers")["grpc-status"], "0");
}

/// Visitors over QUIC notice nothing when the web server changes, and get answers without any pages
/// when it goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follows_changes_over_quic() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file).await;
    let visitor = place.visit().await;
    let ask = || visitor.send(request("GET", "/"), Bytes::new());
    assert_eq!(ask().await.expect("an answer").1, b"127.0.0.1 https ");
    let with = |setting: &str| {
        let more = format!("protocol = \"http\"\n{setting}");
        parse(&place.text.replace("protocol = \"http\"", &more))
    };
    let changed = AtomicBool::new(false);
    let change = async {
        for most in 100..110 {
            let changed = with(&format!("max_connections = {most}"));
            place.server.apply(changed).await.expect("apply");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        changed.store(true, Ordering::Relaxed);
    };
    let keep_asking = || async {
        while !changed.load(Ordering::Relaxed) {
            assert_eq!(ask().await.expect("an answer").1, b"127.0.0.1 https ");
        }
    };
    tokio::join!(change, keep_asking(), keep_asking(), keep_asking());
    let refuses = with("access = { deny = [\"127.0.0.1\"] }");
    place.server.apply(refuses).await.expect("apply");
    // The one before may still answer for a moment.
    let refused = async { while ask().await.is_ok() {} };
    tokio::time::timeout(LIMIT, refused).await.expect("in time");

    let without = parse(&place.without_web());
    place.server.apply(without).await.expect("apply");
    let place = Place {
        quic: addr(&place.server, "hysteria").await,
        ..place
    };
    let (response, body) = place
        .visit()
        .await
        .send(request("GET", "/"), Bytes::new())
        .await
        .expect("an answer");
    assert_eq!((response.status().as_u16(), body.len()), (404, 0));
}
