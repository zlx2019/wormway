//! Integration tests of the HTTP proxy: tunnels and plain requests, over HTTP/1.1 and HTTP/2, and
//! of listeners that take SOCKS5 as well.

mod common;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::{ConnectInfo, Request};
use axum::response::IntoResponse;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use http::HeaderMap;
use http_body_util::{BodyExt, Empty, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::common::{
    LIMIT, addr, apply, closed, connect, consumer, echo, exchange, rest, serve, start,
};
use crate::log_file::LogFile;

/// A listener called `proxy` with `protocol` and the settings `more`, for alice and `rest`.
fn config(protocol: &str, more: &str, rest: &str) -> String {
    format!(
        "[listeners.proxy]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"{protocol}\"\n\
         proxy = {{ private_networks = true }}\n{more}\n{}\n{rest}",
        consumer("alice", "")
    )
}

/// The value of `Proxy-Authorization` for `name` and `password`.
fn basic(name: &str, password: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{name}:{password}")))
}

/// Alice's credentials as a header line.
fn alice() -> String {
    format!("Proxy-Authorization: {}\r\n", basic("alice", "secret"))
}

/// Reads the head of a response, and returns it without the empty line after it.
async fn head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
    let mut head = Vec::new();
    let read = async {
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.expect("more of the head"));
        }
    };
    tokio::time::timeout(LIMIT, read).await.expect("in time");
    String::from_utf8(head).expect("text").trim_end().to_owned()
}

/// Sends `request` and returns the head of the response with its body, which has a length.
async fn send(stream: &mut TcpStream, request: &str) -> (String, String) {
    stream.write_all(request.as_bytes()).await.expect("send");
    let head = head(stream).await;
    let length =
        header(&head, "content-length").map_or(0, |length| length.parse().expect("length"));
    let mut body = vec![0; length];
    let read = tokio::time::timeout(LIMIT, stream.read_exact(&mut body));
    read.await.expect("in time").expect("body");
    (head, String::from_utf8(body).expect("text"))
}

/// Returns the value of header `name` in `head`.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let lines = head.lines().skip(1);
    let mut headers = lines.filter_map(|line| line.split_once(": "));
    headers.find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value))
}

/// A web server that tells what it got: the port of the client, the method, the target and the
/// headers, each on a line of its own, and then the body.
async fn mirror() -> SocketAddr {
    let answer = |ConnectInfo(from): ConnectInfo<SocketAddr>, request: Request| async move {
        let (parts, body) = request.into_parts();
        let mut told = format!("{} {} {}\n", from.port(), parts.method, parts.uri);
        for (name, value) in &parts.headers {
            told.push_str(&format!("{name}: {}\n", value.to_str().expect("text")));
        }
        let body = axum::body::to_bytes(body, usize::MAX).await.expect("body");
        told.push_str(&String::from_utf8_lossy(&body));
        let headers = [
            ("Keep-Alive", "timeout=5"),
            ("X-Hop", "1"),
            ("Connection", "x-hop"),
        ];
        (headers, told).into_response()
    };
    let app = axum::Router::new().fallback(answer);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    address
}

/// Clients get a tunnel once they have shown who they are, on the same connection if they like,
/// and it passes on what they had sent already.
#[tokio::test]
async fn opens_tunnels() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (echo, closed) = (echo().await, closed().await);
    let rules = "[rules.no-mail]\nmatch = { ports = [25] }\noutbound = \"block\"\n";
    let text = config("http_proxy", "", rules);
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let mut stream = connect(addr(&server, "proxy").await).await;
    let to = |target: &str, more: &str| {
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: test\r\n{more}\r\n")
    };
    let port = echo.port();
    let site = format!("site.test:{port}");
    let wrong = format!("Proxy-Authorization: {}\r\n", basic("alice", "guess"));
    let bearer = "Proxy-Authorization: Bearer secret\r\n";
    for (target, credentials, status, text) in [
        (site.as_str(), "", 407, "no credentials"),
        (&site, &wrong, 407, "wrong name or password"),
        (&site, bearer, 407, "malformed Basic credentials"),
        ("site.test:25", &alice(), 403, "blocked by a rule"),
        ("nowhere.test:80", &alice(), 502, "no such host"),
        (&closed.to_string(), &alice(), 502, "connection refused"),
        ("me@site.test:80", &alice(), 400, "no such host or port"),
    ] {
        let (head, body) = send(&mut stream, &to(target, credentials)).await;
        assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
        assert_eq!(body, format!("{text}\n"));
        let challenge = header(&head, "proxy-authenticate");
        assert_eq!(challenge.is_some(), status == 407, "{head}");
    }
    let request = to(&site, &alice());
    stream.write_all(request.as_bytes()).await.expect("send");
    stream.write_all(b"early").await.expect("send");
    let opened = head(&mut stream).await;
    assert!(opened.starts_with("HTTP/1.1 200 "), "{opened}");
    assert_eq!(header(&opened, "content-length"), None, "{opened}");
    assert_eq!(exchange(&mut stream, b"ping", 9).await, b"earlyping");
    stream.shutdown().await.expect("shutdown");
    assert!(rest(&mut stream).await.is_empty());

    let lines = file.lines(8).await;
    let line = &lines[7];
    assert_eq!(
        (&line["method"], &line["uri"]),
        (&"CONNECT".into(), &site.as_str().into())
    );
    assert_eq!(
        (&line["status"], &line["protocol"]),
        (&200.into(), &"HTTP/1.1".into())
    );
    assert_eq!(
        (&line["request_bytes"], &line["response_bytes"]),
        (&9.into(), &9.into())
    );
    assert_eq!(
        (&line["consumer"], &line["user_agent"]),
        (&"alice".into(), &"test".into())
    );
    assert_eq!(
        (&line["upstream"], &line["host"]),
        (&"direct".into(), &"site.test".into())
    );
    let blocked = &lines[3];
    assert_eq!(
        (&blocked["route"], &blocked["upstream"]),
        (&"no-mail".into(), &"block".into())
    );
    assert_eq!(
        (&lines[0]["uri"], &lines[0]["consumer"]),
        (&site.into(), &serde_json::Value::Null)
    );
}

/// Plain requests go to their server with its name in `Host` and without what is between the
/// client and the proxy, over one connection as long as they go to the same server.
#[tokio::test]
async fn passes_requests_on() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mirror = mirror().await;
    let text = config("http_proxy", "", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let mut stream = connect(addr(&server, "proxy").await).await;
    let port = mirror.port();
    let get = format!(
        "GET http://me:too@Site.Test:{port}/a/b?c=d HTTP/1.1\r\nHost: wrong.test\r\n{}\
         Connection: keep-alive, X-Private\r\nX-Private: 1\r\nProxy-Connection: keep-alive\r\n\
         TE: trailers\r\nX-Public: 2\r\nUpgrade: h2c\r\n\r\n",
        alice()
    );
    let (head, body) = send(&mut stream, &get).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert_eq!(
        (header(&head, "keep-alive"), header(&head, "x-hop")),
        (None, None),
        "{head}"
    );
    let (from, told) = body.split_once(' ').expect("the port of the client");
    assert_eq!(
        told,
        format!("GET /a/b?c=d\nhost: Site.Test:{port}\nx-public: 2\n")
    );

    // The next request finds the connection, whatever kind of body it has.
    let post = format!(
        "POST http://site.test:{port}/ HTTP/1.1\r\nHost: site.test:{port}\r\n{}\
         Transfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n2\r\nef\r\n0\r\n\r\n",
        alice()
    );
    let (_, body) = send(&mut stream, &post).await;
    let host = format!("host: site.test:{port}\n");
    assert_eq!(
        body,
        format!("{from} POST /\n{host}transfer-encoding: chunked\nabcdef")
    );
    let get = post.replacen("POST", "GET", 1);
    let (_, body) = send(&mut stream, &get).await;
    assert_eq!(
        body,
        format!("{from} GET /\n{host}transfer-encoding: chunked\nabcdef")
    );
    let put = format!(
        "PUT http://site.test:{port}?x HTTP/1.1\r\nHost: site.test:{port}\r\n{}Content-Length: 3\r\n\r\nabc",
        alice()
    );
    let (_, body) = send(&mut stream, &put).await;
    assert_eq!(
        body,
        format!("{from} PUT /?x\n{host}content-length: 3\nabc")
    );
    let elsewhere = put.replace("site.test", "other.test");
    let (_, body) = send(&mut stream, &elsewhere).await;
    let (other, _) = body.split_once(' ').expect("the port of the client");
    assert_ne!(other, from);

    let lines = file.lines(5).await;
    let line = &lines[0];
    assert_eq!(
        line["uri"],
        format!("http://Site.Test:{port}/a/b?c=d"),
        "{line}"
    );
    assert_eq!(
        (&line["method"], &line["status"]),
        (&"GET".into(), &200.into())
    );
    assert_eq!(
        (&line["host"], &line["target"]),
        (&"site.test".into(), &mirror.to_string().into())
    );
    let sent: Vec<_> = lines
        .iter()
        .map(|line| line["request_bytes"].as_u64())
        .collect();
    assert!(
        sent.iter()
            .all(|sent| sent.is_some_and(|sent| (40..200).contains(&sent))),
        "{sent:?}"
    );
}

/// Answers without a body leave the connection as it is, and what is no request to a proxy has an
/// answer that says so.
#[tokio::test]
async fn answers_every_kind_of_request() {
    let dir = tempfile::tempdir().expect("directory");
    let app = axum::Router::new().fallback(|headers: HeaderMap| async move {
        match headers
            .get("x-status")
            .and_then(|value| value.to_str().ok())
        {
            Some(status) => {
                let status = status.parse::<u16>().expect("status");
                http::StatusCode::from_u16(status)
                    .expect("status")
                    .into_response()
            }
            None => "all of it".into_response(),
        }
    });
    let web = serve(app).await;
    let server = start(&config("http_proxy", "", ""), dir.path(), None).await;
    let mut stream = connect(addr(&server, "proxy").await).await;
    let request = |method: &str, more: &str| {
        format!(
            "{method} http://{web}/ HTTP/1.1\r\nHost: {web}\r\n{}{more}\r\n",
            alice()
        )
    };
    for (method, more, status, length) in [
        ("GET", "", 200, Some("9")),
        ("GET", "X-Status: 304\r\n", 304, None),
        ("DELETE", "X-Status: 204\r\n", 204, None),
    ] {
        let (head, _) = send(&mut stream, &request(method, more)).await;
        assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
        assert_eq!(header(&head, "content-length"), length, "{head}");
    }
    // What frames the body for the proxy is not what frames it for the client.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let odd = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        head(&mut stream).await;
        let answer = "HTTP/1.0 200 Fine\r\nX-Odd: 1\r\n\r\nuntil the end";
        stream.write_all(answer.as_bytes()).await.expect("answer");
        drop(stream);
        let (mut stream, _) = listener.accept().await.expect("accept");
        head(&mut stream).await;
        let answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n\
             5\r\nabcde\r\n0\r\n\r\n";
        stream.write_all(answer.as_bytes()).await.expect("answer");
        let _ = stream.read_u8().await;
    });
    // The names of headers and the words after the status stay as the server wrote them.
    for (start, body) in [
        (
            "HTTP/1.1 200 Fine\nX-Odd: 1",
            "D\r\nuntil the end\r\n0\r\n\r\n",
        ),
        ("HTTP/1.1 200 OK", "5\r\nabcde\r\n0\r\n\r\n"),
    ] {
        let sent = request("GET", "").replace(&web.to_string(), &odd.to_string());
        stream.write_all(sent.as_bytes()).await.expect("send");
        let answer = head(&mut stream).await;
        let answer = answer.replace("\r\n", "\n");
        assert!(answer.starts_with(start), "{answer}");
        assert_eq!(
            header(&answer, "transfer-encoding"),
            Some("chunked"),
            "{answer}"
        );
        assert_eq!(header(&answer, "content-length"), None, "{answer}");
        let got = exchange(&mut stream, b"", body.len()).await;
        assert_eq!(String::from_utf8_lossy(&got), body);
    }

    let sent = request("HEAD", "");
    stream.write_all(sent.as_bytes()).await.expect("send");
    let answer = head(&mut stream).await;
    assert_eq!(header(&answer, "content-length"), Some("9"), "{answer}");

    for (request, text) in [
        (
            "GET / HTTP/1.1\r\nHost: site.test\r\n\r\n",
            "this is a proxy, not a web server\n",
        ),
        (
            "GET https://site.test/ HTTP/1.1\r\nHost: site.test\r\n\r\n",
            "https takes a CONNECT request\n",
        ),
    ] {
        let (head, body) = send(&mut stream, request).await;
        assert!(head.starts_with("HTTP/1.1 400 "), "{head}");
        assert_eq!(body, text);
    }
}

/// A connection that its server has closed meanwhile does not fail the next request, unless that
/// may have done something already.
#[tokio::test]
async fn tries_again_when_the_server_has_left() {
    let dir = tempfile::tempdir().expect("directory");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let web = listener.local_addr().expect("local address");
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    // It answers one request per connection, and closes it when the next one is there.
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                head(&mut stream).await;
                let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                stream.write_all(answer).await.expect("answer");
                head(&mut stream).await;
            });
        }
    });
    let server = start(&config("http_proxy", "", ""), dir.path(), None).await;
    let mut stream = connect(addr(&server, "proxy").await).await;
    let request = |method: &str| {
        let length = if method == "POST" {
            "Content-Length: 0\r\n"
        } else {
            ""
        };
        format!(
            "{method} http://{web}/ HTTP/1.1\r\nHost: {web}\r\n{}{length}\r\n",
            alice()
        )
    };
    for (method, status, connected) in [
        ("GET", 200, 1),
        ("GET", 200, 2),
        ("POST", 502, 2),
        ("POST", 200, 3),
    ] {
        let (head, _) = send(&mut stream, &request(method)).await;
        assert!(
            head.starts_with(&format!("HTTP/1.1 {status} ")),
            "{method}: {head}"
        );
        assert_eq!(connections.load(Ordering::Relaxed), connected, "{method}");
    }
}

/// Requests follow the rules in effect, also when a connection to their server is there already.
#[tokio::test]
async fn follows_new_rules() {
    let dir = tempfile::tempdir().expect("directory");
    let mirror = mirror().await;
    let text = config("http_proxy", "", "");
    let server = start(&text, dir.path(), None).await;
    let mut stream = connect(addr(&server, "proxy").await).await;
    let request = format!(
        "GET http://site.test:{}/ HTTP/1.1\r\nHost: site.test\r\n{}\r\n",
        mirror.port(),
        alice()
    );
    let (head, _) = send(&mut stream, &request).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    let rule = "[rules.a]\nmatch = { domains = [\"test\"], consumers = [\"alice\"] }\noutbound = \"block\"\n";
    apply(&server, &format!("{text}{rule}")).await;
    let (head, body) = send(&mut stream, &request).await;
    assert!(head.starts_with("HTTP/1.1 403 "), "{head}");
    assert_eq!(body, "blocked by a rule\n");
}

/// The quota of a consumer ends its requests as well.
#[tokio::test]
async fn keeps_requests_to_the_quota() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let app = axum::Router::new().fallback(|| async { vec![7; 1_000_000] });
    let web = serve(app).await;
    let quota = "[consumers.alice]\nquota = { traffic = \"100000B\" }";
    let text = config("http_proxy", "", "").replace("[consumers.alice]", quota);
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let mut stream = connect(addr(&server, "proxy").await).await;
    let request = format!(
        "GET http://{web}/ HTTP/1.1\r\nHost: {web}\r\n{}\r\n",
        alice()
    );
    stream.write_all(request.as_bytes()).await.expect("send");
    let got = rest(&mut stream).await;
    assert!((100_000..900_000).contains(&got.len()), "{}", got.len());
    let mut stream = connect(addr(&server, "proxy").await).await;
    let (head, body) = send(&mut stream, &request).await;
    assert!(head.starts_with("HTTP/1.1 429 "), "{head}");
    assert_eq!(body, "traffic quota used up\n");
    let lines = file.lines(2).await;
    let error = lines[0]["error"].as_str().expect("why");
    assert!(error.contains("traffic quota used up"), "{error}");
    assert_eq!(lines[1]["status"], 429);
}

/// The certificate and the key of `site.test` in `dir`, and the settings that use them. Returns
/// the certificate for clients.
fn certificate(dir: &std::path::Path) -> (String, RootCertStore) {
    let made = rcgen::generate_simple_self_signed(["site.test".to_owned()]).expect("certificate");
    std::fs::write(dir.join("site.pem"), made.cert.pem()).expect("write");
    std::fs::write(dir.join("site.key"), made.signing_key.serialize_pem()).expect("write");
    let mut roots = RootCertStore::empty();
    roots.add(made.cert.der().clone()).expect("root");
    let settings = "[certificates.site]\ncert = \"site.pem\"\nkey = \"site.key\"\n";
    (settings.to_owned(), roots)
}

/// Connects to `address` with TLS, offering the application protocols `alpn`.
async fn connect_tls(
    address: SocketAddr,
    roots: RootCertStore,
    alpn: &[&[u8]],
) -> TlsStream<TcpStream> {
    let config = ClientConfig::builder_with_provider(wormway_tls::provider());
    let config = config.with_safe_default_protocol_versions();
    let config = config.expect("versions").with_root_certificates(roots);
    let mut config = config.with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let name = ServerName::try_from("site.test").expect("name");
    let connecting = TlsConnector::from(Arc::new(config)).connect(name, connect(address).await);
    let connecting = tokio::time::timeout(LIMIT, connecting);
    connecting.await.expect("in time").expect("handshake")
}

/// Over HTTP/2, one connection has many tunnels and requests at the same time, each with its
/// line in the access log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_many_at_once_over_http2() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (echo, mirror) = (echo().await, mirror().await);
    let (certificates, roots) = certificate(dir.path());
    let text = config(
        "http_proxy",
        "tls = { certificates = [\"site\"] }",
        &certificates,
    );
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let stream = connect_tls(addr(&server, "proxy").await, roots, &[b"h2", b"http/1.1"]).await;
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let handshake = http2::handshake(TokioExecutor::new(), TokioIo::new(stream));
    let (sender, connection) = handshake.await.expect("handshake");
    let connection = tokio::spawn(connection);

    let open = |credentials: Option<String>| {
        let mut request = http::Request::connect(format!("site.test:{}", echo.port()));
        if let Some(credentials) = credentials {
            request = request.header("proxy-authorization", credentials);
        }
        let mut sender = sender.clone();
        async move {
            let request = request.body(Full::<Bytes>::default()).expect("request");
            sender.send_request(request).await.expect("response")
        }
    };
    let refused = open(None).await;
    assert_eq!(refused.status(), 407);
    assert!(refused.headers().contains_key("proxy-authenticate"));
    let mut tunnels = Vec::new();
    for _ in 0..20 {
        let response = open(Some(basic("alice", "secret"))).await;
        assert_eq!(response.status(), 200);
        let upgraded = hyper::upgrade::on(response).await.expect("tunnel");
        tunnels.push(TokioIo::new(upgraded));
    }
    for (index, tunnel) in tunnels.iter_mut().enumerate().rev() {
        let sent = vec![u8::try_from(index).expect("few"); 100_000];
        let (mut reader, mut writer) = tokio::io::split(tunnel);
        let mut got = vec![0; sent.len()];
        let both = async { tokio::join!(writer.write_all(&sent), reader.read_exact(&mut got)) };
        let (wrote, read) = tokio::time::timeout(LIMIT, both).await.expect("in time");
        wrote.expect("send");
        read.expect("answer");
        assert!(got == sent, "tunnel {index}");
    }

    let get = http::Request::get(format!("http://site.test:{}/x", mirror.port()))
        .header("proxy-authorization", basic("alice", "secret"))
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(Full::<Bytes>::default())
        .expect("request");
    let mut sender = sender.clone();
    let response = sender.send_request(get).await.expect("response");
    assert_eq!(response.status(), 200);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let body = String::from_utf8(body.to_vec()).expect("text");
    let host = format!("host: site.test:{}\n", mirror.port());
    assert!(
        body.ends_with(&format!("GET /x\ncookie: a=1; b=2\n{host}")),
        "{body}"
    );

    let mut last = tunnels.pop().expect("tunnels");
    last.shutdown().await.expect("shutdown");
    assert!(rest(&mut last).await.is_empty());
    let lines = file.lines(3).await;
    let ended = &lines[2];
    assert_eq!(
        (&ended["protocol"], &ended["tls"]),
        (&"HTTP/2.0".into(), &"TLSv1.3".into())
    );
    assert_eq!(
        (&ended["request_bytes"], &ended["error"]),
        (&100_000.into(), &serde_json::Value::Null)
    );
    // The others end with the connection.
    drop((tunnels, sender));
    connection.abort();
    let lines = file.lines(22).await;
    assert_eq!(
        lines.iter().filter(|line| line["status"] == 200).count(),
        21
    );
}

/// Listeners with protocol `mixed` tell SOCKS5 from HTTP by themselves, with TLS as well.
#[tokio::test]
async fn tells_socks5_from_http() {
    let dir = tempfile::tempdir().expect("directory");
    let echo = echo().await;
    let (certificates, roots) = certificate(dir.path());
    let secure = format!(
        "[listeners.secure]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"mixed\"\n\
         tls = {{ certificates = [\"site\"] }}\nproxy = {{ private_networks = true }}\n{certificates}"
    );
    let server = start(&config("mixed", "", &secure), dir.path(), None).await;
    let socks = [
        &[5, 1, 2][..],
        b"\x01\x05alice\x06secret",
        &[5, 1, 0, 1, 127, 0, 0, 1],
        &echo.port().to_be_bytes(),
        b"ping",
    ]
    .concat();
    let connected = [5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let http = format!(
        "CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n{}\r\nping",
        alice()
    );

    let mut stream = connect(addr(&server, "proxy").await).await;
    assert_eq!(
        exchange(&mut stream, &socks, 18).await,
        [&connected[..], b"ping"].concat()
    );
    let mut stream = connect(addr(&server, "proxy").await).await;
    stream.write_all(http.as_bytes()).await.expect("send");
    assert!(head(&mut stream).await.starts_with("HTTP/1.1 200 "));
    assert_eq!(exchange(&mut stream, b"", 4).await, b"ping");

    let secure = addr(&server, "secure").await;
    let mut stream = connect_tls(secure, roots.clone(), &[]).await;
    assert_eq!(
        exchange(&mut stream, &socks, 18).await,
        [&connected[..], b"ping"].concat()
    );
    for alpn in [&[][..], &[&b"http/1.1"[..]]] {
        let mut stream = connect_tls(secure, roots.clone(), alpn).await;
        stream.write_all(http.as_bytes()).await.expect("send");
        assert!(head(&mut stream).await.starts_with("HTTP/1.1 200 "));
        assert_eq!(exchange(&mut stream, b"", 4).await, b"ping");
    }
}

/// While the proxy drains, idle connections end at once, and tunnels go on until the shutdown
/// timeout cuts them, which the access log says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drains() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let (certificates, roots) = certificate(dir.path());
    let text = format!(
        "[server]\nshutdown_timeout = \"1s\"\n{}",
        config(
            "http_proxy",
            "tls = { certificates = [\"site\"] }",
            &certificates
        )
    );
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let proxy = addr(&server, "proxy").await;
    let mut idle = connect_tls(proxy, roots.clone(), &[]).await;
    let mut tunnel = connect_tls(proxy, roots.clone(), &[]).await;
    let request = format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n{}\r\n", alice());
    tunnel.write_all(request.as_bytes()).await.expect("send");
    assert!(head(&mut tunnel).await.starts_with("HTTP/1.1 200 "));
    let stream = connect_tls(proxy, roots, &[b"h2"]).await;
    let handshake = http2::handshake(TokioExecutor::new(), TokioIo::new(stream));
    let (mut sender, connection) = handshake.await.expect("handshake");
    tokio::spawn(connection);
    let request = http::Request::connect(echo.to_string())
        .header("proxy-authorization", basic("alice", "secret"))
        .body(Empty::<Bytes>::new())
        .expect("request");
    let response = sender.send_request(request).await.expect("response");
    let upgraded = hyper::upgrade::on(response).await.expect("tunnel");
    let mut second = TokioIo::new(upgraded);

    let stopping = tokio::spawn(async move { server.shutdown().await });
    let ended = tokio::time::timeout(Duration::from_millis(800), idle.read_u8());
    assert!(ended.await.expect("at once").is_err());
    assert_eq!(exchange(&mut tunnel, b"ping", 4).await, b"ping");
    assert_eq!(exchange(&mut second, b"ping", 4).await, b"ping");
    assert!(rest(&mut tunnel).await.is_empty());
    assert!(rest(&mut second).await.is_empty());
    stopping.await.expect("stopped");
    for line in file.lines(2).await {
        assert_eq!(
            (&line["status"], &line["request_bytes"]),
            (&200.into(), &4.into())
        );
        assert_eq!(line["error"], "closed at the shutdown timeout", "{line}");
    }
}

/// A real client gets along with the proxy, and keeps its connections to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_a_real_client() {
    let dir = tempfile::tempdir().expect("directory");
    let mirror = mirror().await;
    let server = start(&config("mixed", "", ""), dir.path(), None).await;
    let url = format!("http://alice:secret@{}", addr(&server, "proxy").await);
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&url).expect("proxy"))
        .timeout(LIMIT)
        .build()
        .expect("client");
    let mut ports = Vec::new();
    for _ in 0..3 {
        let sent = client.post(format!("http://site.test:{}/", mirror.port()));
        let response = sent.body("hello").send().await.expect("response");
        assert_eq!(response.status(), 200);
        let body = response.text().await.expect("body");
        assert!(body.ends_with("\nhello"), "{body}");
        ports.push(body.split(' ').next().map(str::to_owned));
    }
    assert!(ports.iter().all(|port| *port == ports[0]), "{ports:?}");
}
