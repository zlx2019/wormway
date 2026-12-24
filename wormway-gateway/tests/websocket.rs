//! Integration tests of routes that lead to a proxy: clients of Trojan and VLESS that come over
//! WebSocket, next to a website.

#[allow(dead_code, reason = "these tests have destinations of their own")]
mod common;
#[path = "common/log_file.rs"]
mod log_file;
#[path = "../../wormway-proxy/tests/common/tls.rs"]
mod tls;

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::rustls::RootCertStore;
use wormway_protocols::websocket::{Stream as WebSocket, Target};
use wormway_protocols::{Destination, trojan, vless};
use wormway_runtime::{Duplex, Server};

use crate::common::{addr, parse, start_logged};
use crate::log_file::LogFile;
use crate::tls::{certificate, connect_tls};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(20);
/// The password of alice.
const PASSWORD: &str = "correct horse";
/// A request that asks for WebSocket, but for its path in front and its end.
const UPGRADE: &str = " HTTP/1.1\r\nHost: site.test\r\nConnection: Upgrade\r\n\
    Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

/// Waits for `future`, but not forever.
async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, future).await.expect("in time")
}

/// Starts a destination that sends back whatever it gets.
async fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    address
}

/// Starts a destination that sends every datagram back.
async fn mirror() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let address = socket.local_addr().expect("local address");
    tokio::spawn(async move {
        let mut room = vec![0; 65536];
        while let Ok((length, from)) = socket.recv_from(&mut room).await {
            let _ = socket.send_to(&room[..length], from).await;
        }
    });
    address
}

/// A website that leads to two proxies, once with TLS and once without, and what clients trust.
struct Place {
    /// The server.
    server: Server,
    /// Where the listener without TLS is.
    plain: SocketAddr,
    /// Where the one with TLS is.
    secure: SocketAddr,
    /// The certificates that clients take.
    roots: RootCertStore,
    /// Its configuration.
    text: String,
}

/// What clients speak inside of WebSocket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Speaks {
    /// Trojan.
    Trojan,
    /// VLESS.
    Vless,
}

impl Speaks {
    /// Returns the name of the listener that speaks it, which is the path of the route as well.
    fn name(self) -> &'static str {
        match self {
            Self::Trojan => "trojan",
            Self::Vless => "vless",
        }
    }

    /// Asks the proxy at the other end of `stream` for `destination`, with `password`.
    fn ask(self, stream: WebSocket<Stream>, password: &str, destination: SocketAddr) -> Stream {
        let (ip, port) = (destination.ip().into(), destination.port());
        let destination = Destination::new(ip, port).expect("a destination");
        match self {
            Self::Trojan => {
                let request = trojan::Request::Connect(destination);
                Box::new(trojan::ask(stream, &trojan::hash(password), &request))
            }
            Self::Vless => {
                let request = vless::Request::Connect(destination);
                Box::new(vless::ask(stream, &vless::uuid_of(password), &request))
            }
        }
    }
}

/// A connection of a client.
type Stream = Box<dyn Duplex + Sync>;

impl Place {
    /// Starts the server, which writes to `file`, with its certificate in `dir`. The proxies have
    /// the settings `more`.
    async fn new(dir: &Path, file: &LogFile, more: &str) -> Self {
        let (certificates, roots) = certificate(dir);
        let text = format!(
            r#"
            {certificates}
            [server]
            shutdown_timeout = "1s"
            [consumers.alice]
            password = "{PASSWORD}"
            [listeners.plain]
            listen = ["127.0.0.1:0"]
            protocol = "http"
            http = {{ h2c = true }}
            [listeners.secure]
            listen = ["127.0.0.1:0"]
            protocol = "http"
            tls = {{ certificates = ["site"] }}
            [listeners.trojan]
            protocol = "trojan"
            proxy = {{ private_networks = true }}
            {more}
            [listeners.vless]
            protocol = "vless"
            proxy = {{ private_networks = true }}
            {more}
            [routes.trojan]
            match = {{ paths = ["/trojan"] }}
            proxy = "trojan"
            [routes.vless]
            match = {{ paths = ["/vless"] }}
            proxy = "vless"
            [routes.site]
            respond = {{ status = 200, body = "site" }}
            "#
        );
        let server = start_logged(&text, dir, Some(file.log.clone())).await;
        Self {
            plain: addr(&server, "plain").await,
            secure: addr(&server, "secure").await,
            server,
            roots,
            text,
        }
    }

    /// Connects to the website, `with_tls` or without.
    async fn connect(&self, with_tls: bool) -> Stream {
        if with_tls {
            Box::new(connect_tls(self.secure, self.roots.clone(), &[b"http/1.1"]).await)
        } else {
            let connecting = TcpStream::connect(self.plain);
            Box::new(soon(connecting).await.expect("connect"))
        }
    }

    /// Asks for `path` over WebSocket with these `headers`, and up to `early_data` bytes in the
    /// request.
    async fn open(
        &self,
        with_tls: bool,
        path: &str,
        headers: &[(&str, &str)],
        early_data: usize,
    ) -> io::Result<WebSocket<Stream>> {
        let target = Target::new("site.test", path, headers.iter().copied(), early_data);
        soon(WebSocket::connect(self.connect(with_tls).await, &target)).await
    }

    /// Returns a connection to `destination` through the proxy that `speaks` this, `with_tls` in
    /// front of it or without.
    async fn tunnel(&self, speaks: Speaks, with_tls: bool, destination: SocketAddr) -> Stream {
        let path = format!("/{}", speaks.name());
        let stream = self.open(with_tls, &path, &[], 0).await.expect("agreed");
        speaks.ask(stream, PASSWORD, destination)
    }

    /// Puts its configuration in effect with some changes.
    async fn change(&mut self, changes: &[(&str, &str)]) {
        let mut text = self.text.clone();
        for (from, to) in changes {
            assert!(text.contains(from), "{from}");
            text = text.replace(from, to);
        }
        self.server.apply(parse(&text)).await.expect("apply");
        self.plain = addr(&self.server, "plain").await;
    }
}

/// Sends `bytes` over `stream`, and returns what comes back, of which there is as much.
async fn exchange(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), bytes: &[u8]) -> Vec<u8> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let sending = async {
        writer.write_all(bytes).await.expect("send");
        writer.flush().await.expect("flush");
    };
    let mut answer = vec![0; bytes.len()];
    let receiving = async { reader.read_exact(&mut answer).await.map(drop) };
    let ((), received) = soon(async { tokio::join!(sending, receiving) }).await;
    received.expect("receive");
    answer
}

/// Sends `request` over `stream`, and returns the head of the answer, and its body if it says how
/// long that is.
async fn send(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), request: &str) -> String {
    let exchange = async {
        stream.write_all(request.as_bytes()).await.expect("send");
        stream.flush().await.expect("flush");
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            answer.push(stream.read_u8().await.expect("more of the head"));
        }
        let head = String::from_utf8(answer).expect("text");
        let length = head.to_lowercase();
        let length = length.split("content-length: ").nth(1);
        let length = length.and_then(|rest| rest.split("\r\n").next()?.parse().ok());
        let mut body = vec![0; length.unwrap_or(0)];
        stream.read_exact(&mut body).await.expect("the body");
        head + &String::from_utf8(body).expect("text")
    };
    soon(exchange).await
}

/// Returns the lines of `listener` in `lines`, with the values of `fields`.
fn lines_of(lines: &[Value], listener: &str, fields: &[&str]) -> Vec<Value> {
    let own = lines.iter().filter(|line| line["listener"] == listener);
    let values = |line: &Value| fields.iter().map(|field| line[*field].clone()).collect();
    own.map(values).collect()
}

/// Consumers get to their destinations through a website, with TLS or without, and whatever goes
/// through arrives. The logs have the request with the website, and the connection with the proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leads_to_proxies() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file, "").await;
    let echo = echo().await;
    let bytes: Vec<u8> = (0..300_000_u32).map(|at| (at % 251) as u8).collect();
    for speaks in [Speaks::Trojan, Speaks::Vless] {
        for with_tls in [false, true] {
            let mut stream = place.tunnel(speaks, with_tls, echo).await;
            assert_eq!(exchange(&mut stream, b"ping").await, b"ping");
            assert!(exchange(&mut stream, &bytes).await == bytes);
            // The destination gets to know that nothing more comes, and says so as well.
            stream.shutdown().await.expect("shutdown");
            let mut rest = Vec::new();
            soon(stream.read_to_end(&mut rest)).await.expect("the end");
            assert!(rest.is_empty());
        }
    }
    let lines = file.lines(8).await;
    let agreed = |route: &str, tls| json!([101, format!("/{route}"), route, tls, null, 0, 0]);
    for (listener, tls) in [("plain", Value::Null), ("secure", "TLSv1.3".into())] {
        assert_eq!(
            lines_of(
                &lines,
                listener,
                &[
                    "status",
                    "uri",
                    "route",
                    "tls",
                    "error",
                    "request_bytes",
                    "response_bytes"
                ]
            ),
            [agreed("trojan", tls.clone()), agreed("vless", tls)]
        );
    }
    for (listener, protocol) in [("trojan", "Trojan"), ("vless", "VLESS")] {
        let fields = [
            "status",
            "protocol",
            "uri",
            "consumer",
            "client_ip",
            "tls",
            "error",
            "request_bytes",
            "response_bytes",
        ];
        let line = |tls: Value| {
            json!([
                200,
                protocol,
                echo.to_string(),
                "alice",
                "127.0.0.1",
                tls,
                null,
                300_004,
                300_004
            ])
        };
        assert_eq!(
            lines_of(&lines, listener, &fields),
            [line(Value::Null), line("TLSv1.3".into())]
        );
        assert!(
            lines
                .iter()
                .all(|line| line["client_port"].as_u64() > Some(0))
        );
    }
}

/// Whoever does not ask for WebSocket gets what a website says where nothing is, and can go on with
/// other requests on the same connection. Whoever asks in a wrong way hears what is wrong.
#[tokio::test]
async fn turns_other_requests_away() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file, "").await;
    let mut stream = place.connect(false).await;
    let plain = "GET /vless HTTP/1.1\r\nHost: site.test\r\n\r\n".to_owned();
    let other = format!("GET /vless{UPGRADE}\r\n");
    for (request, status) in [
        (plain.clone(), "404 Not Found"),
        (plain.replace("/vless", "/"), "200 OK"),
        (other.replace("Version: 13", "Version: 8"), "426 "),
        (other.replace("GET", "POST"), "400 Bad Request"),
        (other.replace("dGhl", ""), "400 Bad Request"),
        (other.replace("HTTP/1.1", "HTTP/1.0"), "404 Not Found"),
    ] {
        let answer = send(&mut stream, &request).await;
        assert!(answer.starts_with("HTTP/1.1 "), "{answer}");
        assert!(answer[9..].starts_with(status), "{request} {answer}");
        let tells = answer.contains("Sec-WebSocket-Version: 13\r\n");
        assert_eq!(tells, status == "426 ", "{answer}");
    }
    // HTTP/2 has no such thing.
    let stream = TcpStream::connect(place.plain).await.expect("connect");
    let (client, connection) = h2::client::handshake(stream).await.expect("handshake");
    tokio::spawn(connection);
    let request = http::Request::get("http://site.test/vless").body(());
    let mut client = client.ready().await.expect("ready");
    let (answer, _) = client
        .send_request(request.expect("a request"), true)
        .expect("send");
    assert_eq!(soon(answer).await.expect("an answer").status(), 404);

    let lines = file.lines(7).await;
    let nothing = json!([404, "no request for WebSocket"]);
    let malformed = json!([400, "malformed request for WebSocket"]);
    assert_eq!(
        lines_of(&lines, "plain", &["status", "error"]),
        [
            nothing.clone(),
            json!([200, null]),
            json!([426, "unknown version of WebSocket"]),
            malformed.clone(),
            malformed,
            nothing.clone(),
            nothing,
        ]
    );
    assert_eq!(lines.len(), 7);
}

/// Whoever does not know a password is let go once that is clear, in the way of WebSocket.
#[tokio::test]
async fn lets_strangers_go() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file, "").await;
    let nowhere = SocketAddr::from(([127, 0, 0, 1], 1));
    let nowhere = Destination::new(nowhere.ip().into(), 1).expect("a destination");
    let trojan = trojan::Request::Connect(nowhere.clone()).write(&trojan::hash("mallory"));
    let vless = vless::Request::Connect(nowhere).write(&vless::uuid_of("mallory"));
    let nonsense = b"GET / HTTP/1.1\r\n\r\n and something behind it".to_vec();
    for (path, request) in [("/trojan", trojan), ("/vless", vless)] {
        for opening in [&request, &nonsense] {
            let stream = place.open(false, path, &[], 0).await;
            let mut stream = stream.expect("agreed");
            stream.write_all(opening).await.expect("send");
            stream.flush().await.expect("flush");
            assert_eq!(soon(stream.read(&mut [0; 10])).await.expect("an end"), 0);
        }
    }
    let lines = file.lines(8).await;
    let nonsense = json!([400, "neither a password nor a request that is known", null]);
    for (listener, what) in [("trojan", "password"), ("vless", "UUID")] {
        let unknown = json!([407, format!("unknown {what}"), null]);
        assert_eq!(
            lines_of(&lines, listener, &["status", "error", "consumer"]),
            [unknown, nonsense.clone()]
        );
    }
}

/// Bytes that come with the request, or right behind it, are not lost, whatever was asked for on
/// the connection before, and whatever is agreed on about what comes after it.
#[tokio::test]
async fn takes_what_comes_early() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mut place = Place::new(dir.path(), &file, "").await;
    let echo = echo().await;
    for early_data in [1, 20, 2048] {
        for speaks in [Speaks::Trojan, Speaks::Vless] {
            let path = format!("/{}", speaks.name());
            let stream = place.open(true, &path, &[], early_data).await;
            let mut stream = speaks.ask(stream.expect("a connection"), PASSWORD, echo);
            assert_eq!(exchange(&mut stream, &[7; 3000]).await, [7; 3000]);
        }
    }

    let request = vless::Request::Connect(Destination::new(echo.ip().into(), echo.port()).unwrap());
    let request = request.write(&vless::uuid_of(PASSWORD));
    let first = [&request[..], b"hello"].concat();
    let length = u8::try_from(first.len()).expect("a short one") | 0x80;
    let frame = [&[0x82, length, 0, 0, 0, 0], &first[..]].concat();
    for changes in [
        &[][..],
        &[("h2c = true", "keepalive_timeout = \"0s\"")],
        &[("h2c = true", "keepalive_requests = 2")],
    ] {
        place.change(changes).await;
        let stream = place.connect(false).await;
        let mut stream = tokio::io::BufReader::new(stream);
        if changes.is_empty() || changes[0].1.contains("requests") {
            let before = "GET / HTTP/1.1\r\nHost: site.test\r\n\r\n";
            assert!(send(&mut stream, before).await.ends_with("site"));
        }
        let mut bytes = format!("GET /vless{UPGRADE}\r\n").into_bytes();
        bytes.extend_from_slice(&frame);
        stream.write_all(&bytes).await.expect("send");
        let answer = send(&mut stream, "").await;
        assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
        assert!(answer.contains("\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        // What VLESS says first leaves with what comes back.
        let mut answer = [0; 9];
        soon(stream.read_exact(&mut answer)).await.expect("read");
        assert_eq!(answer, *b"\x82\x07\0\0hello");
    }
}

/// The route has its say before the proxy: about who may come, how often, and what the answer
/// tells.
#[tokio::test]
async fn applies_what_routes_say() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mut place = Place::new(dir.path(), &file, "").await;
    let more = "proxy = \"vless\"\nauth = { basic = true }\n\
        rate_limit = { requests = 2, per = \"1h\" }\n\
        response_headers = { set = { \"X-For\" = \"{consumer}\" } }";
    place.change(&[("proxy = \"vless\"", more)]).await;
    let refused = place.open(false, "/vless", &[], 0).await;
    let refused = refused.err().expect("an error").to_string();
    assert_eq!(refused, "the server says: 401 Unauthorized");
    let mut stream = place.connect(false).await;
    let login = "Authorization: Basic YWxpY2U6Y29ycmVjdCBob3JzZQ==\r\n";
    let request = format!("GET /vless{UPGRADE}{login}\r\n");
    let answer = send(&mut stream, &request).await;
    assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
    assert!(answer.contains("\r\nx-for: alice\r\n"), "{answer}");
    let refused = place.open(false, "/vless", &[], 0).await;
    let refused = refused.err().expect("an error").to_string();
    assert_eq!(refused, "the server says: 429 Too Many Requests");
    let lines = file.lines(3).await;
    assert_eq!(
        lines_of(&lines, "plain", &["status", "consumer"]),
        [
            json!([401, null]),
            json!([101, "alice"]),
            json!([429, null])
        ]
    );
}

/// The proxy has its own say about who may come, by the address that a trusted web server in front
/// of everything tells, and about how many.
#[tokio::test]
async fn believes_trusted_proxies() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let rules = "access = { deny = [\"192.0.2.0/24\"] }\nmax_connections = 1";
    let mut place = Place::new(dir.path(), &file, rules).await;
    let trusted = "http = { h2c = true }\ntrusted_proxies = [\"127.0.0.0/8\"]";
    place.change(&[("http = { h2c = true }", trusted)]).await;
    let echo = echo().await;
    let come = async |from: &str| {
        let headers = [("X-Forwarded-For", from)];
        let stream = place.open(false, "/vless", &headers, 0).await;
        Speaks::Vless.ask(stream.expect("agreed"), PASSWORD, echo)
    };
    let is_let_in = async |stream: &mut Stream| {
        // One that is closed already may say so when something is written.
        let _ = stream.write_all(b"ping").await;
        let _ = stream.flush().await;
        soon(stream.read_exact(&mut [0; 4])).await.is_ok()
    };
    assert!(!is_let_in(&mut come("192.0.2.7").await).await);
    let mut first = come("203.0.113.9").await;
    assert!(is_let_in(&mut first).await);
    assert!(!is_let_in(&mut come("203.0.113.9").await).await);
    first.shutdown().await.expect("shutdown");
    soon(first.read_to_end(&mut Vec::new())).await.expect("end");
    let lines = file.lines(4).await;
    let line = json!(["203.0.113.9", null, "127.0.0.1", 200]);
    let fields = ["client_ip", "client_port", "proxy_ip", "status"];
    assert_eq!(lines_of(&lines, "vless", &fields), [line]);
}

/// A connection is the business of the proxy once that has it: it goes on whatever becomes of the
/// website, and the proxy as well, until that has to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn survives_changes() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mut place = Place::new(dir.path(), &file, "").await;
    let echo = echo().await;
    let mut stream = place.tunnel(Speaks::Vless, true, echo).await;
    assert_eq!(exchange(&mut stream, b"one").await, b"one");
    // The website goes, and with it its listeners.
    let gone = [
        ("[listeners.secure]", "[listeners.other]"),
        ("/vless", "/other"),
    ];
    place.change(&gone).await;
    assert_eq!(exchange(&mut stream, b"two").await, b"two");
    let limited = [(
        "protocol = \"vless\"",
        "protocol = \"vless\"\nmax_connections = 5",
    )];
    place.change(&limited).await;
    assert_eq!(exchange(&mut stream, b"six").await, b"six");
    let mut next = place.tunnel(Speaks::Vless, false, echo).await;
    assert_eq!(exchange(&mut next, b"new").await, b"new");
    place.server.shutdown().await;
    let mut rest = Vec::new();
    let _ = soon(stream.read_to_end(&mut rest)).await;
    assert!(rest.is_empty());
}

/// Outbounds get into such a proxy, over connections that ask for it at once or with their first
/// bytes, and with datagrams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn takes_outbounds() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let place = Place::new(dir.path(), &file, "").await;
    let (echo, mirror) = (echo().await, mirror().await);
    for (speaks, more) in [
        (Speaks::Trojan, ""),
        (Speaks::Vless, ", early_data = \"2KiB\""),
        (
            Speaks::Trojan,
            ", early_data = \"10B\", host = \"www.site.test:8443\", headers = { User-Agent = \"Test/1.0\" }",
        ),
        (Speaks::Vless, ""),
    ] {
        let (name, port) = (speaks.name(), place.secure.port());
        let app = format!(
            r#"
            [listeners.in]
            listen = ["127.0.0.1:0"]
            protocol = "mixed"
            proxy = {{ auth = false }}
            [outbounds.away]
            protocol = "{name}"
            address = "127.0.0.1:{port}"
            password = "{PASSWORD}"
            tls = {{ ca = "site.pem", sni = "site.test" }}
            websocket = {{ path = "/{name}?id=1"{more} }}
            [rules.away]
            outbound = "away"
            "#
        );
        let app = start_logged(&app, dir.path(), None).await;
        let near = addr(&app, "in").await;
        let (mut stream, _) = ask_socks5(near, 1, echo).await;
        let bytes = vec![7; 100_000];
        assert!(exchange(&mut stream, &bytes).await == bytes);
        stream.shutdown().await.expect("shutdown");
        assert_eq!(soon(stream.read(&mut [0; 9])).await.expect("the end"), 0);
        // The first of these may go with the request.
        let (stream, port) = ask_socks5(near, 3, mirror).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        for payload in [&b"one"[..], &[7; 1400], b""] {
            let datagram = [&[0, 0, 0], &written(mirror)[..], payload].concat();
            client.send_to(&datagram, port).await.expect("send");
            let mut room = [0; 2000];
            let received = soon(client.recv_from(&mut room)).await;
            assert_eq!(room[..received.expect("an answer").0], datagram);
        }
        drop(stream);
        app.shutdown().await;
    }
    let lines = file.lines(16).await;
    let told = lines_of(
        &lines,
        "secure",
        &["host", "uri", "status", "error", "user_agent"],
    );
    let browser = |line: &Value| line[4].as_str().is_some_and(|it| it.contains("Chrome/"));
    let host = format!("site.test:{}", place.secure.port());
    for (line, speaks) in told.iter().zip(["trojan", "trojan", "vless", "vless"]) {
        assert_eq!(
            line.as_array().expect("values")[..4],
            [
                json!(host),
                json!(format!("/{speaks}?id=1")),
                json!(101),
                Value::Null
            ]
        );
        assert!(browser(line), "{line}");
    }
    assert_eq!(
        told[4],
        json!(["www.site.test:8443", "/trojan?id=1", 101, null, "Test/1.0"])
    );
    let errors = lines.iter().filter(|line| !line["error"].is_null());
    assert_eq!(errors.count(), 0, "{lines:?}");
}

/// Returns `address`, which is one of IPv4, as SOCKS5 writes it.
fn written(address: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(address) = address else {
        panic!("{address}");
    };
    let (ip, port) = (address.ip().octets(), address.port().to_be_bytes());
    [&[1], &ip[..], &port].concat()
}

/// Asks the open SOCKS5 proxy at `proxy` for `command` with `destination`. Returns the connection
/// and the address in the reply.
async fn ask_socks5(
    proxy: SocketAddr,
    command: u8,
    destination: SocketAddr,
) -> (TcpStream, SocketAddr) {
    let mut stream = TcpStream::connect(proxy).await.expect("connect");
    let asking = async {
        stream.write_all(&[5, 1, 0]).await.expect("send");
        let mut reply = [0; 12];
        stream.read_exact(&mut reply[..2]).await.expect("read");
        let request = [&[5, command, 0], &written(destination)[..]].concat();
        stream.write_all(&request).await.expect("send");
        stream.read_exact(&mut reply[2..]).await.expect("read");
        assert_eq!(reply[..6], [5, 0, 5, 0, 0, 1]);
        let ip = <[u8; 4]>::try_from(&reply[6..10]).expect("an address");
        SocketAddr::from((ip, u16::from_be_bytes([reply[10], reply[11]])))
    };
    let told = soon(asking).await;
    (stream, told)
}
