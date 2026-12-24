//! Integration tests of routes with a subscription: who gets one, what the logs say about it, and
//! that it leads into the listeners.

mod common;
#[path = "common/log_file.rs"]
mod log_file;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use reqwest::{Method, Response};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use wormway_core::config::PublicHost;
use wormway_runtime::Server;

use crate::common::{addr, start, start_logged, upstream};
use crate::log_file::LogFile;

/// How long any exchange may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);
/// A web server with a subscription, for a consumer.
const SUBSCRIPTION: &str = r#"
    [consumers.alice]
    password = "correct horse/battery+staple"
    [listeners.web]
    listen = ["127.0.0.1:0"]
    protocol = "http"
    http = { h2c = true }
    trusted_proxies = ["127.0.0.0/8"]
    [routes.sub]
    match = { paths = ["/sub/"] }
    subscription = { title = "Here" }
    response_headers = { set = { "X-For" = "{consumer}" } }
"#;

/// Returns the token of alice.
fn token(server: &Server) -> String {
    let (name, host) = ("alice".parse().expect("a name"), "example.com".parse());
    let host: PublicHost = host.expect("a host");
    let report = server.share(&name, Some(&host)).expect("a consumer");
    let url = &report.subscriptions[0].url;
    url.rsplit('/').next().expect("a token").to_owned()
}

/// Asks `web` for `path` as app `agent`.
async fn ask(web: SocketAddr, method: Method, path: &str, agent: &str) -> Response {
    let client = reqwest::Client::builder().no_proxy().timeout(LIMIT).build();
    let request = client
        .expect("client")
        .request(method, format!("http://{web}{path}"));
    let answer = request.header("User-Agent", agent).send().await;
    answer.expect("an answer")
}

/// Sends `web` a HEAD request for `path` over HTTP/2, and returns the answer with the length of what
/// comes behind it.
async fn head_over_h2c(web: SocketAddr, path: &str) -> (http::Response<()>, usize) {
    let exchange = async {
        let stream = TcpStream::connect(web).await.expect("connect");
        let (client, connection) = h2::client::handshake(stream).await.expect("handshake");
        tokio::spawn(connection);
        let mut client = client.ready().await.expect("ready");
        let request = http::Request::head(format!("http://{web}{path}"));
        let request = request.body(()).expect("a request");
        let (answer, _) = client.send_request(request, true).expect("send");
        let (answer, mut body) = answer.await.expect("an answer").into_parts();
        let mut length = 0;
        while let Some(data) = body.data().await {
            length += data.expect("sound data").len();
        }
        (http::Response::from_parts(answer, ()), length)
    };
    tokio::time::timeout(LIMIT, exchange)
        .await
        .expect("in time")
}

/// Returns the header `name` of `answer`.
fn header<'a>(answer: &'a Response, name: &str) -> &'a str {
    let value = answer.headers().get(name);
    value.map_or("", |value| value.to_str().expect("text"))
}

/// Apps get a subscription with the right token, and errors otherwise. The token is as good as the
/// password, so the logs have the name of the consumer in its place.
#[tokio::test]
async fn answers_apps() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let server = start_logged(SUBSCRIPTION, dir.path(), Some(file.log.clone())).await;
    let (web, token) = (addr(&server, "web").await, token(&server));
    let path = format!("/sub/{token}");

    let clash = ask(web, Method::GET, &format!("{path}?format=clash"), "").await;
    assert_eq!(clash.status(), 200);
    assert_eq!(header(&clash, "content-type"), "text/yaml; charset=utf-8");
    assert_eq!(header(&clash, "cache-control"), "no-store");
    assert_eq!(header(&clash, "x-for"), "alice");
    assert_eq!(
        header(&clash, "profile-web-page-url"),
        format!("http://{web}{path}")
    );
    let length: usize = header(&clash, "content-length").parse().expect("a length");
    let text = clash.text().await.expect("text");
    assert_eq!(text.len(), length);
    assert!(text.contains("\nproxies: []\n"), "{text}");

    let (head, behind) = head_over_h2c(web, &format!("{path}?format=clash")).await;
    assert_eq!((head.status().as_u16(), behind), (200, 0));
    assert_eq!(head.headers()["content-length"], length.to_string());
    let post = ask(web, Method::POST, &path, "").await;
    assert_eq!(
        (post.status().as_u16(), header(&post, "allow")),
        (405, "GET, HEAD")
    );
    for (path, status) in [
        (format!("{path}?format=nope"), 400),
        (format!("{path}x"), 404),
        ("/sub/".to_owned(), 404),
    ] {
        assert_eq!(
            ask(web, Method::GET, &path, "").await.status(),
            status,
            "{path}"
        );
    }

    let lines = file.lines(6).await;
    let seen: Vec<_> = lines
        .iter()
        .map(|line| {
            (
                &line["uri"],
                &line["status"],
                &line["consumer"],
                &line["error"],
            )
        })
        .map(|(uri, status, consumer, error)| json!([uri, status, consumer, error]))
        .collect();
    assert_eq!(
        seen,
        [
            json!(["/sub/***?format=clash", 200, "alice", null]),
            json!(["/sub/***?format=clash", 200, "alice", null]),
            json!(["/sub/***", 405, null, "method not allowed"]),
            json!(["/sub/***?format=nope", 400, null, "unknown format or host"]),
            json!(["/sub/***", 404, null, "unknown token"]),
            json!(["/sub/***", 404, null, "unknown token"]),
        ]
    );
}

/// Behind a proxy that ends TLS, apps are told the address that they have asked for.
#[tokio::test]
async fn knows_the_address_outside() {
    let server = start(SUBSCRIPTION, Path::new(".")).await;
    let (web, token) = (addr(&server, "web").await, token(&server));
    let client = reqwest::Client::builder().no_proxy().timeout(LIMIT).build();
    let client = client.expect("client");
    for (scheme, address) in [("https", "https://sub.test"), ("http", "http://sub.test")] {
        let request = client.get(format!("http://{web}/sub/{token}"));
        let request = request
            .header("Host", "sub.test")
            .header("X-Forwarded-Proto", scheme);
        let answer = request.send().await.expect("an answer");
        let page = header(&answer, "profile-web-page-url");
        assert_eq!(page, format!("{address}/sub/{token}"));
    }
}

/// Whoever guesses tokens gets no further than a few, not even with a right one.
#[tokio::test]
async fn turns_guesses_away() {
    let server = start(SUBSCRIPTION, Path::new(".")).await;
    let (web, token) = (addr(&server, "web").await, token(&server));
    let status = async |token: &str| {
        let answer = ask(web, Method::GET, &format!("/sub/{token}"), "").await;
        answer.status().as_u16()
    };
    for guess in 0..10 {
        assert_eq!(status(&format!("guess{guess}")).await, 404);
    }
    assert_eq!(status(&token).await, 429);
}

/// Returns a port of this machine that is free for connections and datagrams.
async fn free_port() -> u16 {
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("local address");
        if UdpSocket::bind(address).await.is_ok() {
            return address.port();
        }
    }
}

/// Writes a certificate that signs itself to `dir`, and returns the settings with it.
fn certificate(dir: &Path) -> &'static str {
    let names = ["proxy.test".to_owned()];
    let made = rcgen::generate_simple_self_signed(names).expect("certificate");
    std::fs::write(dir.join("site.pem"), made.cert.pem()).expect("write");
    std::fs::write(dir.join("site.key"), made.signing_key.serialize_pem()).expect("write");
    "[certificates.site]\ncert = \"site.pem\"\nkey = \"site.key\"\n"
}

/// Turns the settings that an app gets for a proxy into those of an outbound.
fn outbound(proxy: &Value) -> String {
    let text = |key: &str| proxy[key].as_str().unwrap_or_default().to_owned();
    let (kind, port) = (text("type"), &proxy["port"]);
    let sni = [text("sni"), text("servername")].concat();
    let tls = format!(
        "tls = {{ sni = \"{sni}\", pins = [\"sha256:{}\"] }}",
        text("fingerprint")
    );
    let (protocol, password, more) = match kind.as_str() {
        "ss" => (
            "shadowsocks",
            text("password"),
            format!("method = \"{}\"", text("cipher")),
        ),
        "trojan" => ("trojan", text("password"), tls),
        "vless" => ("vless", text("uuid"), tls),
        "hysteria2" => {
            let hidden = format!(
                "hysteria2 = {{ salamander = \"{}\" }}",
                text("obfs-password")
            );
            ("hysteria2", text("password"), format!("{tls}\n{hidden}"))
        }
        kind => panic!("unexpected {kind}"),
    };
    let (name, server) = (text("name"), text("server"));
    format!(
        "[outbounds.{name}]\nprotocol = \"{protocol}\"\naddress = \"{server}:{port}\"\n\
         password = \"{password}\"\n{more}\n\
         [listeners.to-{name}]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http_proxy\"\n\
         proxy = {{ auth = false, private_networks = true }}\n\
         [rules.to-{name}]\nmatch = {{ listeners = [\"to-{name}\"] }}\noutbound = \"{name}\"\n"
    )
}

/// Asks the proxy at `proxy` for the page of `site`.
async fn through(proxy: SocketAddr, site: SocketAddr) -> String {
    let exchange = async {
        let mut stream = TcpStream::connect(proxy).await?;
        let request =
            format!("GET http://{site}/page HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await?;
        std::io::Result::Ok(answer)
    };
    let answer = tokio::time::timeout(LIMIT, exchange).await;
    answer.expect("in time").expect("an answer")
}

/// An app that takes what the subscription says gets into every listener, with keys that come from
/// the password, and with a certificate that nobody else vouches for.
#[tokio::test]
async fn leads_into_every_listener() {
    let dir = tempfile::tempdir().expect("directory");
    let mut text = format!("{SUBSCRIPTION}\n{}", certificate(dir.path()));
    let tls = "tls = { certificates = [\"site\"] }";
    let kinds = [
        ("hy", "hysteria2", format!("{tls}\nhysteria2 = {{ salamander = \"hide & seek\" }}")),
        ("old", "shadowsocks", "shadowsocks = { method = \"chacha20-ietf-poly1305\" }".to_owned()),
        ("ss", "shadowsocks", "shadowsocks = { method = \"2022-blake3-aes-256-gcm\", key = \"AAECAwQFBgcICQoLDA0ODwABAgMEBQYHCAkKCwwNDg8=\" }".to_owned()),
        ("trojan", "trojan", tls.to_owned()),
        ("vless", "vless", tls.to_owned()),
    ];
    for (name, protocol, more) in &kinds {
        let port = free_port().await;
        text.push_str(&format!(
            "[listeners.{name}]\nlisten = [\"127.0.0.1:{port}\"]\nprotocol = \"{protocol}\"\n{more}\n\
             proxy = {{ private_networks = true }}\n"
        ));
    }
    let server = start(&text, dir.path()).await;
    let (web, token) = (addr(&server, "web").await, token(&server));
    let clash = ask(web, Method::GET, &format!("/sub/{token}"), "mihomo/1.19").await;
    let clash = clash.text().await.expect("text");
    let proxies = clash.lines().skip_while(|line| *line != "proxies:").skip(1);
    let proxies = proxies.map_while(|line| line.strip_prefix("  - "));
    let proxies: Vec<Value> = proxies
        .map(|line| serde_json::from_str(line).expect("JSON"))
        .collect();
    assert_eq!(proxies.len(), kinds.len());

    let site = upstream("site").await;
    let app: String = proxies.iter().map(outbound).collect();
    let app = start(&app, Path::new(".")).await;
    for (name, ..) in &kinds {
        let answer = through(addr(&app, &format!("to-{name}")).await, site).await;
        assert!(
            answer.ends_with(&format!("site {site} /page")),
            "{name}: {answer}"
        );
    }
}
