//! Integration tests of upstreams that are reached through an outbound: another proxy, which is a
//! listener of the same server here, leads to targets that only it knows by their names.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;
#[path = "common/log_file.rs"]
mod log_file;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use axum::extract::ConnectInfo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use wormway_runtime::{Server, TargetState};

use crate::common::{addr, parse, start_logged, upstream};
use crate::datagrams::{ask, ask_within, client, echo};
use crate::log_file::LogFile;

/// How long any exchange may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);
/// How long to wait for an answer that must not come.
const SILENCE: Duration = Duration::from_millis(200);
/// What the proxies know and the system does not, but for the last one: names of this machine.
const HOSTS: &str = "[dns.hosts]\n\"inside.test\" = [\"127.0.0.1\"]\n\"six.test\" = [\"::1\"]\n\
     localhost = [\"127.0.0.1\"]\n";

/// Starts a server whose files are in `dir` and which writes to `file`.
async fn start(text: &str, dir: &Path, file: &LogFile) -> Server {
    start_logged(&format!("{HOSTS}{text}"), dir, Some(file.log.clone())).await
}

/// Puts the configuration `text` in effect.
async fn apply(server: &Server, text: &str) {
    if let Err(error) = server.apply(parse(&format!("{HOSTS}{text}"))).await {
        panic!("cannot apply: {error:?}");
    }
}

/// A listener for each kind of traffic, and a proxy called `far` with the settings `far`, in front
/// of what `more` says.
fn listeners(far: &str) -> String {
    format!(
        "[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n\
         [listeners.raw]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"tcp\"\n\
         [listeners.far]\nlisten = [\"127.0.0.1:0\"]\n{far}\n\
         proxy = {{ auth = false, private_networks = true }}\n"
    )
}

/// The outbound `office` with `protocol` and the settings `more`, which leads to `address`.
fn office(protocol: &str, address: &str, more: &str) -> String {
    format!("[outbounds.office]\nprotocol = \"{protocol}\"\naddress = \"{address}\"\n{more}\n")
}

/// Upstream `app` with target `target` through the outbound, the settings `more`, and a route.
fn app(target: &str, more: &str) -> String {
    format!(
        "[routes.app]\nlisteners = [\"web\"]\nupstream = \"app\"\n\
         [upstreams.app]\ntargets = [\"{target}\"]\noutbound = \"office\"\n{more}\n"
    )
}

/// Starts a web server that answers with the port that the request came from, and the host and
/// the path that it is for.
async fn web() -> SocketAddr {
    let answer = |ConnectInfo(from): ConnectInfo<SocketAddr>, request: axum::extract::Request| {
        let host = request.headers()["host"].to_str().expect("text").to_owned();
        async move { format!("{} {host} {}", from.port(), request.uri().path()) }
    };
    let app = axum::Router::new().fallback(answer);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    address
}

/// Sends `GET path` to `at` and returns the status and the body.
async fn get(at: SocketAddr, path: &str) -> (u16, String) {
    let request = reqwest::get(format!("http://{at}{path}"));
    let answer = tokio::time::timeout(LIMIT, request).await.expect("in time");
    let answer = answer.expect("an answer");
    (answer.status().as_u16(), answer.text().await.expect("text"))
}

/// Writes a certificate for the names of the tests to `dir`, and returns the settings with it.
fn certificate(dir: &Path) -> &'static str {
    let names = ["inside.test".to_owned()];
    let made = rcgen::generate_simple_self_signed(names).expect("certificate");
    std::fs::write(dir.join("site.pem"), made.cert.pem()).expect("write");
    std::fs::write(dir.join("site.key"), made.signing_key.serialize_pem()).expect("write");
    "[certificates.site]\ncert = \"site.pem\"\nkey = \"site.key\"\n"
}

/// Requests go through other proxies of every kind, which look the names of targets up, and the
/// connections are kept for the next ones, until something about the outbound changes.
#[tokio::test]
async fn sends_requests_through_proxies() {
    let web = web().await;
    let target = format!("inside.test:{}", web.port());
    let tls = "tls = { certificates = [\"site\"] }";
    let trust = "tls = { ca = \"site.pem\" }";
    for (speaks, protocol, listener_tls, outbound_tls) in [
        ("socks5", "socks5", "", ""),
        ("http_proxy", "http_proxy", "", ""),
        ("socks5", "socks5", tls, trust),
        ("http_proxy", "http_proxy", tls, trust),
    ] {
        let dir = tempfile::tempdir().expect("directory");
        let file = LogFile::open(dir.path());
        let certificate = certificate(dir.path());
        let far = format!("protocol = \"{speaks}\"\n{listener_tls}");
        let text = format!("{}{certificate}", listeners(&far));
        let server = start(&text, dir.path(), &file).await;
        let far = format!("inside.test:{}", addr(&server, "far").await.port());
        let app = app(&target, "");
        apply(
            &server,
            &format!("{text}{}{app}", office(protocol, &far, outbound_tls)),
        )
        .await;

        let listener = addr(&server, "web").await;
        let (status, first) = get(listener, "/a").await;
        assert_eq!(status, 200, "{first}");
        let (port, rest) = first.split_once(' ').expect("a port");
        assert_eq!(rest, format!("{listener} /a"));
        for path in ["/b", "/c"] {
            let (_, next) = get(listener, path).await;
            assert_eq!(
                next,
                format!("{port} {listener} {path}"),
                "{protocol} {outbound_tls}"
            );
        }
        let lines = file.lines(3).await;
        for line in &lines {
            assert_eq!(
                (&line["target"], &line["upstream"], &line["status"]),
                (&target.as_str().into(), &"app".into(), &200.into())
            );
        }

        // Where nobody is.
        let gone = office(protocol, "127.0.0.1:1", outbound_tls);
        apply(&server, &format!("{text}{gone}{app}")).await;
        assert_eq!(get(listener, "/d").await.0, 502);
    }
}

/// Every target has connections of its own, also when only the names differ, and names are looked
/// up here again once no other proxy does it.
#[tokio::test]
async fn tells_targets_apart_by_name() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    // The same port of two addresses, more or less at once.
    let (four, six) = loop {
        let four = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = four.local_addr().expect("local address").port();
        if let Ok(six) = TcpListener::bind(("::1", port)).await {
            break (four, six);
        }
    };
    let port = four.local_addr().expect("local address").port();
    for (listener, name) in [(four, "four"), (six, "six")] {
        let app = axum::Router::new().fallback(move || async move { name });
        tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    }
    let text = listeners("protocol = \"socks5\"");
    let server = start(&text, dir.path(), &file).await;
    let far = addr(&server, "far").await.to_string();
    let office = office("socks5", &far, "");
    let targets = format!("inside.test:{port}\", \"six.test:{port}");
    apply(&server, &format!("{text}{office}{}", app(&targets, ""))).await;
    let listener = addr(&server, "web").await;
    let mut answers = Vec::new();
    for _ in 0..6 {
        answers.push(get(listener, "/").await.1);
    }
    answers.sort();
    assert_eq!(answers, ["four", "four", "four", "six", "six", "six"]);

    let through = app(&format!("localhost:{port}"), "");
    let straight = through.replace("outbound = \"office\"", "outbound = \"direct\"");
    for app in [&through, &straight, &through] {
        apply(&server, &format!("{text}{office}{app}")).await;
        assert_eq!(get(listener, "/").await.0, 200);
    }
    let lines = file.lines(9).await;
    let targets: Vec<_> = lines[6..].iter().map(|line| &line["target"]).collect();
    let named = format!("localhost:{port}");
    assert_eq!(
        (targets[0], targets[2]),
        (&named.as_str().into(), &named.as_str().into())
    );
    assert!(targets[1] != named.as_str(), "{targets:?}");
}

/// TLS and HTTP/2 are spoken with the targets behind the other proxy, by the names that they have
/// there.
#[tokio::test]
async fn speaks_tls_and_http2_with_targets() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let certificate = certificate(dir.path());
    let secure = "[listeners.secure]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n\
         tls = { certificates = [\"site\"] }\n\
         [routes.secure]\nlisteners = [\"secure\"]\nrespond = { status = 200, body = \"secret\" }\n";
    let text = format!(
        "{}{certificate}{secure}",
        listeners("protocol = \"socks5\"")
    );
    let server = start(&text, dir.path(), &file).await;
    let far = addr(&server, "far").await.to_string();
    let target = format!("inside.test:{}", addr(&server, "secure").await.port());
    for protocol in ["h1", "h2"] {
        let more = format!("protocol = \"{protocol}\"\ntls = {{ ca = \"site.pem\" }}");
        let app = app(&target, &more);
        apply(
            &server,
            &format!("{text}{}{app}", office("socks5", &far, "")),
        )
        .await;
        let listener = addr(&server, "web").await;
        for _ in 0..2 {
            assert_eq!(get(listener, "/").await, (200, "secret".to_owned()));
        }
    }
    let lines = file.lines(8).await;
    let secure = lines.iter().filter(|line| line["listener"] == "secure");
    let spoken: Vec<_> = secure.map(|line| line["protocol"].clone()).collect();
    assert_eq!(spoken, ["HTTP/1.1", "HTTP/1.1", "HTTP/2.0", "HTTP/2.0"]);
    // The far proxy still has all but the first of the connections.
    let far = lines.iter().filter(|line| line["listener"] == "far");
    assert!(far.count() <= 1, "{lines:?}");
}

/// Connections that are passed on go through the outbound as well.
#[tokio::test]
async fn passes_connections_on_through_proxies() {
    let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = echo.local_addr().expect("local address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let text = listeners("protocol = \"mixed\"");
    let server = start(&text, dir.path(), &file).await;
    let far = addr(&server, "far").await.to_string();
    for protocol in ["socks5", "http_proxy"] {
        let app = app(&format!("inside.test:{port}"), "").replace("\"web\"", "\"raw\"");
        apply(
            &server,
            &format!("{text}{}{app}", office(protocol, &far, "")),
        )
        .await;
        let stream = TcpStream::connect(addr(&server, "raw").await).await;
        let mut stream = stream.expect("connect");
        stream.write_all(b"ping").await.expect("send");
        stream.shutdown().await.expect("shutdown");
        let mut answer = String::new();
        let read = tokio::time::timeout(LIMIT, stream.read_to_string(&mut answer));
        read.await.expect("in time").expect("read");
        assert_eq!(answer, "ping");
    }
    let lines = file.lines(4).await;
    let raw: Vec<_> = lines
        .iter()
        .filter(|line| line["listener"] == "raw")
        .collect();
    assert_eq!(raw.len(), 2);
    for line in raw {
        assert_eq!(line["target"], format!("inside.test:{port}"), "{line}");
        assert_eq!(
            (&line["status"], &line["error"]),
            (&200.into(), &serde_json::Value::Null)
        );
    }
}

/// A listener for datagrams, which go to `target` through the outbound `through`, with the settings
/// `more` for the route.
fn udp(target: &str, through: &str, more: &str) -> String {
    format!(
        "[listeners.udp]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"udp\"\n\
         [routes.udp]\nlisteners = [\"udp\"]\nupstream = \"udp\"\n{more}\n\
         [upstreams.udp]\ntargets = [\"{target}\"]\noutbound = \"{through}\"\n\
         [outbounds.gone]\nprotocol = \"socks5\"\naddress = \"127.0.0.1:1\"\n\
         [outbounds.first]\nprotocol = \"group\"\n\
         group = {{ members = [\"gone\", \"office\"], pick = \"first\", url = \"http://127.0.0.1:1/\" }}\n\
         [outbounds.last]\nprotocol = \"group\"\n\
         group = {{ members = [\"gone\", \"direct\"], pick = \"first\", url = \"http://127.0.0.1:1/\" }}\n\
         [outbounds.here]\nprotocol = \"direct\"\nbind = [\"127.0.0.1\"]\n"
    )
}

/// Datagrams go through outbounds of every kind too, with a way of its own for each client, and
/// what the client sends next takes another way when something about the outbound has changed.
#[tokio::test]
async fn passes_datagrams_on_through_proxies() {
    let port = echo("inside").await.port();
    let (name, address) = (format!("inside.test:{port}"), format!("127.0.0.1:{port}"));
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let text = listeners("protocol = \"socks5\"");
    let server = start(&text, dir.path(), &file).await;
    let office = office("socks5", &addr(&server, "far").await.to_string(), "");
    let other = office.replace(
        "[outbounds.office]",
        "[outbounds.office]\nbind = [\"127.0.0.1\"]",
    );
    let config = |office: &str, target: &str, through: &str, more: &str| {
        format!("{text}{office}{}", udp(target, through, more))
    };
    apply(&server, &config(&office, &name, "office", "")).await;
    let (one, two) = (
        client(addr(&server, "udp").await).await,
        client(addr(&server, "udp").await).await,
    );
    let mut last = 0;
    for (office, target, through) in [
        (&office, &name, "office"),
        (&other, &name, "office"),
        (&office, &address, "office"),
        (&office, &name, "first"),
        (&office, &name, "last"),
        (&office, &address, "here"),
    ] {
        apply(&server, &config(office, target, through, "")).await;
        let (up, first, answer) = ask(&one, "a").await;
        assert_eq!((&*up, &*answer), ("inside", "a"), "{through}");
        assert_ne!(first, last, "{through}");
        assert_ne!(ask(&two, "b").await.1, first, "{through}");
        let long = "x".repeat(8000);
        let again = ask(&one, &long).await;
        assert_eq!(again, ("inside".to_owned(), first, long), "{through}");
        last = first;
    }
    let told = config(&office, &name, "office", "proxy_protocol = \"v2\"");
    apply(&server, &told).await;
    let answer = ask(&client(addr(&server, "udp").await).await, "c").await.2;
    assert!(answer.starts_with("\r\n\r\n\0\r\nQUIT\n") && answer.ends_with('c'));
    // Nobody is there who could pass anything on.
    apply(&server, &config(&office, &name, "gone", "")).await;
    let lost = client(addr(&server, "udp").await).await;
    assert_eq!(ask_within(&lost, "d", SILENCE).await, None);
    drop(server);
    let from = lost.local_addr().expect("an address").port();
    let lines = file.lines(1).await;
    let line = lines.iter().find(|line| line["client_port"] == from);
    let line = line.expect("a line");
    assert_eq!(
        (&line["status"], &line["target"]),
        (&502.into(), &name.into())
    );
    let error = line["error"].as_str().expect("an error");
    assert!(error.contains("outbound \"gone\""), "{error}");
}

/// When the outbound that a group has chosen does not work any longer, what a client sends next goes
/// through another one, though nothing says that the first way is closed.
#[tokio::test]
async fn leaves_outbounds_that_do_not_work() {
    let target = format!("inside.test:{}", echo("inside").await.port());
    let web = web().await;
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let key = "EPLPmjCJLT5pzPhDIbk7Xg==";
    let sealed = format!(
        "[listeners.sealed]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"shadowsocks\"\n\
         shadowsocks = {{ key = \"{key}\" }}\nproxy = {{ auth = false, private_networks = true }}\n"
    );
    let first = start(&sealed, dir.path(), &file).await;
    let sealed = format!(
        "[outbounds.sealed]\nprotocol = \"shadowsocks\"\naddress = \"{}\"\npassword = \"{key}\"\n",
        addr(&first, "sealed").await
    );
    let text = listeners("protocol = \"socks5\"");
    let server = start(&text, dir.path(), &file).await;
    let office = office("socks5", &addr(&server, "far").await.to_string(), "");
    let udp = udp(&target, "first", "")
        .replace("\"gone\", \"office\"", "\"sealed\", \"office\"")
        .replace(
            "url = \"http://127.0.0.1:1/\"",
            &format!("url = \"http://{web}/\", interval = \"1s\""),
        );
    apply(&server, &format!("{text}{office}{sealed}{udp}")).await;
    let client = client(addr(&server, "udp").await).await;
    let (_, port, _) = ask(&client, "a").await;
    assert_eq!(ask(&client, "a").await.1, port);
    first.shutdown().await;
    assert_eq!(ask_within(&client, "b", SILENCE).await, None);
    let asking = async { while ask_within(&client, "b", SILENCE).await.is_none() {} };
    let asked = tokio::time::timeout(LIMIT, asking).await;
    asked.expect("another outbound in time");
}

/// While answers have to wait because of a limit, what the client sends goes on.
#[tokio::test]
async fn sends_on_while_answers_wait() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = target.local_addr().expect("local address").port();
    let (sender, mut came) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buffer = [0; 100];
        while let Ok((_, client)) = target.recv_from(&mut buffer).await {
            let _ = sender.send(());
            let _ = target.send_to(&[b'x'; 5000], client).await;
        }
    });
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let text = listeners("protocol = \"socks5\"");
    let server = start(&text, dir.path(), &file).await;
    let office = office("socks5", &addr(&server, "far").await.to_string(), "");
    let limit = "bandwidth_limit = { rate = \"1KiB\" }";
    let udp = udp(&format!("inside.test:{port}"), "office", limit);
    apply(&server, &format!("{text}{office}{udp}")).await;
    let client = client(addr(&server, "udp").await).await;
    ask_within(&client, "a", LIMIT).await.expect("an answer");
    came.recv().await.expect("the first one");
    client.send(b"b").await.expect("send");
    let next = tokio::time::timeout(Duration::from_secs(1), came.recv()).await;
    next.expect("no wait").expect("the second one");
}

/// What somebody else sends is not for the client, as far as anybody can tell.
#[tokio::test]
async fn takes_answers_of_targets_only() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = target.local_addr().expect("local address").port();
    tokio::spawn(async move {
        let stranger = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let mut buffer = [0; 100];
        while let Ok((length, client)) = target.recv_from(&mut buffer).await {
            let _ = stranger.send_to(b"from somebody else", client).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = target.send_to(&buffer[..length], client).await;
        }
    });
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let text = listeners("protocol = \"socks5\"");
    let server = start(&text, dir.path(), &file).await;
    let office = office("socks5", &addr(&server, "far").await.to_string(), "");
    for through in ["office", "here"] {
        let udp = udp(&format!("127.0.0.1:{port}"), through, "");
        apply(&server, &format!("{text}{office}{udp}")).await;
        let client = client(addr(&server, "udp").await).await;
        for text in ["a", "b"] {
            let answer = ask_within(&client, text, LIMIT).await;
            assert_eq!(answer.as_deref(), Some(text), "{through}");
        }
    }
}

/// Upstreams may be reached through a group, which goes on when one of its outbounds does not
/// work. Whichever one it is looks the names of targets up, also if that is this process.
#[tokio::test]
async fn sends_requests_through_groups() {
    let web = web().await;
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let text = listeners("protocol = \"socks5\"");
    let server = start(&text, dir.path(), &file).await;
    let far = addr(&server, "far").await.to_string();
    let target = format!("inside.test:{}", web.port());
    let app = app(&target, "").replace("\"office\"", "\"auto\"");
    for members in ["\"gone\", \"office\"", "\"gone\", \"direct\""] {
        let outbounds = format!(
            "{}[outbounds.gone]\nprotocol = \"socks5\"\naddress = \"127.0.0.1:1\"\n\
             [outbounds.auto]\nprotocol = \"group\"\n\
             group = {{ members = [{members}], pick = \"first\", url = \"http://127.0.0.1:1/\" }}\n",
            office("socks5", &far, "")
        );
        apply(&server, &format!("{text}{outbounds}{app}")).await;
        let listener = addr(&server, "web").await;
        for _ in 0..2 {
            let (status, answer) = get(listener, "/a").await;
            assert_eq!(status, 200, "{answer}");
            assert!(answer.ends_with(&format!(" {listener} /a")), "{answer}");
        }
    }
    let lines = file.lines(4).await;
    let web = lines.iter().filter(|line| line["listener"] == "web");
    let targets: Vec<_> = web.map(|line| line["target"].clone()).collect();
    assert_eq!(targets, vec![target; 4]);
}

/// Health checks take the same way, and tell what is wrong with it.
#[tokio::test]
async fn checks_the_health_through_proxies() {
    let web = upstream("web").await;
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let text = listeners("protocol = \"socks5\"");
    let server = start(&text, dir.path(), &file).await;
    let far = addr(&server, "far").await.to_string();
    // The check goes to another port than requests do.
    let (target, port) = ("inside.test:1", web.port());
    for check in ["kind = \"tcp\"", "kind = \"http\", path = \"/health\""] {
        let check = format!("health_check = {{ {check}, port = {port} }}");
        let app = app(target, &check);
        apply(
            &server,
            &format!("{text}{}{app}", office("socks5", &far, "")),
        )
        .await;
        let upstreams = server.upstreams();
        let [report] = upstreams[0].targets.as_slice() else {
            panic!("one target expected: {upstreams:?}");
        };
        assert_eq!(report.state, TargetState::Healthy, "{report:?}");
        assert_eq!(report.address, target);
        assert_eq!(report.host.as_deref(), Some("inside.test"));

        // Nobody there: a change like that keeps the health, so it goes by another name.
        let app = app.replace("app", "other");
        let gone = office("socks5", "127.0.0.1:1", "");
        apply(&server, &format!("{text}{gone}{app}")).await;
        let upstreams = server.upstreams();
        let report = &upstreams[0].targets[0];
        assert_eq!(report.state, TargetState::Unhealthy);
        let reason = report.reason.as_deref().expect("a reason");
        let expected = "cannot connect: outbound \"office\": cannot reach the proxy 127.0.0.1:1: ";
        assert!(reason.starts_with(expected), "{reason}");
    }
}
