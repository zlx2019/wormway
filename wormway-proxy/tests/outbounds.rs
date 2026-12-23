//! Integration tests of the outbounds: rules that send connections and datagrams through another
//! proxy, which is a second listener of the same server here.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use wormway_runtime::Server;

use crate::common::{
    LIMIT, addr, apply, closed, connect, consumer, echo, exchange, rest, serve, start,
};
use crate::datagrams::{Client, MOMENT, mirror, named, written};
use crate::log_file::LogFile;

/// Two proxies: `near`, whose clients do not get to this machine by themselves, and `far`, which
/// has the settings `far` and wants to know who is there.
fn listeners(far: &str) -> String {
    format!(
        "[listeners.near]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"mixed\"\n\
         [listeners.far]\nlisten = [\"127.0.0.1:0\"]\n{far}\n\
         [consumers.office]\npassword_hash = \"{}\"\n{}",
        // The password is `through`.
        bcrypt::hash("through", 4).expect("hash"),
        consumer("alice", "")
    )
}

/// The settings of a `far` that speaks `protocol`.
fn far(protocol: &str) -> String {
    format!("protocol = \"{protocol}\"\nproxy = {{ private_networks = true }}")
}

/// The outbound `office` with `protocol` and the settings `more`, which leads to `address`, with
/// the password in `dir`, and a rule that sends everything from `near` there.
fn office(dir: &Path, protocol: &str, address: &str, more: &str) -> String {
    std::fs::write(dir.join("office.password"), "through\n").expect("write");
    format!(
        "[outbounds.office]\nprotocol = \"{protocol}\"\naddress = \"{address}\"\n\
         username = \"office\"\npassword = {{ file = \"office.password\" }}\n{more}\n\
         [rules.away]\nmatch = {{ listeners = [\"near\"] }}\noutbound = \"office\"\n"
    )
}

/// Starts a server with the proxies of `text`, and adds what `more` makes of the address of the
/// second one.
async fn chain(
    text: &str,
    dir: &Path,
    file: &LogFile,
    more: impl Fn(SocketAddr) -> String,
) -> Server {
    let server = start(text, dir, Some(file.log.clone())).await;
    let far = addr(&server, "far").await;
    apply(&server, &format!("{text}\n{}", more(far))).await;
    server
}

/// Asks the first proxy of `server` for a connection to `to`, as alice. Returns it with the reply.
async fn ask(server: &Server, to: &[u8]) -> (TcpStream, u8) {
    let mut stream = connect(addr(server, "near").await).await;
    assert_eq!(exchange(&mut stream, &[5, 1, 2], 2).await, [5, 2]);
    let sign_in = b"\x01\x05alice\x06secret";
    assert_eq!(exchange(&mut stream, sign_in, 2).await, [1, 0]);
    let request = [&[5, 1, 0], to].concat();
    let reply = exchange(&mut stream, &request, 10).await;
    (stream, reply[1])
}

/// Returns the line of `lines` for `listener`.
fn line<'a>(lines: &'a [Value], listener: &str) -> &'a Value {
    let mut lines = lines.iter();
    let line = lines.find(|line| line["listener"] == listener);
    line.expect("a line")
}

/// Connections go through another proxy, whatever it speaks: it looks names up and decides who
/// gets where, and both of them have a line in the access log.
#[tokio::test]
async fn connects_through_other_proxies() {
    let echo = echo().await;
    for (protocol, speaks, more) in [
        ("socks5", "socks5", ""),
        ("socks5", "mixed", "pipelining = true"),
        ("http_proxy", "mixed", ""),
    ] {
        let dir = tempfile::tempdir().expect("directory");
        let file = LogFile::open(dir.path());
        let text = listeners(&far(speaks));
        let server = chain(&text, dir.path(), &file, |far| {
            office(dir.path(), protocol, &far.to_string(), more)
        })
        .await;
        let far = addr(&server, "far").await.to_string();
        for to in [named("Site.Test", echo.port()), written(echo)] {
            let (mut stream, reply) = ask(&server, &to).await;
            assert_eq!(reply, 0);
            assert_eq!(exchange(&mut stream, b"ping", 4).await, b"ping");
            stream.shutdown().await.expect("shutdown");
            assert!(rest(&mut stream).await.is_empty());
        }
        let lines = file.lines(4).await;
        let near: Vec<_> = lines.iter().filter(|l| l["listener"] == "near").collect();
        let named = format!("site.test:{}", echo.port());
        assert_eq!(near[0]["uri"], named);
        for line in near {
            assert_eq!(
                (&line["upstream"], &line["route"], &line["target"]),
                (&"office".into(), &"away".into(), &far.as_str().into())
            );
            assert_eq!(
                (&line["status"], &line["error"]),
                (&200.into(), &Value::Null)
            );
            assert_eq!(line["request_bytes"], 4);
        }
        let far = line(&lines, "far");
        assert_eq!(
            (&far["uri"], &far["consumer"]),
            (&named.into(), &"office".into())
        );
        assert_eq!(far["target"], echo.to_string());
    }
}

/// What a destination or another proxy says is told to the client as far as it is about the
/// destination, and the access log has the rest.
#[tokio::test]
async fn passes_failures_on() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let nobody = closed().await;
    let text = listeners(&far("socks5"));
    let server = chain(&text, dir.path(), &file, |far| {
        office(dir.path(), "socks5", &far.to_string(), "")
    })
    .await;
    let far = addr(&server, "far").await;
    let (_, reply) = ask(&server, &written(nobody)).await;
    assert_eq!(reply, 5, "connection refused");
    let (_, reply) = ask(&server, &named("nowhere.test", 443)).await;
    assert_eq!(reply, 4, "host unreachable");

    // Another password, which the far proxy does not take.
    let more = office(dir.path(), "socks5", &far.to_string(), "");
    std::fs::write(dir.path().join("office.password"), "wrong").expect("write");
    apply(&server, &format!("{text}\n{more}")).await;
    let (_, reply) = ask(&server, &named("site.test", 443)).await;
    assert_eq!(reply, 1, "general failure");
    // Nobody there.
    let more = office(dir.path(), "http_proxy", &nobody.to_string(), "");
    apply(&server, &format!("{text}\n{more}")).await;
    let (_, reply) = ask(&server, &named("site.test", 443)).await;
    assert_eq!(reply, 1, "general failure");

    let lines = file.lines(7).await;
    let near = lines.iter().filter(|line| line["listener"] == "near");
    let told: Vec<_> = near
        .map(|line| (line["status"].clone(), line["error"].clone()))
        .collect();
    let unreachable = format!(
        "outbound \"office\": cannot reach the proxy {nobody}: Connection refused (os error 61)"
    );
    // The number is that of macOS.
    let unreachable = if cfg!(target_os = "macos") {
        unreachable
    } else {
        unreachable.replace("61", "111")
    };
    let refused = "outbound \"office\": the proxy says: connection refused";
    let unknown = "outbound \"office\": the proxy says: host unreachable";
    let password = "outbound \"office\": the proxy refused the name and the password";
    let expected: Vec<(Value, Value)> = [refused, unknown, password, &unreachable]
        .map(|error| (502.into(), error.into()))
        .into();
    assert_eq!(told, expected);
}

/// The way to another proxy may be encrypted, and is as good as any other then: also when the
/// destination speaks first, and for plain requests.
#[tokio::test]
async fn speaks_tls_with_other_proxies() {
    let greeter = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let greets = greeter.local_addr().expect("local address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = greeter.accept().await {
            let _ = stream.write_all(b"220 hello").await;
        }
    });
    let web = serve(axum::Router::new().fallback(|| async { "web" })).await;
    for (protocol, speaks, host, sni) in [
        // By the name that the certificate has, and by another one.
        ("socks5", "socks5", "site.test", ""),
        (
            "http_proxy",
            "http_proxy",
            "127.0.0.1",
            ", sni = \"site.test\"",
        ),
    ] {
        let dir = tempfile::tempdir().expect("directory");
        let made = rcgen::generate_simple_self_signed(["site.test".to_owned()]);
        let made = made.expect("certificate");
        let write = |file: &str, text: String| {
            std::fs::write(dir.path().join(file), text).expect("write");
        };
        write("site.pem", made.cert.pem());
        write("site.key", made.signing_key.serialize_pem());
        let file = LogFile::open(dir.path());
        let certificate = "[certificates.site]\ncert = \"site.pem\"\nkey = \"site.key\"\n";
        let tls = format!("{}\ntls = {{ certificates = [\"site\"] }}", far(speaks));
        let text = format!("{}{certificate}", listeners(&tls));
        let server = chain(&text, dir.path(), &file, |far| {
            let address = format!("{host}:{}", far.port());
            let tls = format!("tls = {{ ca = \"site.pem\"{sni} }}");
            office(dir.path(), protocol, &address, &tls)
        })
        .await;
        let (mut stream, reply) = ask(&server, &written(greets)).await;
        assert_eq!(reply, 0);
        assert_eq!(rest(&mut stream).await, b"220 hello");
        drop(stream);

        let mut stream = connect(addr(&server, "near").await).await;
        let request = format!(
            "GET http://site.test:{}/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n",
            web.port()
        );
        stream.write_all(request.as_bytes()).await.expect("send");
        let answer = String::from_utf8(rest(&mut stream).await).expect("text");
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(answer.ends_with("web"), "{answer}");
        let lines = file.lines(4).await;
        assert_eq!(line(&lines, "far")["tls"], "TLSv1.3");
        assert!(
            lines.iter().all(|line| line["error"].is_null()),
            "{lines:?}"
        );

        // Datagrams would not be encrypted.
        let client = Client::new(addr(&server, "near").await).await;
        client.send(&written(greets), b"ping").await;
        assert_eq!(client.receive(MOMENT).await, None);
        let lines = file.lines(5).await;
        assert_eq!(
            (&lines[4]["status"], &lines[4]["error"]),
            (&403.into(), &"the outbound takes no datagrams".into())
        );
    }
}

/// Datagrams go through a port that the other proxy opens for the client, and what comes back
/// counts for the destination that the client asked for, also if it knows only its name.
#[tokio::test]
async fn sends_datagrams_through_other_proxies() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (one, two) = (mirror("127.0.0.1:0").await, mirror("127.0.0.1:0").await);
    let text = listeners(&far("socks5"));
    let server = chain(&text, dir.path(), &file, |far| {
        office(dir.path(), "socks5", &far.to_string(), "")
    })
    .await;
    let mut client = Client::new(addr(&server, "near").await).await;
    let to = named("Site.Test", one.port());
    // They wait while the way is opened, for whomever they are.
    for payload in [b"one", b"two", b"six"] {
        client.send(&to, payload).await;
    }
    client.send(&written(two), b"").await;
    let mut answers = Vec::new();
    for _ in 0..4 {
        let answer = client.receive(LIMIT).await.expect("an answer");
        let text = answer.rsplit(|&byte| byte == b' ').next();
        answers.push(String::from_utf8_lossy(text.expect("text")).into_owned());
    }
    answers.sort();
    assert_eq!(answers, ["", "one", "six", "two"]);
    let seen = client.ask(&to, one, b"").await;
    assert_eq!(client.ask(&written(two), two, &[7; 9000]).await, seen);
    // Others reach the client as well.
    let stranger = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let sent = stranger.send_to(b"hello", ("127.0.0.1", seen)).await;
    sent.expect("send");
    let from = written(stranger.local_addr().expect("local address"));
    let got = client.receive(LIMIT).await.expect("a datagram");
    assert_eq!(got, [&from[..], b"hello"].concat());

    client.control.shutdown().await.expect("shutdown");
    assert!(rest(&mut client.control).await.is_empty());
    let lines = file.lines(4).await;
    let mut near: Vec<_> = lines.iter().filter(|l| l["listener"] == "near").collect();
    near.sort_by_key(|line| line["request_bytes"].as_u64());
    let prefix = seen.to_string().len() as u64 + 1;
    for (line, uri, up, down) in [
        (
            near[0],
            format!("site.test:{}", one.port()),
            9,
            9 + 4 * prefix,
        ),
        (near[1], two.to_string(), 9000, 9000 + 2 * prefix),
    ] {
        assert_eq!(
            (&line["uri"], &line["upstream"]),
            (&uri.into(), &"office".into())
        );
        assert_eq!(
            (&line["status"], &line["error"]),
            (&200.into(), &Value::Null)
        );
        assert_eq!(
            (&line["request_bytes"], &line["response_bytes"]),
            (&up.into(), &down.into()),
        );
    }
}

/// When the other proxy ends the way, the next datagram opens another one, and when there is no
/// way, that is tried again after a while.
#[tokio::test]
async fn opens_the_way_for_datagrams_again() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let mirror = mirror("127.0.0.1:0").await;
    // A proxy that opens a port for datagrams and hangs up as soon as it is told to.
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let far = proxy.local_addr().expect("local address");
    let (hang_up, mut told) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = proxy.accept().await {
            let relay = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            let port = written(relay.local_addr().expect("local address"));
            let mut message = [0; 10];
            stream.read_exact(&mut message[..4]).await.expect("methods");
            stream.write_all(&[5, 0]).await.expect("send");
            stream.read_exact(&mut message).await.expect("request");
            assert_eq!(message, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let reply = [&[5, 0, 0], &port[..]].concat();
            stream.write_all(&reply).await.expect("send");
            let mut buffer = [0; 256];
            loop {
                tokio::select! {
                    received = relay.recv_from(&mut buffer) => {
                        let (length, from) = received.expect("receive");
                        relay.send_to(&buffer[..length], from).await.expect("send");
                    }
                    _ = told.recv() => break,
                }
            }
        }
    });
    let text = listeners(&self::far("socks5"));
    let server = chain(&text, dir.path(), &file, |_| {
        office(dir.path(), "socks5", &far.to_string(), "")
    })
    .await;
    let client = Client::new(addr(&server, "near").await).await;
    let to = written(mirror);
    for round in 0..2 {
        client.send(&to, b"ping").await;
        let answer = client.receive(LIMIT).await.expect("an answer");
        assert_eq!(answer, [&to[..], b"ping"].concat());
        hang_up.send(()).await.expect("there");
        let lines = file.lines(round + 1).await;
        assert_eq!(lines[round]["error"], "the next proxy closed the way");
    }

    // Nobody there: one line, whatever else comes, until it is tried again.
    let nobody = closed().await.to_string();
    let more = office(dir.path(), "socks5", &nobody, "");
    apply(&server, &format!("{text}\n{more}")).await;
    for _ in 0..3 {
        client.send(&to, b"ping").await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let lines = file.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[2]["status"], 502, "{}", lines[2]);
}

/// Connections may come from a certain address of this machine, and get nowhere if it does not
/// have it.
#[tokio::test]
async fn connects_from_certain_addresses() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (echo, mirror) = (echo().await, mirror("127.0.0.1:0").await);
    let config = |bind: &str| {
        format!(
            "[listeners.near]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"mixed\"\n\
             proxy = {{ private_networks = true }}\n{}\n\
             [outbounds.own]\nprotocol = \"direct\"\nbind = [\"{bind}\"]\n\
             [rules.all]\noutbound = \"own\"\n",
            consumer("alice", "")
        )
    };
    let server = start(&config("127.0.0.1"), dir.path(), Some(file.log.clone())).await;
    let (mut stream, reply) = ask(&server, &written(echo)).await;
    assert_eq!(reply, 0);
    assert_eq!(exchange(&mut stream, b"ping", 4).await, b"ping");
    drop(stream);
    let client = Client::new(addr(&server, "near").await).await;
    client.ask(&written(mirror), mirror, b"ping").await;
    drop(client);
    let lines = file.lines(2).await;
    assert!(
        lines.iter().all(|line| line["upstream"] == "own"),
        "{lines:?}"
    );

    // An address of another machine.
    apply(&server, &config("192.0.2.1")).await;
    let (_, reply) = ask(&server, &written(echo)).await;
    assert_eq!(reply, 1);
    let client = Client::new(addr(&server, "near").await).await;
    client.send(&written(mirror), b"ping").await;
    assert_eq!(client.receive(MOMENT).await, None);
    let lines = file.lines(4).await;
    assert!(
        lines[2..].iter().all(|line| line["status"] == 502),
        "{lines:?}"
    );
}
