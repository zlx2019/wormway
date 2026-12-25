//! Integration tests of the outbounds: rules that send connections and datagrams through another
//! proxy, which is a second listener of the same server here.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;
#[allow(dead_code, reason = "the clients with TLS are outbounds here")]
#[path = "common/tls.rs"]
mod tls;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use wormway_protocols::shadowsocks::{Key, Method};
use wormway_runtime::Server;
use wormway_testing::closed_port;

use crate::common::{LIMIT, addr, apply, connect, consumer, echo, exchange, rest, serve, start};
use crate::datagrams::{Client, MOMENT, mirror, named, written};
use crate::log_file::LogFile;
use crate::tls::certificate;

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
    let nobody = closed_port();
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
    let nobody = closed_port().to_string();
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

/// Another proxy that encrypts, and the outbound that leads there.
struct Hop {
    /// What the logs call its protocol.
    protocol: &'static str,
    /// The settings of the listener `far`.
    far: String,
    /// Those of the outbound `office`, besides its address.
    office: String,
}

impl Hop {
    /// One of each kind, with their certificate in `dir`. They let `office` in, whose password is
    /// `through`.
    fn all(dir: &Path) -> Vec<Self> {
        certificate(dir);
        let method = Method::Blake3Aes256Gcm;
        let keys = ["server", "through"].map(|text| Key::of_user(method, text));
        let [server, user] = &keys;
        let site = CertificateDer::from_pem_file(dir.join("site.pem")).expect("the certificate");
        let pin = wormway_tls::fingerprint(&site);
        vec![
            Self {
                protocol: "Shadowsocks",
                far: format!(
                    "protocol = \"shadowsocks\"\n\
                     shadowsocks = {{ method = \"{method}\", key = \"{server}\" }}\n"
                ),
                office: format!(
                    "protocol = \"shadowsocks\"\nmethod = \"{method}\"\n\
                     password = \"{server}:{user}\"\n"
                ),
            },
            Self {
                protocol: "Shadowsocks",
                far: "protocol = \"shadowsocks\"\nshadowsocks = { method = \"aes-128-gcm\" }\n"
                    .to_owned(),
                office: "protocol = \"shadowsocks\"\nmethod = \"aes-128-gcm\"\n\
                         password = \"through\"\n"
                    .to_owned(),
            },
            Self {
                protocol: "Trojan",
                far: "protocol = \"trojan\"\ntls = { certificates = [\"site\"] }\n".to_owned(),
                office: "protocol = \"trojan\"\npassword = \"through\"\n\
                         tls = { sni = \"site.test\", ca = \"site.pem\" }\n"
                    .to_owned(),
            },
            Self {
                protocol: "VLESS",
                far: "protocol = \"vless\"\ntls = { certificates = [\"site\"] }\n".to_owned(),
                office: format!(
                    "protocol = \"vless\"\npassword = \"through\"\ntls = {{ pins = [\"{pin}\"] }}\n"
                ),
            },
            Self {
                protocol: "Hysteria2",
                far: "protocol = \"hysteria2\"\ntls = { certificates = [\"site\"] }\n".to_owned(),
                office: format!(
                    "protocol = \"hysteria2\"\npassword = \"office:through\"\n\
                     tls = {{ pins = [\"{pin}\"] }}\n"
                ),
            },
            Self {
                protocol: "Hysteria2",
                far: "protocol = \"hysteria2\"\ntls = { certificates = [\"site\"] }\n\
                      hysteria2 = { salamander = \"noise\", max_receive = \"80MiB\" }\n"
                    .to_owned(),
                office: "protocol = \"hysteria2\"\npassword = \"through\"\n\
                         tls = { sni = \"site.test\", ca = \"site.pem\" }\n\
                         hysteria2 = { salamander = \"noise\", send = \"100MiB\", receive = \"100MiB\" }\n"
                    .to_owned(),
            },
        ]
    }

    /// Starts a server with both proxies, whose files are in `dir` and which writes to `file`.
    async fn start(&self, dir: &Path, file: &LogFile) -> Server {
        let text = format!(
            "[certificates.site]\ncert = \"site.pem\"\nkey = \"site.key\"\n\
             [listeners.near]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"mixed\"\n\
             [listeners.far]\nlisten = [\"127.0.0.1:0\"]\n{}proxy = {{ private_networks = true }}\n\
             [consumers.office]\npassword = \"through\"\n{}",
            self.far,
            consumer("alice", "")
        );
        chain(&text, dir, file, |far| {
            format!(
                "[outbounds.office]\naddress = \"{far}\"\n{}\
                 [rules.away]\nmatch = {{ listeners = [\"near\"] }}\noutbound = \"office\"\n",
                self.office
            )
        })
        .await
    }
}

/// Connections go through proxies that encrypt as through any others, also when the destination
/// speaks first, and those know who is there.
#[tokio::test]
async fn connects_through_encrypted_proxies() {
    let echo = echo().await;
    let greeter = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let greets = greeter.local_addr().expect("local address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = greeter.accept().await {
            let _ = stream.write_all(b"220 hello").await;
        }
    });
    let dir = tempfile::tempdir().expect("directory");
    for (index, hop) in Hop::all(dir.path()).into_iter().enumerate() {
        let logs = dir.path().join(index.to_string());
        std::fs::create_dir(&logs).expect("directory");
        let file = LogFile::open(&logs);
        let server = hop.start(dir.path(), &file).await;
        let (mut stream, reply) = ask(&server, &named("Site.Test", echo.port())).await;
        assert_eq!(reply, 0);
        assert_eq!(exchange(&mut stream, b"ping", 4).await, b"ping");
        let much = vec![7; 1_000_000];
        let (mut reader, mut writer) = stream.split();
        let mut got = vec![0; much.len()];
        let both = async { tokio::join!(writer.write_all(&much), reader.read_exact(&mut got)) };
        let (sent, received) = tokio::time::timeout(LIMIT, both).await.expect("in time");
        assert!(sent.is_ok() && received.is_ok() && got == much);
        stream.shutdown().await.expect("shutdown");
        assert!(rest(&mut stream).await.is_empty());
        let (mut stream, _) = ask(&server, &written(greets)).await;
        assert_eq!(rest(&mut stream).await, b"220 hello");
        drop(stream);

        let lines = file.lines(4).await;
        let far = addr(&server, "far").await.to_string();
        let named = format!("site.test:{}", echo.port());
        for (listener, protocol, consumer, target) in [
            ("near", "SOCKS5", "alice", &far),
            ("far", hop.protocol, "office", &echo.to_string()),
        ] {
            let line = line(&lines, listener);
            assert_eq!(
                (&line["protocol"], &line["consumer"]),
                (&protocol.into(), &consumer.into())
            );
            assert_eq!(
                (&line["uri"], &line["target"]),
                (&named.as_str().into(), &target.as_str().into())
            );
            assert_eq!(
                (&line["request_bytes"], &line["response_bytes"]),
                (&1_000_004.into(), &1_000_004.into())
            );
        }
        assert!(
            lines.iter().all(|line| line["error"].is_null()),
            "{lines:?}"
        );
    }
}

/// Datagrams go through proxies that encrypt, wherever they are for, and what comes back counts for
/// the destination that the client asked for.
#[tokio::test]
async fn sends_datagrams_through_encrypted_proxies() {
    let (one, two) = (mirror("127.0.0.1:0").await, mirror("127.0.0.1:0").await);
    let dir = tempfile::tempdir().expect("directory");
    for (index, hop) in Hop::all(dir.path()).into_iter().enumerate() {
        let logs = dir.path().join(index.to_string());
        std::fs::create_dir(&logs).expect("directory");
        let file = LogFile::open(&logs);
        let server = hop.start(dir.path(), &file).await;
        let client = Client::new(addr(&server, "near").await).await;
        let to = named("Site.Test", one.port());
        let seen = client.ask(&to, one, b"hello").await;
        assert_eq!(client.ask(&written(two), two, &[7; 8000]).await, seen);
        assert_eq!(client.ask(&to, one, b"").await, seen);
        for payload in [b"a", b"b", b"c"] {
            client.send(&to, payload).await;
        }
        for _ in 0..3 {
            client.receive(LIMIT).await.expect("an answer");
        }
        drop(client);
        let lines = file.lines(2).await;
        let near = lines.iter().filter(|line| line["listener"] == "near");
        let mut uris: Vec<_> = near.map(|line| line["uri"].clone()).collect();
        uris.sort_by_key(ToString::to_string);
        let mut expected = [format!("site.test:{}", one.port()), two.to_string()];
        expected.sort();
        assert_eq!(uris, expected, "{}", hop.protocol);
    }
}

/// Servers that are not the right one, and that do not let anybody in, are told in the log.
#[tokio::test]
async fn tells_encrypted_proxies_that_fail() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let mut hops = Hop::all(dir.path()).into_iter();
    let mut hop = hops.find(|hop| hop.protocol == "VLESS").expect("one");
    let pinned = hop.office.clone();
    let pin = pinned.split('"').find(|text| text.starts_with("sha256:"));
    let pin = pin.expect("a fingerprint").to_owned();
    hop.office = pinned.replace(&pin, &format!("sha256:{}", "00".repeat(32)));
    let server = hop.start(dir.path(), &file).await;
    let (_, reply) = ask(&server, &written(echo)).await;
    assert_eq!(reply, 1);
    let line = &file.lines(1).await[0];
    let error = line["error"].as_str().expect("why");
    assert!(error.ends_with(&pin), "{error}");
    drop(server);

    hop.office = pinned.replace("through", "nobody");
    let server = hop.start(dir.path(), &file).await;
    let (mut stream, reply) = ask(&server, &written(echo)).await;
    assert_eq!(reply, 0, "nothing is known yet");
    stream.write_all(b"ping").await.expect("send");
    assert!(rest(&mut stream).await.is_empty());
    drop(stream);
    let lines = file.lines(3).await;
    let near = lines[1..].iter().find(|line| line["listener"] == "near");
    let error = near.expect("a line")["error"].as_str().expect("why");
    assert_eq!(error, "upstream: the server has left without an answer");
}

/// What goes to proxies that look like a web server is TLS without any settings for it, and offers
/// the protocols that browsers do.
#[tokio::test]
async fn looks_like_a_browser() {
    let dir = tempfile::tempdir().expect("directory");
    for protocol in ["trojan", "vless"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("local address");
        let text = format!(
            "[listeners.near]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"mixed\"\nproxy = {{ auth = false }}\n\
             [outbounds.office]\nprotocol = \"{protocol}\"\naddress = \"{address}\"\npassword = \"through\"\n\
             [rules.away]\noutbound = \"office\"\n"
        );
        let server = start(&text, dir.path(), None).await;
        let mut client = connect(addr(&server, "near").await).await;
        assert_eq!(exchange(&mut client, &[5, 1, 0], 2).await, [5, 0]);
        let request = [&[5, 1, 0], &named("site.test", 80)[..]].concat();
        client.write_all(&request).await.expect("send");
        let accepted = tokio::time::timeout(LIMIT, listener.accept()).await;
        let (mut stream, _) = accepted.expect("in time").expect("accept");
        let mut start = [0; 5];
        let reading = tokio::time::timeout(LIMIT, stream.read_exact(&mut start));
        reading.await.expect("in time").expect("a record");
        let [22, 3, _, high, low] = start else {
            panic!("no handshake: {start:?}");
        };
        let mut hello = vec![0; usize::from(u16::from_be_bytes([high, low]))];
        let reading = tokio::time::timeout(LIMIT, stream.read_exact(&mut hello));
        reading.await.expect("in time").expect("a record");
        let offered = b"\x02h2\x08http/1.1";
        assert!(
            hello.windows(offered.len()).any(|part| part == offered),
            "{protocol}"
        );
    }
}

/// What goes out through an outbound that leads back to where it comes from is stopped after one
/// round, whatever it is, and however many outbounds there are in between.
#[tokio::test]
async fn stops_going_round_in_circles() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let key = Key::of_user(Method::default(), "key");
    let text = format!(
        "[listeners.one]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"mixed\"\nproxy = {{ auth = false }}\n\
         [listeners.two]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"shadowsocks\"\n\
         shadowsocks = {{ key = \"{key}\" }}\nproxy = {{ auth = false }}\n"
    );
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let (one, two) = (addr(&server, "one").await, addr(&server, "two").await);
    let more = format!(
        "[outbounds.to-one]\nprotocol = \"socks5\"\naddress = \"{one}\"\n\
         [outbounds.to-two]\nprotocol = \"shadowsocks\"\naddress = \"{two}\"\npassword = \"{key}\"\n\
         [rules.a]\nmatch = {{ listeners = [\"one\"] }}\noutbound = \"to-two\"\n\
         [rules.b]\nmatch = {{ listeners = [\"two\"] }}\noutbound = \"to-one\"\n"
    );
    apply(&server, &format!("{text}{more}")).await;

    let mut stream = connect(one).await;
    assert_eq!(exchange(&mut stream, &[5, 1, 0], 2).await, [5, 0]);
    let request = [&[5, 1, 0], &named("site.test", 80)[..]].concat();
    // The first one does not know yet.
    assert_eq!(exchange(&mut stream, &request, 10).await[1], 0);
    stream.write_all(b"ping").await.expect("send");
    assert!(rest(&mut stream).await.is_empty());
    drop(stream);
    let lines = file.lines(3).await;
    assert_eq!(lines.len(), 3, "one round and a step: {lines:?}");
    let told = |line: &Value| {
        line["error"]
            .as_str()
            .is_some_and(|e| e.contains("leads back here"))
    };
    assert_eq!(
        lines.iter().filter(|line| told(line)).count(),
        1,
        "{lines:?}"
    );

    let client = Client::open(one).await;
    client.send(&named("site.test", 53), b"ping").await;
    assert_eq!(client.receive(MOMENT).await, None);
    drop(client);
    // There was no other round. The session with the second one stays for a while.
    let lines = file.lines(5).await;
    assert_eq!(lines.len(), 5, "{lines:?}");
    let datagrams = lines.iter().filter(|line| line["method"] == "UDP");
    assert_eq!(datagrams.filter(|line| told(line)).count(), 1, "{lines:?}");
}

/// The same holds for outbounds that share a connection for everything.
#[tokio::test]
async fn stops_circles_of_shared_connections() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (certificates, _) = certificate(dir.path());
    let listener = |name: &str| {
        format!(
            "[listeners.{name}]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"hysteria2\"\n\
             tls = {{ certificates = [\"site\"] }}\nproxy = {{ private_networks = true }}\n"
        )
    };
    let text = format!(
        "{certificates}[listeners.near]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"mixed\"\n\
         proxy = {{ auth = false }}\n{}{}[consumers.office]\npassword = \"through\"\n",
        listener("one"),
        listener("two")
    );
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let (one, two) = (addr(&server, "one").await, addr(&server, "two").await);
    let outbound = |name: &str, address: SocketAddr| {
        format!(
            "[outbounds.{name}]\nprotocol = \"hysteria2\"\naddress = \"{address}\"\n\
             password = \"through\"\ntls = {{ sni = \"site.test\", ca = \"site.pem\" }}\n"
        )
    };
    let echo = echo().await;
    let more = format!(
        "{}{}[rules.a]\nmatch = {{ ports = [{}] }}\noutbound = \"direct\"\npriority = 1\n\
         [rules.b]\nmatch = {{ listeners = [\"near\", \"two\"] }}\noutbound = \"to-one\"\n\
         [rules.c]\nmatch = {{ listeners = [\"one\"] }}\noutbound = \"to-two\"\n",
        outbound("to-one", one),
        outbound("to-two", two),
        echo.port()
    );
    apply(&server, &format!("{text}{more}")).await;

    let near = addr(&server, "near").await;
    for round in 1..3 {
        let mut stream = connect(near).await;
        assert_eq!(exchange(&mut stream, &[5, 1, 0], 2).await, [5, 0]);
        let request = [&[5, 1, 0], &named("site.test", 80)[..]].concat();
        // The first one does not know yet.
        assert_eq!(exchange(&mut stream, &request, 10).await[1], 0);
        assert!(rest(&mut stream).await.is_empty());
        drop(stream);
        let lines = file.lines(3 * round).await;
        assert_eq!(lines.len(), 3 * round, "one round and a step: {lines:?}");
        let told = lines.iter().filter(|line| {
            let error = line["error"].as_str();
            error.is_some_and(|error| error.contains("leads back here"))
        });
        assert_eq!(told.count(), round, "{lines:?}");
    }
}
