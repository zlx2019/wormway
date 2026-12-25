//! Integration tests of the SOCKS5 proxy: who may use it, where its clients get, and what the
//! access log says about it.

mod common;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;

use std::io::ErrorKind;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wormway_testing::closed_port;

use crate::common::{LIMIT, addr, apply, connect, consumer, echo, exchange, rest, start};
use crate::log_file::LogFile;

/// The messages of a client that signs in as alice.
const HELLO: &[u8] = &[5, 1, 2];
/// Alice's name and password.
const SIGN_IN: &[u8] = b"\x01\x05alice\x06secret";
/// The command that asks for a connection.
const CONNECT: u8 = 1;

/// A SOCKS5 proxy with the settings `proxy`, and with what else is in `more`.
fn config(proxy: &str, more: &str) -> String {
    format!(
        "[listeners.socks]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"socks5\"\n\
         proxy = {{ {proxy} }}\n{}\n{more}",
        consumer("alice", "")
    )
}

/// The request for `command` to `host`, a name, at `port`.
fn by_name(command: u8, host: &str, port: u16) -> Vec<u8> {
    let length = u8::try_from(host.len()).expect("a name that fits");
    let mut request = vec![5, command, 0, 3, length];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request
}

/// The request for a connection to `address`.
fn by_address(address: SocketAddr) -> Vec<u8> {
    let mut request = vec![5, CONNECT, 0];
    match address {
        SocketAddr::V4(v4) => {
            request.push(1);
            request.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            request.push(4);
            request.extend_from_slice(&v6.ip().octets());
        }
    }
    request.extend_from_slice(&address.port().to_be_bytes());
    request
}

/// Signs in as alice with `password`, and returns the connection with what the proxy says to it.
async fn sign_in(proxy: SocketAddr, password: &str) -> (TcpStream, u8) {
    let mut stream = connect(proxy).await;
    assert_eq!(exchange(&mut stream, HELLO, 2).await, [5, 2]);
    let length = u8::try_from(password.len()).expect("a password that fits");
    let mut message = b"\x01\x05alice".to_vec();
    message.push(length);
    message.extend_from_slice(password.as_bytes());
    let answer = exchange(&mut stream, &message, 2).await;
    assert_eq!(answer[0], 1);
    (stream, answer[1])
}

/// Signs in as alice, sends `request`, and returns the connection with the reply.
async fn ask(proxy: SocketAddr, request: &[u8]) -> (TcpStream, u8) {
    let (mut stream, status) = sign_in(proxy, "secret").await;
    assert_eq!(status, 0);
    let reply = exchange(&mut stream, request, 10).await;
    assert_eq!(reply[..1], [5]);
    assert_eq!(reply[2..], [0, 1, 0, 0, 0, 0, 0, 0]);
    (stream, reply[1])
}

/// Consumers get to names and addresses, and what they send and get is in the access log.
#[tokio::test]
async fn connects_consumers() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let text = config("private_networks = true", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let proxy = addr(&server, "socks").await;
    let requests = [
        by_address(echo),
        by_name(CONNECT, "Site.Test.", echo.port()),
        by_name(CONNECT, "127.0.0.1", echo.port()),
    ];
    for request in requests {
        let (mut stream, reply) = ask(proxy, &request).await;
        assert_eq!(reply, 0);
        assert_eq!(exchange(&mut stream, b"ping", 4).await, b"ping");
        stream.shutdown().await.expect("shutdown");
        assert!(rest(&mut stream).await.is_empty());
    }
    let lines = file.lines(3).await;
    let named = format!("site.test:{}", echo.port());
    let hosts = ["127.0.0.1", "site.test", "127.0.0.1"];
    for ((line, uri), host) in lines
        .iter()
        .zip([&echo.to_string(), &named, &echo.to_string()])
        .zip(hosts)
    {
        assert_eq!(line["protocol"], "SOCKS5", "{line}");
        assert_eq!(line["method"], "CONNECT", "{line}");
        assert_eq!(
            (&line["uri"], &line["host"]),
            (&uri.as_str().into(), &host.into())
        );
        assert_eq!(
            (&line["status"], &line["consumer"]),
            (&200.into(), &"alice".into())
        );
        assert_eq!(
            (&line["listener"], &line["upstream"]),
            (&"socks".into(), &"direct".into())
        );
        assert_eq!(line["target"], echo.to_string(), "{line}");
        assert_eq!(
            (&line["request_bytes"], &line["response_bytes"]),
            (&4.into(), &4.into())
        );
        assert!(line["error"].is_null() && line["route"].is_null(), "{line}");
    }
}

/// A server sees it when a client breaks off, so that it does not take what came for all of it.
/// Connections that are closed because nothing happens end like any other.
#[tokio::test]
async fn tells_servers_when_clients_break_off() {
    let dir = tempfile::tempdir().expect("directory");
    let text = config("private_networks = true, idle_timeout = \"1s\"", "");
    let server = start(&text, dir.path(), None).await;
    let proxy = addr(&server, "socks").await;
    let destination = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let request = by_address(destination.local_addr().expect("address"));
    for breaks_off in [false, true] {
        let (mut client, reply) = ask(proxy, &request).await;
        assert_eq!(reply, 0);
        client.write_all(b"half of it").await.expect("send");
        let (mut stream, _) = destination.accept().await.expect("accept");
        assert_eq!(exchange(&mut stream, b"", 10).await, b"half of it");
        if breaks_off {
            client.set_zero_linger().expect("linger");
            drop(client);
        }
        let end = tokio::time::timeout(LIMIT, stream.read(&mut [0])).await;
        let end = end.expect("in time").map_err(|error| error.kind());
        let expected = if breaks_off {
            Err(ErrorKind::ConnectionReset)
        } else {
            Ok(0)
        };
        assert_eq!(end, expected);
    }
}

/// The messages may come in any pieces, all at once with what is for the destination, or byte by
/// byte.
#[tokio::test]
async fn reads_messages_in_any_pieces() {
    let dir = tempfile::tempdir().expect("directory");
    let echo = echo().await;
    let server = start(&config("private_networks = true", ""), dir.path(), None).await;
    let proxy = addr(&server, "socks").await;
    let request = by_name(CONNECT, "site.test", echo.port());
    let messages = [HELLO, SIGN_IN, &request, b"early"].concat();
    let replies = [&[5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], b"early"].concat();

    let mut stream = connect(proxy).await;
    assert_eq!(
        exchange(&mut stream, &messages, replies.len()).await,
        replies
    );

    let mut stream = connect(proxy).await;
    stream.set_nodelay(true).expect("nodelay");
    for byte in &messages[..messages.len() - 1] {
        stream.write_all(&[*byte]).await.expect("send");
        tokio::task::yield_now().await;
    }
    assert_eq!(exchange(&mut stream, b"y", replies.len()).await, replies);
}

/// What clients may not reach, or what is not there, has a reply that says so.
#[tokio::test]
async fn tells_why_there_is_no_connection() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let (echo, closed) = (echo().await, closed_port());
    let rules = "[rules.mail]\nmatch = { ports = [25] }\noutbound = \"block\"\n";
    let text = config("private_networks = true", rules);
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let proxy = addr(&server, "socks").await;
    let unknown_address = [5, CONNECT, 0, 9];
    for (request, reply, status, error) in [
        (
            by_name(CONNECT, "site.test", 25),
            2,
            403,
            "blocked by a rule",
        ),
        (by_name(CONNECT, "nowhere.test", 80), 4, 502, "no such host"),
        (by_address(closed), 5, 502, "refused"),
        (
            by_name(CONNECT, "no host", 80),
            1,
            400,
            "no such host or port",
        ),
        (
            by_name(CONNECT, "site.test", 0),
            1,
            400,
            "no such host or port",
        ),
        (
            by_name(2, "site.test", echo.port()),
            7,
            501,
            "does not support",
        ),
        (unknown_address.to_vec(), 8, 400, "unknown kind of address"),
    ] {
        let (mut stream, got) = ask(proxy, &request).await;
        assert_eq!(got, reply, "{error}");
        assert!(rest(&mut stream).await.is_empty());
        let line = file.lines(1).await.pop().expect("a line");
        assert_eq!(line["status"], status, "{line}");
        assert!(
            line["error"].as_str().expect("why").contains(error),
            "{line}"
        );
        std::fs::write(dir.path().join("access.log"), "").expect("empty the log");
    }

    // Without private networks, this machine is out of reach, whatever it is called.
    apply(&server, &config("", "")).await;
    let proxy = addr(&server, "socks").await;
    for request in [
        by_address(echo),
        by_name(CONNECT, "site.test", echo.port()),
        by_address(
            format!("[::ffff:127.0.0.1]:{}", echo.port())
                .parse()
                .expect("address"),
        ),
        by_name(CONNECT, "10.0.0.1", 80),
        by_name(CONNECT, "0.0.0.0", echo.port()),
    ] {
        let (_, reply) = ask(proxy, &request).await;
        assert_eq!(reply, 2, "{request:?}");
    }
    let lines = file.lines(5).await;
    let refused = lines.iter().all(|line| line["status"] == 403);
    assert!(refused, "{lines:?}");
}

/// Clients without the right credentials get nothing; consumers that may not come in now get to
/// know once they have asked for something, as SOCKS5 has no other way.
#[tokio::test]
async fn keeps_strangers_out() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let text = config("private_networks = true", "");
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let proxy = addr(&server, "socks").await;
    let mut stream = connect(proxy).await;
    assert_eq!(exchange(&mut stream, &[5, 1, 0], 2).await, [5, 0xff]);
    assert!(rest(&mut stream).await.is_empty());
    let (mut stream, status) = sign_in(proxy, "guess").await;
    assert_eq!(status, 1);
    assert!(rest(&mut stream).await.is_empty());

    let request = by_address(echo);
    let bob = consumer("bob", "");
    apply(
        &server,
        &config("private_networks = true, consumers = [\"bob\"]", &bob),
    )
    .await;
    let proxy = addr(&server, "socks").await;
    assert_eq!(ask(proxy, &request).await.1, 2);
    let off = config("private_networks = true", "")
        .replace("[consumers.alice]", "[consumers.alice]\nenabled = false");
    apply(&server, &off).await;
    let proxy = addr(&server, "socks").await;
    assert_eq!(ask(proxy, &request).await.1, 2);

    let lines = file.lines(4).await;
    let told: Vec<_> = lines
        .iter()
        .map(|line| {
            (
                line["status"].clone(),
                line["consumer"].clone(),
                line["error"].clone(),
            )
        })
        .collect();
    let alice = serde_json::Value::from("alice");
    let none = serde_json::Value::Null;
    assert_eq!(
        told,
        [
            (407.into(), none.clone(), "no credentials".into()),
            (407.into(), none, "wrong password".into()),
            (
                403.into(),
                alice.clone(),
                "the consumer may not use this proxy".into()
            ),
            (403.into(), alice, "consumer turned off".into()),
        ]
    );
}

/// Without `auth`, clients need not say who they are, and may say what they like.
#[tokio::test]
async fn lets_everyone_in_without_auth() {
    let dir = tempfile::tempdir().expect("directory");
    let echo = echo().await;
    let text = config("auth = false, private_networks = true", "");
    let server = start(&text, dir.path(), None).await;
    let proxy = addr(&server, "socks").await;
    let request = by_address(echo);
    for (hello, method) in [(&[5, 2, 2, 0][..], 0), (&[5, 1, 0], 0), (&[5, 1, 2], 2)] {
        let mut stream = connect(proxy).await;
        assert_eq!(exchange(&mut stream, hello, 2).await, [5, method]);
        if method == 2 {
            let anyone = b"\x01\x04anne\x05wrong";
            assert_eq!(exchange(&mut stream, anyone, 2).await, [1, 0]);
        }
        assert_eq!(exchange(&mut stream, &request, 10).await[..2], [5, 0]);
        assert_eq!(exchange(&mut stream, b"ping", 4).await, b"ping");
    }
    let mut stream = connect(proxy).await;
    assert_eq!(exchange(&mut stream, &[5, 1, 9], 2).await, [5, 0xff]);
}

/// The quota of a consumer holds for its connections, and those of consumers that may not come
/// in any longer end.
#[tokio::test]
async fn ends_connections_of_consumers_that_may_not_go_on() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let with = |more: &str| {
        let alice = format!("[consumers.alice]\n{more}");
        config("private_networks = true", "").replace("[consumers.alice]", &alice)
    };
    let quota = with("quota = { traffic = \"1000B\" }");
    let server = start(&quota, dir.path(), Some(file.log.clone())).await;
    let proxy = addr(&server, "socks").await;
    let (mut stream, reply) = ask(proxy, &by_address(echo)).await;
    assert_eq!(reply, 0);
    // The bytes count both ways.
    assert_eq!(exchange(&mut stream, &[7; 500], 500).await, [7; 500]);
    stream.write_all(b"more").await.expect("send");
    assert!(rest(&mut stream).await.is_empty());
    assert_eq!(ask(proxy, &by_address(echo)).await.1, 2);

    apply(&server, &with("")).await;
    let (mut stream, reply) = ask(proxy, &by_address(echo)).await;
    assert_eq!(reply, 0);
    apply(&server, &with("enabled = false")).await;
    assert!(rest(&mut stream).await.is_empty());

    let lines = file.lines(3).await;
    let told: Vec<_> = lines
        .iter()
        .map(|line| (line["status"].clone(), line["error"].clone()))
        .collect();
    assert_eq!(
        told,
        [
            (200.into(), "traffic quota used up".into()),
            (429.into(), "traffic quota used up".into()),
            (
                200.into(),
                "the consumer may not be connected any longer".into()
            ),
        ]
    );
}

/// Whoever only connects, or speaks something else, leaves the proxy as it was.
#[tokio::test]
async fn puts_up_with_other_clients() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let server = start(&config("", ""), dir.path(), Some(file.log.clone())).await;
    let proxy = addr(&server, "socks").await;
    drop(connect(proxy).await);
    let mut stream = connect(proxy).await;
    stream
        .write_all(b"GET / HTTP/1.1\r\n\r\n")
        .await
        .expect("send");
    assert!(rest(&mut stream).await.is_empty());
    let mut stream = connect(proxy).await;
    stream.write_all(&[5]).await.expect("send");
    stream.shutdown().await.expect("shutdown");
    let mut answer = Vec::new();
    let read = tokio::time::timeout(LIMIT, stream.read_to_end(&mut answer));
    let _ = read.await.expect("in time");
    assert!(answer.is_empty());
    let lines = file.lines(2).await;
    let told: Vec<_> = lines.iter().map(|line| line["status"].clone()).collect();
    assert_eq!(told, [400, 499]);
}
