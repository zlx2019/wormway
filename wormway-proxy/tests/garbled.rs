//! Integration tests of the proxies with clients that say anything at all: none of them brings
//! anything down, or is served for longer than it is there.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use wormway_runtime::Server;
use wormway_testing::garbled;

use crate::common::{LIMIT, addr, connect, consumer, echo, exchange, start};
use crate::datagrams::{Client, MOMENT, mirror, named, written};

/// How long clients wait for an answer.
const PATIENCE: Duration = Duration::from_millis(20);
/// How many clients there are at once.
const CLIENTS: usize = 64;
/// How many tasks have panicked.
static PANICS: AtomicUsize = AtomicUsize::new(0);

/// Counts the panics from now on, of whatever thread.
fn count_panics() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        report(panic);
    }));
}

/// Starts a name server that knows no name, so that no question leaves this machine.
async fn name_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let address = socket.local_addr().expect("local address");
    tokio::spawn(async move {
        let mut message = [0; 1500];
        while let Ok((length, from)) = socket.recv_from(&mut message).await {
            // An answer, to a question that asked for recursion, about a name that is not there.
            message[2..4].copy_from_slice(&[0x81, 0x83]);
            let _ = socket.send_to(&message[..length], from).await;
        }
    });
    address
}

/// Starts a proxy for `site.test` at `port` and nowhere else: `open` lets everyone in, and
/// `mixed` those who sign in.
async fn proxies(port: u16) -> Server {
    let names = name_server().await;
    let text = format!(
        r#"[dns]
        servers = ["{names}"]
        hosts = {{ "site.test" = ["127.0.0.1"] }}
        [listeners.open]
        listen = ["127.0.0.1:0"]
        protocol = "mixed"
        proxy = {{ auth = false, private_networks = true }}
        [listeners.mixed]
        listen = ["127.0.0.1:0"]
        protocol = "mixed"
        proxy = {{ private_networks = true }}
        [rules.site]
        priority = 1
        match = {{ domains = ["site.test"], ports = [{port}] }}
        outbound = "direct"
        [rules.others]
        outbound = "block"
        {}"#,
        consumer("alice", "")
    );
    let dir = tempfile::tempdir().expect("directory");
    start(&text, dir.path(), None).await
}

/// Sends `message` to `proxy` and returns what comes back. After a while without an answer the
/// client leaves: without a word if it `breaks_off`, otherwise it has nothing more to say and
/// waits until the proxy lets go as well.
async fn talk(proxy: SocketAddr, message: Vec<u8>, breaks_off: bool) -> Vec<u8> {
    let (mut stream, mut answer) = (connect(proxy).await, Vec::new());
    let talk = async {
        // It may let go before all of it is there.
        let _ = stream.write_all(&message).await;
        if breaks_off {
            let _ = tokio::time::timeout(PATIENCE, stream.read_to_end(&mut answer)).await;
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

/// Clients may send anything over their connections, to proxies that let everyone in and to
/// others: each one that has nothing more to say is let go, and the next one gets what it wants.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn puts_up_with_any_client() {
    count_panics();
    let port = echo().await.port();
    let server = proxies(port).await;
    let site = named("site.test", port);
    let http = |start: &str, more: &str| {
        let sign_in = "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0";
        format!("{start} HTTP/1.1\r\nHost: site.test:{port}\r\n{sign_in}\r\n{more}").into_bytes()
    };
    let messages = [
        [b"\x05\x01\x00\x05\x01\x00", &site[..], b"early"].concat(),
        [
            b"\x05\x02\x00\x02\x01\x05alice\x06secret\x05\x01\x00",
            &site[..],
            b"early",
        ]
        .concat(),
        b"\x05\x01\x00\x05\x03\x00\x01\0\0\0\0\0\0".to_vec(),
        http(&format!("CONNECT site.test:{port}"), "\r\nearly"),
        http(
            &format!("GET http://site.test:{port}/a?b"),
            "Connection: close\r\n\r\n",
        ),
        http(
            &format!("POST http://site.test:{port}/"),
            "Transfer-Encoding: chunked\r\nTrailer: X\r\n\r\n5\r\nhello\r\n0\r\nX: y\r\n\r\n",
        ),
        http("OPTIONS *", "Content-Length: 5\r\nUpgrade: x\r\n\r\nhello"),
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec(),
    ];
    for (listener, count) in [("open", 2000), ("mixed", 400)] {
        let proxy = addr(&server, listener).await;
        let (mut clients, mut passed_on) = (JoinSet::new(), 0);
        let mut messages = garbled(&messages, count).enumerate();
        loop {
            if clients.len() < CLIENTS
                && let Some((index, message)) = messages.next()
            {
                clients.spawn(talk(proxy, message, index % 4 > 0));
            } else if let Some(answer) = clients.join_next().await {
                let answer = answer.expect("done");
                let says = |text: &[u8]| answer.windows(text.len()).any(|part| part == text);
                let connected = says(b"\x05\0\0\x01") || says(b"200 OK") || says(b"502 ");
                passed_on += usize::from(connected);
            } else {
                break;
            }
        }
        assert!(passed_on > count / 50, "{listener}: {passed_on}");
    }
    let mut client = connect(addr(&server, "open").await).await;
    let request = [b"\x05\x01\x00\x05\x01\x00", &site[..], b"ping"].concat();
    let answer = [&b"\x05\x00\x05\x00\x00\x01\0\0\0\0\0\0"[..], b"ping"].concat();
    let answered = exchange(&mut client, &request, answer.len()).await;
    assert_eq!(answered, answer);
    assert_eq!(PANICS.load(Ordering::Relaxed), 0);
}

/// Clients may send any datagrams, without an end to the port that they have.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn puts_up_with_any_datagram() {
    count_panics();
    let mirror = mirror("127.0.0.1:0").await;
    let server = proxies(mirror.port()).await;
    let site = named("site.test", mirror.port());
    let client = Client::open(addr(&server, "open").await).await;
    let datagrams = [
        [&[0, 0, 0], &site[..], b"ping"].concat(),
        [&[0, 0, 0], &written(mirror)[..], b"ping"].concat(),
        [&[0, 0, 1], &site[..], b"ping"].concat(),
    ];
    for (index, datagram) in garbled(&datagrams, 3000).enumerate() {
        let sent = client.socket.send_to(&datagram, client.port).await;
        sent.expect("send");
        if index % 64 == 0 {
            // No more than the system has room for.
            tokio::task::yield_now().await;
        }
    }
    while client.receive(MOMENT).await.is_some() {}
    client.ask(&site, mirror, b"still there").await;
    assert_eq!(PANICS.load(Ordering::Relaxed), 0);
}
