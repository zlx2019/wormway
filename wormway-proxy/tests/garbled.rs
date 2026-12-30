//! Integration tests of the proxies with clients that say anything at all: none of them brings
//! anything down, or is served for longer than it is there.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;
#[path = "common/quic.rs"]
mod quic;
#[path = "common/tls.rs"]
#[allow(dead_code, reason = "these clients come over QUIC")]
mod tls;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio_rustls::rustls::RootCertStore;
use wormway_protocols::hysteria2::Answer;
use wormway_quic::Stream;
use wormway_runtime::Server;
use wormway_testing::{closed_port, garbled};

use crate::common::{LIMIT, addr, connect, consumer, echo, exchange, start};
use crate::datagrams::{Client, MOMENT, mirror, named, written};
use crate::quic::{Visitor, dial};
use crate::tls::certificate;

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

/// Starts a proxy for `site.test` at `port` and nowhere else: `open` lets everyone in, `mixed` and
/// `hysteria` those who sign in. Returns the certificates that clients take as well.
async fn proxies(port: u16) -> (Server, RootCertStore) {
    let names = name_server().await;
    let dir = tempfile::tempdir().expect("directory");
    let (certificates, roots) = certificate(dir.path());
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
        [listeners.hysteria]
        listen = ["127.0.0.1:0"]
        protocol = "hysteria2"
        tls = {{ certificates = ["site"] }}
        proxy = {{ private_networks = true }}
        [rules.site]
        priority = 1
        match = {{ domains = ["site.test"], ports = [{port}] }}
        outbound = "direct"
        [rules.others]
        outbound = "block"
        {}
        {certificates}"#,
        consumer("alice", "")
    );
    (start(&text, dir.path(), None).await, roots)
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
    let (server, _) = proxies(port).await;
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
        assert!(passed_on > count / 100, "{listener}: {passed_on}");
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
    let (server, _) = proxies(mirror.port()).await;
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

/// Returns the first datagram of a client that connects.
async fn first_datagram(roots: &RootCertStore) -> Vec<u8> {
    let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let address = server.local_addr().expect("local address");
    let mut datagram = vec![0; 1500];
    let (length, _) = tokio::select! {
        received = server.recv_from(&mut datagram) => received.expect("receive"),
        _ = dial(address, roots, "") => unreachable!("nobody answers"),
    };
    datagram.truncate(length);
    datagram
}

/// Says nothing but `request` on `stream`, and returns what comes back until that ends in one way or
/// another.
async fn say(mut stream: Stream, request: &[u8]) -> Vec<u8> {
    let mut answer = Vec::new();
    let talk = async {
        let _ = stream.write_all(request).await;
        let _ = stream.shutdown().await;
        let _ = stream.read_to_end(&mut answer).await;
    };
    let done = tokio::time::timeout(LIMIT, talk).await;
    done.unwrap_or_else(|_| panic!("still there: {}", request.escape_ascii()));
    answer
}

/// Anything may arrive at the port of a listener over QUIC. Clients that connect may say anything
/// before they have signed in and afterwards, on streams and in datagrams, and each stream ends when
/// nothing more comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn puts_up_with_any_client_over_quic() {
    count_panics();
    let mirror = mirror(&closed_port().to_string()).await;
    let echo = tokio::net::TcpListener::bind(mirror).await.expect("bind");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    let (server, roots) = proxies(mirror.port()).await;
    let address = addr(&server, "hysteria").await;
    let noise = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let first = [first_datagram(&roots).await];
    for (index, datagram) in garbled(&first, 3000).enumerate() {
        noise.send_to(&datagram, address).await.expect("send");
        if index % 64 == 0 {
            tokio::task::yield_now().await;
        }
    }

    // A request for the page at `/`, and for a proxy.
    let requests = [
        b"\x01\x10\0\0\xd1\xd7\xc1\x50\x09site.test\0\x05hello".to_vec(),
        b"\x44\x01\x0csite.test:80\0hello".to_vec(),
    ];
    let settings = [b"\0\x04\x02\x33\x01".to_vec()];
    let garbled_settings = garbled(&settings, 500).enumerate();
    let mut answered = 0;
    for (request, (index, garbled)) in garbled(&requests, 500).zip(garbled_settings) {
        let stranger = dial(address, &roots, "").await;
        let (_, connection) = stranger.expect("connect");
        let settings = if index % 4 == 0 {
            &garbled
        } else {
            &settings[0]
        };
        // The connection may be closed at any time, and is if this stream ends.
        let mut control = connection.open_uni().await;
        if let Ok(control) = &mut control {
            let _ = control.write_all(settings).await;
        }
        if let Ok((send, receive)) = connection.open_bi().await {
            // A header is the first that an answer has.
            let answer = say(Stream::new(send, receive), &request).await;
            answered += usize::from(answer.starts_with(&[1]));
            // Few web servers send frames that mean nothing.
            assert!(!answer.windows(6).any(|part| part == b"grease"));
        }
    }
    assert!(answered > 50, "{answered}");

    let visitor = Visitor::connect(address, &roots, "").await;
    let visitor = visitor.expect("connect");
    let signed_in = visitor.sign_in("alice:secret", 0).await;
    signed_in.expect("signed in");
    let site = format!("site.test:{}", mirror.port());
    let length = u8::try_from(site.len()).expect("short");
    let to_site = [&[length], site.as_bytes()].concat();
    let asks = |padding: &[u8]| [b"\x44\x01", &to_site[..], padding, b"early"].concat();
    let mut answered = 0;
    for request in garbled(&[asks(b"\0"), asks(b"\x07padding")], 2000) {
        let answer = say(visitor.open(b"").await, &request).await;
        answered += usize::from(answer.starts_with(&[0]));
    }
    assert!(answered > 300, "{answered}");
    let piece = |packet, number, count| {
        let header = [0, 0, 0, 1, 0, packet, number, count];
        [&header[..], &to_site, b"ping"].concat()
    };
    let pieces = [piece(1, 0, 1), piece(2, 0, 2), piece(2, 1, 2)];
    for piece in garbled(&pieces, 3000) {
        let sent = visitor.connection.send_datagram_wait(piece.into());
        sent.await.expect("send");
    }
    let (answer, mut stream) = visitor.ask(&site, b"still there").await;
    assert_eq!(answer, Answer::Connected);
    assert_eq!(exchange(&mut stream, b"", 11).await, b"still there");
    assert_eq!(PANICS.load(Ordering::Relaxed), 0);
}
