//! Integration tests of what is counted by consumer and listener, on listeners of each kind: the
//! gateway for HTTP, the listeners that pass connections and datagrams on, and the proxies.

#[allow(
    dead_code,
    reason = "these tests count what goes to upstreams of their own"
)]
mod common;
#[path = "common/usage.rs"]
mod usage;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::rustls::{ClientConfig, ClientConnection, RootCertStore};
use wormway_accounts::Accounts;
use wormway_runtime::Server;
use wormway_tls::Certificates;

use crate::common::{addr, serve, start_counting};
use crate::usage::Memory;

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);
/// The SHA-256 of `alice-key`.
const KEY: &str = "sha256:72ee9d4355ccb9d3a4c9dbf37382e38e75c1b1a225b5bd1f729ee91bbda30c20";

/// Starts a server on TCP that sends back whatever it gets, and one on UDP.
async fn echo() -> (SocketAddr, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let tcp = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let udp = socket.local_addr().expect("address");
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..length], peer).await;
        }
    });
    (tcp, udp)
}

/// Sends `bytes` and returns what comes back, `length` bytes.
async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    bytes: &[u8],
    length: usize,
) -> Vec<u8> {
    let mut answer = vec![0; length];
    let exchange = async {
        stream.write_all(bytes).await.expect("send");
        stream.read_exact(&mut answer).await.expect("answer");
    };
    let exchange = tokio::time::timeout(LIMIT, exchange).await;
    exchange.expect("in time");
    answer
}

/// Connects to `address`.
async fn connect(address: SocketAddr) -> TcpStream {
    let connecting = tokio::time::timeout(LIMIT, TcpStream::connect(address));
    connecting.await.expect("in time").expect("connect")
}

/// Waits until alice has as many connections on `server` as `count` says.
async fn wait_for_connections(server: &Server, count: usize) {
    let deadline = tokio::time::Instant::now() + LIMIT;
    while server.consumers()[0].connections != count {
        assert!(tokio::time::Instant::now() < deadline, "too late");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Starts a server that counts in `memory`, with a listener of each kind in front of `app`, an
/// HTTP server, and of `tcp` and `udp`, and with a consumer called alice.
async fn start(memory: &Memory, app: SocketAddr, tcp: SocketAddr, udp: SocketAddr) -> Server {
    let hash = bcrypt::hash("secret", 4).expect("hash");
    let text = format!(
        r#"
        [listeners]
        web = {{ listen = ["127.0.0.1:0"], protocol = "http" }}
        raw = {{ listen = ["127.0.0.1:0"], protocol = "tcp" }}
        sni = {{ listen = ["127.0.0.1:0"], protocol = "tls" }}
        dns = {{ listen = ["127.0.0.1:0"], protocol = "udp" }}
        [listeners.socks]
        listen = ["127.0.0.1:0"]
        protocol = "socks5"
        proxy = {{ private_networks = true }}
        [listeners.open]
        listen = ["127.0.0.1:0"]
        protocol = "socks5"
        proxy = {{ private_networks = true, auth = false }}
        [routes]
        open = {{ listeners = ["web"], match = {{ paths = ["/open"] }}, respond = {{ status = 200, body = "hello" }} }}
        app = {{ listeners = ["web"], upstream = "app", auth = {{ api_key = true }} }}
        raw = {{ listeners = ["raw", "sni"], upstream = "tcp" }}
        dns = {{ listeners = ["dns"], upstream = "udp" }}
        [upstreams]
        app = {{ targets = ["{app}"] }}
        tcp = {{ targets = ["{tcp}"] }}
        udp = {{ targets = ["{udp}"] }}
        [consumers.alice]
        password_hash = "{hash}"
        api_keys = ["{KEY}"]
        "#
    );
    let accounts = Accounts::with_store("", memory.clone());
    start_counting(&text, Certificates::new(Path::new(".")), accounts, None).await
}

/// What the clients of the gateway send and get counts for the consumer that they are, or else
/// for nobody, with their requests; headers do not count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counts_requests() {
    let app = serve(axum::Router::new().fallback(|body: String| async move { body.repeat(2) }));
    let (app, (tcp, udp)) = (app.await, echo().await);
    let memory = Memory::default();
    let server = start(&memory, app, tcp, udp).await;
    let web = addr(&server, "web").await;
    let client = reqwest::Client::builder().no_proxy().timeout(LIMIT);
    let client = client.build().expect("client");
    let send = async |path: &str, key: &str| {
        let request = client.post(format!("http://{web}{path}"));
        let request = request.header("X-API-Key", key).body("1234567");
        let response = request.send().await.expect("answer");
        let status = response.status().as_u16();
        (status, response.bytes().await.expect("body").len() as u64)
    };
    assert_eq!(send("/app", "alice-key").await, (200, 14));
    assert_eq!(send("/open", "alice-key").await, (200, 5));
    let (status, refused) = send("/app", "another").await;
    assert_eq!(status, 401);
    // Requests are counted once they are over, which may be after the answer.
    let deadline = tokio::time::Instant::now() + LIMIT;
    let requests = || memory.of("", "web")[2] + memory.of("alice", "web")[2];
    while requests() < 3 {
        assert!(tokio::time::Instant::now() < deadline, "too late");
        tokio::time::sleep(Duration::from_millis(5)).await;
        server.save_usage().await;
    }
    assert_eq!(memory.of("alice", "web"), [7, 14, 1]);
    // Bodies that nobody wants count as far as they were read, which is up to the connection.
    let [up, down, requests] = memory.of("", "web");
    assert!(up <= 14, "{up}");
    assert_eq!((down, requests), (refused + 5, 2));
    assert_eq!(memory.keys().len(), 2);
}

/// Connections and flows that are passed on count for nobody, from their first byte on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counts_what_is_passed_on() {
    let (tcp, udp) = echo().await;
    let memory = Memory::default();
    let server = start(&memory, tcp, tcp, udp).await;

    let mut raw = connect(addr(&server, "raw").await).await;
    assert_eq!(exchange(&mut raw, b"four", 4).await, b"four");
    // What has gone through counts while the connection goes on.
    server.save_usage().await;
    assert_eq!(memory.of("", "raw"), [4, 4, 1]);
    assert_eq!(exchange(&mut raw, b"more", 4).await, b"more");
    server.save_usage().await;
    assert_eq!(memory.of("", "raw"), [8, 8, 1]);

    let config = ClientConfig::builder_with_provider(wormway_tls::provider());
    let config = config.with_safe_default_protocol_versions();
    let config = config
        .expect("versions")
        .with_root_certificates(RootCertStore::empty());
    let name = "example.com".try_into().expect("name");
    let mut hello = Vec::new();
    let mut tls = ClientConnection::new(Arc::new(config.with_no_client_auth()), name).expect("TLS");
    tls.write_tls(&mut hello).expect("hello");
    let mut sni = connect(addr(&server, "sni").await).await;
    assert_eq!(exchange(&mut sni, &hello, hello.len()).await, hello);
    server.save_usage().await;
    let length = hello.len() as u64;
    assert_eq!(memory.of("", "sni"), [length, length, 1]);

    for _ in 0..2 {
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        client
            .connect(addr(&server, "dns").await)
            .await
            .expect("connect");
        for datagram in ["one", "three"] {
            client.send(datagram.as_bytes()).await.expect("send");
            let mut answer = [0; 16];
            let received = tokio::time::timeout(LIMIT, client.recv(&mut answer)).await;
            assert_eq!(received.expect("in time").expect("answer"), datagram.len());
        }
    }
    server.save_usage().await;
    assert_eq!(memory.of("", "dns"), [16, 16, 2]);
}

/// What goes through the proxies counts for the consumer that signs in, or for nobody where
/// clients do not have to: tunnels, and associations with all of their datagrams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counts_what_goes_through_proxies() {
    let (tcp, udp) = echo().await;
    let memory = Memory::default();
    let server = start(&memory, tcp, tcp, udp).await;
    let written = |address: SocketAddr| {
        let port = address.port().to_be_bytes();
        [&[1, 127, 0, 0, 1], &port[..]].concat()
    };
    for (listener, consumer) in [("socks", "alice"), ("open", "")] {
        let proxy = addr(&server, listener).await;
        let enter = async || {
            let mut stream = connect(proxy).await;
            if consumer.is_empty() {
                assert_eq!(exchange(&mut stream, &[5, 1, 0], 2).await, [5, 0]);
            } else {
                assert_eq!(exchange(&mut stream, &[5, 1, 2], 2).await, [5, 2]);
                let sign_in = b"\x01\x05alice\x06secret";
                assert_eq!(exchange(&mut stream, sign_in, 2).await, [1, 0]);
            }
            stream
        };
        let mut tunnel = enter().await;
        let request = [&[5, 1, 0][..], &written(tcp)].concat();
        assert_eq!(exchange(&mut tunnel, &request, 10).await[1], 0);
        assert_eq!(exchange(&mut tunnel, b"four", 4).await, b"four");
        server.save_usage().await;
        assert_eq!(memory.of(consumer, listener), [4, 4, 1], "{listener}");
        drop(tunnel);

        let mut control = enter().await;
        let request = [&[5, 3, 0][..], &written(udp)].concat();
        let reply = exchange(&mut control, &request, 10).await;
        assert_eq!(reply[1], 0);
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        for destination in [udp, addr(&server, "dns").await] {
            let datagram = [&[0, 0, 0][..], &written(destination), b"three"].concat();
            let sent = socket.send_to(&datagram, ("127.0.0.1", port)).await;
            sent.expect("send");
            let mut answer = [0; 32];
            let received = tokio::time::timeout(LIMIT, socket.recv(&mut answer)).await;
            assert_eq!(received.expect("in time").expect("answer"), datagram.len());
        }
        server.save_usage().await;
        assert_eq!(memory.of(consumer, listener), [14, 14, 2], "{listener}");
    }
    wait_for_connections(&server, 0).await;
    assert_eq!(server.consumers()[0].total, 28);
}
