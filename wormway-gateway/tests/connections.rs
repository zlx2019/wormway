//! Integration tests of the list of open connections: what it has about those that are passed on,
//! over TCP, TLS and UDP, and what happens when somebody ends them.

#[allow(dead_code, reason = "these tests have upstreams of their own")]
mod common;
#[path = "common/log_file.rs"]
mod log_file;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::rustls::{ClientConfig, ClientConnection, RootCertStore};
use wormway_core::config::Transport;
use wormway_runtime::{ConnectionFilter, ConnectionReport, Server, Way};

use crate::common::{addr, start_logged};
use crate::log_file::LogFile;

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// Starts a server that sends back whatever it gets, on the same port over TCP and UDP.
async fn echo() -> SocketAddr {
    let (listener, socket) = loop {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        // Somebody else may have the port over UDP.
        if let Ok(socket) = UdpSocket::bind(address).await {
            break (listener, socket);
        }
    };
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..length], peer).await;
        }
    });
    address
}

/// Starts a server with a listener for connections, one for TLS and one for datagrams, which all
/// go to `echo`, and which writes to `file`.
async fn start(echo: SocketAddr, file: &LogFile) -> Server {
    let text = format!(
        r#"
        [listeners]
        raw = {{ listen = ["127.0.0.1:0"], protocol = "tcp" }}
        sni = {{ listen = ["127.0.0.1:0"], protocol = "tls" }}
        dns = {{ listen = ["127.0.0.1:0"], protocol = "udp" }}
        [routes.all]
        listeners = ["raw", "sni", "dns"]
        upstream = "echo"
        [upstreams.echo]
        targets = ["{echo}"]
        "#
    );
    start_logged(&text, std::path::Path::new("."), Some(file.log.clone())).await
}

/// Returns the open connections, once there are as many as `count` says.
async fn list(server: &Server, count: usize) -> Vec<ConnectionReport> {
    let deadline = tokio::time::Instant::now() + LIMIT;
    loop {
        let everything = ConnectionFilter::default();
        let (_, connections) = server.connections().report(&everything, 100);
        if connections.len() == count {
            return connections;
        }
        assert!(tokio::time::Instant::now() < deadline, "{connections:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// What the list has about `listed`, a connection from `client` to `echo` on `listener` with
/// `protocol` that has passed `bytes` on each way.
fn expected(
    listed: &ConnectionReport,
    listener: &str,
    protocol: &'static str,
    (client, echo): (SocketAddr, SocketAddr),
    bytes: usize,
) -> ConnectionReport {
    ConnectionReport {
        id: listed.id,
        since: listed.since,
        listener: listener.parse().expect("name"),
        protocol,
        transport: match protocol {
            "UDP" => Transport::Udp,
            _ => Transport::Tcp,
        },
        client,
        consumer: None,
        destination: (protocol == "TLS").then(|| "example.com".to_owned()),
        way: Way::Gateway {
            route: "all".parse().expect("name"),
            upstream: "echo".parse().expect("name"),
        },
        target: Some(echo.to_string()),
        up: bytes as u64,
        down: bytes as u64,
    }
}

/// Connects to `address`, sends `bytes`, and returns the connection once they are back.
async fn open(address: SocketAddr, bytes: &[u8]) -> TcpStream {
    let mut answer = vec![0; bytes.len()];
    let exchange = async {
        let mut stream = TcpStream::connect(address).await.expect("connect");
        stream.write_all(bytes).await.expect("send");
        stream.read_exact(&mut answer).await.expect("answer");
        stream
    };
    let stream = tokio::time::timeout(LIMIT, exchange).await;
    let stream = stream.expect("in time");
    assert_eq!(answer, bytes);
    stream
}

/// Connections are in the list while they are open, with their route and with the name that TLS
/// tells, and end on request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lists_and_ends_connections() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let server = start(echo, &file).await;
    let mut raw = open(addr(&server, "raw").await, b"four").await;
    let config = ClientConfig::builder_with_provider(wormway_tls::provider());
    let config = config.with_safe_default_protocol_versions();
    let config = config
        .expect("versions")
        .with_root_certificates(RootCertStore::empty());
    let name = "example.com".try_into().expect("name");
    let mut hello = Vec::new();
    let mut tls = ClientConnection::new(Arc::new(config.with_no_client_auth()), name).expect("TLS");
    tls.write_tls(&mut hello).expect("hello");
    let sni = open(addr(&server, "sni").await, &hello).await;

    let listed = list(&server, 2).await;
    let ends = |stream: &TcpStream| (stream.local_addr().expect("address"), echo);
    assert_eq!(
        listed[0],
        expected(&listed[0], "sni", "TLS", ends(&sni), hello.len())
    );
    assert_eq!(listed[1], expected(&listed[1], "raw", "TCP", ends(&raw), 4));

    assert!(server.connections().close(listed[1].id));
    let end = tokio::time::timeout(LIMIT, raw.read(&mut [0; 8])).await;
    assert_eq!(end.expect("in time").expect("the end"), 0);
    let line = file.lines(1).await.remove(0);
    assert_eq!(line["error"], "closed on request", "{line}");
    assert_eq!(
        (&line["listener"], &line["status"]),
        (&"raw".into(), &200.into())
    );
    // The other one goes on, and leaves the list when it ends by itself.
    assert_eq!(list(&server, 1).await[0].id, listed[0].id);
    drop(sni);
    list(&server, 0).await;
    let lines = file.lines(2).await;
    assert_eq!(lines[1]["error"], serde_json::Value::Null, "{}", lines[1]);
}

/// Flows of datagrams are in the list, too. When one ends on request, the next datagram of the
/// client starts another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lists_and_ends_flows() {
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let echo = echo().await;
    let server = start(echo, &file).await;
    let dns = addr(&server, "dns").await;
    let client = async || {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        socket.connect(dns).await.expect("connect");
        socket
    };
    let ask = async |socket: &UdpSocket| {
        socket.send(b"three").await.expect("send");
        let mut answer = [0; 8];
        let received = tokio::time::timeout(LIMIT, socket.recv(&mut answer)).await;
        assert_eq!(received.expect("in time").expect("answer"), 5);
        socket.local_addr().expect("address")
    };
    let (one, two) = (client().await, client().await);
    let first = ask(&one).await;
    let second = ask(&two).await;
    ask(&two).await;
    let listed = list(&server, 2).await;
    assert_eq!(
        listed[0],
        expected(&listed[0], "dns", "UDP", (second, echo), 10)
    );
    assert_eq!(
        listed[1],
        expected(&listed[1], "dns", "UDP", (first, echo), 5)
    );

    assert!(server.connections().close(listed[0].id));
    assert_eq!(list(&server, 1).await[0].id, listed[1].id);
    let line = file.lines(1).await.remove(0);
    assert_eq!(line["error"], "closed on request", "{line}");
    assert_eq!(
        (&line["request_bytes"], &line["status"]),
        (&10.into(), &200.into())
    );
    ask(&two).await;
    let again = list(&server, 2).await;
    assert!(again[0].id > listed[0].id);
    assert_eq!(
        again[0],
        expected(&again[0], "dns", "UDP", (second, echo), 5)
    );
    ask(&one).await;
    assert_eq!(list(&server, 2).await[1].up, 10);
}
