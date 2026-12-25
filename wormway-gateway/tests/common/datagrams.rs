//! Clients that send datagrams, and what answers them.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use wormway_testing::closed_port;

/// How long an answer may take.
const LIMIT: Duration = Duration::from_secs(10);

/// Starts an upstream that answers every datagram with `<name> <port of the sender> <datagram>`.
/// Nobody else has its port, over TCP either.
pub async fn echo(name: &'static str) -> SocketAddr {
    let socket = UdpSocket::bind(closed_port()).await.expect("bind");
    let addr = socket.local_addr().expect("address");
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let answer = [
                format!("{name} {} ", peer.port()).as_bytes(),
                &buffer[..len],
            ]
            .concat();
            let _ = socket.send_to(&answer, peer).await;
        }
    });
    addr
}

/// A client that sends to `addr` and takes answers from there only.
pub async fn client(addr: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = SocketAddr::new([127, 0, 0, 1].into(), addr.port());
    socket.connect(addr).await.expect("connect");
    socket
}

/// Sends `text` and returns the answer, or `None` if there is none within `limit`.
pub async fn ask_within(client: &UdpSocket, text: &str, limit: Duration) -> Option<String> {
    client.send(text.as_bytes()).await.ok()?;
    let mut answer = vec![0; 65536];
    let read = tokio::time::timeout(limit, client.recv(&mut answer)).await;
    let len = read.ok()?.ok()?;
    Some(String::from_utf8_lossy(&answer[..len]).into_owned())
}

/// Sends `text` and returns the name of the upstream that answers, the port that it saw and what
/// it got.
pub async fn ask(client: &UdpSocket, text: &str) -> (String, u16, String) {
    let answer = ask_within(client, text, LIMIT).await.expect("an answer");
    let mut parts = answer.splitn(3, ' ');
    let mut next = || parts.next().expect("a part").to_owned();
    (next(), next().parse().expect("a port"), next())
}
