//! Clients that send datagrams with SOCKS5, and servers that answer them.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};

use crate::common::{LIMIT, connect, exchange};

/// How long nothing is waited for.
#[allow(dead_code, reason = "not every test expects nothing")]
pub const MOMENT: Duration = Duration::from_millis(150);

/// Starts a server that answers every datagram with the port that it comes from, a space, and
/// what it holds.
pub async fn mirror(address: &str) -> SocketAddr {
    let socket = UdpSocket::bind(address).await.expect("bind");
    let address = socket.local_addr().expect("local address");
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let answer = [from.port().to_string().as_bytes(), b" ", &buffer[..length]].concat();
            let _ = socket.send_to(&answer, from).await;
        }
    });
    address
}

/// An IP address with its port, as SOCKS5 writes them.
pub fn written(address: SocketAddr) -> Vec<u8> {
    let mut written = match address.ip() {
        IpAddr::V4(ip) => [&[1], &ip.octets()[..]].concat(),
        IpAddr::V6(ip) => [&[4], &ip.octets()[..]].concat(),
    };
    written.extend_from_slice(&address.port().to_be_bytes());
    written
}

/// A name with a port, as SOCKS5 writes them.
pub fn named(host: &str, port: u16) -> Vec<u8> {
    let length = u8::try_from(host.len()).expect("a name that fits");
    [&[3, length], host.as_bytes(), &port.to_be_bytes()].concat()
}

/// A client that has a port for its datagrams.
#[allow(dead_code, reason = "not every test uses the connection")]
pub struct Client {
    /// The connection that it keeps open.
    pub control: TcpStream,
    /// The port, as the proxy tells it.
    pub port: SocketAddr,
    /// What it sends from.
    pub socket: UdpSocket,
}

/// Asks `proxy` for a port as alice, and returns the connection with the reply.
#[allow(dead_code, reason = "not every test needs one")]
pub async fn ask(proxy: SocketAddr) -> (TcpStream, Vec<u8>) {
    let mut control = connect(proxy).await;
    assert_eq!(exchange(&mut control, &[5, 1, 2], 2).await, [5, 2]);
    let sign_in = b"\x01\x05alice\x06secret";
    assert_eq!(exchange(&mut control, sign_in, 2).await, [1, 0]);
    ask_for_port(control).await
}

/// Asks the proxy at the other side of `control` for a port, and returns the connection with the
/// reply.
async fn ask_for_port(mut control: TcpStream) -> (TcpStream, Vec<u8>) {
    let request = [&[5, 3, 0][..], &written(([0, 0, 0, 0], 0).into())].concat();
    let reply = exchange(&mut control, &request, 10).await;
    (control, reply)
}

#[allow(dead_code, reason = "not every client speaks SOCKS5")]
impl Client {
    /// Gets a port at `proxy`, as alice.
    pub async fn new(proxy: SocketAddr) -> Self {
        Self::with_port(ask(proxy).await).await
    }

    /// Gets a port at `proxy`, which lets everyone in.
    pub async fn open(proxy: SocketAddr) -> Self {
        let mut control = connect(proxy).await;
        assert_eq!(exchange(&mut control, &[5, 1, 0], 2).await, [5, 0]);
        Self::with_port(ask_for_port(control).await).await
    }

    /// The client that has got the port in this reply.
    async fn with_port((control, reply): (TcpStream, Vec<u8>)) -> Self {
        assert_eq!(reply[..4], [5, 0, 0, 1]);
        let ip = <[u8; 4]>::try_from(&reply[4..8]).expect("an address");
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        Self {
            control,
            port: (ip, port).into(),
            socket: UdpSocket::bind("127.0.0.1:0").await.expect("bind"),
        }
    }

    /// Sends `payload` to the destination `to`.
    pub async fn send(&self, to: &[u8], payload: &[u8]) {
        let datagram = [&[0, 0, 0], to, payload].concat();
        let sent = self.socket.send_to(&datagram, self.port).await;
        sent.expect("send");
    }

    /// Returns what comes next, with where it comes from in front, or `None` if nothing does
    /// within `limit`.
    pub async fn receive(&self, limit: Duration) -> Option<Vec<u8>> {
        let mut buffer = vec![0; 65536];
        let received = tokio::time::timeout(limit, self.socket.recv_from(&mut buffer));
        let (length, from) = received.await.ok()?.expect("receive");
        assert_eq!(from, self.port);
        assert_eq!(buffer[..3], [0, 0, 0]);
        Some(buffer[3..length].to_vec())
    }

    /// Sends `payload` to `to` and returns the port that `at`, a [`mirror`], saw it come from.
    pub async fn ask(&self, to: &[u8], at: SocketAddr, payload: &[u8]) -> u16 {
        self.send(to, payload).await;
        let answer = self.receive(LIMIT).await.expect("an answer");
        let answer = answer.strip_prefix(&written(at)[..]).expect("its address");
        let space = answer
            .iter()
            .position(|&byte| byte == b' ')
            .expect("a port");
        assert_eq!(&answer[space + 1..], payload);
        let port = std::str::from_utf8(&answer[..space]).expect("text");
        port.parse().expect("a port")
    }
}
