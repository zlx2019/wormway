//! A client of the proxy.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Poll, ready};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use wormway_core::config::DnsSettings;
use wormway_dns::Resolver;
use wormway_outbound::{Addresses, ConnectError, Connected, Destination, Exit, Outbound, Target};

use crate::{Load, PATIENCE, Road, Tally, Way};

/// The most bytes that are read at once.
const CHUNK: usize = 256 * 1024;

/// What a client exchanges bytes with the server over.
pub enum Line {
    /// A connection.
    Stream(TcpStream),
    /// One through an outbound.
    Connected(Connected),
    /// The way of datagrams through an outbound, and where they go.
    Exit(Exit, Target),
    /// A socket for datagrams.
    Socket {
        /// The socket, which sends to the proxy.
        socket: UdpSocket,
        /// What goes in front of each datagram.
        front: Vec<u8>,
        /// The connection that keeps the port open at a SOCKS5 proxy.
        _control: Option<TcpStream>,
    },
}

/// Exchanges bytes as often as `due` says, through `outbound` if there is one, and returns how that
/// went. This is the `client` with that number, which has `kept` a connection if there is one
/// already.
pub async fn run(
    load: Load,
    outbound: Option<Arc<Outbound>>,
    client: u32,
    mut kept: Option<Line>,
    mut due: mpsc::UnboundedReceiver<Instant>,
) -> Tally {
    let mut tally = Tally::default();
    let mut number = first_number(client);
    let mut buffer = vec![0; CHUNK];
    while let Some(at) = due.recv().await {
        number += 1;
        let exchange = async {
            let mut line = match kept.take() {
                Some(line) => line,
                None => connect(&load.road, outbound.as_ref()).await?,
            };
            line.exchange(load.road.bytes, number, &mut buffer).await?;
            Ok::<_, io::Error>(line)
        };
        let failure = match timeout(PATIENCE, exchange).await {
            Ok(Ok(line)) => {
                let took = at.elapsed().as_micros();
                tally.took.push(u32::try_from(took).unwrap_or(u32::MAX));
                if load.keep {
                    kept = Some(line);
                } else if let Line::Stream(stream) = line {
                    // Otherwise the port of the client would be in use for another minute.
                    let _ = stream.set_zero_linger();
                }
                continue;
            }
            Ok(Err(error)) => match error.kind() {
                // Outbounds say more than that.
                io::ErrorKind::Other => error.to_string(),
                kind => kind.to_string(),
            },
            Err(_) => "no answer in time".to_owned(),
        };
        *tally.failures.entry(failure).or_default() += 1;
    }
    tally
}

/// Gets to the server over `road`, through `outbound` if there is one, for a first exchange of the
/// `client` with that number. The connection is good for more.
pub async fn open(road: &Road, outbound: Option<&Arc<Outbound>>, client: u32) -> io::Result<Line> {
    let mut line = connect(road, outbound).await?;
    let (number, mut buffer) = (first_number(client), vec![0; CHUNK]);
    line.exchange(road.bytes, number, &mut buffer).await?;
    Ok(line)
}

/// Returns the number of the first exchange of `client`. No other client uses it, nor those after
/// it.
fn first_number(client: u32) -> u64 {
    u64::from(client) << 32
}

impl Line {
    /// Gets `bytes` from the server, into `buffer` in pieces. `number` is that of the exchange.
    async fn exchange(&mut self, bytes: usize, number: u64, buffer: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Stream(stream) => fetch(stream, bytes, buffer).await,
            Self::Connected(connected) => fetch(&mut connected.stream, bytes, buffer).await,
            Self::Exit(exit, target) => {
                let sent = datagram(number, bytes);
                exit.send(target, &sent)?;
                poll_fn(|cx| {
                    exit.flush(cx);
                    loop {
                        let Some(received) = ready!(exit.poll_receive(cx, buffer)) else {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        };
                        if is_answer(received.payload, &sent)? {
                            return Poll::Ready(Ok(()));
                        }
                    }
                })
                .await
            }
            Self::Socket { socket, front, .. } => {
                let sent = datagram(number, bytes);
                socket.send(&[&front[..], &sent].concat()).await?;
                loop {
                    let length = socket.recv(buffer).await?;
                    // The same is in front of the answer.
                    if is_answer(
                        buffer[..length].get(front.len()..).unwrap_or_default(),
                        &sent,
                    )? {
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Asks for `bytes` over `stream`, and reads them into `buffer` in pieces.
async fn fetch<S>(stream: &mut S, bytes: usize, buffer: &mut [u8]) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let wanted = u32::try_from(bytes).map_err(io::Error::other)?;
    stream.write_u32(wanted).await?;
    stream.flush().await?;
    let mut left = bytes;
    while left > 0 {
        let most = left.min(buffer.len());
        match stream.read(&mut buffer[..most]).await? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            read => left -= read,
        }
    }
    Ok(())
}

/// Returns the datagram of the exchange with this `number`, which has `bytes`.
fn datagram(number: u64, bytes: usize) -> Vec<u8> {
    let mut datagram = number.to_be_bytes().to_vec();
    datagram.resize(bytes.max(8), 0);
    datagram
}

/// Whether `received` is the answer to what was `sent`, and not to something before it, which comes
/// late. It is an error if it is meant for another client.
fn is_answer(received: &[u8], sent: &[u8]) -> io::Result<bool> {
    if received.get(..4) != sent.get(..4) {
        return Err(io::Error::other("an answer for another client"));
    }
    Ok(received == sent)
}

/// Gets to the server through `outbound`, as `road` says.
async fn connect_outbound(road: &Road, outbound: &Outbound) -> io::Result<Line> {
    let failed = |error: ConnectError| io::Error::other(error.to_string());
    let target = road.target.unwrap_or(road.address);
    let trail = Arc::default();
    if road.way == Way::OutboundUdp {
        let exit = outbound.open_datagrams(&trail, PATIENCE).await;
        let target = Target {
            written: written(target).into(),
            address: road.address,
        };
        return Ok(Line::Exit(exit.map_err(failed)?, target));
    }
    let destination = Destination::new(target.ip().into(), target.port());
    let destination = destination.ok_or(io::ErrorKind::InvalidInput)?;
    // The proxy looks names up, but there are none.
    let resolver = Resolver::new(DnsSettings::default());
    let addresses = Addresses::new(&resolver, &destination.host);
    let connected = outbound.connect(&destination, &addresses, &trail).await;
    Ok(Line::Connected(connected.map_err(failed)?))
}

/// Gets to the server in the way that `road` says, through `outbound` if there is one.
async fn connect(road: &Road, outbound: Option<&Arc<Outbound>>) -> io::Result<Line> {
    if let Some(outbound) = outbound {
        return connect_outbound(road, outbound).await;
    }
    if road.way == Way::Udp {
        return Ok(Line::Socket {
            socket: connected(road.address).await?,
            front: Vec::new(),
            _control: None,
        });
    }
    let mut stream = TcpStream::connect(road.address).await?;
    stream.set_nodelay(true)?;
    let target = road.target.unwrap_or(road.address);
    match road.way {
        Way::Tcp | Way::Udp | Way::Outbound | Way::OutboundUdp => {}
        Way::Http => connect_http(&mut stream, road, target).await?,
        Way::Socks5 => {
            ask_socks5(&mut stream, road, 1, target).await?;
        }
        Way::Socks5Udp => {
            let any = SocketAddr::from(([0, 0, 0, 0], 0));
            let port = ask_socks5(&mut stream, road, 3, any).await?;
            let socket = connected(SocketAddr::new(road.address.ip(), port)).await?;
            let front = [&[0, 0, 0], &written(target)[..]].concat();
            return Ok(Line::Socket {
                socket,
                front,
                _control: Some(stream),
            });
        }
    }
    Ok(Line::Stream(stream))
}

/// Opens a socket that sends to `address`.
async fn connected(address: SocketAddr) -> io::Result<UdpSocket> {
    let any = match address {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(any).await?;
    socket.connect(address).await?;
    Ok(socket)
}

/// Returns `address` as SOCKS5 writes it.
fn written(address: SocketAddr) -> Vec<u8> {
    let mut written = match address {
        SocketAddr::V4(address) => [&[1], &address.ip().octets()[..]].concat(),
        SocketAddr::V6(address) => [&[4], &address.ip().octets()[..]].concat(),
    };
    written.extend_from_slice(&address.port().to_be_bytes());
    written
}

/// Signs in to a SOCKS5 proxy and has it do `command` for `target`, a connection (1) or a port for
/// datagrams (3). Returns the port of the reply.
async fn ask_socks5(
    stream: &mut TcpStream,
    road: &Road,
    command: u8,
    target: SocketAddr,
) -> io::Result<u16> {
    let mut reply = [0; 22];
    stream.write_all(&[5, 1, 2]).await?;
    stream.read_exact(&mut reply[..2]).await?;
    let length = |text: &str| u8::try_from(text.len()).map_err(io::Error::other);
    let mut sign_in = vec![1, length(&road.user)?];
    sign_in.extend_from_slice(road.user.as_bytes());
    sign_in.push(length(&road.password)?);
    sign_in.extend_from_slice(road.password.as_bytes());
    stream.write_all(&sign_in).await?;
    stream.read_exact(&mut reply[..2]).await?;
    if reply[1] != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let request = [&[5, command, 0], &written(target)[..]].concat();
    stream.write_all(&request).await?;
    stream.read_exact(&mut reply[..4]).await?;
    if reply[1] != 0 {
        return Err(io::ErrorKind::ConnectionRefused.into());
    }
    let rest = if reply[3] == 4 { 18 } else { 6 };
    stream.read_exact(&mut reply[4..4 + rest]).await?;
    Ok(u16::from_be_bytes([reply[2 + rest], reply[3 + rest]]))
}

/// Has an HTTP proxy open a tunnel to `target`.
async fn connect_http(stream: &mut TcpStream, road: &Road, target: SocketAddr) -> io::Result<()> {
    let credentials = base64(format!("{}:{}", road.user, road.password).as_bytes());
    let request = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {credentials}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    // The server says nothing before it is asked, so whatever comes belongs to the answer.
    let (mut head, mut held) = ([0; 1024], 0);
    while !head[..held].ends_with(b"\r\n\r\n") {
        match stream.read(&mut head[held..]).await? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            read => held += read,
        }
    }
    if head.starts_with(b"HTTP/1.1 200") {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

/// Encodes `bytes` as base64.
fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let number = group.iter().enumerate().fold(0, |number, (at, byte)| {
            number | u32::from(*byte) << (16 - 8 * at)
        });
        for place in 0..4 {
            if place <= group.len() {
                let digit = number >> (18 - 6 * place) & 63;
                text.push(char::from(DIGITS[digit as usize]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers to earlier datagrams are passed over, and those for other clients are errors.
    #[test]
    fn tells_answers_apart() {
        let sent = datagram(first_number(2) + 1, 64);
        assert_eq!(sent.len(), 64);
        assert!(is_answer(&sent, &sent).unwrap());
        assert!(!is_answer(&datagram(first_number(2), 64), &sent).unwrap());
        for (other, received) in [(3, 64), (2, 3)] {
            let received = &datagram(first_number(other) + 1, 64)[..received];
            assert!(is_answer(received, &sent).is_err(), "{received:?}");
        }
    }

    /// Every length of the last group comes out right.
    #[test]
    fn encodes_base64() {
        for (bytes, text) in [
            ("", ""),
            ("a", "YQ=="),
            ("ab", "YWI="),
            ("abc", "YWJj"),
            ("bench:secret", "YmVuY2g6c2VjcmV0"),
        ] {
            assert_eq!(base64(bytes.as_bytes()), text);
        }
    }
}
