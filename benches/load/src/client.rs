//! A client of the proxy.

use std::io;
use std::net::SocketAddr;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::{Load, PATIENCE, Tally, Way};

/// The most bytes that are read at once.
const CHUNK: usize = 256 * 1024;

/// What a client exchanges bytes with the server over.
enum Line {
    /// A connection.
    Stream(TcpStream),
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

/// Exchanges bytes as often as `due` says, and returns how that went.
pub async fn run(load: Load, mut due: mpsc::UnboundedReceiver<Instant>) -> Tally {
    let mut tally = Tally::default();
    let (mut kept, mut number) = (None, 0);
    let mut buffer = vec![0; CHUNK];
    while let Some(at) = due.recv().await {
        number += 1;
        let exchange = async {
            let mut line = match kept.take() {
                Some(line) => line,
                None => open(&load).await?,
            };
            line.exchange(load.bytes, number, &mut buffer).await?;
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
            Ok(Err(error)) => error.kind().to_string(),
            Err(_) => "no answer in time".to_owned(),
        };
        *tally.failures.entry(failure).or_default() += 1;
    }
    tally
}

impl Line {
    /// Gets `bytes` from the server, into `buffer` in pieces. `number` is that of the exchange.
    async fn exchange(&mut self, bytes: usize, number: u64, buffer: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Stream(stream) => {
                let wanted = u32::try_from(bytes).map_err(io::Error::other)?;
                stream.write_u32(wanted).await?;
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
            Self::Socket { socket, front, .. } => {
                let mut sent = front.clone();
                sent.extend_from_slice(&number.to_be_bytes());
                sent.resize(front.len() + bytes.max(8), 0);
                socket.send(&sent).await?;
                loop {
                    let length = socket.recv(buffer).await?;
                    // Not one that comes late.
                    if buffer[..length] == sent[..] {
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Gets to the server in the way that `load` says.
async fn open(load: &Load) -> io::Result<Line> {
    if load.way == Way::Udp {
        return Ok(Line::Socket {
            socket: connected(load.address).await?,
            front: Vec::new(),
            _control: None,
        });
    }
    let mut stream = TcpStream::connect(load.address).await?;
    stream.set_nodelay(true)?;
    let target = load.target.unwrap_or(load.address);
    match load.way {
        Way::Tcp | Way::Udp => {}
        Way::Http => connect_http(&mut stream, load, target).await?,
        Way::Socks5 => {
            ask_socks5(&mut stream, load, 1, target).await?;
        }
        Way::Socks5Udp => {
            let any = SocketAddr::from(([0, 0, 0, 0], 0));
            let port = ask_socks5(&mut stream, load, 3, any).await?;
            let socket = connected(SocketAddr::new(load.address.ip(), port)).await?;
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
    load: &Load,
    command: u8,
    target: SocketAddr,
) -> io::Result<u16> {
    let mut reply = [0; 22];
    stream.write_all(&[5, 1, 2]).await?;
    stream.read_exact(&mut reply[..2]).await?;
    let length = |text: &str| u8::try_from(text.len()).map_err(io::Error::other);
    let mut sign_in = vec![1, length(&load.user)?];
    sign_in.extend_from_slice(load.user.as_bytes());
    sign_in.push(length(&load.password)?);
    sign_in.extend_from_slice(load.password.as_bytes());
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
async fn connect_http(stream: &mut TcpStream, load: &Load, target: SocketAddr) -> io::Result<()> {
    let credentials = base64(format!("{}:{}", load.user, load.password).as_bytes());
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
