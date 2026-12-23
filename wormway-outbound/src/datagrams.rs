//! The ways that datagrams take: straight to their destinations, through one socket for each
//! version of IP, or through the port that another proxy has opened for them.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::UdpSocket;
use wormway_protocols::address::{self, Header, MAX_LEN, Written};
use wormway_runtime::{Stream, bind_datagrams, connect_datagrams, send_datagram, send_datagram_to};

use crate::dial::Sources;
use crate::error::ConnectError;

/// The way that the datagrams of one client take through an outbound. What comes back is for that
/// client, whoever sent it.
pub struct Exit(ExitWay);

/// Where the way of datagrams leads.
enum ExitWay {
    /// Straight to destinations.
    Straight(Sockets),
    /// To another proxy.
    Proxy(Association),
}

/// Where datagrams go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// How what comes back from there is marked, most likely: the destination as SOCKS5 writes it.
    pub written: Box<[u8]>,
    /// The address that they are sent to: that of the destination, or the port of the other
    /// proxy.
    pub address: SocketAddr,
}

/// A datagram that has come back.
#[derive(Debug, PartialEq, Eq)]
pub struct Received<'a> {
    /// Who sent it, as SOCKS5 writes it.
    pub from: &'a [u8],
    /// What it carries.
    pub payload: &'a [u8],
}

impl Exit {
    /// The way straight out, from `sources`.
    pub(crate) fn straight(sources: Arc<Sources>) -> Self {
        Self(ExitWay::Straight(Sockets {
            sources,
            v4: None,
            v6: None,
        }))
    }

    /// The way through a proxy that has opened the port `relay`, for as long as `control` is open,
    /// from the address `source` if set.
    pub(crate) fn through_socks5(
        control: Stream,
        relay: SocketAddr,
        source: Option<IpAddr>,
    ) -> io::Result<Self> {
        let socket = open(source, relay)?;
        connect_datagrams(&socket, relay)?;
        Ok(Self(ExitWay::Proxy(Association {
            control,
            socket,
            relay,
        })))
    }

    /// Sends `payload` to a destination for the first time: straight to `port` at the first of
    /// `addresses` that there is a way to, or to the other proxy, for the destination that is
    /// `written`. Returns where the next ones go. Whether somebody is there, nobody can tell.
    pub fn reach(
        &mut self,
        written: &[u8],
        addresses: &[IpAddr],
        port: u16,
        payload: &[u8],
    ) -> Result<Target, ConnectError> {
        match &mut self.0 {
            ExitWay::Straight(sockets) => {
                let address = sockets.reach(addresses, port, payload)?;
                Ok(Target {
                    written: Written::from(address).as_bytes().into(),
                    address,
                })
            }
            ExitWay::Proxy(association) => {
                let _ = association.send(written, payload);
                Ok(Target {
                    written: written.into(),
                    address: association.relay,
                })
            }
        }
    }

    /// Sends `payload` to `target`. Datagrams get lost now and then, so an error means little.
    pub fn send(&mut self, target: &Target, payload: &[u8]) -> io::Result<()> {
        match &mut self.0 {
            ExitWay::Straight(sockets) => {
                let socket = sockets.towards(target.address)?;
                send_datagram_to(socket, payload, target.address)
            }
            ExitWay::Proxy(association) => association.send(&target.written, payload),
        }
    }

    /// Receives a datagram, with `scratch` as the room for it and what it is marked with. It is
    /// `None` once the way is closed.
    pub fn poll_receive<'a>(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Option<Received<'a>>> {
        match &mut self.0 {
            ExitWay::Straight(sockets) => sockets.poll_receive(cx, scratch).map(Some),
            ExitWay::Proxy(association) => association.poll_receive(cx, scratch),
        }
    }
}

/// Opens a socket that sends datagrams to `target`, from the address `source` if set.
fn open(source: Option<IpAddr>, target: SocketAddr) -> io::Result<UdpSocket> {
    let any = match target {
        SocketAddr::V4(_) => IpAddr::from(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::from(Ipv6Addr::UNSPECIFIED),
    };
    bind_datagrams(SocketAddr::new(source.unwrap_or(any), 0))
}

/// The sockets that datagrams go straight out through, one for each version of IP, once there is
/// one to send.
struct Sockets {
    /// The addresses to choose from for them.
    sources: Arc<Sources>,
    /// The one for IPv4.
    v4: Option<UdpSocket>,
    /// The one for IPv6.
    v6: Option<UdpSocket>,
}

impl Sockets {
    /// Returns the socket for `target`.
    fn towards(&mut self, target: SocketAddr) -> io::Result<&UdpSocket> {
        let socket = match target {
            SocketAddr::V4(_) => &mut self.v4,
            SocketAddr::V6(_) => &mut self.v6,
        };
        Ok(match socket {
            Some(socket) => socket,
            None => socket.insert(open(self.sources.next(target.ip())?, target)?),
        })
    }

    /// Sends `payload` to `port` at the first of `addresses` that there is a way to, and returns
    /// which one that is.
    fn reach(&mut self, addresses: &[IpAddr], port: u16, payload: &[u8]) -> io::Result<SocketAddr> {
        use io::ErrorKind::{AddrNotAvailable, HostUnreachable, NetworkUnreachable};
        let mut failure = None;
        for address in addresses {
            let target = SocketAddr::new(*address, port);
            let sent = match self.towards(target) {
                Ok(socket) => send_datagram_to(socket, payload, target),
                Err(error) => {
                    failure.get_or_insert(error);
                    continue;
                }
            };
            match sent {
                Err(error)
                    if matches!(
                        error.kind(),
                        AddrNotAvailable | HostUnreachable | NetworkUnreachable
                    ) =>
                {
                    failure.get_or_insert(error);
                }
                // If it was too long, or there was no room, the next one may get there.
                _ => return Ok(target),
            }
        }
        Err(failure.unwrap_or_else(|| AddrNotAvailable.into()))
    }

    /// Receives a datagram into `scratch`, with the address of the sender in front.
    fn poll_receive<'a>(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Received<'a>> {
        let (front, room) = scratch.split_at_mut(MAX_LEN);
        for socket in [&self.v4, &self.v6].into_iter().flatten() {
            let mut buffer = ReadBuf::new(room);
            // An error is about something that was sent before.
            while let Poll::Ready(received) = socket.poll_recv_from(cx, &mut buffer) {
                let Ok(from) = received else { continue };
                let (from, length) = (Written::from(from), buffer.filled().len());
                let from = from.as_bytes();
                front[..from.len()].copy_from_slice(from);
                return Poll::Ready(Received {
                    from: &front[..from.len()],
                    payload: &room[..length],
                });
            }
        }
        Poll::Pending
    }
}

/// A port that another proxy has opened, which speaks SOCKS5.
struct Association {
    /// The connection that has to stay open meanwhile.
    control: Stream,
    /// The socket that is connected to the port.
    socket: UdpSocket,
    /// The address of the port.
    relay: SocketAddr,
}

impl Association {
    /// Sends `payload` for the destination that is `written`.
    fn send(&self, written: &[u8], payload: &[u8]) -> io::Result<()> {
        let header = Header::new(written).ok_or(io::ErrorKind::InvalidInput)?;
        send_datagram(&self.socket, header.as_bytes(), payload)
    }

    /// Receives a datagram into `scratch`. It is `None` once the proxy has closed the connection.
    fn poll_receive<'a>(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Option<Received<'a>>> {
        if self.poll_closed(cx).is_ready() {
            return Poll::Ready(None);
        }
        let length = loop {
            let mut buffer = ReadBuf::new(scratch);
            match self.socket.poll_recv(cx, &mut buffer) {
                Poll::Ready(Ok(())) if address::split_datagram(buffer.filled()).is_some() => {
                    break buffer.filled().len();
                }
                // An error is about something that was sent before, and what has no sender is
                // not for the client.
                Poll::Ready(_) => {}
                Poll::Pending => return Poll::Pending,
            }
        };
        let received = address::split_datagram(&scratch[..length]);
        Poll::Ready(received.map(|(from, payload)| Received { from, payload }))
    }

    /// Is ready once the proxy has closed the connection, on which there is nothing to say.
    fn poll_closed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut bytes = [0; 64];
        loop {
            let mut buffer = ReadBuf::new(&mut bytes);
            match Pin::new(&mut self.control).poll_read(cx, &mut buffer) {
                Poll::Ready(Ok(())) if !buffer.filled().is_empty() => {}
                Poll::Ready(_) => return Poll::Ready(()),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}
