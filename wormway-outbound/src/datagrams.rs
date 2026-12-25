//! The ways that datagrams take: straight to their destinations, through one socket for each
//! version of IP, or through another proxy.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use wormway_protocols::address::{MAX_LEN, Written};
use wormway_runtime::{BoxFuture, bind_datagrams, send_datagram_to};

use crate::dial::Sources;
use crate::error::ConnectError;
use crate::relayed::Relayed;
use crate::trail::Noted;

/// The way that the datagrams of one client take through an outbound. What comes back is for that
/// client, whoever sent it.
pub struct Exit {
    /// Where it leads.
    way: Way,
    /// Keeps the note about what goes to another proxy.
    _noted: Option<Noted>,
    /// How long it may be used.
    term: Term,
}

/// How long a way may be used, besides that it may be closed any time.
enum Term {
    /// As long as somebody needs it.
    Open,
    /// Until this is ready.
    Until(BoxFuture<'static, ()>),
    /// No longer.
    Over,
}

/// Where the way of datagrams leads.
enum Way {
    /// Straight to destinations.
    Straight(Sockets),
    /// To another proxy.
    Proxy(Relayed),
}

/// Where datagrams go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// How what comes back from there is marked, most likely: the destination as SOCKS5 writes it.
    pub written: Box<[u8]>,
    /// The address that they are sent to: that of the destination, or of the other proxy.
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
        Self {
            way: Way::Straight(Sockets {
                sources,
                v4: None,
                v6: None,
            }),
            _noted: None,
            term: Term::Open,
        }
    }

    /// The way through another proxy, which `noted` is about.
    pub(crate) fn through(relayed: Relayed, noted: Option<Noted>) -> Self {
        Self {
            way: Way::Proxy(relayed),
            _noted: noted,
            term: Term::Open,
        }
    }

    /// Has it be closed once `over` is ready.
    pub(crate) fn until(self, over: impl Future<Output = ()> + Send + 'static) -> Self {
        let term = Term::Until(Box::pin(over));
        Self { term, ..self }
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
        match &mut self.way {
            Way::Straight(sockets) => {
                let address = sockets.reach(addresses, port, payload)?;
                Ok(Target {
                    written: Written::from(address).as_bytes().into(),
                    address,
                })
            }
            Way::Proxy(relayed) => {
                let _ = relayed.send(written, payload);
                Ok(Target {
                    written: written.into(),
                    address: relayed.proxy(),
                })
            }
        }
    }

    /// Sends `payload` to `target`. Datagrams get lost now and then, so an error means little. Those
    /// that share a connection wait for [`Exit::flush`].
    pub fn send(&mut self, target: &Target, payload: &[u8]) -> io::Result<()> {
        match &mut self.way {
            Way::Straight(sockets) => {
                let socket = sockets.towards(target.address)?;
                send_datagram_to(socket, payload, target.address)
            }
            Way::Proxy(relayed) => relayed.send(&target.written, payload),
        }
    }

    /// Has everything leave that waits for more to go with. What does not leave now does so the next
    /// time, for which `cx` is woken.
    pub fn flush(&mut self, cx: &mut Context<'_>) {
        if let Way::Proxy(relayed) = &mut self.way {
            relayed.flush(cx);
        }
    }

    /// Gives back what it holds only for when much comes at once.
    pub fn rest(&mut self) {
        if let Way::Proxy(relayed) = &mut self.way {
            relayed.rest();
        }
    }

    /// Receives a datagram, with `scratch` as the room for it and what it is marked with. It is
    /// `None` once the way is closed: there may be another one then.
    pub fn poll_receive<'a>(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Option<Received<'a>>> {
        let received = match &mut self.way {
            Way::Straight(sockets) => sockets.poll_receive(cx, scratch).map(Some),
            Way::Proxy(relayed) => relayed.poll_receive(cx, scratch),
        };
        if received.is_pending() && self.poll_over(cx).is_ready() {
            return Poll::Ready(None);
        }
        received
    }

    /// Is ready once the way may not be used any longer.
    fn poll_over(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Term::Until(over) = &mut self.term {
            ready!(over.as_mut().poll(cx));
            self.term = Term::Over;
        }
        match self.term {
            Term::Over => Poll::Ready(()),
            _ => Poll::Pending,
        }
    }
}

/// Opens a socket that sends datagrams to `target`, from the address `source` if set.
pub(crate) fn open(source: Option<IpAddr>, target: SocketAddr) -> io::Result<UdpSocket> {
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
