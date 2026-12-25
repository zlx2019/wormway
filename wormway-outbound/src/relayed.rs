//! Datagrams that go through another proxy: to a port that it has opened for them, to its address
//! if each of them is encrypted by itself, or over a connection, which others may share.

use std::cell::RefCell;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::BytesMut;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::UdpSocket;
use wormway_protocols::address::{self, Header};
use wormway_protocols::shadowsocks::{ClientSession, Password};
use wormway_protocols::{Carrier, Framing};
use wormway_runtime::{Stream, connect_datagrams, send_datagram};

use crate::datagrams::{Received, open};
use crate::dial::Sources;
use crate::shared;

thread_local! {
    /// What the sessions of this thread seal datagrams into.
    static SEALED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// The way of datagrams through another proxy.
pub(crate) enum Relayed {
    /// To the port that it has opened, with SOCKS5.
    Port(Association),
    /// To its address, each one sealed, with Shadowsocks.
    Sealed(Box<Session>),
    /// Over a connection of their own, with the others.
    Connection(Carried),
    /// In those of a connection for everything, with Hysteria 2 and through tunnels.
    Shared(Box<shared::Session>),
}

impl Relayed {
    /// The way to the port `relay` that a proxy has opened, for as long as `control` is open, from
    /// the address `source` if set.
    pub(crate) fn to_port(
        control: Stream,
        relay: SocketAddr,
        source: Option<IpAddr>,
    ) -> io::Result<Self> {
        let socket = open(source, relay)?;
        connect_datagrams(&socket, relay)?;
        Ok(Self::Port(Association {
            control,
            socket,
            relay,
        }))
    }

    /// The way to a Shadowsocks server that takes `password`, at the first of `addresses` that there
    /// is one to, from one of `sources`. Returns both of its ends as well.
    pub(crate) fn sealed(
        addresses: impl Iterator<Item = SocketAddr>,
        sources: &Sources,
        password: Password,
    ) -> io::Result<(Self, (SocketAddr, SocketAddr))> {
        let session = ClientSession::new(password).map_err(io::Error::other)?;
        let mut failure = None;
        for server in addresses {
            let opened = sources.next(server.ip()).and_then(|source| {
                let socket = open(source, server)?;
                connect_datagrams(&socket, server)?;
                Ok((socket.local_addr()?, socket))
            });
            match opened {
                Ok((from, socket)) => {
                    let session = Session {
                        session,
                        socket,
                        server,
                    };
                    return Ok((Self::Sealed(Box::new(session)), (from, server)));
                }
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        Err(failure.unwrap_or_else(|| io::ErrorKind::AddrNotAvailable.into()))
    }

    /// The way over `stream`, a connection to the proxy at `proxy`, on which the datagrams lie as
    /// `framing` says.
    pub(crate) fn over(stream: Stream, framing: Box<dyn Framing>, proxy: SocketAddr) -> Self {
        Self::Connection(Carried {
            carrier: Carrier::new(stream, BytesMut::new(), framing),
            proxy,
            is_closed: false,
        })
    }

    /// Returns the address of the proxy that datagrams go to.
    pub(crate) fn proxy(&self) -> SocketAddr {
        match self {
            Self::Port(association) => association.relay,
            Self::Sealed(session) => session.server,
            Self::Connection(carried) => carried.proxy,
            Self::Shared(session) => session.peer(),
        }
    }

    /// Sends `payload` for the destination that is `written`, or has it wait for others on the
    /// connection.
    pub(crate) fn send(&mut self, written: &[u8], payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Port(association) => association.send(written, payload),
            Self::Sealed(session) => session.send(written, payload),
            Self::Connection(carried) => {
                carried.carrier.push(written, payload);
                Ok(())
            }
            Self::Shared(session) => session.send(written, payload),
        }
    }

    /// Has everything leave that waits on the connection.
    pub(crate) fn flush(&mut self, cx: &mut Context<'_>) {
        if let Self::Connection(carried) = self
            && carried.carrier.poll_send(cx).is_ready()
        {
            carried.is_closed = true;
        }
    }

    /// Gives back the room of the last burst.
    pub(crate) fn rest(&mut self) {
        match self {
            Self::Connection(carried) => carried.carrier.rest(),
            Self::Shared(session) => session.rest(),
            Self::Port(_) | Self::Sealed(_) => {}
        }
    }

    /// Receives a datagram into `scratch`. It is `None` once the proxy has closed the connection
    /// that this depends on.
    pub(crate) fn poll_receive<'a>(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Option<Received<'a>>> {
        match self {
            Self::Port(association) => association.poll_receive(cx, scratch),
            Self::Sealed(session) => session.poll_receive(cx, scratch).map(Some),
            Self::Connection(carried) => carried.poll_receive(cx, scratch),
            Self::Shared(session) => session.poll_receive(cx, scratch),
        }
    }
}

/// A port that another proxy has opened, which speaks SOCKS5.
pub(crate) struct Association {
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
            // An error is about something that was sent before, and what has no sender is not for
            // the client.
            if ready!(self.socket.poll_recv(cx, &mut buffer)).is_ok()
                && address::split_datagram(buffer.filled()).is_some()
            {
                break buffer.filled().len();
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
            match ready!(Pin::new(&mut self.control).poll_read(cx, &mut buffer)) {
                Ok(()) if !buffer.filled().is_empty() => {}
                _ => return Poll::Ready(()),
            }
        }
    }
}

/// Datagrams for a Shadowsocks server, each of which is sealed by itself.
pub(crate) struct Session {
    /// Seals and opens them.
    session: ClientSession,
    /// The socket that is connected to the server.
    socket: UdpSocket,
    /// The address of the server.
    server: SocketAddr,
}

impl Session {
    /// Sends `payload` for the destination that is `written`.
    fn send(&mut self, written: &[u8], payload: &[u8]) -> io::Result<()> {
        SEALED.with_borrow_mut(|sealed| {
            let seals = self.session.seal(written, payload, sealed);
            seals.map_err(io::Error::other)?;
            send_datagram(&self.socket, &[], sealed)
        })
    }

    /// Receives a datagram into `scratch`, and opens it there. Those that are not sound are left
    /// out, as are errors, which are about something that was sent before.
    fn poll_receive<'a>(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Received<'a>> {
        let parts = loop {
            let mut buffer = ReadBuf::new(scratch);
            if ready!(self.socket.poll_recv(cx, &mut buffer)).is_ok()
                && let Ok(parts) = self.session.open(buffer.filled_mut())
            {
                break parts;
            }
        };
        let (from, payload) = parts.of(scratch);
        Poll::Ready(Received { from, payload })
    }
}

/// Datagrams that go over a connection.
pub(crate) struct Carried {
    /// The connection.
    carrier: Carrier<Stream>,
    /// The address of the other proxy.
    proxy: SocketAddr,
    /// Whether nothing gets there any longer.
    is_closed: bool,
}

impl Carried {
    /// Receives a datagram, which is put into `scratch`. It is `None` once the connection is closed.
    fn poll_receive<'a>(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Option<Received<'a>>> {
        if self.is_closed {
            return Poll::Ready(None);
        }
        loop {
            let Some((from, payload)) = ready!(self.carrier.poll_next(cx)) else {
                return Poll::Ready(None);
            };
            let (middle, end) = (from.len(), from.len() + payload.len());
            // No datagram is longer than that.
            if end <= scratch.len() {
                scratch[..middle].copy_from_slice(from);
                scratch[middle..end].copy_from_slice(payload);
                let (from, payload) = scratch[..end].split_at(middle);
                return Poll::Ready(Some(Received { from, payload }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use tokio::io::AsyncWrite;
    use wormway_protocols::trojan::Frames;

    use super::*;

    /// A connection that takes nothing any longer, and has nothing to say either.
    struct Deaf;

    impl AsyncRead for Deaf {
        /// Waits for ever.
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Deaf {
        /// Fails.
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }

        /// There is nothing to flush.
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        /// Ends.
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The way is closed once nothing gets there, whether or not something could still come back.
    #[tokio::test]
    async fn closes_when_nothing_gets_there() {
        let proxy = "192.0.2.1:443".parse().unwrap();
        let framing = Box::new(Frames::default());
        let mut relayed = Relayed::over(Stream::boxed(Deaf), framing, proxy);
        relayed
            .send(&[1, 192, 0, 2, 9, 0, 53], b"question")
            .unwrap();
        let received = poll_fn(|cx| {
            relayed.flush(cx);
            let mut scratch = [0; 100];
            relayed
                .poll_receive(cx, &mut scratch)
                .map(|received| received.is_some())
        });
        let received = tokio::time::timeout(Duration::from_secs(5), received).await;
        assert!(!received.expect("in time"));
    }
}
