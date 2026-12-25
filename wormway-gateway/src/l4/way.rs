//! The ways of flows to their targets: straight there, through a socket of their own, or through
//! an outbound.

use std::io;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use pingora::lb::Backend;
use pingora::protocols::l4::socket::SocketAddr as PeerAddr;
use pingora::{Error, ErrorType};
use rustix::io::Errno;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use wormway_runtime::{Inbox, send_datagram};

use super::detour::{Detour, Step};
use crate::upstream::CompiledUpstream;

/// The way to a target, for the loop that receives from the client.
pub(super) struct Way {
    /// The address of the target.
    pub(super) target: PeerAddr,
    /// Where datagrams for it go.
    entry: Entry,
}

/// Where datagrams for a target go.
enum Entry {
    /// Through this socket, which is connected to the target.
    Socket(Arc<UdpSocket>),
    /// Through an outbound, once the task of the flow has taken them out of here.
    Inbox(Arc<Inbox<()>>),
}

/// The other end of a way, for the task of the flow.
pub(super) enum Answers {
    /// The socket, which gets what comes from the target only.
    Socket(Arc<UdpSocket>),
    /// The way through an outbound.
    Detour(Detour),
}

impl Way {
    /// Opens the way to `target`, which is one of `upstream`. One through an outbound opens later,
    /// or turns out not to.
    pub(super) fn open(
        upstream: &CompiledUpstream,
        target: &Backend,
    ) -> pingora::Result<(Self, Answers)> {
        let (entry, answers) = match upstream.through(target)? {
            Some(through) => {
                let (inbox, detour) = Detour::new(through, upstream.connect_timeout());
                (Entry::Inbox(inbox), Answers::Detour(detour))
            }
            None => {
                let socket = Arc::new(upstream.open_datagrams(target)?);
                (Entry::Socket(socket.clone()), Answers::Socket(socket))
            }
        };
        let target = target.addr.clone();
        Ok((Self { target, entry }, answers))
    }

    /// Sends `datagram` to the target, with `header` in front.
    pub(super) fn send(&self, header: &[u8], datagram: &[u8]) -> io::Result<()> {
        match &self.entry {
            Entry::Socket(socket) => send_datagram(socket, header, datagram),
            Entry::Inbox(inbox) => {
                // It takes nothing once the flow has left this way.
                if header.is_empty() {
                    inbox.put(&(), datagram);
                } else {
                    inbox.put(&(), &[header, datagram].concat());
                }
                Ok(())
            }
        }
    }
}

impl Answers {
    /// Tells `note` about the next answer, for which `scratch` has room, and about what gets lost on
    /// the way to the target. Returns `false` once the way is of no use any longer, and fails if it
    /// does not lead there.
    pub(super) fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &mut [u8],
        mut note: impl FnMut(Step<'_>),
    ) -> Poll<pingora::Result<bool>> {
        match self {
            Self::Socket(socket) => loop {
                let mut buffer = ReadBuf::new(scratch);
                match ready!(socket.poll_recv(cx, &mut buffer)) {
                    Ok(()) => {
                        note(Step::Answer(buffer.filled()));
                        return Poll::Ready(Ok(true));
                    }
                    Err(error) if is_too_long(&error) => note(Step::Lost),
                    Err(error) => return Poll::Ready(Err(refused(error))),
                }
            },
            Self::Detour(detour) => detour.poll_next(cx, scratch, note),
        }
    }

    /// Returns the socket, unless the way leads through an outbound.
    pub(super) fn socket(&self) -> Option<Arc<UdpSocket>> {
        match self {
            Self::Socket(socket) => Some(socket.clone()),
            Self::Detour(_) => None,
        }
    }

    /// Has what the client sends go on while the answers have to wait. It is never ready.
    pub(super) fn poll_pass_on(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        // What goes through a socket does so by itself.
        if let Self::Detour(detour) = self {
            detour.pass_on(cx);
        }
        Poll::Pending
    }

    /// Gives back what it holds only for when much comes at once.
    pub(super) fn rest(&mut self) {
        if let Self::Detour(detour) = self {
            detour.rest();
        }
    }
}

/// Whether `error` means that a datagram was too long for some network on the way, and got lost. The
/// system knows that from then on, and sends others like it in pieces.
pub(super) fn is_too_long(error: &io::Error) -> bool {
    error.raw_os_error() == Some(Errno::MSGSIZE.raw_os_error())
}

/// The error for a target that a socket does not get to, because of `error`.
pub(super) fn refused(error: io::Error) -> Box<Error> {
    let kind = match error.kind() {
        io::ErrorKind::ConnectionRefused => ErrorType::ConnectRefused,
        _ => ErrorType::ConnectError,
    };
    Error::because(kind, "a UDP socket", error).into_up()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A datagram that was too long says nothing about whether the target is there.
    #[test]
    fn tells_errors_apart() {
        assert!(is_too_long(&Errno::MSGSIZE.into()));
        for error in [Errno::CONNREFUSED, Errno::HOSTUNREACH, Errno::NETUNREACH] {
            assert!(!is_too_long(&error.into()), "{error}");
        }
    }
}
