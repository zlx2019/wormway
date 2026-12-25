//! The ways of flows to their targets: straight there, through a socket of their own, or through
//! an outbound.

use std::io;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use pingora::lb::Backend;
use pingora::protocols::l4::socket::SocketAddr as PeerAddr;
use pingora::{Error, ErrorType};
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
            Self::Socket(socket) => {
                let mut buffer = ReadBuf::new(scratch);
                ready!(socket.poll_recv(cx, &mut buffer)).map_err(refused)?;
                note(Step::Answer(buffer.filled()));
                Poll::Ready(Ok(true))
            }
            Self::Detour(detour) => detour.poll_next(cx, scratch, note),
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

/// The error for a target that a socket does not get to, because of `error`.
pub(super) fn refused(error: io::Error) -> Box<Error> {
    let kind = match error.kind() {
        io::ErrorKind::ConnectionRefused => ErrorType::ConnectRefused,
        _ => ErrorType::ConnectError,
    };
    Error::because(kind, "a UDP socket", error).into_up()
}
