//! The sockets of QUIC endpoints. They can hide that what goes over them is QUIC.

use std::cell::RefCell;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use arc_swap::ArcSwapOption;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};

use crate::Salamander;

thread_local! {
    /// What the sockets of this thread hide datagrams in.
    static SEALED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// A socket for an endpoint of quinn, which may hide its datagrams.
#[derive(Debug)]
pub struct Socket {
    /// The one that the datagrams go over.
    inner: Arc<dyn AsyncUdpSocket>,
    /// What hides them, if anything does.
    salamander: ArcSwapOption<Salamander>,
}

impl Socket {
    /// Has quinn use `socket`, on the current runtime of tokio.
    pub fn new(socket: std::net::UdpSocket) -> io::Result<Self> {
        TokioRuntime.wrap_udp_socket(socket).map(Self::over)
    }

    /// Has datagrams go over `inner`.
    pub fn over(inner: Arc<dyn AsyncUdpSocket>) -> Self {
        Self {
            inner,
            salamander: ArcSwapOption::empty(),
        }
    }

    /// Has `salamander` hide the datagrams from now on, or nothing. The other sides have to do the
    /// same: whoever does not is no longer understood.
    pub fn hide(&self, salamander: Option<Salamander>) {
        self.salamander.store(salamander.map(Arc::new));
    }
}

impl AsyncUdpSocket for Socket {
    /// Tells when the socket inside has room.
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    /// Sends datagrams, hidden if they have to be.
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let salamander = self.salamander.load();
        let Some(salamander) = &*salamander else {
            return self.inner.try_send(transmit);
        };
        SEALED.with_borrow_mut(|sealed| {
            sealed.clear();
            let length = transmit.segment_size.unwrap_or(transmit.contents.len());
            for datagram in transmit.contents.chunks(length.max(1)) {
                salamander.seal(datagram, sealed);
            }
            let longer = |length| length + Salamander::OVERHEAD;
            self.inner.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: sealed,
                segment_size: transmit.segment_size.map(longer),
                src_ip: transmit.src_ip,
            })
        })
    }

    /// Receives datagrams, and finds out what they hide.
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, buffers, meta))?;
        if let Some(salamander) = &*self.salamander.load() {
            for (buffer, meta) in buffers.iter_mut().zip(meta).take(count) {
                open(salamander, buffer, meta);
            }
        }
        Poll::Ready(Ok(count))
    }

    /// Returns the address that the socket is bound to.
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Returns how many datagrams the system sends at once.
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    /// Returns how many datagrams the system may return as one.
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    /// Whether datagrams may arrive in pieces.
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Has `salamander` open the datagrams that lie behind each other in `buffer`, as `meta` says, and
/// closes the gaps between them.
fn open(salamander: &Salamander, buffer: &mut [u8], meta: &mut RecvMeta) {
    let (mut start, mut opened) = (0, 0);
    while start < meta.len {
        let end = meta.len.min(start + meta.stride.max(1));
        // Only the last one can be shorter than the others, and so be too short.
        if let Some(datagram) = salamander.open(&mut buffer[start..end]) {
            let length = datagram.len();
            buffer.copy_within(end - length..end, opened);
            opened += length;
        }
        start = end;
    }
    meta.len = opened;
    meta.stride = meta.stride.saturating_sub(Salamander::OVERHEAD).max(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Datagrams that the system returns as one come out as such, without what hid them. One that
    /// is too short is left out.
    #[test]
    fn opens_datagrams_that_come_together() {
        let salamander = Salamander::new(b"password");
        let address = "192.0.2.1:443".parse().unwrap();
        let seal = |datagrams: &[&[u8]]| {
            let mut sealed = Vec::new();
            for datagram in datagrams {
                salamander.seal(datagram, &mut sealed);
            }
            sealed
        };
        for (mut received, expected) in [
            (seal(&[&[1; 100], &[2; 100], &[3; 40]]), 240),
            (seal(&[&[1; 100]]), 100),
            ([seal(&[&[1; 100]]), vec![0; 5]].concat(), 100),
            (vec![0; 3], 0),
            (Vec::new(), 0),
        ] {
            let mut meta = RecvMeta {
                addr: address,
                len: received.len(),
                stride: received.len().min(108),
                ecn: None,
                dst_ip: None,
            };
            open(&salamander, &mut received, &mut meta);
            assert_eq!(meta.len, expected);
            let datagrams: Vec<_> = received[..meta.len].chunks(meta.stride).collect();
            for (datagram, number) in datagrams.iter().zip(1..) {
                assert!(datagram.iter().all(|byte| *byte == number), "{number}");
            }
            assert_eq!(datagrams.len(), expected.div_ceil(100));
        }
    }
}
