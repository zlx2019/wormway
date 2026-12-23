//! The sockets of QUIC endpoints. They can hide that what goes over them is QUIC.

use std::cell::RefCell;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use arc_swap::ArcSwapOption;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, Runtime, TokioRuntime, UdpPoller};

use crate::Salamander;

/// The version of QUIC that everyone speaks. The drafts before it are long gone.
const VERSION: u32 = 1;

thread_local! {
    /// What the sockets of this thread hide datagrams in.
    static SEALED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// A socket for an endpoint of quinn, which may hide its datagrams.
#[derive(Debug)]
pub struct Socket {
    /// The one that the datagrams go over.
    inner: Arc<dyn AsyncUdpSocket>,
    /// The address that it is bound to.
    local: SocketAddr,
    /// What hides them, if anything does.
    salamander: ArcSwapOption<Salamander>,
}

impl Socket {
    /// Has quinn use `socket`, on the current runtime of tokio.
    pub fn new(socket: std::net::UdpSocket) -> io::Result<Self> {
        let local = socket.local_addr()?;
        Ok(Self {
            inner: TokioRuntime.wrap_udp_socket(socket)?,
            local,
            salamander: ArcSwapOption::empty(),
        })
    }

    /// Starts an endpoint on the current runtime of tokio that uses this socket. No other one may
    /// do so. It connects to servers, and takes no clients until it is told how.
    pub fn endpoint(self: Arc<Self>) -> io::Result<Endpoint> {
        let mut config = EndpointConfig::default();
        config.supported_versions(vec![VERSION]);
        Endpoint::new_with_abstract_socket(config, None, self, Arc::new(TokioRuntime))
    }

    /// Returns the address that the socket is bound to.
    pub fn local(&self) -> SocketAddr {
        self.local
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
        Ok(self.local)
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
/// closes the gaps between them. Those of others, which make no sense then, are taken out: they
/// must not get an answer, or it would show that there is something.
fn open(salamander: &Salamander, buffer: &mut [u8], meta: &mut RecvMeta) {
    let (mut start, mut opened) = (0, 0);
    while start < meta.len {
        let end = meta.len.min(start + meta.stride.max(1));
        let datagram = salamander.open(&mut buffer[start..end]);
        let datagram = datagram.filter(|datagram| makes_sense(datagram));
        let length = datagram.map(|datagram| datagram.len());
        if let Some(length) = length {
            buffer.copy_within(end - length..end, opened);
            opened += length;
        }
        start = end;
    }
    meta.len = opened;
    meta.stride = meta.stride.saturating_sub(Salamander::OVERHEAD).max(1);
}

/// Whether an endpoint can do something with `datagram`: it would tell others which versions it
/// speaks. Short headers have none, and those that are not for one of its connections get no answer.
fn makes_sense(datagram: &[u8]) -> bool {
    match datagram {
        [first, a, b, c, d, ..] if first & 0x80 != 0 => {
            u32::from_be_bytes([*a, *b, *c, *d]) == VERSION
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Datagrams that the system returns as one come out as such, without what hid them. One that
    /// is too short is left out, and so is what cannot be one of QUIC.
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
        // A long header, of a version that nobody speaks.
        let noise = [vec![0xc0, 0, 0, 0, 2], vec![9; 95]].concat();
        for (mut received, expected) in [
            (seal(&[&[1; 100], &[2; 100], &[3; 40]]), 240),
            (seal(&[&[1; 100]]), 100),
            ([seal(&[&[1; 100]]), vec![0; 5]].concat(), 100),
            (seal(&[&[1; 100], &noise, &[2; 100]]), 200),
            (seal(&[&noise]), 0),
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

    /// The version is all that a long header is looked at for.
    #[test]
    fn knows_what_makes_sense() {
        for (datagram, expected) in [
            (&[0xc0, 0, 0, 0, 1, 7][..], true),
            (&[0x80, 0, 0, 0, 1], true),
            (&[0xc0, 0, 0, 0, 0, 7], false),
            (&[0xc0, 1, 0, 0, 0, 7], false),
            (&[0x40, 0, 0, 0, 2, 7], true),
            (&[0xc0, 0, 0], true),
        ] {
            assert_eq!(makes_sense(datagram), expected, "{datagram:?}");
        }
    }
}
