//! Clients that send their datagrams over the connection that they have, one behind the other, and
//! get those that come back the same way.

use std::mem;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::io::poll_read_buf;
use wormway_protocols::trojan::Datagram;

use crate::association::{Caller, Sent};

/// Room for what comes in at once. There is more for a while when a larger datagram comes.
const ROOM: usize = 16 * 1024;
/// How many bytes may wait for a client that is slow to take them. What comes back beyond that gets
/// lost, as it would anywhere else on a way that is too narrow.
const MAX_WAITING: usize = 256 * 1024;

/// A client that sends datagrams over its connection.
pub(super) struct Framed<S> {
    /// The connection.
    stream: S,
    /// What has come in.
    received: BytesMut,
    /// How much of that the last datagram has taken.
    taken: usize,
    /// What is to go out.
    waiting: BytesMut,
    /// Whether the connection may hold something back.
    flushes: bool,
}

impl<S> Framed<S> {
    /// The client at the other end of `stream`, which has sent what was `read` already.
    pub(super) fn new(stream: S, read: BytesMut) -> Self {
        Self {
            stream,
            received: read,
            taken: 0,
            waiting: BytesMut::new(),
            flushes: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Caller for Framed<S> {
    /// Reads until there is a whole datagram. A client that sends something else is of no use any
    /// longer: nobody knows where the next one starts.
    fn poll_next<'a>(
        &'a mut self,
        cx: &mut Context<'_>,
        _: &'a mut [u8],
    ) -> Poll<Option<Sent<'a>>> {
        self.received.advance(mem::take(&mut self.taken));
        let datagram = loop {
            match Datagram::read(&self.received) {
                Ok(Some(datagram)) => break datagram,
                Ok(None) => {}
                Err(_) => return Poll::Ready(None),
            }
            self.received.reserve(ROOM);
            let read = poll_read_buf(Pin::new(&mut self.stream), cx, &mut self.received);
            if !matches!(ready!(read), Ok(1..)) {
                return Poll::Ready(None);
            }
        };
        self.taken = datagram.payload.end;
        Poll::Ready(Some(Sent {
            destination: &self.received[datagram.address],
            payload: &self.received[datagram.payload],
        }))
    }

    /// Puts the datagram behind the others that are to go out.
    fn answer(&mut self, from: &[u8], payload: &[u8]) {
        if self.waiting.len() < MAX_WAITING {
            Datagram::write(from, payload, &mut self.waiting);
        }
    }

    /// Sends what has come back, all in one go.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut stream = Pin::new(&mut self.stream);
        while !self.waiting.is_empty() {
            match ready!(stream.as_mut().poll_write(cx, &self.waiting)) {
                Ok(written @ 1..) => self.waiting.advance(written),
                _ => return Poll::Ready(()),
            }
            self.flushes = true;
        }
        if self.flushes {
            if ready!(stream.poll_flush(cx)).is_err() {
                return Poll::Ready(());
            }
            self.flushes = false;
        }
        Poll::Pending
    }

    /// Gives back the room of the last burst.
    fn rest(&mut self) {
        if self.received.len() == self.taken {
            self.received = BytesMut::new();
            self.taken = 0;
        }
        if self.waiting.is_empty() {
            self.waiting = BytesMut::new();
        }
    }
}
