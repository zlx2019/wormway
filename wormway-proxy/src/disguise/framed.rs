//! Clients that send their datagrams over the connection that they have, one behind the other, and
//! get those that come back the same way.

use std::mem;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::io::poll_read_buf;
use wormway_protocols::{Framing, Over};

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
    /// How the datagrams lie on it.
    framing: Box<dyn Framing>,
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
    /// The client at the other end of `stream`, which has sent what was `read` already. The
    /// datagrams lie on it as `framing` says.
    pub(super) fn new(stream: S, read: BytesMut, framing: Box<dyn Framing>) -> Self {
        Self {
            stream,
            framing,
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
        let payload = loop {
            match self.framing.find(&self.received) {
                Ok(Some(payload)) => break payload,
                Ok(None) => {}
                Err(Over) => return Poll::Ready(None),
            }
            self.received.reserve(ROOM);
            let read = poll_read_buf(Pin::new(&mut self.stream), cx, &mut self.received);
            if !matches!(ready!(read), Ok(1..)) {
                return Poll::Ready(None);
            }
        };
        self.taken = payload.end;
        Poll::Ready(Some(Sent {
            destination: self.framing.address(&self.received),
            payload: &self.received[payload],
        }))
    }

    /// Puts the datagram behind the others that are to go out.
    fn answer(&mut self, from: &[u8], payload: &[u8]) {
        if self.waiting.len() < MAX_WAITING {
            self.framing.write(from, payload, &mut self.waiting);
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

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, DuplexStream, duplex};
    use tokio::time::timeout;
    use wormway_protocols::trojan::Frames;

    use super::*;

    /// How long anything may take.
    const LIMIT: Duration = Duration::from_secs(5);
    /// `192.0.2.1:53`, as SOCKS5 writes it.
    const ADDRESS: [u8; 7] = [1, 192, 0, 2, 1, 0, 53];

    /// Returns `payload` as it lies on the connection.
    fn lying(payload: &[u8]) -> Vec<u8> {
        let mut out = BytesMut::new();
        Frames::default().write(&ADDRESS, payload, &mut out);
        out.to_vec()
    }

    /// A client whose connection holds `room` bytes that nobody has read, and its other end.
    fn client(room: usize) -> (Framed<BufWriter<DuplexStream>>, DuplexStream) {
        let (near, far) = duplex(room);
        let framed = Framed::new(
            BufWriter::new(near),
            BytesMut::new(),
            Box::new(Frames::default()),
        );
        (framed, far)
    }

    /// Returns the payload of the next datagram, or `None` once there is no other.
    async fn next(framed: &mut Framed<BufWriter<DuplexStream>>) -> Option<Vec<u8>> {
        let next = poll_fn(|cx| {
            let sent = ready!(framed.poll_next(cx, &mut []));
            Poll::Ready(sent.map(|sent| {
                assert_eq!(sent.destination, ADDRESS);
                sent.payload.to_vec()
            }))
        });
        timeout(LIMIT, next).await.expect("in time")
    }

    /// Has everything leave, and returns whether the client is still there.
    async fn send(framed: &mut Framed<BufWriter<DuplexStream>>) -> bool {
        let sending = poll_fn(|cx| match framed.poll_send(cx) {
            Poll::Ready(()) => Poll::Ready(false),
            Poll::Pending if framed.waiting.is_empty() && !framed.flushes => Poll::Ready(true),
            Poll::Pending => Poll::Pending,
        });
        timeout(LIMIT, sending).await.expect("in time")
    }

    /// Giving back the room of a burst takes nothing away of what came in.
    #[tokio::test]
    async fn keeps_what_it_has_when_it_rests() {
        let (mut framed, mut far) = client(100_000);
        let (one, two) = (lying(b"one"), lying(&[2; 5000]));
        far.write_all(&[&one[..], &two[..100]].concat())
            .await
            .unwrap();
        assert_eq!(next(&mut framed).await.unwrap(), b"one");
        framed.rest();
        assert!(framed.received.capacity() > 0);
        far.write_all(&two[100..]).await.unwrap();
        assert_eq!(next(&mut framed).await.unwrap(), [2; 5000]);
        framed.rest();
        assert_eq!(framed.received.capacity(), 0);
        far.write_all(&one).await.unwrap();
        assert_eq!(next(&mut framed).await.unwrap(), b"one");
        drop(far);
        assert_eq!(next(&mut framed).await, None);
    }

    /// Answers leave at once, also where a connection would rather wait for more, and those that
    /// a slow client does not take get lost beyond some point.
    #[tokio::test]
    async fn sends_answers_until_they_pile_up() {
        let (mut framed, mut far) = client(100);
        framed.answer(&ADDRESS, b"one");
        framed.answer(&ADDRESS, b"two");
        assert!(send(&mut framed).await);
        let expected = [lying(b"one"), lying(b"two")].concat();
        let mut got = vec![0; expected.len()];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        framed.rest();
        assert_eq!(framed.waiting.capacity(), 0);

        for _ in 0..1000 {
            framed.answer(&ADDRESS, &[7; 1000]);
        }
        assert!((MAX_WAITING..MAX_WAITING + 2000).contains(&framed.waiting.len()));
        framed.rest();
        // What was not lost is whole.
        let mut got = vec![0; framed.waiting.len()];
        let (still_there, read) = tokio::join!(send(&mut framed), far.read_exact(&mut got));
        assert!(still_there && read.is_ok());
        let whole = lying(&[7; 1000]);
        assert!(got.chunks(whole.len()).all(|datagram| datagram == whole));

        drop(far);
        framed.answer(&ADDRESS, b"one");
        assert!(!send(&mut framed).await);
    }
}
