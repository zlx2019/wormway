//! Datagrams over a connection, both ways: they lie on it one behind the other, as a [`Framing`]
//! says.

use std::mem;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::io::poll_read_buf;

use crate::framing::{Framing, Over};

/// Room for what comes in at once. There is more for a while when a larger datagram comes.
const ROOM: usize = 16 * 1024;
/// How many bytes may wait for a side that is slow to take them. Datagrams beyond that get lost, as
/// they would anywhere else on a way that is too narrow.
const MAX_WAITING: usize = 256 * 1024;

/// A datagram: where it goes or comes from, in the form of SOCKS5, and what is in it.
pub type Datagram<'a> = (&'a [u8], &'a [u8]);

/// One side of a connection with datagrams on it.
pub struct Carrier<S> {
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

impl<S> Carrier<S> {
    /// Has datagrams go over `stream`, as `framing` says. The bytes that were `read` already come
    /// first.
    pub fn new(stream: S, read: BytesMut, framing: Box<dyn Framing>) -> Self {
        Self {
            stream,
            framing,
            received: read,
            taken: 0,
            waiting: BytesMut::new(),
            flushes: false,
        }
    }

    /// Puts `payload`, which goes to `address` or comes from there, behind the others that are to go
    /// out. It leaves with [`Carrier::poll_send`].
    pub fn push(&mut self, address: &[u8], payload: &[u8]) {
        if self.waiting.len() < MAX_WAITING {
            self.framing.write(address, payload, &mut self.waiting);
        }
    }

    /// Gives back the room that the last burst has needed.
    pub fn rest(&mut self) {
        if self.received.len() == self.taken {
            self.received = BytesMut::new();
            self.taken = 0;
        }
        if self.waiting.is_empty() {
            self.waiting = BytesMut::new();
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Carrier<S> {
    /// Reads until there is a whole datagram, and returns it. It is `None` once the other side is
    /// gone, or sends something that is none: nobody knows where the next one starts then.
    pub fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Datagram<'_>>> {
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
        let address = self.framing.address(&self.received);
        Poll::Ready(Some((address, &self.received[payload])))
    }

    /// Has everything leave that waits, all in one go. It is ready once the other side cannot be
    /// reached any longer.
    pub fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<()> {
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
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, DuplexStream, duplex};
    use tokio::time::timeout;

    use super::*;
    use crate::trojan::Frames;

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

    /// One side of a connection that holds `room` bytes which nobody has read, and its other end.
    fn carrier(room: usize) -> (Carrier<BufWriter<DuplexStream>>, DuplexStream) {
        let (near, far) = duplex(room);
        let carrier = Carrier::new(
            BufWriter::new(near),
            BytesMut::new(),
            Box::new(Frames::default()),
        );
        (carrier, far)
    }

    /// Returns the payload of the next datagram, or `None` once there is no other.
    async fn next(carrier: &mut Carrier<BufWriter<DuplexStream>>) -> Option<Vec<u8>> {
        let next = poll_fn(|cx| {
            let datagram = ready!(carrier.poll_next(cx));
            Poll::Ready(datagram.map(|(address, payload)| {
                assert_eq!(address, ADDRESS);
                payload.to_vec()
            }))
        });
        timeout(LIMIT, next).await.expect("in time")
    }

    /// Has everything leave, and returns whether the other side is still there.
    async fn send(carrier: &mut Carrier<BufWriter<DuplexStream>>) -> bool {
        let sending = poll_fn(|cx| match carrier.poll_send(cx) {
            Poll::Ready(()) => Poll::Ready(false),
            Poll::Pending if carrier.waiting.is_empty() && !carrier.flushes => Poll::Ready(true),
            Poll::Pending => Poll::Pending,
        });
        timeout(LIMIT, sending).await.expect("in time")
    }

    /// Giving back the room of a burst takes nothing away of what came in.
    #[tokio::test]
    async fn keeps_what_it_has_when_it_rests() {
        let (mut carrier, mut far) = carrier(100_000);
        let (one, two) = (lying(b"one"), lying(&[2; 5000]));
        far.write_all(&[&one[..], &two[..100]].concat())
            .await
            .unwrap();
        assert_eq!(next(&mut carrier).await.unwrap(), b"one");
        carrier.rest();
        assert!(carrier.received.capacity() > 0);
        far.write_all(&two[100..]).await.unwrap();
        assert_eq!(next(&mut carrier).await.unwrap(), [2; 5000]);
        carrier.rest();
        assert_eq!(carrier.received.capacity(), 0);
        far.write_all(&one).await.unwrap();
        assert_eq!(next(&mut carrier).await.unwrap(), b"one");
        drop(far);
        assert_eq!(next(&mut carrier).await, None);
    }

    /// Datagrams leave at once, also where a connection would rather wait for more, and those that
    /// a slow side does not take get lost beyond some point.
    #[tokio::test]
    async fn sends_until_they_pile_up() {
        let (mut carrier, mut far) = carrier(100);
        carrier.push(&ADDRESS, b"one");
        carrier.push(&ADDRESS, b"two");
        assert!(send(&mut carrier).await);
        let expected = [lying(b"one"), lying(b"two")].concat();
        let mut got = vec![0; expected.len()];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        carrier.rest();
        assert_eq!(carrier.waiting.capacity(), 0);

        for _ in 0..1000 {
            carrier.push(&ADDRESS, &[7; 1000]);
        }
        assert!((MAX_WAITING..MAX_WAITING + 2000).contains(&carrier.waiting.len()));
        carrier.rest();
        // What was not lost is whole.
        let mut got = vec![0; carrier.waiting.len()];
        let (still_there, read) = tokio::join!(send(&mut carrier), far.read_exact(&mut got));
        assert!(still_there && read.is_ok());
        let whole = lying(&[7; 1000]);
        assert!(got.chunks(whole.len()).all(|datagram| datagram == whole));

        drop(far);
        carrier.push(&ADDRESS, b"one");
        assert!(!send(&mut carrier).await);
    }
}
