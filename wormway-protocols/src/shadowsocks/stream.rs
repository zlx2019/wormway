//! A connection that speaks Shadowsocks, as the bytes that go over it.
//!
//! Every thread has room for what its streams receive before they open it, and for what they seal
//! before they send it. A stream holds on to bytes only where it cannot go on without more of
//! them, or where the other side does not take them yet, so that connections without traffic
//! hold nothing.

use std::cell::RefCell;
use std::io;
use std::mem;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Problem;
use super::chunks::{LENGTH, Opened, Opener, Sealer};
use super::cipher::TAG;

/// Room for the longest chunk with its length, and more than a relay reads at once.
const ROOM: usize = LENGTH + 0xffff + TAG;
/// The most bytes that are sealed at once.
const MAX_WRITE: usize = 64 * 1024;
/// What more there may be to receive than what comes out of it, without looking closely.
const EXTRA: usize = 128;

thread_local! {
    /// What the streams of this thread receive into.
    static RECEIVED: RefCell<Box<[u8]>> = RefCell::new(vec![0; ROOM].into());
    /// What they seal into.
    static SEALED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// A connection over `S` that speaks Shadowsocks: what is written is sealed, and what is read was
/// opened. It ends with an error if someone has changed what goes over it, or cut it.
pub struct Stream<S> {
    /// The connection.
    inner: S,
    /// Opens what the other side sends.
    reader: Reader,
    /// Seals what goes there.
    writer: Writer,
}

impl<S> Stream<S> {
    /// Speaks over `inner`, from which `received` came already.
    pub(super) fn new(inner: S, opener: Opener, received: &[u8], sealer: Sealer) -> Self {
        Self {
            inner,
            reader: Reader {
                opener,
                sealed: received.to_vec(),
                opened: Vec::new(),
                taken: 0,
            },
            writer: Writer {
                sealer,
                sealed: Vec::new(),
                sent: 0,
            },
        }
    }

    /// Returns the connection that it goes over.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

/// Opens what the other side sends.
struct Reader {
    /// Opens the messages.
    opener: Opener,
    /// What was received and is not opened yet.
    sealed: Vec<u8>,
    /// A chunk that whoever reads had no room for.
    opened: Vec<u8>,
    /// How much of that is gone.
    taken: usize,
}

impl Reader {
    /// Puts what is left of a chunk into `buffer`. Returns whether there was something.
    fn hand_over(&mut self, buffer: &mut ReadBuf<'_>) -> bool {
        let rest = &self.opened[self.taken..];
        if rest.is_empty() {
            return false;
        }
        let count = rest.len().min(buffer.remaining());
        buffer.put_slice(&rest[..count]);
        self.taken += count;
        if self.taken == self.opened.len() {
            self.opened = Vec::new();
            self.taken = 0;
        }
        true
    }

    /// Opens as much of `received` as `buffer` has room for: a chunk of which only a part fits
    /// only if there is nothing in it yet, since it held `before` bytes. Returns how much it
    /// took.
    fn open(
        &mut self,
        received: &[u8],
        buffer: &mut ReadBuf<'_>,
        before: usize,
    ) -> Result<usize, Problem> {
        let mut taken = 0;
        while let Some(message) = received[taken..].get(..self.opener.wants()) {
            let length = self.opener.chunk_len().unwrap_or(0);
            if length <= buffer.remaining() {
                let room = buffer.initialize_unfilled_to(length);
                if self.opener.open(message, room)? == Opened::Chunk {
                    buffer.advance(length);
                }
                taken += message.len();
            } else if buffer.filled().len() == before {
                self.opened.resize(length, 0);
                self.opener.open(message, &mut self.opened)?;
                self.hand_over(buffer);
                return Ok(taken + message.len());
            } else {
                break;
            }
        }
        Ok(taken)
    }

    /// Opens what is here already, see [`Reader::open`].
    fn open_rest(&mut self, buffer: &mut ReadBuf<'_>, before: usize) -> Result<(), Problem> {
        if self.sealed.len() < self.opener.wants() {
            return Ok(());
        }
        let sealed = mem::take(&mut self.sealed);
        let taken = self.open(&sealed, buffer, before)?;
        self.sealed = sealed[taken..].to_vec();
        Ok(())
    }

    /// Receives more from `inner` through `room`, and opens it. Returns `false` once there is
    /// nothing more.
    fn poll_more<S>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut S,
        room: &mut [u8],
        buffer: &mut ReadBuf<'_>,
        before: usize,
    ) -> Poll<io::Result<bool>>
    where
        S: AsyncRead + Unpin,
    {
        let start = self.sealed.len();
        // No more than whoever reads can take, or it would have to be kept.
        let most = start + buffer.remaining() + EXTRA;
        let most = most.max(self.opener.wants()).min(room.len());
        let mut more = ReadBuf::new(&mut room[start..most]);
        ready!(Pin::new(inner).poll_read(cx, &mut more))?;
        let end = start + more.filled().len();
        if end == start {
            let sound = start == 0 && self.opener.may_end();
            return Poll::Ready(sound.then_some(false).ok_or_else(cut));
        }
        room[..start].copy_from_slice(&self.sealed);
        let taken = self.open(&room[..end], buffer, before).map_err(broken)?;
        let rest = &room[taken..end];
        if rest.is_empty() {
            // Given back rather than kept for the next time.
            self.sealed = Vec::new();
        } else {
            self.sealed.clear();
            self.sealed.extend_from_slice(rest);
        }
        Poll::Ready(Ok(true))
    }
}

/// The error of a connection that ends in the middle of something. It must not look like an end
/// that others have forgotten to announce, as it does with TLS.
fn cut() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "ended in the middle of a message",
    )
}

/// The error of a connection with a message that is not what it should be.
fn broken(problem: Problem) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, problem)
}

impl<S: AsyncRead + Unpin> AsyncRead for Stream<S> {
    /// Reads what the other side has sent, as soon as a whole chunk of it is there.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self { inner, reader, .. } = self.get_mut();
        if buffer.remaining() == 0 || reader.hand_over(buffer) {
            return Poll::Ready(Ok(()));
        }
        let before = buffer.filled().len();
        reader.open_rest(buffer, before).map_err(broken)?;
        let mut poll = |room: &mut [u8]| {
            while buffer.filled().len() == before {
                if !ready!(reader.poll_more(cx, inner, room, buffer, before))? {
                    break;
                }
            }
            Poll::Ready(Ok(()))
        };
        RECEIVED.with(|room| match room.try_borrow_mut() {
            Ok(mut room) => poll(&mut room),
            // One of these within another one.
            Err(_) => poll(&mut vec![0; ROOM]),
        })
    }
}

/// Seals what goes to the other side.
struct Writer {
    /// Seals the messages.
    sealer: Sealer,
    /// What the other side has not taken yet, from `sent` on.
    sealed: Vec<u8>,
    /// How much of that is gone.
    sent: usize,
}

impl Writer {
    /// Sends what is left from before over `inner`.
    fn poll_rest<S>(&mut self, cx: &mut Context<'_>, inner: &mut S) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.sent < self.sealed.len() {
            self.sent += ready!(send(cx, inner, &self.sealed[self.sent..]))?;
        }
        if self.sent > 0 {
            self.sealed = Vec::new();
            self.sent = 0;
        }
        Poll::Ready(Ok(()))
    }

    /// Seals `bytes` and sends them over `inner`, once what is left from before is gone. What the
    /// other side does not take is left for the next time.
    fn poll_send<S>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut S,
        bytes: &[u8],
    ) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        ready!(self.poll_rest(cx, inner))?;
        let mut seal_and_send = |sealed: &mut Vec<u8>| {
            sealed.clear();
            self.sealer.seal(bytes, sealed).map_err(io::Error::other)?;
            let mut sent = 0;
            while sent < sealed.len() {
                match send(cx, inner, &sealed[sent..]) {
                    Poll::Ready(count) => sent += count?,
                    Poll::Pending => {
                        self.sealed = sealed[sent..].to_vec();
                        break;
                    }
                }
            }
            Ok(())
        };
        Poll::Ready(SEALED.with(|sealed| match sealed.try_borrow_mut() {
            Ok(mut sealed) => seal_and_send(&mut sealed),
            // One of these within another one.
            Err(_) => seal_and_send(&mut Vec::new()),
        }))
    }
}

/// Sends some of `bytes` over `inner`. One that takes nothing is an error.
fn send<S>(cx: &mut Context<'_>, inner: &mut S, bytes: &[u8]) -> Poll<io::Result<usize>>
where
    S: AsyncWrite + Unpin,
{
    match ready!(Pin::new(inner).poll_write(cx, bytes)) {
        Ok(0) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        sent => Poll::Ready(sent),
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    /// Seals `bytes` and sends them.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self { inner, writer, .. } = self.get_mut();
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let bytes = &bytes[..bytes.len().min(MAX_WRITE)];
        ready!(writer.poll_send(cx, inner, bytes))?;
        Poll::Ready(Ok(bytes.len()))
    }

    /// Sends what is left, and the request of a client that has not written anything yet.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self { inner, writer, .. } = self.get_mut();
        if writer.sealer.has_request() {
            ready!(writer.poll_send(cx, inner, &[]))?;
        }
        ready!(writer.poll_rest(cx, inner))?;
        Pin::new(inner).poll_flush(cx)
    }

    /// Sends what is left, and finishes writing.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
