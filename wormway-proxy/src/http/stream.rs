//! The connections that HTTP reads and writes by itself: those of clients, which may not block
//! for ever, and those to servers, whose bytes are counted.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use wormway_runtime::{Direction, Meter, Pass, Stream};

use crate::passage::Tally;
use crate::tunnel::USED_UP;

/// The connection of a client, which fails once the client has taken nothing for a while of what
/// there is for it.
pub(super) struct WriteTimeout {
    /// The connection.
    stream: Stream,
    /// How long the client may take.
    limit: Duration,
    /// Fires when that is over, while the client is waited for.
    timer: Option<Pin<Box<Sleep>>>,
}

impl WriteTimeout {
    /// Has writes to `stream` fail that take longer than `limit`.
    pub(super) fn new(stream: Stream, limit: Duration) -> Self {
        Self {
            stream,
            limit,
            timer: None,
        }
    }

    /// Returns the connection.
    pub(super) fn into_inner(self) -> Stream {
        self.stream
    }

    /// Returns what `act` does with the connection, or an error if it has been waiting for the
    /// client for too long.
    fn in_time<T>(
        &mut self,
        cx: &mut Context<'_>,
        act: impl FnOnce(Pin<&mut Stream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if let Poll::Ready(done) = act(Pin::new(&mut self.stream), cx) {
            self.timer = None;
            return Poll::Ready(done);
        }
        let limit = self.limit;
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        ready!(timer.as_mut().poll(cx));
        self.timer = None;
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for WriteTimeout {
    /// Reads from the connection.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for WriteTimeout {
    /// Writes to the connection.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.in_time(cx, |stream, cx| stream.poll_write(cx, bytes))
    }

    /// Writes several pieces to the connection.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.in_time(cx, |stream, cx| stream.poll_write_vectored(cx, bytes))
    }

    /// Whether the connection takes several pieces at once.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    /// Flushes the connection.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.in_time(cx, Stream::poll_flush)
    }

    /// Finishes writing to the connection.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.in_time(cx, Stream::poll_shutdown)
    }
}

/// The connection to a server, whose bytes are counted, and wait or stop as the limits of the
/// consumer say.
pub(super) struct Metered {
    /// The connection.
    stream: Stream,
    /// Counts the bytes.
    tally: Arc<Tally>,
    /// When the next bytes may go to the server.
    up: Option<Pin<Box<Sleep>>>,
    /// When the next ones may come from it.
    down: Option<Pin<Box<Sleep>>>,
}

impl Metered {
    /// Has `tally` count the bytes of `stream`.
    pub(super) fn new(stream: Stream, tally: Arc<Tally>) -> Self {
        Self {
            stream,
            tally,
            up: None,
            down: None,
        }
    }

    /// Waits until bytes may go in `direction` again.
    fn poll_ready(&mut self, cx: &mut Context<'_>, direction: Direction) -> Poll<()> {
        let pause = self.pause(direction);
        if let Some(timer) = pause {
            ready!(timer.as_mut().poll(cx));
            *pause = None;
        }
        Poll::Ready(())
    }

    /// Counts `bytes` that went `direction`.
    fn count(&mut self, direction: Direction, bytes: usize) -> io::Result<()> {
        match self.tally.count(direction, bytes) {
            Pass::On => Ok(()),
            Pass::After(wait) => {
                *self.pause(direction) = Some(Box::pin(tokio::time::sleep(wait)));
                Ok(())
            }
            Pass::Stop => Err(io::Error::other(USED_UP)),
        }
    }

    /// Returns what holds back the bytes of `direction`.
    fn pause(&mut self, direction: Direction) -> &mut Option<Pin<Box<Sleep>>> {
        match direction {
            Direction::Up => &mut self.up,
            Direction::Down => &mut self.down,
        }
    }
}

impl AsyncRead for Metered {
    /// Reads from the connection and counts what comes.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_ready(cx, Direction::Down));
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buffer))?;
        let read = buffer.filled().len() - before;
        if read > 0 {
            self.count(Direction::Down, read)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Metered {
    /// Writes to the connection and counts what it takes.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_ready(cx, Direction::Up));
        let written = ready!(Pin::new(&mut self.stream).poll_write(cx, bytes))?;
        self.count(Direction::Up, written)?;
        Poll::Ready(Ok(written))
    }

    /// Writes several pieces to the connection and counts what it takes.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_ready(cx, Direction::Up));
        let written = ready!(Pin::new(&mut self.stream).poll_write_vectored(cx, bytes))?;
        self.count(Direction::Up, written)?;
        Poll::Ready(Ok(written))
    }

    /// Whether the connection takes several pieces at once.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    /// Flushes the connection.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// Finishes writing to the connection.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::Instant;

    use super::*;

    /// Writes fail that the client takes nothing of for too long, and only those.
    #[tokio::test(start_paused = true)]
    async fn gives_up_on_clients_that_take_nothing() {
        let limit = Duration::from_secs(10);
        let (mut client, near) = duplex(4);
        let mut stream = WriteTimeout::new(Stream::boxed(near), limit);
        // Every byte that is taken gives the client more time.
        let slow = tokio::spawn(async move {
            let mut taken = [0; 4];
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_secs(9)).await;
                client.read_exact(&mut taken).await.unwrap();
            }
            client
        });
        stream.write_all(&[7; 24]).await.unwrap();
        let _client = slow.await.unwrap();
        let began = Instant::now();
        let error = stream.write_all(b"more").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(began.elapsed(), limit);
    }
}
