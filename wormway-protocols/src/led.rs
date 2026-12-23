//! Connections on which some bytes have to go out first.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A connection with some bytes in front of what is written first. They leave together with that, so
/// that nobody can tell them apart by their length, or alone if there is nothing to go with when
/// everything has to leave.
#[derive(Debug)]
pub struct Led<S> {
    /// Those that have not left yet.
    first: Bytes,
    /// The connection.
    stream: S,
}

impl<S> Led<S> {
    /// Has `first` go out over `stream` before anything else.
    pub(crate) fn new(first: Bytes, stream: S) -> Self {
        Self { first, stream }
    }
}

impl<S: AsyncWrite + Unpin> Led<S> {
    /// Writes the first bytes, without any others.
    fn poll_lead(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.first.is_empty() {
            match ready!(Pin::new(&mut self.stream).poll_write(cx, &self.first))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                written => self.first.advance(written),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Writes the first bytes and `bytes` behind them, and returns how many of the latter have left.
    fn poll_write_led(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        while !self.first.is_empty() {
            let mut slices = [IoSlice::new(&[]); 8];
            slices[0] = IoSlice::new(&self.first);
            let count = bytes.len().min(slices.len() - 1);
            slices[1..=count].copy_from_slice(&bytes[..count]);
            let writing = Pin::new(&mut self.stream).poll_write_vectored(cx, &slices[..=count]);
            let written = ready!(writing)?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            let of_first = written.min(self.first.len());
            self.first.advance(of_first);
            if written > of_first {
                return Poll::Ready(Ok(written - of_first));
            }
        }
        Pin::new(&mut self.stream).poll_write_vectored(cx, bytes)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Led<S> {
    /// Reads from the connection.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Led<S> {
    /// Writes to the connection, behind the first bytes.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.first.is_empty() || bytes.is_empty() {
            return Pin::new(&mut self.stream).poll_write(cx, bytes);
        }
        self.poll_write_led(cx, &[IoSlice::new(bytes)])
    }

    /// Writes several pieces to the connection, behind the first bytes.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.first.is_empty() || bytes.iter().all(|bytes| bytes.is_empty()) {
            return Pin::new(&mut self.stream).poll_write_vectored(cx, bytes);
        }
        self.poll_write_led(cx, bytes)
    }

    /// Whether the connection takes several pieces at once.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    /// Has everything leave, the first bytes included.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_lead(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// Finishes writing, once the first bytes have left.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_lead(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    /// Keeps each piece that is written, of which it takes a few bytes at once.
    struct Pieces {
        /// The pieces.
        taken: Vec<Vec<u8>>,
        /// The most that it takes at once.
        most: usize,
    }

    impl AsyncWrite for Pieces {
        /// Takes the piece.
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(bytes)])
        }

        /// Takes all of them as one.
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut piece = Vec::new();
            for bytes in bytes {
                piece.extend_from_slice(bytes);
            }
            piece.truncate(self.most);
            let length = piece.len();
            self.taken.push(piece);
            Poll::Ready(Ok(length))
        }

        /// Whether it does.
        fn is_write_vectored(&self) -> bool {
            true
        }

        /// There is nothing to wait for.
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        /// There is nothing to wait for.
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The first bytes go out with others, however few leave at once, and alone if nothing comes.
    #[tokio::test]
    async fn puts_the_first_bytes_in_front() {
        let led = |most| {
            let taken = Vec::new();
            Led::new(Bytes::from_static(b"first"), Pieces { taken, most })
        };
        let mut together = led(100);
        together.write_all(b" and more").await.unwrap();
        together.write_all(b" later").await.unwrap();
        assert_eq!(together.stream.taken, [&b"first and more"[..], b" later"]);

        for most in 1..12 {
            let mut slowly = led(most);
            slowly.write_all(b" and more").await.unwrap();
            slowly.flush().await.unwrap();
            assert_eq!(slowly.stream.taken.concat(), b"first and more", "{most}");
        }

        let mut alone = led(2);
        alone.flush().await.unwrap();
        assert_eq!(alone.stream.taken, [&b"fi"[..], b"rs", b"t"]);
        alone.write_all(b"ok").await.unwrap();
        assert_eq!(alone.stream.taken.concat(), b"firstok");
        let mut done = led(100);
        done.shutdown().await.unwrap();
        assert_eq!(done.stream.taken, [b"first"]);
    }
}
