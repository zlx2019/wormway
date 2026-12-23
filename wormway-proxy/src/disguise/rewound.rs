//! Connections of which something was read already that is for somebody else.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use wormway_runtime::Inside;

/// A connection that starts with bytes which were read before.
pub(super) struct Rewound<S> {
    /// Those that nobody has read again yet.
    first: Bytes,
    /// The connection.
    stream: S,
}

impl<S> Rewound<S> {
    /// Puts `first` in front of what comes from `stream`.
    pub(super) fn new(first: Bytes, stream: S) -> Self {
        Self { first, stream }
    }
}

impl Inside for Rewound<TlsStream<TcpStream>> {
    /// Returns the connection that the TLS is on.
    fn tcp(&self) -> Option<&TcpStream> {
        Some(self.stream.get_ref().0)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewound<S> {
    /// Reads the first bytes, and then from the connection.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.first.is_empty() {
            return Pin::new(&mut self.stream).poll_read(cx, buffer);
        }
        let length = self.first.len().min(buffer.remaining());
        buffer.put_slice(&self.first[..length]);
        self.first.advance(length);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewound<S> {
    /// Writes to the connection.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    /// Writes several pieces to the connection.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bytes)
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

    use super::*;

    /// What was read before comes first, however little is read at once, and the rest after it.
    #[tokio::test]
    async fn starts_with_what_was_read() {
        let (near, mut far) = duplex(64);
        far.write_all(b" world").await.unwrap();
        let mut stream = Rewound::new(Bytes::from_static(b"hello"), near);
        let mut start = [0; 2];
        stream.read_exact(&mut start).await.unwrap();
        assert_eq!(&start, b"he");
        stream.write_all(b"answer").await.unwrap();
        drop(far.shutdown().await);
        let mut rest = String::new();
        stream.read_to_string(&mut rest).await.unwrap();
        assert_eq!(rest, "llo world");
        drop(stream);
        let mut answer = String::new();
        far.read_to_string(&mut answer).await.unwrap();
        assert_eq!(answer, "answer");
    }
}
