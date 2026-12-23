//! Connections to proxies that get to know the destination together with the first bytes for it.
//! That saves a packet, and the request does not stand out by its length.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// How long the request waits for the first bytes. Clients that speak first mostly do so within
/// that, and those that wait for the destination to speak do not notice much.
const WAIT: Duration = Duration::from_millis(300);
/// The ports of protocols where the server speaks first, so that there is nothing to wait for: FTP,
/// SSH, SMTP, POP3, IMAP, submission, MySQL and VNC.
const SERVER_FIRST: [u16; 8] = [21, 22, 25, 110, 143, 587, 3306, 5900];

/// A connection whose request leaves with the first bytes that are written, or when it is flushed.
/// If somebody waits for an answer, that happens after a moment.
pub(crate) struct Prompt<S> {
    /// The connection.
    stream: S,
    /// Fires when the request has waited for long enough, as long as it has not left.
    waits: Option<Pin<Box<Sleep>>>,
}

impl<S> Prompt<S> {
    /// Has the request on `stream` leave in time, which is for a destination at `port`.
    pub(crate) fn new(stream: S, port: u16) -> Self {
        let wait = if SERVER_FIRST.contains(&port) {
            Duration::ZERO
        } else {
            WAIT
        };
        Self {
            stream,
            waits: Some(Box::pin(tokio::time::sleep(wait))),
        }
    }

    /// Takes note of what became of writing something, which the request leaves with.
    fn wrote(&mut self, written: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if matches!(written, Poll::Ready(Ok(1..))) {
            self.waits = None;
        }
        written
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Prompt<S> {
    /// Reads from the connection. Nothing comes before the request has left.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(timer) = &mut this.waits
            && timer.as_mut().poll(cx).is_ready()
            && let Poll::Ready(flushed) = Pin::new(&mut this.stream).poll_flush(cx)
        {
            flushed?;
            this.waits = None;
        }
        Pin::new(&mut this.stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prompt<S> {
    /// Writes to the connection.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, bytes);
        self.wrote(written)
    }

    /// Writes several pieces to the connection.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(cx, bytes);
        self.wrote(written)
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::time::Instant;
    use wormway_protocols::trojan::{self, Request};

    use super::*;

    /// A connection that asks for datagrams, for a destination at `port`, and its other end.
    fn connection(port: u16) -> (Prompt<wormway_protocols::Led<DuplexStream>>, DuplexStream) {
        let (near, far) = duplex(1000);
        let asking = trojan::ask(near, &[b'0'; 56], &Request::Associate);
        (Prompt::new(asking, port), far)
    }

    /// The request leaves with the first bytes, or alone if nobody has any for a moment, at once
    /// where the server speaks first.
    #[tokio::test(start_paused = true)]
    async fn asks_in_time() {
        let request = Request::Associate.write(&[b'0'; 56]);
        let (mut near, mut far) = connection(443);
        let began = Instant::now();
        near.write_all(b"hello").await.unwrap();
        let mut got = vec![0; 1000];
        let length = far.read(&mut got).await.unwrap();
        assert_eq!(got[..length], [&request[..], b"hello"].concat());
        assert!(near.waits.is_none() && began.elapsed().is_zero());

        for (port, wait) in [(443, WAIT), (22, Duration::ZERO)] {
            let (mut near, mut far) = connection(port);
            let began = Instant::now();
            let listening = async {
                let mut answer = [0; 5];
                near.read_exact(&mut answer).await.unwrap();
                answer
            };
            let answering = async {
                let length = far.read(&mut got).await.unwrap();
                assert_eq!(got[..length], request);
                far.write_all(b"hello").await.unwrap();
            };
            let (answer, ()) = tokio::join!(listening, answering);
            assert_eq!(&answer, b"hello");
            let elapsed = began.elapsed();
            assert!(elapsed >= wait && elapsed < wait + WAIT / 2, "{elapsed:?}");
        }
    }
}
