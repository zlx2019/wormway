//! Streams that go both ways, as one thing to read from and to write to.

use std::any::Any;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

/// What the other side is told about a stream that breaks off. The protocols that are spoken over
/// these streams have no codes of their own.
const BROKEN_OFF: u32 = 0;

/// A stream of a connection that goes both ways, like a connection over TCP. It breaks off when it
/// is dropped before it was shut down, so that the other side does not take what it has got for
/// everything.
#[derive(Debug)]
pub struct Stream {
    /// The way to the other side.
    send: SendStream,
    /// The way from there.
    receive: RecvStream,
    /// Whether everything was sent.
    is_finished: bool,
    /// Tells that it has broken off.
    broken: Arc<Notify>,
    /// What has to stay for as long as the stream does.
    _kept: Option<Box<dyn Any + Send + Sync>>,
}

impl Stream {
    /// Joins both ways of a stream.
    pub fn new(send: SendStream, receive: RecvStream) -> Self {
        Self {
            send,
            receive,
            is_finished: false,
            broken: Arc::default(),
            _kept: None,
        }
    }

    /// Has the stream keep `something` for as long as it is there.
    pub fn keeping(mut self, something: impl Any + Send + Sync) -> Self {
        self._kept = Some(Box::new(something));
        self
    }

    /// Waits until everything that was sent has arrived, after the stream is shut down, or until it
    /// has broken off. Closing the connection before that loses what is still on its way.
    pub fn delivered(&self) -> impl Future<Output = ()> + Send + Sync + 'static {
        let (stopped, broken) = (self.send.stopped(), self.broken.clone());
        async move {
            tokio::select! {
                // The other side has everything, wants nothing more, or is gone.
                _ = stopped => {}
                () = broken.notified() => {}
            }
        }
    }
}

impl AsyncRead for Stream {
    /// Reads what the other side has sent.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.receive), cx, buffer)
    }
}

impl AsyncWrite for Stream {
    /// Sends as much of `bytes` as there is room for.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, bytes)
    }

    /// Nothing is held back.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Tells the other side that this was all. What was sent before still arrives.
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.is_finished {
            self.send.finish()?;
            self.is_finished = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Stream {
    /// Breaks the stream off, unless it is over.
    fn drop(&mut self) {
        if !self.is_finished {
            // One that is gone already needs nothing.
            let _ = self.send.reset(BROKEN_OFF.into());
            self.broken.notify_one();
        }
    }
}
