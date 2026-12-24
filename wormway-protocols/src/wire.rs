//! What the streams of the protocols have in common: how they send, and what is wrong with those
//! that break.

use std::error::Error;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::AsyncWrite;

/// Sends some of `bytes` over `inner`. One that takes nothing is an error.
pub(crate) fn send<S>(cx: &mut Context<'_>, inner: &mut S, bytes: &[u8]) -> Poll<io::Result<usize>>
where
    S: AsyncWrite + Unpin,
{
    match ready!(Pin::new(inner).poll_write(cx, bytes)) {
        Ok(0) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        sent => Poll::Ready(sent),
    }
}

/// The error of a connection that ends in the middle of something. It must not look like an end
/// that others have forgotten to announce, as it does with TLS.
pub(crate) fn cut() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "ended in the middle of a message",
    )
}

/// The error of a connection with something that is not what it should be, which is `problem`.
pub(crate) fn broken(problem: impl Into<Box<dyn Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, problem)
}
