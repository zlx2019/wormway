//! The stream of a connection as the client sees it, once it has asked for that.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::Answer;

/// The most bytes to read at once before the answer is there, which has hardly more than that.
const ROOM: usize = 1024;

/// A connection to a destination, without what the server puts in front of everything else: its
/// answer. If that says that there is no connection, reading fails with the reason.
#[derive(Debug)]
pub struct Answered<S> {
    /// The stream.
    stream: S,
    /// What was read of the answer so far, or what came right behind it.
    read: BytesMut,
    /// Whether all of the answer was there.
    is_answered: bool,
}

impl<S> Answered<S> {
    /// Expects an answer on `stream`, on which the server has been asked for a connection.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            read: BytesMut::new(),
            is_answered: false,
        }
    }
}

impl<S: AsyncRead + Unpin> Answered<S> {
    /// Reads the answer, which is ready once the server has connected.
    fn poll_answer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let problem = match Answer::read(&self.read) {
                Ok(Some((Answer::Connected, length))) => {
                    self.read.advance(length);
                    self.is_answered = true;
                    return Poll::Ready(Ok(()));
                }
                Ok(Some((Answer::Refused(reason), _))) => {
                    let problem = format!("the proxy says: {reason}");
                    io::Error::new(io::ErrorKind::ConnectionRefused, problem)
                }
                Ok(None) => {
                    let mut room = [0; ROOM];
                    let mut buffer = ReadBuf::new(&mut room);
                    ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buffer))?;
                    if !buffer.filled().is_empty() {
                        self.read.extend_from_slice(buffer.filled());
                        continue;
                    }
                    let problem = "the server has left without an answer";
                    io::Error::new(io::ErrorKind::ConnectionAborted, problem)
                }
                Err(_) => {
                    let problem = "the server does not answer with Hysteria 2";
                    io::Error::new(io::ErrorKind::InvalidData, problem)
                }
            };
            return Poll::Ready(Err(problem));
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Answered<S> {
    /// Reads from the connection, and leaves the answer out.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.is_answered {
            ready!(this.poll_answer(cx))?;
        }
        if this.read.is_empty() {
            return Pin::new(&mut this.stream).poll_read(cx, buffer);
        }
        let length = this.read.len().min(buffer.remaining());
        buffer.put_slice(&this.read.split_to(length));
        if this.read.is_empty() {
            // It has room for more, which nobody needs any longer.
            this.read = BytesMut::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Answered<S> {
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

    /// Returns what a client reads of what a server `says`, which comes in pieces of `size` bytes.
    async fn read(says: &[u8], size: usize) -> io::Result<Vec<u8>> {
        let (near, mut far) = duplex(size);
        let says = says.to_vec();
        tokio::spawn(async move {
            let _ = far.write_all(&says).await;
        });
        let mut stream = Answered::new(near);
        let (mut read, mut few) = (Vec::new(), [0; 3]);
        loop {
            let length = stream.read(&mut few).await?;
            if length == 0 {
                return Ok(read);
            }
            read.extend_from_slice(&few[..length]);
        }
    }

    /// The answer is no part of the connection, in however many pieces it comes, and nothing behind
    /// it gets lost.
    #[tokio::test]
    async fn leaves_the_answer_out() {
        let says = [&Answer::Connected.write()[..], b"hello from there"].concat();
        for size in [1, 7, says.len() - 16, says.len() - 1, says.len()] {
            let read = read(&says, size).await.unwrap();
            assert_eq!(read, b"hello from there", "{size}");
        }
        let says = Answer::Connected.write();
        assert_eq!(read(&says, 100).await.unwrap(), b"");
    }

    /// If there is no connection, clients hear why.
    #[tokio::test]
    async fn says_why_there_is_none() {
        let refused = Answer::Refused("no such host".to_owned()).write();
        for (says, problem) in [
            (&refused[..], "the proxy says: no such host"),
            (&refused[..20], "the server has left without an answer"),
            (b"", "the server has left without an answer"),
            (b"\0\x48\x01", "the server does not answer with Hysteria 2"),
        ] {
            let error = read(says, 9).await.unwrap_err();
            assert_eq!(error.to_string(), problem);
        }
    }
}
