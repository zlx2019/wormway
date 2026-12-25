//! Connections of any kind as one type, so that what passes them on is built once.

use std::io::{self, IoSlice};
use std::os::fd::AsFd;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UnixStream};

/// How long a connection is silent before the system asks whether the other side is still there.
const KEEPALIVE_TIME: Duration = Duration::from_secs(60);
/// How long it waits for the answer before it asks again.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// How many times it asks before it gives the connection up.
const KEEPALIVE_RETRIES: u32 = 4;
/// How many bytes the system may hold that it cannot send yet, see [`limit_unsent`].
#[cfg(any(target_os = "android", target_os = "linux"))]
const MOST_UNSENT: u32 = 128 * 1024;

/// Whatever bytes go through both ways.
pub trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}

/// A connection, from a client or to a server.
pub enum Stream {
    /// Over TCP.
    Tcp(TcpStream),
    /// Over a Unix socket.
    Unix(UnixStream),
    /// With something in between, such as TLS.
    Boxed(Box<dyn Duplex>),
}

impl Stream {
    /// Wraps a connection with something in between.
    pub fn boxed(stream: impl Duplex + 'static) -> Self {
        Self::Boxed(Box::new(stream))
    }

    /// Has the connection break off when it is dropped, if it is one over TCP: the other side sees
    /// that something is missing, rather than an end like any other.
    pub fn break_off(&self) {
        if let Self::Tcp(stream) = self {
            // One that is gone already needs nothing.
            let _ = stream.set_zero_linger();
        }
    }
}

impl From<TcpStream> for Stream {
    /// Takes a TCP connection as it is.
    fn from(stream: TcpStream) -> Self {
        Self::Tcp(stream)
    }
}

impl From<UnixStream> for Stream {
    /// Takes a connection over a Unix socket as it is.
    fn from(stream: UnixStream) -> Self {
        Self::Unix(stream)
    }
}

/// Calls the same method on whichever stream there is.
macro_rules! forward {
    ($stream:expr, $pinned:ident => $call:expr) => {
        match $stream.get_mut() {
            Stream::Tcp(stream) => {
                let $pinned = Pin::new(stream);
                $call
            }
            Stream::Unix(stream) => {
                let $pinned = Pin::new(stream);
                $call
            }
            Stream::Boxed(stream) => {
                let $pinned = Pin::new(&mut **stream);
                $call
            }
        }
    };
}

impl AsyncRead for Stream {
    /// Reads from the stream inside.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        forward!(self, stream => stream.poll_read(cx, buffer))
    }
}

impl AsyncWrite for Stream {
    /// Writes to the stream inside.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        forward!(self, stream => stream.poll_write(cx, bytes))
    }

    /// Writes to the stream inside.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        forward!(self, stream => stream.poll_write_vectored(cx, bytes))
    }

    /// Whether the stream inside writes several pieces at once.
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(stream) => stream.is_write_vectored(),
            Self::Unix(stream) => stream.is_write_vectored(),
            Self::Boxed(stream) => stream.is_write_vectored(),
        }
    }

    /// Flushes the stream inside.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        forward!(self, stream => stream.poll_flush(cx))
    }

    /// Finishes writing to the stream inside.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        forward!(self, stream => stream.poll_shutdown(cx))
    }
}

/// Has the system look after the connection of `socket` while nothing goes through it: it notices
/// when the other side is gone, and what stands in between, such as address translation, does not
/// forget the connection. For connections that may be silent for long, which those that a listener
/// has accepted have already.
pub fn keep_alive(socket: &impl AsFd) -> io::Result<()> {
    let settings = TcpKeepalive::new()
        .with_time(KEEPALIVE_TIME)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_RETRIES);
    SockRef::from(socket).set_tcp_keepalive(&settings)
}

/// Has the system take no more from the connection of `socket` than it can send soon. For
/// connections that many things share: otherwise all that one of them has sent at once has to leave
/// before anything else does, and there may be megabytes of it. Only Linux can do that.
pub fn limit_unsent(socket: &impl AsFd) -> io::Result<()> {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    SockRef::from(socket).set_tcp_notsent_lowat(MOST_UNSENT)?;
    let _ = socket;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Bytes go through every kind of stream both ways, and its end is told apart.
    #[tokio::test]
    async fn passes_through() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap());
        let (tcp, accepted) = tokio::join!(tcp, listener.accept());
        let (unix, other) = UnixStream::pair().unwrap();
        let (memory, end) = tokio::io::duplex(64);
        let pairs = [
            (
                Stream::from(tcp.unwrap()),
                Stream::from(accepted.unwrap().0),
            ),
            (Stream::from(unix), Stream::from(other)),
            (Stream::boxed(memory), Stream::boxed(end)),
        ];
        for (mut near, mut far) in pairs {
            near.write_all(b"ping").await.unwrap();
            near.shutdown().await.unwrap();
            let mut read = String::new();
            far.read_to_string(&mut read).await.unwrap();
            assert_eq!(read, "ping");
            far.write_all(b"pong").await.unwrap();
            far.flush().await.unwrap();
            let mut read = [0; 4];
            near.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"pong");
        }
    }

    /// The system checks on connections that are kept alive.
    #[tokio::test]
    async fn keeps_connections_alive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        assert!(!SockRef::from(&stream).keepalive().unwrap());
        keep_alive(&stream).unwrap();
        assert!(SockRef::from(&stream).keepalive().unwrap());
    }
}
