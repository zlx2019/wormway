//! Connections that a proxy has accepted, and that are for the gateway: Pingora takes them for TLS
//! connections of its own.

use std::fmt;
use std::io::{self, IoSlice};
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::SystemTime;

use async_trait::async_trait;
use pingora::protocols::raw_connect::ProxyDigest;
use pingora::protocols::tls::SslDigest;
use pingora::protocols::{
    ALPN, GetProxyDigest, GetSocketDigest, GetTimingDigest, GetTransportState, Peek, Shutdown,
    SocketDigest, Ssl, TimingDigest, TransportState, UniqueID, UniqueIDType,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter, ReadBuf};
use wormway_runtime::{Inside, Unwrapped};

use crate::accepted::transport_state;

/// How many bytes wait for the end of a small answer, so that its header and its body leave in one
/// record of TLS.
const WRITE_BUFFER: usize = 4096;
/// The descriptor of a socket that there is none of.
const NO_SOCKET: UniqueIDType = -1;

/// A connection from a proxy.
pub(crate) struct Handed {
    /// What the proxy has left of it.
    stream: BufWriter<Box<dyn Inside>>,
    /// The descriptor of the socket, or a number that no socket has if there is none.
    id: UniqueIDType,
    /// What Pingora gets to know about the TLS, if there was some.
    tls: Option<Arc<SslDigest>>,
    /// Whether the client speaks HTTP/2.
    http2: bool,
    /// What Pingora gets to know about the socket.
    socket: Arc<SocketDigest>,
    /// When the gateway got it.
    since: SystemTime,
}

impl From<Unwrapped> for Handed {
    /// Takes the connection as it is.
    fn from(conn: Unwrapped) -> Self {
        /// The last number that a connection without a socket has got.
        static LAST: AtomicI32 = AtomicI32::new(NO_SOCKET);

        let tls = conn.tls.map(|tls| {
            Arc::new(SslDigest::new(
                tls.cipher,
                tls.version,
                None,
                None,
                Vec::new(),
            ))
        });
        let socket = conn.stream.tcp().map(AsRawFd::as_raw_fd);
        let digest = SocketDigest::from_raw_fd(socket.unwrap_or(NO_SOCKET));
        let _ = digest.peer_addr.set(Some(conn.peer.into()));
        let _ = digest.local_addr.set(Some(conn.local.into()));
        Self {
            id: socket.unwrap_or_else(|| LAST.fetch_sub(1, Ordering::Relaxed) - 1),
            socket: Arc::new(digest),
            stream: BufWriter::with_capacity(WRITE_BUFFER, conn.stream),
            tls,
            http2: conn.tls.is_some_and(|tls| tls.http2),
            since: SystemTime::now(),
        }
    }
}

impl fmt::Debug for Handed {
    /// Tells what it is, for the logs of Pingora.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handed")
            .field("peer", &self.socket.peer_addr())
            .finish_non_exhaustive()
    }
}

impl AsyncRead for Handed {
    /// Reads what the client sends.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Handed {
    /// Writes to the client.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    /// Writes several pieces to the client.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bytes)
    }

    /// Small pieces are put together either way.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    /// Has everything leave that was written.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// Tells the client that nothing more comes.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Drop for Handed {
    /// Sends what still waits, as far as that goes right away: the start of a response that has broken
    /// off, for one, after which nobody flushes.
    fn drop(&mut self) {
        if !self.stream.buffer().is_empty() {
            let mut nobody = Context::from_waker(Waker::noop());
            let _ = Pin::new(&mut self.stream).poll_flush(&mut nobody);
        }
    }
}

#[async_trait]
impl Shutdown for Handed {
    /// Ends the connection. One that is gone already needs nothing.
    async fn shutdown(&mut self) {
        let _ = AsyncWriteExt::shutdown(self).await;
    }
}

impl UniqueID for Handed {
    /// Returns the descriptor of the socket, as Pingora does.
    fn id(&self) -> UniqueIDType {
        self.id
    }
}

impl Ssl for Handed {
    /// Returns what the proxy has told about the TLS.
    fn get_ssl_digest(&self) -> Option<Arc<SslDigest>> {
        self.tls.clone()
    }

    /// Returns the version of HTTP that the proxy has agreed on.
    fn selected_alpn_proto(&self) -> Option<ALPN> {
        Some(if self.http2 { ALPN::H2 } else { ALPN::H1 })
    }
}

impl GetTimingDigest for Handed {
    /// Returns when the gateway got the connection.
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        vec![Some(TimingDigest {
            established_ts: self.since,
            ..TimingDigest::default()
        })]
    }
}

impl GetProxyDigest for Handed {
    /// Clients are not reached through a proxy.
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        None
    }
}

impl GetSocketDigest for Handed {
    /// Returns what there is to know about the socket.
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        Some(self.socket.clone())
    }
}

impl GetTransportState for Handed {
    /// Asks the socket whether the client is still there. Nothing else can tell.
    fn get_transport_state(&self) -> Option<TransportState> {
        transport_state(self.stream.get_ref().tcp()?)
    }
}

impl Peek for Handed {}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};
    use wormway_runtime::TlsFacts;

    use super::*;

    /// Pingora learns where the connection comes from, what its TLS is like and when the client
    /// has left, and small pieces go out together.
    #[tokio::test]
    async fn tells_about_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(local).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let peer = "192.0.2.1:5000".parse().unwrap();
        let tls = TlsFacts {
            version: "TLSv1_3",
            cipher: "TLS13_AES_128_GCM_SHA256",
            http2: true,
        };
        let descriptor = accepted.as_raw_fd();
        let mut handed = Handed::from(Unwrapped {
            stream: Box::new(accepted),
            peer,
            proxy: None,
            local,
            tls: Some(tls),
        });
        assert_eq!(handed.id(), descriptor);
        let socket = handed.get_socket_digest().unwrap();
        assert_eq!(socket.peer_addr().and_then(|at| at.as_inet()), Some(&peer));
        assert_eq!(
            socket.local_addr().and_then(|at| at.as_inet()),
            Some(&local)
        );
        assert_eq!(handed.get_ssl_digest().unwrap().version, "TLSv1_3");
        assert_eq!(handed.selected_alpn_proto(), Some(ALPN::H2));

        handed.write_all(b"head").await.unwrap();
        handed.write_all(b"body").await.unwrap();
        let mut read = [0; 8];
        let early = tokio::time::timeout(Duration::from_millis(100), client.read(&mut read)).await;
        assert!(early.is_err(), "nothing arrives before the flush");
        handed.flush().await.unwrap();
        client.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"headbody");

        assert_eq!(handed.get_transport_state(), Some(TransportState::Open));
        drop(client);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while handed.get_transport_state() != Some(TransportState::Closed) {
            assert!(tokio::time::Instant::now() < deadline, "still there");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Without a socket, each is still another one.
        let [one, other] = [(); 2].map(|()| {
            Handed::from(Unwrapped {
                stream: Box::new(tokio::io::duplex(64).0),
                peer,
                proxy: None,
                local,
                tls: None,
            })
        });
        assert!(one.id() < NO_SOCKET && other.id() < NO_SOCKET && one.id() != other.id());
        assert_eq!(one.get_transport_state(), None);
        assert!(one.get_ssl_digest().is_none() && one.selected_alpn_proto() == Some(ALPN::H1));
        let socket = one.get_socket_digest().unwrap();
        assert_eq!(
            socket.local_addr().and_then(|at| at.as_inet()),
            Some(&local)
        );
    }

    /// What was written before a connection is given up still reaches the client.
    #[tokio::test]
    async fn sends_what_waits_at_the_end() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut handed = Handed::from(Unwrapped {
            stream: Box::new(near),
            peer: "192.0.2.1:5000".parse().unwrap(),
            proxy: None,
            local: "192.0.2.2:443".parse().unwrap(),
            tls: None,
        });
        handed.write_all(b"head").await.unwrap();
        drop(handed);
        let mut all = Vec::new();
        far.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"head");
    }
}
