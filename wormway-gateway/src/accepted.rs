//! Connections that the listeners of the gateway have accepted, as Pingora gets them: a header
//! leaves in one call with the content after it, and a file goes out without passing through memory.
//!
//! Pingora writes every body from memory, and counts what it has written. For a part of a file it
//! gets bytes that only stand for the content, see [`Accepted::lend`], and the connection sends the
//! file once they come to it. So Pingora counts and frames the content like any other.

use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, IoSlice};
use std::ops::Range;
use std::os::unix::io::AsRawFd;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use pingora::protocols::raw_connect::ProxyDigest;
use pingora::protocols::{
    GetProxyDigest, GetSocketDigest, GetTimingDigest, GetTransportState, Peek, Shutdown,
    SocketDigest, Ssl, TimingDigest, TransportState, UniqueID, UniqueIDType,
};
use rustix::io::{Errno, retry_on_intr};
use rustix::net::{SendFlags, send};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Sleep;
use wormway_runtime::Connection;

use crate::files::SHORTER;

/// How many bytes wait for what follows them: a header, and a small content with it. As many as
/// go into one packet, like in the connections that Pingora accepts itself.
const WAITING: usize = 1460;
/// The most pieces that leave in one call, as many as tokio puts together.
const PIECES: usize = 64;
/// How many bytes are read ahead at once: most requests fit, so that Pingora finds all of them.
const AHEAD: usize = 1024;
/// The most bytes of a file that go out as one piece of a body.
pub(crate) const PART: usize = 1024 * 1024;

/// The bytes that stand for the content of files. Nobody reads or writes them, so that the system
/// never has to find memory for them.
static BLANK: OnceLock<Bytes> = OnceLock::new();

/// Whether `bytes` stand for the content of a file.
fn is_blank(bytes: &[u8]) -> bool {
    let within = |blank: &Bytes| blank.as_ptr_range().contains(&bytes.as_ptr());
    !bytes.is_empty() && BLANK.get().is_some_and(within)
}

/// A connection of a client.
pub(crate) struct Accepted {
    /// The connection itself.
    stream: TcpStream,
    /// What was read ahead, which comes before the rest. Empty and without memory afterwards.
    ahead: BytesMut,
    /// What waits to leave with what follows it. Without memory while there is nothing, so that a
    /// connection that waits for its next request holds none.
    waiting: BytesMut,
    /// The part of a file to send next, for the bytes that stand for it.
    lent: Mutex<Option<Box<Part>>>,
    /// What Pingora gets to know about the socket.
    socket: Arc<SocketDigest>,
}

/// A part of a file, on its way to the client.
struct Part {
    /// The file.
    file: Arc<File>,
    /// The bytes of it that are left to send.
    left: Range<u64>,
    /// How long the client may take in nothing more.
    limit: Duration,
    /// Runs while the client takes in nothing.
    stalled: Option<Pin<Box<Sleep>>>,
}

/// Has `send` send to `stream` once that takes more. Fails once the client has taken in nothing more
/// for `limit`, for which `stalled` keeps the time.
fn poll_send(
    stream: &TcpStream,
    cx: &mut Context<'_>,
    limit: Duration,
    stalled: &mut Option<Pin<Box<Sleep>>>,
    send: impl Fn(&TcpStream) -> rustix::io::Result<usize>,
) -> Poll<io::Result<usize>> {
    let send = || retry_on_intr(|| send(stream));
    while stream.poll_write_ready(cx)?.is_ready() {
        match stream.try_io(Interest::WRITABLE, || Ok(send()?)) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            sent => {
                *stalled = None;
                return Poll::Ready(sent);
            }
        }
    }
    let timer = stalled.get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
    ready!(timer.as_mut().poll(cx));
    *stalled = None;
    // Linux tells that there is room only once a good part of what waits has left, which may take a
    // slow client longer than this. If it has taken in anything at all, there is some room.
    Poll::Ready(send().map_err(|error| match error {
        Errno::AGAIN => ErrorKind::TimedOut.into(),
        error => error.into(),
    }))
}

impl Accepted {
    /// Takes `conn` over from the listener.
    pub(crate) fn new(conn: Connection) -> Self {
        // The same as Pingora's own listeners set up, so that `client_addr()` works: here it is the
        // client, who may have come through a proxy.
        let socket = SocketDigest::from_raw_fd(conn.stream.as_raw_fd());
        let _ = socket.peer_addr.set(Some(conn.peer.into()));
        Self {
            stream: conn.stream,
            ahead: BytesMut::new(),
            waiting: BytesMut::new(),
            lent: Mutex::new(None),
            socket: Arc::new(socket),
        }
    }

    /// Waits for the first `count` bytes, and leaves them to be read. Fails if the client ends the
    /// connection before that.
    pub(crate) async fn read_ahead(&mut self, count: usize) -> io::Result<()> {
        self.ahead.reserve(AHEAD.max(count));
        while self.ahead.len() < count {
            if self.stream.read_buf(&mut self.ahead).await? == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(())
    }

    /// Returns bytes that stand for the next `most` bytes of `file` from byte `first` on, or for as
    /// many as one piece may have. They have to be written to this connection next, and the client
    /// gets the file instead. That fails if the client takes in nothing more for `limit`.
    pub(crate) fn lend(&self, file: &Arc<File>, first: u64, most: u64, limit: Duration) -> Bytes {
        let blank = BLANK.get_or_init(|| Bytes::from(vec![0; PART]));
        let count = usize::try_from(most).unwrap_or(PART).min(PART);
        let part = Part {
            file: file.clone(),
            left: first..first + count as u64,
            limit,
            stalled: None,
        };
        *self.lent.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(part));
        blank.slice(..count)
    }

    /// Sends more of the file that [`lend`](Self::lend) has got, `count` bytes at most, after what
    /// waits.
    fn poll_send_file(&mut self, cx: &mut Context<'_>, count: usize) -> Poll<io::Result<usize>> {
        let lent = self.lent.get_mut().unwrap_or_else(PoisonError::into_inner);
        let Some(part) = lent else {
            return Poll::Ready(Err(io::Error::other("there is no file to send")));
        };
        let Part {
            file,
            left,
            limit,
            stalled,
        } = &mut **part;
        while !self.waiting.is_empty() {
            let send = |stream: &_| send_more(stream, &self.waiting);
            match ready!(poll_send(&self.stream, cx, *limit, stalled, send))? {
                0 => return Poll::Ready(Err(ErrorKind::WriteZero.into())),
                sent => self.waiting.advance(sent),
            }
        }
        self.waiting = BytesMut::new();
        let next = left.start;
        let count = usize::try_from(left.end - next).map_or(count, |left| left.min(count));
        let send = |stream: &_| send_file(stream, file, next, count);
        match ready!(poll_send(&self.stream, cx, *limit, stalled, send))? {
            0 => Poll::Ready(Err(io::Error::new(ErrorKind::UnexpectedEof, SHORTER))),
            sent => {
                left.start += sent as u64;
                if left.is_empty() {
                    *lent = None;
                }
                Poll::Ready(Ok(sent))
            }
        }
    }
}

/// Sends as much of `bytes` as `stream` takes now. Linux may keep them for what comes right after.
fn send_more(stream: &TcpStream, bytes: &[u8]) -> rustix::io::Result<usize> {
    #[cfg(target_os = "linux")]
    let flags = SendFlags::MORE | SendFlags::NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = SendFlags::empty();
    send(stream, bytes, flags)
}

/// Has the system send up to `count` bytes of `file` from byte `first` on, as many as `stream` takes
/// now. None are left of the file if there are 0.
#[cfg(target_os = "linux")]
fn send_file(
    stream: &TcpStream,
    file: &File,
    mut first: u64,
    count: usize,
) -> rustix::io::Result<usize> {
    rustix::fs::sendfile(stream, file, Some(&mut first), count)
}

/// Sends up to `count` bytes of `file` from byte `first` on, as many as `stream` takes now. None are
/// left of the file if there are 0. They pass through memory: every other system has a way of its own
/// to do without that, and Wormway is only developed there.
#[cfg(not(target_os = "linux"))]
fn send_file(
    stream: &TcpStream,
    file: &File,
    first: u64,
    count: usize,
) -> rustix::io::Result<usize> {
    let mut bytes = vec![0; count.min(64 * 1024)];
    let read = rustix::io::pread(file, &mut bytes, first)?;
    match bytes.get(..read) {
        Some(bytes) if read > 0 => send(stream, bytes, SendFlags::empty()),
        _ => Ok(0),
    }
}

/// Asks `stream` whether the client is still there, as Pingora does with its own, without waiting or
/// reading.
pub(crate) fn transport_state(stream: &TcpStream) -> Option<TransportState> {
    let ready = pin!(stream.ready(Interest::READABLE | Interest::ERROR));
    match ready.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Pending => Some(TransportState::Open),
        Poll::Ready(Ok(ready)) if ready.is_error() => Some(TransportState::Reset),
        Poll::Ready(Ok(ready)) if ready.is_read_closed() => Some(TransportState::Closed),
        Poll::Ready(Ok(_)) => Some(TransportState::Open),
        Poll::Ready(Err(_)) => None,
    }
}

impl fmt::Debug for Accepted {
    /// Tells what it is, for the logs of Pingora.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Accepted")
            .field("peer", &self.socket.peer_addr())
            .finish_non_exhaustive()
    }
}

impl AsyncRead for Accepted {
    /// Reads what the client sends, first what was read ahead.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ahead.is_empty() {
            return Pin::new(&mut self.stream).poll_read(cx, buffer);
        }
        let count = self.ahead.len().min(buffer.remaining());
        buffer.put_slice(&self.ahead.split_to(count));
        if self.ahead.is_empty() {
            self.ahead = BytesMut::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Accepted {
    /// Writes to the client, or sends the file that `bytes` stand for.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if is_blank(bytes) {
            return self.get_mut().poll_send_file(cx, bytes.len());
        }
        self.poll_write_vectored(cx, &[IoSlice::new(bytes)])
    }

    /// Writes several pieces to the client: together with what waits, or they wait as well if there
    /// is not much of them.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pieces: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Self {
            stream,
            waiting,
            lent,
            ..
        } = self.get_mut();
        let lent = lent.get_mut().unwrap_or_else(PoisonError::into_inner);
        if lent.is_some() || pieces.iter().any(|piece| is_blank(piece)) {
            // Rather nothing than something else than the file.
            return Poll::Ready(Err(io::Error::other("a file is to be sent on its own")));
        }
        let count: usize = pieces.iter().map(|piece| piece.len()).sum();
        if waiting.len() + count <= WAITING {
            if waiting.capacity() == 0 {
                waiting.reserve(WAITING);
            }
            for piece in pieces {
                waiting.extend_from_slice(piece);
            }
            return Poll::Ready(Ok(count));
        }
        while !waiting.is_empty() {
            let mut together = [IoSlice::new(&[]); PIECES];
            let all = std::iter::once(IoSlice::new(waiting)).chain(pieces.iter().copied());
            let used = together
                .iter_mut()
                .zip(all)
                .map(|(to, piece)| *to = piece)
                .count();
            let written =
                ready!(Pin::new(&mut *stream).poll_write_vectored(cx, &together[..used]))?;
            if written == 0 {
                return Poll::Ready(Err(ErrorKind::WriteZero.into()));
            }
            let Some(more) = written.checked_sub(waiting.len()) else {
                waiting.advance(written);
                continue;
            };
            *waiting = BytesMut::new();
            if more > 0 {
                return Poll::Ready(Ok(more));
            }
        }
        match pieces {
            [piece] => Pin::new(stream).poll_write(cx, piece),
            _ => Pin::new(stream).poll_write_vectored(cx, pieces),
        }
    }

    /// Pieces that do not wait leave in one call.
    fn is_write_vectored(&self) -> bool {
        true
    }

    /// Has everything leave that was written.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            stream, waiting, ..
        } = &mut *self;
        while !waiting.is_empty() {
            match ready!(Pin::new(&mut *stream).poll_write(cx, waiting))? {
                0 => return Poll::Ready(Err(ErrorKind::WriteZero.into())),
                written => waiting.advance(written),
            }
        }
        *waiting = BytesMut::new();
        Poll::Ready(Ok(()))
    }

    /// Tells the client that nothing more comes, once everything has left.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Drop for Accepted {
    /// Sends what still waits, as far as the connection takes it right away: the start of a response
    /// that has broken off, for one, after which nobody flushes.
    fn drop(&mut self) {
        if !self.waiting.is_empty() {
            let _ = self.stream.try_write(&self.waiting);
        }
    }
}

#[async_trait]
impl Shutdown for Accepted {
    /// Ends the connection. One that is gone already needs nothing.
    async fn shutdown(&mut self) {
        let _ = AsyncWriteExt::shutdown(self).await;
    }
}

impl UniqueID for Accepted {
    /// Returns the descriptor of the socket, as Pingora does.
    fn id(&self) -> UniqueIDType {
        self.stream.as_raw_fd()
    }
}

/// There is no TLS, or it is around this.
impl Ssl for Accepted {}

impl GetTimingDigest for Accepted {
    /// Nobody asks for it.
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        Vec::new()
    }
}

impl GetProxyDigest for Accepted {
    /// Clients are not reached through a proxy.
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        None
    }
}

impl GetSocketDigest for Accepted {
    /// Returns what there is to know about the socket.
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        Some(self.socket.clone())
    }
}

impl GetTransportState for Accepted {
    /// Tells whether the client is still there.
    fn get_transport_state(&self) -> Option<TransportState> {
        transport_state(&self.stream)
    }
}

#[async_trait]
impl Peek for Accepted {
    /// Shows what was read ahead, if that is enough.
    async fn try_peek(&mut self, buffer: &mut [u8]) -> io::Result<bool> {
        let Some(start) = self.ahead.get(..buffer.len()) else {
            return Ok(false);
        };
        buffer.copy_from_slice(start);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::future::poll_fn;
    use std::io::Write;

    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::*;

    /// How long any step of a test may take, so that a test that hangs fails instead.
    const LIMIT: Duration = Duration::from_secs(5);

    /// A connection as a listener gets it, and the client at its other end.
    async fn pair() -> (Accepted, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (client, accepted) = tokio::join!(client, listener.accept());
        let (stream, peer) = accepted.unwrap();
        let conn = Connection {
            stream,
            peer,
            proxy: None,
        };
        (Accepted::new(conn), client.unwrap())
    }

    /// Returns the next `count` bytes that `client` gets.
    async fn read(client: &mut TcpStream, count: usize) -> Vec<u8> {
        let mut read = vec![0; count];
        let reading = timeout(LIMIT, client.read_exact(&mut read));
        reading.await.expect("in time").expect("read");
        read
    }

    /// A file with `content`.
    fn file(content: &[u8]) -> Arc<File> {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(content).unwrap();
        Arc::new(file)
    }

    /// `count` bytes in which every place looks different from those around it.
    fn content(count: usize) -> Vec<u8> {
        (0..count).map(|i| (i * 7 % 251) as u8).collect()
    }

    /// Small pieces wait for the flush, and hold no memory afterwards; more than fits into a packet
    /// takes along what waits.
    #[tokio::test]
    async fn sends_a_header_with_what_follows() {
        let (mut conn, mut client) = pair().await;
        conn.write_all(b"head").await.unwrap();
        conn.write_all(b"body").await.unwrap();
        let mut early = [0; 8];
        let nothing = timeout(Duration::from_millis(100), client.read(&mut early)).await;
        assert!(nothing.is_err(), "it arrives before the flush");
        conn.flush().await.unwrap();
        assert_eq!(read(&mut client, 8).await, b"headbody");
        assert_eq!(conn.waiting.capacity(), 0);

        conn.write_all(b"head").await.unwrap();
        let large = content(WAITING);
        assert_eq!(conn.write(&large).await.unwrap(), WAITING);
        assert_eq!(conn.waiting.capacity(), 0);
        assert_eq!(read(&mut client, 4).await, b"head");
        assert_eq!(read(&mut client, WAITING).await, large);

        // The same with more pieces than leave at once.
        conn.write_all(b"head").await.unwrap();
        let pieces: Vec<IoSlice<'_>> = large.chunks(16).map(IoSlice::new).collect();
        assert!(pieces.len() > PIECES);
        let written = conn.write_vectored(&pieces).await.unwrap();
        assert_eq!(written, (PIECES - 1) * 16);
        conn.write_all(b"end").await.unwrap();
        AsyncWriteExt::shutdown(&mut conn).await.unwrap();
        let mut all = Vec::new();
        client.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, [b"head", &large[..written], b"end"].concat());
    }

    /// A slow client gets everything in order, however little of it goes out at once.
    #[tokio::test]
    async fn goes_on_where_the_client_had_enough() {
        let (mut conn, mut client) = pair().await;
        let large = content(8 * 1024 * 1024);
        let writing = async {
            for chunk in large.chunks(3 * 1024 * 1024 + 1) {
                conn.write_all(b"head").await.unwrap();
                let (one, other) = chunk.split_at(1000);
                let mut pieces = Buf::chain(one, other);
                conn.write_all_buf(&mut pieces).await.unwrap();
            }
            Shutdown::shutdown(&mut conn).await;
        };
        let reading = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut all = Vec::new();
            client.read_to_end(&mut all).await.unwrap();
            all
        };
        let ((), all) = timeout(LIMIT, async { tokio::join!(writing, reading) })
            .await
            .unwrap();
        let chunks = large.chunks(3 * 1024 * 1024 + 1);
        let expected: Vec<u8> = chunks.flat_map(|chunk| [b"head", chunk].concat()).collect();
        assert!(all == expected, "{} bytes of {}", all.len(), expected.len());
    }

    /// The client gets a part of a file in the place of the bytes that stand for it, after the header.
    #[tokio::test]
    async fn sends_files() {
        let (mut conn, mut client) = pair().await;
        let content = content(3 * PART);
        let file = file(&content);
        let sending = async {
            conn.write_all(b"head").await.unwrap();
            let mut next = 5;
            while next < content.len() as u64 {
                let blank = conn.lend(&file, next, content.len() as u64 - next, LIMIT);
                assert!(blank.len() <= PART);
                conn.write_all(&blank).await.unwrap();
                next += blank.len() as u64;
            }
            conn.write_all(b"head").await.unwrap();
            Shutdown::shutdown(&mut conn).await;
        };
        let reading = async {
            let mut all = Vec::new();
            client.read_to_end(&mut all).await.unwrap();
            all
        };
        let ((), all) = timeout(LIMIT, async { tokio::join!(sending, reading) })
            .await
            .unwrap();
        assert!(
            all == [b"head", &content[5..], b"head"].concat(),
            "{} bytes",
            all.len()
        );
    }

    /// The bytes that stand for a file never reach the client, and nothing else goes out in the place
    /// of a file.
    #[tokio::test]
    async fn keeps_blank_bytes_to_itself() {
        let (mut conn, mut client) = pair().await;
        let blank = conn.lend(&file(b"content"), 0, 7, LIMIT);
        conn.write_all(b"other")
            .await
            .expect_err("the file is next");
        conn.write_all(&blank).await.unwrap();
        assert_eq!(read(&mut client, 7).await, b"content");
        conn.write_all(&blank).await.expect_err("it was sent");
        let pieces = [IoSlice::new(b"head"), IoSlice::new(&blank)];
        conn.write_vectored(&pieces)
            .await
            .expect_err("only on its own");
        Shutdown::shutdown(&mut conn).await;
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "{rest:?}");
    }

    /// A file that has got shorter ends the connection instead of the content.
    #[tokio::test]
    async fn notices_files_that_get_shorter() {
        let (mut conn, mut client) = pair().await;
        let blank = conn.lend(&file(b"content"), 0, 10, LIMIT);
        let error = conn.write_all(&blank).await.expect_err("there is less");
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert_eq!(read(&mut client, 7).await, b"content");
    }

    /// A client that takes in nothing for too long is given up, one that is slow is not, even if a
    /// part takes it longer than that.
    #[tokio::test]
    async fn gives_up_on_clients_that_stop() {
        const PARTS: u64 = 16;
        let large = content(PARTS as usize * PART);
        let file = file(&large);
        let (mut conn, mut client) = pair().await;
        let mut send = async |parts: Range<u64>, limit| {
            for part in parts {
                let blank = conn.lend(&file, part * PART as u64, PART as u64, limit);
                conn.write_all(&blank).await?;
            }
            io::Result::Ok(())
        };
        let limit = Duration::from_secs(1);
        let reading = async {
            for chunk in large[..2 * PART].chunks(PART / 4) {
                assert!(read(&mut client, chunk.len()).await == chunk);
                tokio::time::sleep(limit * 3 / 10).await;
            }
        };
        let (sent, ()) = tokio::join!(send(0..2, limit), reading);
        sent.expect("the client goes on");

        let sending = send(2..PARTS, Duration::from_millis(100));
        let sent = timeout(LIMIT, sending).await.expect("in time");
        assert_eq!(sent.expect_err("it stops").kind(), ErrorKind::TimedOut);
        drop(client);
    }

    /// Once the time is up, it takes one more try to tell a client that has stopped from one that has
    /// not made enough room yet for the system to tell.
    #[tokio::test]
    async fn tries_once_more_before_it_gives_up() {
        for (last, expected) in [
            (Ok(5), Ok(5)),
            (Err(Errno::AGAIN), Err(ErrorKind::TimedOut)),
            (Err(Errno::PIPE), Err(ErrorKind::BrokenPipe)),
        ] {
            let (conn, _client) = pair().await;
            let (tries, mut stalled) = (Cell::new(0), None);
            let send = |_: &TcpStream| {
                tries.set(tries.get() + 1);
                if tries.get() == 1 {
                    Err(Errno::AGAIN)
                } else {
                    last
                }
            };
            let limit = Duration::from_millis(50);
            let sending = poll_fn(|cx| poll_send(&conn.stream, cx, limit, &mut stalled, send));
            let sent = timeout(LIMIT, sending).await.expect("in time");
            assert_eq!(sent.map_err(|error| error.kind()), expected);
            assert_eq!(tries.get(), 2);
            // From now on it has all the time again.
            assert!(stalled.is_none());
        }
    }

    /// What was read ahead comes first, and is shown before; a client that sends too few bytes is
    /// told apart from one that is slow.
    #[tokio::test]
    async fn reads_ahead() {
        let (mut conn, mut client) = pair().await;
        let request = b"GET /a/long/enough/path HTTP/1.1\r\n";
        client.write_all(&request[..10]).await.unwrap();
        let few = timeout(Duration::from_millis(100), conn.read_ahead(24)).await;
        assert!(few.is_err(), "that are not enough");
        client.write_all(&request[10..]).await.unwrap();
        timeout(LIMIT, conn.read_ahead(24)).await.unwrap().unwrap();
        let mut start = [0; 24];
        assert!(conn.try_peek(&mut start).await.unwrap());
        assert_eq!(start, request[..24]);
        let mut all = vec![0; request.len()];
        conn.read_exact(&mut all[..5]).await.unwrap();
        conn.read_exact(&mut all[5..]).await.unwrap();
        assert_eq!(all, request);
        assert_eq!(conn.ahead.capacity(), 0);
        assert!(!conn.try_peek(&mut start).await.unwrap());

        client.write_all(b"GET /").await.unwrap();
        drop(client);
        let error = timeout(LIMIT, conn.read_ahead(24))
            .await
            .unwrap()
            .expect_err("it left");
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
    }

    /// What was written before a connection is given up still reaches the client.
    #[tokio::test]
    async fn sends_what_waits_at_the_end() {
        let (mut conn, mut client) = pair().await;
        client.write_all(b"request").await.unwrap();
        conn.read_exact(&mut [0; 7]).await.unwrap();
        conn.write_all(b"head").await.unwrap();
        drop(conn);
        let mut all = Vec::new();
        client.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"head");
    }

    /// Pingora learns who the client is and when it has left.
    #[tokio::test]
    async fn tells_about_the_client() {
        let (conn, client) = pair().await;
        let socket = conn.get_socket_digest().unwrap();
        let peer = socket.peer_addr().and_then(|at| at.as_inet()).copied();
        assert_eq!(peer, Some(client.local_addr().unwrap()));
        assert_eq!(conn.id(), conn.stream.as_raw_fd());
        assert_eq!(conn.get_transport_state(), Some(TransportState::Open));
        drop(client);
        let gone = async {
            while conn.get_transport_state() != Some(TransportState::Closed) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(LIMIT, gone).await.expect("still there");
    }
}
