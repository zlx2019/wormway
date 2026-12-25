//! Links over HTTP/2, on top of a connection over TLS. The server of a tunnel is the client here,
//! since it is the one that opens streams, each of which goes both ways like a connection.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use h2::client::{ResponseFuture, SendRequest};
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use http::{Method, Request, Response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::link::{STREAM_WINDOW, STREAMS, WINDOW};

/// The most bytes that a stream holds which are still to leave.
const MAX_WAITING: usize = 256 * 1024;
/// The most bytes that are taken at once.
const MAX_PIECE: usize = 64 * 1024;
/// How many streams may have been given up by one side of which the other has not heard yet. Both
/// sides know each other, and there is nothing wrong with giving up.
const MAX_GIVEN_UP: usize = 65_536;
/// Where requests for streams go.
const STREAM: &str = "https://tunnel/";
/// Where the one goes for the stream that both sides talk to each other on.
const CONTROL: &str = "https://tunnel/control";

/// Whatever a link goes over.
pub trait Carrier: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Carrier for T {}

/// The server's end of HTTP/2.
pub(crate) type Asking = h2::client::Connection<Counted, Bytes>;
/// The agent's end of it.
pub(crate) type Asked = h2::server::Connection<Counted, Bytes>;

/// Starts to speak HTTP/2 over `carrier` as the one that opens streams.
pub(crate) async fn ask(carrier: Counted) -> Result<(SendRequest<Bytes>, Asking), h2::Error> {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(WINDOW)
        .max_concurrent_reset_streams(MAX_GIVEN_UP)
        .max_send_buffer_size(MAX_WAITING);
    builder.handshake(carrier).await
}

/// Starts to speak HTTP/2 over `carrier` as the one that gets streams.
pub(crate) async fn answer(carrier: Counted) -> Result<Asked, h2::Error> {
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(WINDOW)
        .max_concurrent_streams(STREAMS)
        .max_concurrent_reset_streams(MAX_GIVEN_UP)
        .max_pending_accept_reset_streams(MAX_GIVEN_UP)
        .max_send_buffer_size(MAX_WAITING);
    builder.handshake(carrier).await
}

/// Opens a stream with `requests`: the one that both sides talk to each other on if it is for
/// `control`.
pub(crate) fn open(requests: &mut SendRequest<Bytes>, control: bool) -> io::Result<Stream> {
    let mut request = Request::new(());
    *request.method_mut() = Method::POST;
    *request.uri_mut() = http::Uri::from_static(if control { CONTROL } else { STREAM });
    let (response, send) = requests.send_request(request, false).map_err(broken)?;
    Ok(Stream {
        send,
        receive: Receive::Soon(response),
        read: Bytes::new(),
        is_finished: false,
    })
}

/// Takes a stream that the other side has opened with `request`. Returns whether it is the one that
/// both sides talk to each other on as well.
pub(crate) fn accept(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) -> io::Result<(Stream, bool)> {
    let is_control = request.uri().path() != "/";
    let send = respond.send_response(Response::new(()), false);
    let stream = Stream {
        send: send.map_err(broken)?,
        receive: Receive::Open(request.into_body()),
        read: Bytes::new(),
        is_finished: false,
    };
    Ok((stream, is_control))
}

/// Returns what `error` is for whoever reads from a connection.
pub(crate) fn broken(error: h2::Error) -> io::Error {
    if error.is_reset() {
        return io::ErrorKind::ConnectionReset.into();
    }
    if error.is_go_away() {
        return io::ErrorKind::BrokenPipe.into();
    }
    match error.into_io() {
        Some(error) => error,
        None => io::Error::other("the link is broken"),
    }
}

/// Returns what it means for whoever writes to a stream that it takes nothing more: it is over, and
/// whoever reads from it gets to know why.
fn over(_: h2::Error) -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

/// A stream, which breaks off when it is dropped before it was shut down.
#[derive(Debug)]
pub(crate) struct Stream {
    /// The way to the other side.
    send: SendStream<Bytes>,
    /// The way from there.
    receive: Receive,
    /// What has come from there that nobody has read yet.
    read: Bytes,
    /// Whether everything was sent.
    is_finished: bool,
}

/// The way from the other side.
#[derive(Debug)]
enum Receive {
    /// It opens once the other side has taken the stream.
    Soon(ResponseFuture),
    /// It is open.
    Open(RecvStream),
}

impl Stream {
    /// Waits until something has come, and returns whether there is more to come after nothing at
    /// all.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            match &mut self.receive {
                Receive::Soon(response) => {
                    let response = ready!(Pin::new(response).poll(cx)).map_err(broken)?;
                    self.receive = Receive::Open(response.into_body());
                }
                Receive::Open(receive) => match ready!(receive.poll_data(cx)) {
                    Some(Ok(bytes)) if bytes.is_empty() => {}
                    Some(Ok(bytes)) => {
                        self.read = bytes;
                        return Poll::Ready(Ok(true));
                    }
                    Some(Err(error)) => return Poll::Ready(Err(broken(error))),
                    None => return Poll::Ready(Ok(false)),
                },
            }
        }
    }
}

impl AsyncRead for Stream {
    /// Reads what the other side has sent, as much of it as is there and has room.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buffer.filled().len();
        while buffer.remaining() > 0 {
            if this.read.is_empty() {
                match this.poll_fill(cx) {
                    Poll::Ready(Ok(true)) => {}
                    // What there is comes first. An end or an error is still there afterwards.
                    _ if buffer.filled().len() > before => break,
                    Poll::Ready(Ok(false)) => break,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let length = this.read.len().min(buffer.remaining());
            buffer.put_slice(&this.read.split_to(length));
            if let Receive::Open(receive) = &mut this.receive {
                // It fails only for more than has come.
                let _ = receive.flow_control().release_capacity(length);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    /// Sends as much of `bytes` as there is room for.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let wanted = bytes.len().min(MAX_PIECE);
        if wanted == 0 {
            return Poll::Ready(Ok(0));
        }
        let send = &mut self.send;
        send.reserve_capacity(wanted);
        while send.capacity() == 0 {
            match ready!(send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(error)) => return Poll::Ready(Err(broken(error))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
        let length = send.capacity().min(wanted);
        let piece = Bytes::copy_from_slice(&bytes[..length]);
        send.send_data(piece, false).map_err(over)?;
        Poll::Ready(Ok(length))
    }

    /// Nothing is held back.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Tells the other side that this was all. What was sent before still arrives.
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.is_finished {
            self.is_finished = true;
            self.send.send_data(Bytes::new(), true).map_err(over)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Stream {
    /// Breaks the stream off, unless everything was sent.
    fn drop(&mut self) {
        if !self.is_finished {
            self.send.send_reset(Reason::CANCEL);
        }
    }
}

/// How many bytes have gone over a connection.
#[derive(Debug, Default)]
pub(crate) struct Traffic {
    /// Those that came in.
    pub(crate) received: AtomicU64,
    /// Those that went out.
    pub(crate) sent: AtomicU64,
}

/// A connection whose bytes are counted.
pub(crate) struct Counted {
    /// The connection.
    carrier: Box<dyn Carrier>,
    /// How many there were.
    traffic: Arc<Traffic>,
}

impl Counted {
    /// Has `traffic` count what goes over `carrier`.
    pub(crate) fn new(carrier: impl Carrier + 'static, traffic: Arc<Traffic>) -> Self {
        Self {
            carrier: Box::new(carrier),
            traffic,
        }
    }

    /// Counts the bytes of a write that `written` is about.
    fn count(&self, written: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if let Poll::Ready(Ok(length)) = &written {
            self.traffic
                .sent
                .fetch_add(*length as u64, Ordering::Relaxed);
        }
        written
    }
}

impl AsyncRead for Counted {
    /// Reads from the connection.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.carrier).poll_read(cx, buffer))?;
        let length = buffer.filled().len() - before;
        self.traffic
            .received
            .fetch_add(length as u64, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Counted {
    /// Writes to the connection.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.carrier).poll_write(cx, bytes);
        self.count(written)
    }

    /// Writes several pieces to the connection.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.carrier).poll_write_vectored(cx, bytes);
        self.count(written)
    }

    /// Whether the connection takes several pieces at once.
    fn is_write_vectored(&self) -> bool {
        self.carrier.is_write_vectored()
    }

    /// Flushes the connection.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.carrier).poll_flush(cx)
    }

    /// Finishes writing to the connection.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.carrier).poll_shutdown(cx)
    }
}
