//! Routes that lead to a proxy: a client that asks for WebSocket there goes on with that listener,
//! which gets the connection itself, so that nothing has to be passed on in between.

use std::borrow::Cow;
use std::io::{self, Cursor, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use pingora::http::ResponseHeader;
use pingora::protocols::Stream;
use pingora::protocols::http::ServerSession;
use pingora::proxy::Session;
use pingora::{Error, ErrorType};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;
use wormway_core::config::Name;
use wormway_protocols::websocket::{self, Asked};
use wormway_runtime::{Handover, Inside, TlsFacts, Unwrapped};

use crate::errors::Refusal;
use crate::route::CompiledRoute;
use crate::template::Facts;

/// The request of a session without a client, which gets that of another one.
const NO_REQUEST: &[u8] = b"GET / HTTP/1.1\r\n\r\n";

/// The way from a route to a proxy.
pub(crate) struct Entry {
    /// The listener that is the proxy.
    pub(crate) proxy: Name,
    /// Passes connections to it.
    pub(crate) handover: Handover,
}

impl From<websocket::Refusal> for Refusal {
    /// Tells the client what is wrong with its request.
    fn from(refusal: websocket::Refusal) -> Self {
        Self {
            status: refusal.status(),
            header: refusal.header(),
            reason: refusal.reason(),
        }
    }
}

/// Has the proxy that `route` leads to through `entry` go on with the client of `session`, about
/// which Wormway knows `facts`, once the client has the answer. Sending that may take as long as
/// `limit`. Returns the error to answer the request with if it does not ask for this.
pub(crate) async fn serve(
    session: &mut Session,
    route: &CompiledRoute,
    entry: &Entry,
    facts: &Facts<'_>,
    limit: Duration,
) -> pingora::Result<Result<(), Refusal>> {
    let request = session.req_header();
    let asked = match Asked::read(request) {
        Ok(asked) => asked,
        Err(refusal) => return Ok(Err(refusal.into())),
    };
    let mut answer = ResponseHeader::build(101, Some(4))?;
    for (name, value) in asked.answer() {
        answer.insert_header(name, value)?;
    }
    let edits = &route.response_headers;
    edits.finish(&mut answer, request, facts)?;
    let (peer, local) = ends(session, facts)?;
    let tls = tls(session);
    let (mut stream, received) = take(session).await?;
    session
        .write_response_header(Box::new(answer), true)
        .await?;
    send(&mut stream, written(session), limit).await?;
    let conn = Unwrapped {
        stream: Box::new(Upgraded(asked.speak(stream, &received))),
        peer,
        proxy: facts.client.proxy.as_ref().map(|proxy| proxy.ip),
        local,
        tls,
    };
    if !entry.handover.pass(&entry.proxy, conn) {
        tracing::debug!(route = %route.name, proxy = %entry.proxy, "the proxy has just ended");
    }
    Ok(Ok(()))
}

/// Returns the addresses of both ends of the connection of `session`, about whose client Wormway
/// knows `facts`: that of the client first, with port 0 if nobody told it.
fn ends(session: &Session, facts: &Facts<'_>) -> pingora::Result<(SocketAddr, SocketAddr)> {
    let client = facts.client;
    let peer = client.ip.map(|ip| (ip, client.port.unwrap_or_default()));
    let local = session.server_addr().and_then(|local| local.as_inet());
    // Everything that comes in here has both, unless the client is gone.
    let ends = peer.map(SocketAddr::from).zip(local.copied());
    ends.ok_or_else(|| Error::explain(ErrorType::ConnectionClosed, "no address").into_down())
}

/// Returns what the TLS of `session` is like, if there is some.
fn tls(session: &Session) -> Option<TlsFacts> {
    let tls = session.digest()?.ssl_digest.as_ref()?;
    // Only something that made up a name of its own would not have a fixed one.
    let fixed = |name: &Cow<'static, str>| match name {
        Cow::Borrowed(name) => *name,
        Cow::Owned(_) => "",
    };
    Some(TlsFacts {
        version: fixed(&tls.version),
        cipher: fixed(&tls.cipher),
        http2: false,
    })
}

/// Takes the connection of a client out of `session`, with what the client has sent behind its
/// request. The session goes on without it: it knows everything as before, for the logs, and keeps
/// what is written, see [`written`].
async fn take(session: &mut Session) -> pingora::Result<(Stream, BytesMut)> {
    let mut without = ServerSession::new_http1(Box::new(Cursor::new(NO_REQUEST.to_vec())));
    without.read_request().await?;
    *without.req_header_mut() = session.req_header().clone();
    if let (Some(blank), Some(digest)) = (without.digest_mut(), session.digest()) {
        *blank = digest.clone();
    }
    let mut taken = std::mem::replace(&mut *session.downstream_session, without);
    // It gives the connection back for the next request, whether the client wants one or not, and
    // with it what is there of that already.
    taken.set_keepalive(Some(0));
    taken.set_keepalive_reuses_remaining(None);
    taken.set_pipelining_enabled(true);
    let gone = || Error::explain(ErrorType::ConnectionClosed, "before the answer").into_down();
    let (stream, received) = taken.finish().await?.ok_or_else(gone)?.into_parts();
    Ok((stream, received.unwrap_or_default()))
}

/// Returns what was written to `session` since its connection was taken out.
fn written(session: &Session) -> &[u8] {
    let stream = session.downstream_session.stream();
    let kept = stream.and_then(|stream| (**stream).as_any().downcast_ref::<Cursor<Vec<u8>>>());
    kept.and_then(|kept| kept.get_ref().get(NO_REQUEST.len()..))
        .unwrap_or_default()
}

/// Sends `answer` over `stream` within `limit`.
async fn send(stream: &mut Stream, answer: &[u8], limit: Duration) -> pingora::Result<()> {
    let sending = async {
        stream.write_all(answer).await?;
        stream.flush().await
    };
    let what = "sending the answer";
    let sent = match timeout(limit, sending).await {
        Ok(sent) => sent.map_err(|error| Error::because(ErrorType::WriteError, what, error)),
        Err(_) => Err(Error::explain(ErrorType::WriteTimedout, what)),
    };
    sent.map_err(Error::into_down)
}

/// A connection that speaks WebSocket from now on.
struct Upgraded(websocket::Stream<Stream>);

/// Nobody has to know the socket below.
impl Inside for Upgraded {}

impl AsyncRead for Upgraded {
    /// Reads what the client sends in its frames.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Upgraded {
    /// Sends the client a frame.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    /// Sends the client a frame with several pieces.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bytes)
    }

    /// They fit into one.
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    /// Has everything leave that was written.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    /// Tells the client that nothing more comes.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
