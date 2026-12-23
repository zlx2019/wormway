//! Plain requests to the proxy, which name the whole URL: they go to the server that it is about,
//! over a connection of their own that is kept for the next request of the same client.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    CONNECTION, COOKIE, HOST, HeaderName, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE,
    TRANSFER_ENCODING, UPGRADE,
};
use http::uri::{PathAndQuery, Scheme};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Uri, Version};
use http_body::{Body as _, Frame, SizeHint};
use http_body_util::{Either, Empty};
use hyper::body::Incoming;
use hyper::client::conn::http1::{Builder, SendRequest};
use hyper_util::rt::TokioIo;
use wormway_accounts::Account;
use wormway_core::config::Name;
use wormway_outbound::{Destination, Host, Noted, Outbound};
use wormway_runtime::Listing;

use super::stream::Metered;
use super::{Body, MAX_BUFFER, Visit, describe, lock};
use crate::passage::{Passage, Tally};
use crate::refusal::Refusal;
use crate::rules::Rules;

/// The port of URLs without one.
const HTTP_PORT: u16 = 80;
/// Into how many parts the time is cut that a connection may be silent, to look at it.
const LOOKS: u32 = 4;

/// The bodies of requests to servers. Those of requests that may be sent again are empty.
type Outgoing = Either<Incoming, Empty<Bytes>>;

/// A connection to a server, which takes one request after the other.
pub(super) struct Server {
    /// Takes the requests.
    sender: SendRequest<Outgoing>,
    /// Where it goes.
    destination: Destination,
    /// Counts what goes through, for the consumer that it belongs to.
    tally: Arc<Tally>,
    /// The rules that let it through.
    rules: Option<Arc<Rules>>,
    /// The one that did.
    rule: Option<Name>,
    /// The outbound that it goes through.
    outbound: Option<Arc<Outbound>>,
    /// The address of the server, or of the proxy that leads there.
    target: Option<SocketAddr>,
    /// Why it was ended from this side, if it was.
    ended: Arc<OnceLock<Refusal>>,
}

impl Server {
    /// Sends `request` and returns the answer, or why there is none, with the request if it was
    /// not sent.
    async fn send(
        &mut self,
        request: Request<Outgoing>,
    ) -> Result<Response<Incoming>, (Refusal, Option<Box<Request<Outgoing>>>)> {
        let sent = self.sender.try_send_request(request).await;
        let response = sent.map_err(|mut error| {
            let request = error.take_message().map(Box::new);
            (self.refusal(error.error()), request)
        })?;
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let detail = "101 without being asked for it";
            return Err((Refusal::no_answer(detail.to_owned()), None));
        }
        Ok(response)
    }

    /// Returns why there is no answer after `error`.
    fn refusal(&self, error: &hyper::Error) -> Refusal {
        let ended = self.ended.get().cloned();
        ended.unwrap_or_else(|| Refusal::no_answer(describe(error)))
    }
}

impl Visit {
    /// Passes a plain request on to its server, and returns the answer with the connection that
    /// it comes from.
    pub(super) async fn forward(
        &self,
        request: Request<Incoming>,
        passage: &mut Passage,
    ) -> Result<(Response<Incoming>, Server), Refusal> {
        let destination = destination(request.uri())?;
        passage.heads_for(&destination);
        let account = self.sign_in(request.headers(), passage).await?;
        let mut request = outgoing(request)?;
        let kept = self.kept(&destination, passage.consumer.as_ref()).await;
        if let Some(mut server) = kept {
            passage.outbound = server.outbound.clone();
            passage.rule = server.rule.clone();
            passage.target = server.target;
            passage.before = server.tally.passed();
            passage.tally = Some(server.tally.clone());
            let again = again(&request);
            match server.send(request).await {
                Ok(response) => return Ok((response, server)),
                // Servers close connections that wait for the next request, which may be on its
                // way then. Another connection helps, unless the request may have done something.
                Err((refusal, unsent)) => match unsent.map(|unsent| *unsent).or(again) {
                    Some(same) if server.ended.get().is_none() => request = same,
                    _ => return Err(refusal),
                },
            }
        }
        let mut server = self
            .connect_to(destination, account.as_ref(), passage)
            .await?;
        let sent = server.send(request).await;
        let response = sent.map_err(|(refusal, _)| refusal)?;
        Ok((response, server))
    }

    /// Returns the connection of the last request if it goes to `destination` for the same
    /// `consumer`, by the rules in effect, and is still there.
    async fn kept(&self, destination: &Destination, consumer: Option<&Name>) -> Option<Server> {
        let mut server = lock(&self.kept).take()?;
        let rules = self.service.shared.rules.load_full();
        let same_rules = match (&server.rules, &rules) {
            (Some(then), Some(now)) => Arc::ptr_eq(then, now),
            _ => false,
        };
        let same = server.destination == *destination && server.tally.consumer() == consumer;
        (same && same_rules && server.sender.ready().await.is_ok()).then_some(server)
    }

    /// Connects to the server at `destination` for the consumer with `account`.
    async fn connect_to(
        &self,
        destination: Destination,
        account: Option<&Arc<Account>>,
        passage: &mut Passage,
    ) -> Result<Server, Refusal> {
        let tally = passage.count(account)?;
        let rules = self.service.shared.rules.load_full();
        let stream = self.service.reach(&destination, passage).await?;
        let stream = TokioIo::new(Metered::new(stream, tally.clone()));
        let (sender, connection) = Builder::new()
            .preserve_header_case(true)
            .max_buf_size(MAX_BUFFER)
            .handshake(stream)
            .await
            .map_err(|error| Refusal::no_answer(describe(&error)))?;
        let ended = Arc::new(OnceLock::new());
        let idle = self.service.idle_timeout;
        let listing = passage.list();
        self.tasks.spawn(drive(
            connection,
            tally.clone(),
            idle,
            ended.clone(),
            (listing, passage.noted.take()),
        ));
        Ok(Server {
            sender,
            destination,
            tally,
            rules,
            rule: passage.rule.clone(),
            outbound: passage.outbound.clone(),
            target: passage.target,
            ended,
        })
    }

    /// Returns the answer of `server` to the client. The connection is kept for the next request
    /// once the client has all of it.
    pub(super) fn pass_back(
        self: &Arc<Self>,
        response: Response<Incoming>,
        server: Server,
        mut passage: Passage,
    ) -> Response<Body> {
        let (mut parts, body) = response.into_parts();
        remove_hop_by_hop(&mut parts.headers);
        // What the client gets is framed for the version that it speaks.
        parts.version = Version::HTTP_11;
        passage.status = parts.status.as_u16();
        passage.error = None;
        if let Some(access_log) = &self.service.shared.access_log {
            let value = |name: &str| parts.headers.get(name).map(HeaderValue::as_bytes);
            passage.headers.response = Some(access_log.response_headers(value));
        }
        let answer = Answer {
            body,
            complete: false,
            server: Some(server),
            passage,
            visit: self.clone(),
            _busy: self.busy.clone(),
        };
        Response::from_parts(parts, Either::Right(answer))
    }
}

/// The body of an answer on its way to the client.
pub(super) struct Answer {
    /// What comes from the server.
    body: Incoming,
    /// Whether all of it has come.
    complete: bool,
    /// The connection that it comes from.
    server: Option<Server>,
    /// Who asked for it.
    passage: Passage,
    /// Keeps the connection for the next request.
    visit: Arc<Visit>,
    /// Keeps the connection of the client from counting as idle.
    _busy: Arc<()>,
}

impl http_body::Body for Answer {
    type Data = Bytes;
    type Error = hyper::Error;

    /// Returns the next piece, and takes note of the end.
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        match &frame {
            None => self.complete = true,
            Some(Err(error)) => {
                let refusal = self.server.as_ref().map(|server| server.refusal(error));
                self.passage.error = refusal.map(Refusal::into_error);
            }
            Some(Ok(_)) => {}
        }
        Poll::Ready(frame)
    }

    /// Whether nothing more comes.
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    /// Returns how much there is, if the server has said so.
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Answer {
    /// Keeps the connection for the next request if the client has the whole answer.
    fn drop(&mut self) {
        if self.complete || self.body.is_end_stream() {
            *lock(&self.visit.kept) = self.server.take();
        } else if self.passage.error.is_none() {
            self.passage.error = Some(Refusal::left().into_error());
        }
    }
}

/// Drives a connection to a server until the server or the visit is done with it, it has to end, or
/// nothing goes through for `idle`. Notes in `ended` why, if it ends from this side. `_kept` keeps
/// it in the list of open connections meanwhile, and the note about it.
async fn drive(
    connection: impl Future<Output = hyper::Result<()>>,
    tally: Arc<Tally>,
    idle: Duration,
    ended: Arc<OnceLock<Refusal>>,
    _kept: (Option<Listing>, Option<Noted>),
) {
    // The reason has to be there before the connection is gone, which is what others notice.
    let gone = async {
        let reason = tally.ended().await;
        ended.get_or_init(|| Refusal::forbidden(reason));
    };
    let silent = async {
        silence(&tally, idle).await;
        ended.get_or_init(Refusal::silent);
    };
    tokio::select! {
        result = connection => if let Err(error) = result {
            tracing::debug!("a connection to a server failed: {}", describe(&error));
        },
        () = gone => {}
        () = silent => {}
    }
}

/// Waits until nothing has gone through for `idle`, or a part of it longer.
async fn silence(tally: &Tally, idle: Duration) {
    let mut passed = tally.passed();
    let mut looks = 0;
    while looks < LOOKS {
        tokio::time::sleep(idle / LOOKS).await;
        looks += 1;
        let now = tally.passed();
        if now != passed {
            (passed, looks) = (now, 0);
        }
    }
}

/// Returns the server that `uri` is about, the target of a request to a proxy.
fn destination(uri: &Uri) -> Result<Destination, Refusal> {
    let authority = uri.scheme().zip(uri.authority());
    let Some((scheme, authority)) = authority else {
        return Err(Refusal::malformed("this is a proxy, not a web server"));
    };
    if *scheme != Scheme::HTTP {
        return Err(Refusal::malformed("https takes a CONNECT request"));
    }
    let port = authority.port_u16().unwrap_or(HTTP_PORT);
    let host = Host::parse(authority.host());
    let destination = host.and_then(|host| Destination::new(host, port));
    destination.ok_or(Refusal::malformed("no such host or port"))
}

/// Makes the request of a client one for the server: with the path as its target, the server in
/// `Host`, and without the headers that are between the client and the proxy.
fn outgoing(request: Request<Incoming>) -> Result<Request<Outgoing>, Refusal> {
    let (mut parts, body) = request.into_parts();
    let authority = parts
        .uri
        .authority()
        .map_or("", |authority| authority.as_str());
    // A name and a password in the URL are not for the server.
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = HeaderValue::from_str(host);
    let host = host.map_err(|_| Refusal::malformed("no such host or port"))?;
    let path = parts.uri.path_and_query().cloned();
    parts.uri = path
        .unwrap_or_else(|| PathAndQuery::from_static("/"))
        .into();
    if parts.version == Version::HTTP_2 {
        join_cookies(&mut parts.headers);
    }
    parts.version = Version::HTTP_11;
    remove_hop_by_hop(&mut parts.headers);
    parts.headers.insert(HOST, host);
    let empty = body.is_end_stream();
    if !empty && body.size_hint().exact().is_none() {
        // Said outright: a body that comes with GET would be left out otherwise.
        let chunked = HeaderValue::from_static("chunked");
        parts.headers.insert(TRANSFER_ENCODING, chunked);
    }
    let body = if empty {
        Either::Right(Empty::new())
    } else {
        Either::Left(body)
    };
    Ok(Request::from_parts(parts, body))
}

/// Returns `request` once more, for when it does not get an answer, if sending it twice does the
/// same as sending it once.
fn again(request: &Request<Outgoing>) -> Option<Request<Outgoing>> {
    let repeatable = request.method().is_idempotent();
    if !repeatable || !matches!(request.body(), Either::Right(_)) {
        return None;
    }
    let mut again = Request::new(Either::Right(Empty::new()));
    *again.method_mut() = request.method().clone();
    *again.uri_mut() = request.uri().clone();
    *again.headers_mut() = request.headers().clone();
    *again.extensions_mut() = request.extensions().clone();
    Some(again)
}

/// Removes the headers that are between two sides of one connection only.
fn remove_hop_by_hop(headers: &mut HeaderMap) {
    let listed = headers.get_all(CONNECTION).iter();
    let listed: Vec<HeaderName> = listed
        .filter_map(|names| names.to_str().ok())
        .flat_map(|names| names.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    let known = [
        CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRANSFER_ENCODING,
        UPGRADE,
    ];
    for name in listed.into_iter().chain(known) {
        headers.remove(name);
    }
}

/// Makes the cookies one header, which clients over HTTP/2 may split.
fn join_cookies(headers: &mut HeaderMap) {
    let mut cookies = headers.get_all(COOKIE).iter();
    let (Some(first), Some(second)) = (cookies.next(), cookies.next()) else {
        return;
    };
    let mut joined = first.as_bytes().to_vec();
    for cookie in std::iter::once(second).chain(cookies) {
        joined.extend_from_slice(b"; ");
        joined.extend_from_slice(cookie.as_bytes());
    }
    if let Ok(joined) = HeaderValue::from_bytes(&joined) {
        headers.insert(COOKIE, joined);
    }
}
