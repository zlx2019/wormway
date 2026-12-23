//! The HTTP proxy: `CONNECT` for a connection to a destination, and plain requests that name a
//! whole URL, over HTTP/1.1 and, for clients that speak TLS with the proxy, HTTP/2.
//!
//! A connection over HTTP/1.1 that becomes a tunnel is all that is left of it: what served the
//! requests before is given back. Over HTTP/2 there may be many tunnels and requests at once, each
//! one in a task that ends with the connection.

mod forward;
mod stream;
mod tasks;

use std::convert::Infallible;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use http::header::{CONTENT_TYPE, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, REFERER, USER_AGENT};
use http::uri::Authority;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{Either, Full};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::{TokioIo, TokioTimer};
use wormway_accounts::Account;
use wormway_runtime::{Shutdown, Stream};

use self::forward::{Answer, Server};
use self::stream::WriteTimeout;
use self::tasks::Tasks;
use crate::destination::{Destination, Host};
use crate::passage::{Client, Passage, Wish};
use crate::refusal::Refusal;
use crate::service::ProxyService;
use crate::tunnel::Tunnel;

/// How long a connection waits for the next request, and how long a client may take to send the
/// header of one.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(75);
/// Most bytes that HTTP/1.1 keeps of a connection at once, which is also what the header of a
/// request may have.
const MAX_BUFFER: usize = 64 * 1024;
/// Most requests and tunnels at once on a connection over HTTP/2.
const MAX_STREAMS: u32 = 256;
/// How much a client may send ahead for one request or tunnel over HTTP/2.
const STREAM_WINDOW: u32 = 1024 * 1024;
/// How much it may send ahead for all of them, so that one that is stuck does not stop the others.
const CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
/// How often a client over HTTP/2 is asked whether it is still there.
const PING_INTERVAL: Duration = Duration::from_secs(60);
/// How long what is left of a connection over HTTP/2 may take to end after it.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
/// Asks a client for the name and the password of a consumer.
const CHALLENGE: HeaderValue =
    HeaderValue::from_static("Basic realm=\"wormway\", charset=\"UTF-8\"");

/// The bodies of responses: a few words of the proxy, or the answer of a server.
type Body = Either<Full<Bytes>, Answer>;
/// The connection of a client.
type ClientIo = TokioIo<WriteTimeout>;

/// The connection of a client over HTTP, and what belongs to it.
struct Visit {
    /// The proxy.
    service: Arc<ProxyService>,
    /// The client.
    client: Client,
    /// What runs besides the connection.
    tasks: Tasks,
    /// A connection to a server that waits for the next request.
    kept: Mutex<Option<Server>>,
    /// The tunnel that the connection becomes, over HTTP/1.1.
    tunnel: Mutex<Option<Upgrading>>,
    /// Held by every request and every tunnel until it is done.
    busy: Arc<()>,
    /// How many requests there were.
    requests: AtomicU64,
}

/// A tunnel whose client is about to get to know that it has it.
struct Upgrading {
    /// The connection of the client, or the part of it that the tunnel takes.
    client: OnUpgrade,
    /// The destination.
    upstream: Stream,
    /// Who asked for it.
    passage: Passage,
}

/// Serves a client over HTTP/1.1 until it is done, or until its connection is a tunnel, which is
/// returned. Once `shutdown` turns `true`, the request in progress is the last one.
pub(crate) async fn serve_http1(
    service: Arc<ProxyService>,
    stream: Stream,
    client: Client,
    shutdown: Shutdown,
) -> Option<Tunnel> {
    let stream = WriteTimeout::new(stream, service.idle_timeout);
    let visit = Arc::new(Visit::new(service, client));
    let _end = visit.tasks.end_on_drop();
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(KEEPALIVE_TIMEOUT)
        .max_buf_size(MAX_BUFFER)
        .preserve_header_case(true)
        .serve_connection(
            TokioIo::new(stream),
            service_fn(|request| visit.clone().answer(request)),
        )
        .with_upgrades();
    let mut connection = pin!(connection);
    let ended = tokio::select! {
        ended = connection.as_mut() => ended,
        () = draining(shutdown) => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(error) = ended {
        visit.note(&error);
    }
    let upgrading = lock(&visit.tunnel).take()?;
    let upgraded = upgrading.client.await.ok()?;
    let parts = upgraded.downcast::<ClientIo>().ok()?;
    Some(Tunnel {
        client: parts.io.into_inner().into_inner(),
        first: parts.read_buf,
        upstream: upgrading.upstream,
        passage: upgrading.passage,
    })
}

/// Serves a client over HTTP/2 until it is done. Once `shutdown` turns `true`, or nothing has
/// happened for a while, no further requests come in, and the connection ends with those that
/// there are.
pub(crate) async fn serve_http2(
    service: Arc<ProxyService>,
    stream: Stream,
    client: Client,
    shutdown: Shutdown,
) {
    let stream = WriteTimeout::new(stream, service.idle_timeout);
    let visit = Arc::new(Visit::new(service, client));
    let _end = visit.tasks.end_on_drop();
    let connection = http2::Builder::new(visit.tasks.clone())
        .timer(TokioTimer::new())
        .keep_alive_interval(PING_INTERVAL)
        .max_concurrent_streams(MAX_STREAMS)
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .serve_connection(
            TokioIo::new(stream),
            service_fn(|request| visit.clone().answer(request)),
        );
    let mut connection = pin!(connection);
    let ended = tokio::select! {
        ended = connection.as_mut() => ended,
        () = last_request(shutdown, &visit) => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(error) = ended {
        visit.note(&error);
    }
    // The tunnels notice by themselves that the client is gone.
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, visit.tasks.finished()).await;
}

/// Waits until the listener drains.
async fn draining(mut shutdown: Shutdown) {
    // An error means that the listener is gone altogether.
    let _ = shutdown.wait_for(|draining| *draining).await;
}

/// Waits until a connection over HTTP/2 should take no further requests: the listener drains, or
/// there was nothing to do for `visit` for a while.
async fn last_request(shutdown: Shutdown, visit: &Visit) {
    tokio::select! {
        () = draining(shutdown) => {}
        () = visit.idle() => {}
    }
}

impl Visit {
    /// The visit of `client` at `service`.
    fn new(service: Arc<ProxyService>, client: Client) -> Self {
        Self {
            service,
            client,
            tasks: Tasks::default(),
            kept: Mutex::default(),
            tunnel: Mutex::default(),
            busy: Arc::default(),
            requests: AtomicU64::new(0),
        }
    }

    /// Notes that the connection failed. It is nothing that anybody has to look after.
    fn note(&self, error: &hyper::Error) {
        tracing::debug!(
            listener = %self.service.listener, client = %self.client.address,
            "the connection failed: {}", describe(error)
        );
    }

    /// Waits until there was no request and no tunnel for as long as connections are kept.
    async fn idle(&self) {
        let mut seen = None;
        loop {
            let requests = self.requests.load(Ordering::Relaxed);
            if Arc::strong_count(&self.busy) == 1 && seen == Some(requests) {
                return;
            }
            seen = Some(requests);
            tokio::time::sleep(KEEPALIVE_TIMEOUT).await;
        }
    }

    /// Answers a request, with the answer of its server, a tunnel, or why there is neither.
    async fn answer(
        self: Arc<Self>,
        request: Request<Incoming>,
    ) -> Result<Response<Body>, Infallible> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let _busy = self.busy.clone();
        let mut passage = self.passage(&request);
        let refusal = if request.method() == Method::CONNECT {
            match self.reach(&request, &mut passage).await {
                Ok(upstream) => return Ok(self.open(request, upstream, passage)),
                Err(refusal) => refusal,
            }
        } else {
            match self.forward(request, &mut passage).await {
                Ok((response, server)) => return Ok(self.pass_back(response, server, passage)),
                Err(refusal) => refusal,
            }
        };
        let response = refused(&refusal);
        passage.refuse(refusal);
        Ok(response)
    }

    /// Starts the line of the access log for `request`.
    fn passage<B>(&self, request: &Request<B>) -> Passage {
        let protocol = match request.version() {
            Version::HTTP_10 => "HTTP/1.0",
            Version::HTTP_2 => "HTTP/2.0",
            _ => "HTTP/1.1",
        };
        let mut passage = Passage::new(self.service.clone(), self.client, protocol);
        if request.method() != Method::CONNECT {
            passage.wish = Wish::Request(request.method().clone());
        }
        if let Some(access_log) = &self.service.shared.access_log {
            let headers = request.headers();
            let value = |name: &str| headers.get(name).map(HeaderValue::as_bytes);
            let text = |name| value(name).map(|value| String::from_utf8_lossy(value).into_owned());
            passage.headers.user_agent = text(USER_AGENT.as_str());
            passage.headers.referer = text(REFERER.as_str());
            passage.headers.request = Some(access_log.request_headers(value));
            passage.uri = Some(without_user(request.uri()));
        }
        passage
    }

    /// Makes the connection of a client that sent `request` a tunnel to `upstream`, or the part
    /// of it that the request came on, and tells the client so.
    fn open(
        &self,
        mut request: Request<Incoming>,
        upstream: Stream,
        passage: Passage,
    ) -> Response<Body> {
        let upgrading = Upgrading {
            client: hyper::upgrade::on(&mut request),
            upstream,
            passage,
        };
        if request.version() == Version::HTTP_2 {
            let busy = self.busy.clone();
            self.tasks.spawn(async move {
                if let Ok(client) = upgrading.client.await {
                    let tunnel = Tunnel {
                        client: Stream::boxed(TokioIo::new(client)),
                        first: Bytes::new(),
                        upstream: upgrading.upstream,
                        passage: upgrading.passage,
                    };
                    tunnel.run().await;
                }
                drop(busy);
            });
        } else {
            *lock(&self.tunnel) = Some(upgrading);
        }
        Response::new(Either::Left(Full::default()))
    }

    /// Connects to the destination of `request`, a `CONNECT` request, for its consumer.
    async fn reach(
        &self,
        request: &Request<Incoming>,
        passage: &mut Passage,
    ) -> Result<Stream, Refusal> {
        let authority = request.uri().authority();
        let destination = authority.and_then(|authority| {
            // Nobody has a user there.
            let plain = !authority.as_str().contains('@');
            let port = authority.port_u16().filter(|_| plain)?;
            Destination::new(Host::parse(authority.host())?, port)
        });
        let destination = destination.ok_or(Refusal::malformed("no such host or port"))?;
        passage.uri = None;
        passage.heads_for(&destination);
        let account = self.sign_in(request.headers(), passage).await?;
        passage.count(account.as_ref())?;
        self.service.reach(&destination, passage).await
    }

    /// Returns the account that the credentials in `headers` belong to, or `None` if the proxy
    /// lets everyone in.
    async fn sign_in(
        &self,
        headers: &HeaderMap,
        passage: &mut Passage,
    ) -> Result<Option<Arc<Account>>, Refusal> {
        if !self.service.auth {
            return Ok(None);
        }
        let (name, password) = credentials(headers)?;
        let account = self.service.sign_in(&name, &password, passage).await?;
        Ok(Some(account))
    }
}

/// Returns the name and the password that a client shows in `headers`.
fn credentials(headers: &HeaderMap) -> Result<(String, Vec<u8>), Refusal> {
    let shown = headers.get(PROXY_AUTHORIZATION);
    let shown = shown.ok_or(Refusal::credentials("no credentials"))?;
    let malformed = || Refusal::credentials("malformed Basic credentials");
    let (scheme, encoded) = shown
        .to_str()
        .ok()
        .and_then(|shown| shown.split_once(' '))
        .ok_or_else(malformed)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(malformed());
    }
    let mut credentials = BASE64.decode(encoded.trim()).map_err(|_| malformed())?;
    let colon = credentials.iter().position(|&byte| byte == b':');
    let mut password = credentials.split_off(colon.ok_or_else(malformed)?);
    password.remove(0);
    // Names of consumers are plain text: one that is not is nobody's.
    Ok((String::from_utf8_lossy(&credentials).into_owned(), password))
}

/// Returns `uri` for the access log, without the name and the password that a URL may have.
fn without_user(uri: &Uri) -> String {
    let text = uri.to_string();
    let authority = uri.authority().map_or("", Authority::as_str);
    match authority.rsplit_once('@') {
        Some((user, _)) => text.replacen(&format!("{user}@"), "", 1),
        None => text,
    }
}

/// Returns the response that tells a client why it does not get what it asked for.
fn refused(refusal: &Refusal) -> Response<Body> {
    let text = format!("{}\n", refusal.reason);
    let mut response = Response::new(Either::Left(Full::from(text)));
    *response.status_mut() =
        StatusCode::from_u16(refusal.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = response.headers_mut();
    let plain = HeaderValue::from_static("text/plain; charset=utf-8");
    headers.insert(CONTENT_TYPE, plain);
    if refusal.status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        headers.insert(PROXY_AUTHENTICATE, CHALLENGE);
    }
    response
}

/// Returns what `mutex` guards, which no panic leaves half changed.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Returns `error` with everything that caused it.
fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}
