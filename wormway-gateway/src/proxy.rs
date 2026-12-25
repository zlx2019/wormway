//! The Pingora application of an HTTP listener: finds the route of each request, then forwards
//! the request to the upstream of the route or answers it, with the changes the route asks for.

use std::borrow::Cow;
use std::fmt;
use std::net::SocketAddr;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use http::{HeaderValue, StatusCode, Version};
use pingora::http::{CasedHeaderName, Method, RequestHeader, ResponseHeader};
use pingora::lb::Backend;
use pingora::protocols::Digest;
use pingora::proxy::{FailToProxy, ProxyHttp, ProxyWarnLogContext, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorSource, ErrorType, HTTPStatus, RetryType};
use wormway_accounts::Counter;
use wormway_core::config::{HashKey, LimitKey, Listener, Name};
use wormway_core::routing::{self, Request};
use wormway_runtime::{AccessLog, Direction, Record};
use wormway_tls::{Challenges, ClientIdentity};

use crate::auth::{Authentication, Refusal};
use crate::client::{Client, Clients, ip_key};
use crate::compress;
use crate::errors::{self, Page};
use crate::files;
use crate::headers::{self, HeaderEdits, RequestId};
use crate::kept::Use;
use crate::limit::{self, Key, Pace, Place};
use crate::probe::describe;
use crate::request::{self, Headers};
use crate::route::{CompiledRoute, FixedResponse, Handler, RedirectTarget, stable_hash};
use crate::snapshot::GatewaySnapshot;
use crate::stats;
use crate::subscription;
use crate::telemetry::{self, RequestMetrics};
use crate::template::Facts;
use crate::upstream::{CompiledUpstream, Inflight, Picked, endpoint};
use crate::websocket;

/// The header that sets cookies.
static SET_COOKIE: CasedHeaderName = CasedHeaderName::from_static("set-cookie", "Set-Cookie");
/// Where HTTP-01 challenges of ACME ask for the answer to a token.
const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";

/// How long the rest of a request body may take to arrive after an answer that did not need it,
/// before the connection closes instead of taking the next request, as `lingering_time` of
/// Nginx.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves the requests of one listener.
pub(crate) struct Proxy {
    /// The listener.
    listener: Name,
    /// Routes and upstreams in effect.
    snapshot: Arc<ArcSwap<GatewaySnapshot>>,
    /// Seconds a kept-alive HTTP/1.1 connection waits for its next request; `None` turns
    /// keep-alive off.
    keepalive: Option<u64>,
    /// How long a client may pause while it sends a request body.
    body_timeout: Duration,
    /// How long a client may take in nothing more of a response.
    send_timeout: Duration,
    /// Tells the clients behind the trusted proxies.
    clients: Clients,
    /// Where the line of each request goes, if the access log is on.
    access_log: Option<AccessLog>,
    /// The answers to the HTTP-01 challenges of ACME in progress.
    challenges: Challenges,
    /// Counts what goes through for clients that are no consumer of the configuration.
    strangers: Counter,
    /// The metrics of the requests that match no route.
    unrouted: RequestMetrics,
}

/// State of one request.
pub(crate) struct RequestContext {
    /// When the request header had arrived.
    started: Instant,
    /// Who sent the request.
    client: Client,
    /// Whether its connection has TLS.
    tls: bool,
    /// The certificate that the client showed the listener, if any.
    identity: Option<Arc<ClientIdentity>>,
    /// When the first target was picked.
    upstream_started: Option<Instant>,
    /// When the attempt at the current target started, for the passive health checks.
    attempt_started: Option<Instant>,
    /// From picking the first target to the response header of the last one.
    upstream_duration: Option<Duration>,
    /// Routes and upstreams when the request started, kept until it ends.
    snapshot: Arc<GatewaySnapshot>,
    /// Route of the request, once found.
    route: Option<Arc<CompiledRoute>>,
    /// The upstream that the request goes to, if its route forwards requests.
    upstream: Option<Arc<CompiledUpstream>>,
    /// The path and the query to ask it for, if the route changes them.
    target: Option<Vec<u8>>,
    /// ID of the request, sent to the upstream as `X-Request-Id`.
    request_id: RequestId,
    /// Targets the request went to, the current one last.
    tried: Vec<Backend>,
    /// Target of the next attempt, picked when an attempt failed.
    next: Option<Picked>,
    /// Attempts made at other targets after an attempt failed.
    retries: u32,
    /// The request counted at its target, for upstreams that count the requests in progress.
    inflight: Option<Inflight>,
    /// Has the connection to the current target stay, if that leads through something that may
    /// close.
    kept: Option<Use>,
    /// Whether the answer of the current target gives way to that of the next one.
    passed_over: bool,
    /// Whether the current target sent its response header.
    answered: bool,
    /// Whether the metrics counted the current attempt already: one that failed to connect.
    counted: bool,
    /// The answer to the HTTP-01 challenge the request asks for, if it asks for one in
    /// progress.
    challenge: Option<String>,
    /// The request counted among those of its route in progress, while the route limits them.
    admitted: Option<Place>,
    /// Bytes of the request body read so far, while the route limits its size.
    body_bytes: u64,
    /// Why the limits or the authentication of the route turned the request away, if they did.
    turned_away: Option<Cow<'static, str>>,
    /// The consumer that the authentication of the route found.
    consumer: Option<String>,
    /// Counts what goes through for it, if it is one of the configuration.
    counter: Option<Counter>,
    /// The bytes of the request and of the response that were counted so far.
    passed: [u64; 2],
    /// Headers for the client besides those of the response: the cookies of the authentication
    /// service of the route, and where the client stands with its rate limit.
    own_headers: Vec<(CasedHeaderName, HeaderValue)>,
    /// Slows the response down, if the route limits how fast responses are sent.
    pace: Option<Pace>,
    /// The error page to send in place of the content of the upstream.
    replacement: Option<Bytes>,
    /// Whether the error of the upstream gives way to an error page that `fail_to_proxy` sends.
    intercepted: bool,
}

impl RequestContext {
    /// Returns what Wormway knows about the request besides its header.
    fn facts(&self) -> Facts<'_> {
        Facts {
            client: &self.client,
            identity: self.identity.as_deref(),
            tls: self.tls,
            id: &self.request_id,
            consumer: self.consumer.as_deref(),
            own: &self.own_headers,
            regexes: self.route.as_ref().map_or(&[], |route| &route.regexes),
        }
    }
}

impl Proxy {
    /// Creates the application of listener `name` with `settings`, keeping HTTP/1.1 connections
    /// for `keepalive` seconds, counting with `strangers` what clients use that nobody knows,
    /// writing a line for every request to `access_log` if set, and answering the HTTP-01
    /// challenges of `challenges`. The settings passed validation, so this fails only if the
    /// validation rules miss a case.
    pub(crate) fn new(
        name: Name,
        settings: &Listener,
        keepalive: Option<u64>,
        strangers: Counter,
        snapshot: Arc<ArcSwap<GatewaySnapshot>>,
        access_log: Option<AccessLog>,
        challenges: Challenges,
    ) -> Result<Self, String> {
        Ok(Self {
            unrouted: RequestMetrics::new(name.clone(), None),
            listener: name,
            snapshot,
            keepalive,
            body_timeout: settings.http.body_timeout().get(),
            send_timeout: settings.http.send_timeout().get(),
            clients: Clients::new(settings)?,
            access_log,
            challenges,
            strangers,
        })
    }

    /// Finds the route of `request`, sent by `client`, in `snapshot`, by its normalized path.
    fn find_route(
        &self,
        request: &RequestHeader,
        client: &Client,
        snapshot: &GatewaySnapshot,
    ) -> Option<Arc<CompiledRoute>> {
        let path = routing::normalize_path(request.uri.path().as_bytes());
        let request = Request {
            host: request::host(request),
            path: &path,
            method: request.method.as_str(),
            headers: &Headers(&request.headers),
            query: request::query(request),
            client: client.ip,
        };
        snapshot.route(self.listener.as_str(), &request).cloned()
    }
}

#[async_trait]
impl ProxyHttp for Proxy {
    type CTX = RequestContext;

    /// Takes the snapshot in effect, which the request keeps until it ends, and draws its ID.
    fn new_ctx(&self) -> RequestContext {
        RequestContext {
            started: Instant::now(),
            client: Client::default(),
            tls: false,
            identity: None,
            upstream_started: None,
            attempt_started: None,
            upstream_duration: None,
            snapshot: self.snapshot.load_full(),
            route: None,
            upstream: None,
            target: None,
            request_id: RequestId::new(),
            tried: Vec::new(),
            next: None,
            retries: 0,
            inflight: None,
            kept: None,
            passed_over: false,
            answered: false,
            counted: false,
            challenge: None,
            admitted: None,
            body_bytes: 0,
            turned_away: None,
            consumer: None,
            counter: None,
            passed: [0; 2],
            own_headers: Vec::new(),
            pace: None,
            replacement: None,
            intercepted: false,
        }
    }

    /// Applies the time limits of the listener, tells who sent the request and finds its route,
    /// unless it asks for the answer to an HTTP-01 challenge in progress, which comes before
    /// every route. The route decides on compression, which has to be on before the compression
    /// module reads the request headers, right after this.
    async fn early_request_filter(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> pingora::Result<()> {
        // Only replace a keep-alive that is on: it is off when the client asked for that, for
        // HTTP/1.0 without keep-alive, and while the listener drains.
        if session.get_keepalive().is_some() {
            session.set_keepalive(self.keepalive);
        }
        session.set_read_timeout(Some(self.body_timeout));
        session.set_write_timeout(Some(self.send_timeout));
        session.set_total_drain_timeout(Some(DRAIN_TIMEOUT));
        let request = session.req_header();
        ctx.client = self.clients.identify(peer(session), request);
        let tls = session.digest().map(|digest| digest.ssl_digest.as_ref());
        ctx.tls = tls.flatten().is_some();
        ctx.identity = identity(session);
        if request.method == Method::GET
            && let Some(token) = request.uri.path().strip_prefix(CHALLENGE_PATH)
        {
            ctx.challenge = self.challenges.answer(token);
            if ctx.challenge.is_some() {
                return Ok(());
            }
        }
        ctx.route = self.find_route(session.req_header(), &ctx.client, &ctx.snapshot);
        let Some(route) = &ctx.route else {
            return Ok(());
        };
        ctx.upstream = route
            .upstream(|key| match key {
                Some(key) => stable_hash(&key_value(session.req_header(), &ctx.client, key)),
                None => ctx.request_id.number(),
            })
            .cloned();
        if route.compress {
            compress::enable(session);
        }
        ctx.pace = route.bandwidth_limit.as_ref().map(Pace::new);
        Ok(())
    }

    /// Answers the requests that do not go to an upstream: HTTP-01 challenges, 404 without a route,
    /// requests that the limits or the authentication of their route turn away, and the redirects,
    /// fixed responses, files and subscriptions of routes, as well as those of clients who go on
    /// with a proxy.
    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> pingora::Result<bool> {
        if let Some(answer) = ctx.challenge.take() {
            answer_challenge(session, answer).await?;
            return Ok(true);
        }
        let Some(route) = ctx.route.clone() else {
            self.answer_error(session, ctx, 404, Vec::new()).await?;
            return Ok(true);
        };
        if let Some(rejection) = self.admit(session, ctx, &route).await {
            self.turn_away(session, ctx, &route, rejection).await?;
            return Ok(true);
        }
        match &route.handler {
            Handler::Upstream(_) | Handler::Split(_) => {
                let Some(rewrite) = &route.rewrite else {
                    return Ok(false);
                };
                ctx.target = rewrite.target(session.req_header(), &ctx.facts());
                if ctx.target.is_some() {
                    return Ok(false);
                }
                self.answer_error(session, ctx, 400, Vec::new()).await?;
            }
            Handler::Redirect(target) => {
                let facts = ctx.facts();
                match target.location(session.req_header(), &facts) {
                    Some(to) => {
                        redirect(session, target, to, &route.response_headers, &facts).await?;
                    }
                    None => self.answer_error(session, ctx, 400, Vec::new()).await?,
                }
            }
            Handler::Respond(fixed) => {
                respond(session, fixed, &route.response_headers, &ctx.facts()).await?;
            }
            Handler::Files(files) => {
                let (facts, limit) = (ctx.facts(), self.send_timeout);
                let refusal = files::serve(session, &route, files, &facts, limit).await?;
                if let Some(refusal) = refusal {
                    let headers = refusal.header.into_iter().collect();
                    self.answer_error(session, ctx, refusal.status, headers)
                        .await?;
                }
            }
            Handler::Subscription(sharing) => {
                let answered = subscription::serve(session, &route, sharing, &ctx.facts()).await?;
                match answered {
                    Ok(consumer) => ctx.consumer = Some(consumer.to_string()),
                    Err(refusal) => self.refuse(session, ctx, refusal).await?,
                }
            }
            Handler::Proxy(entry) => {
                let (facts, limit) = (ctx.facts(), self.send_timeout);
                let passed = websocket::serve(session, &route, entry, &facts, limit).await?;
                if let Err(refusal) = passed {
                    self.refuse(session, ctx, refusal).await?;
                }
            }
        }
        Ok(true)
    }

    /// Counts the request body against the size limit of its route, which bodies without a
    /// length can only meet as they arrive. A body over the limit ends the request with 413,
    /// or cuts it off if the response has started. What comes after an upgrade is no body.
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut RequestContext,
    ) -> pingora::Result<()> {
        self.count_bytes(session, ctx);
        if session.was_upgraded() {
            return stay(ctx);
        }
        let limit = ctx.route.as_ref().and_then(|route| route.max_body_size);
        if let (Some(limit), Some(chunk)) = (limit, body.as_ref()) {
            ctx.body_bytes = ctx.body_bytes.saturating_add(chunk.len() as u64);
            if ctx.body_bytes > limit {
                let reason = Rejection::TooLarge.reason();
                ctx.turned_away = Some(reason.clone());
                return Err(Error::explain(HTTPStatus(413), reason.into_owned()));
            }
        }
        Ok(())
    }

    /// Picks the target of the request from the upstream of its route, unless a failed attempt
    /// picked the next one already.
    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> pingora::Result<Box<HttpPeer>> {
        let (Some(route), Some(upstream)) = (&ctx.route, &ctx.upstream) else {
            return Err(Error::explain(
                ErrorType::InternalError,
                "request without upstream",
            ));
        };
        let picked = match ctx.next.take() {
            Some(picked) => picked,
            None => upstream
                .runtime
                .select(&selection_key(session, ctx, upstream), |_| true)
                .ok_or_else(|| Error::explain(HTTPStatus(503), "no target available"))?,
        };
        ctx.answered = false;
        ctx.counted = false;
        ctx.passed_over = false;
        // One reading of the clock for both.
        let now = Instant::now();
        ctx.upstream_started.get_or_insert(now);
        ctx.attempt_started = Some(now);
        let peer = upstream.peer(&picked.target, &route.timeouts)?;
        ctx.inflight = picked.inflight;
        ctx.tried.push(picked.target);
        Ok(Box::new(peer))
    }

    /// Counts the failure for the passive health checks and the metrics, then tries another
    /// target, as many times as the upstream allows and as long as there is a target the
    /// request has not tried. Nothing was sent, so this is safe for every method.
    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut RequestContext,
        mut e: Box<Error>,
    ) -> Box<Error> {
        let (Some(upstream), Some(target)) = (ctx.upstream.clone(), ctx.tried.last()) else {
            return e;
        };
        upstream.runtime.failed(target, &e);
        upstream.attempts.record(attempt_result(Some(&e)));
        ctx.counted = true;
        if ctx.retries >= upstream.retries() {
            return e;
        }
        tracing::debug!(
            listener = %self.listener,
            upstream = %upstream.name(),
            target = %target.addr,
            "cannot connect: {}; trying another target",
            describe(&e)
        );
        if pick_another(session, ctx, &upstream) {
            e.set_retry(true);
        }
        e
    }

    /// Retries over a new connection to the same target when a reused connection turned out
    /// closed, as Pingora does, and at another target when the upstream has `retry_on_reset`
    /// and a new connection was closed or reset before the response header: for idempotent
    /// requests whose body can be sent again, and never once the response has started. Counts
    /// a failure of the target before its response header for the passive health checks,
    /// unless a reused connection may just have closed.
    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<Error>,
        ctx: &mut RequestContext,
        client_reused: bool,
    ) -> Box<Error> {
        if ctx.intercepted {
            // Not a failure: the error page is the answer.
            return e;
        }
        if ctx.passed_over {
            let mut e = e;
            e.set_retry(true);
            return e;
        }
        let mut e = e.more_context(format!("Peer: {peer}"));
        let stale = client_reused && e.retry == RetryType::ReusedOnly;
        let reset = !client_reused && !ctx.answered && dropped(&e);
        if !stale
            && !ctx.answered
            && *e.esource() == ErrorSource::Upstream
            && let (Some(upstream), Some(target)) = (&ctx.upstream, ctx.tried.last())
        {
            upstream.runtime.failed(target, &e);
        }
        if !repeatable(session) {
            e.set_retry(false);
        } else if reset && self.retry_reset(session, ctx, &e) {
            e.set_retry(true);
        } else {
            e.retry.decide_reuse(client_reused);
            if e.retry() {
                ctx.next = ctx.tried.last().cloned().map(|target| Picked {
                    target,
                    inflight: ctx.inflight.take(),
                });
            }
        }
        e
    }

    /// Answers a request that could not be proxied: 504 when the upstream ran out of time, 502
    /// for its other failures, as Nginx does. The connection closes after it, since the request
    /// may not have been read to its end.
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &Error,
        ctx: &mut RequestContext,
    ) -> FailToProxy {
        let code = error_status(e);
        session.set_keepalive(None);
        if code > 0
            && !answered(session)
            && let Err(error) = self.answer_error(session, ctx, code, Vec::new()).await
        {
            tracing::debug!("cannot send the error response: {error}");
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    /// Notes that the target answered, for the passive health checks as well, unless with an
    /// interim response. `101 Switching Protocols` is the last response of an upgraded
    /// connection, not an interim one. The exchange ends here if the upstream retries requests
    /// with such a status and there is another target, or if an error page takes the place of
    /// the answer and [`Proxy::response_body_filter`] cannot put it in.
    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut RequestContext,
    ) -> pingora::Result<()> {
        let status = upstream_response.status;
        if !status.is_informational() || status == StatusCode::SWITCHING_PROTOCOLS {
            if status == StatusCode::SWITCHING_PROTOCOLS {
                // A client that only listens is not one that stopped sending a body: the time
                // limits of the upstream decide how long the connection may be silent.
                session.set_read_timeout(None);
            }
            ctx.answered = true;
            ctx.upstream_duration = ctx.upstream_started.map(|started| started.elapsed());
            if self.pass_over(session, status.as_u16(), ctx) {
                return Err(Error::explain(
                    HTTPStatus(status.as_u16()),
                    "answered by another target",
                ));
            }
            if let (Some(upstream), Some(target), Some(sent)) =
                (&ctx.upstream, ctx.tried.last(), ctx.attempt_started)
            {
                upstream.runtime.passed(target, sent);
            }
            if self.replacement_page(ctx, status.as_u16()).is_some()
                && !content_follows(session, upstream_response)
            {
                ctx.intercepted = true;
                return Err(Error::explain(
                    HTTPStatus(status.as_u16()),
                    "replaced by an error page",
                ));
            }
        }
        Ok(())
    }

    /// Logs the request if it failed, counts it and its last attempt at a target in the
    /// metrics and in the traffic of the last minute, and writes its line to the access log
    /// unless its route leaves it out. Attempts retried at another target were counted when
    /// they failed. Those retried at the same target after they had connected are not counted:
    /// Pingora retries those only when the target did not take the request, such as over a
    /// reused connection that turned out closed, or on an HTTP/2 stream it refused.
    async fn logging(
        &self,
        session: &mut Session,
        error: Option<&Error>,
        ctx: &mut RequestContext,
    ) {
        let status = response_status(session);
        let duration = ctx.started.elapsed();
        let error = error.filter(|_| !ctx.intercepted);
        if let Some(error) = error {
            self.log_failure(error, ctx, status);
        }
        let route = ctx.route.as_ref();
        match route {
            Some(route) => match route.metrics(&self.listener) {
                Some(metrics) => metrics.record(status, duration),
                // Not expected: the router of a listener holds only the routes on it.
                None => RequestMetrics::new(self.listener.clone(), Some(route.name.clone()))
                    .record(status, duration),
            },
            None => self.unrouted.record(status, duration),
        }
        if !ctx.counted
            && !ctx.tried.is_empty()
            && let Some(upstream) = &ctx.upstream
        {
            upstream.attempts.record(attempt_result(error));
        }
        count_traffic(ctx, status, duration);
        self.count_bytes(session, ctx).connect();
        let route = ctx.route.as_ref();
        if let Some(access_log) = &self.access_log
            && route.is_none_or(|route| route.access_log)
        {
            access_log.write(self.record(access_log, session, error, ctx, status));
        }
    }

    /// Wormway logs failed requests itself, see [`Proxy::log_failure`].
    fn suppress_error_log(
        &self,
        _session: &Session,
        _ctx: &RequestContext,
        _error: &Error,
    ) -> bool {
        true
    }

    /// Attempts that are retried go to the debug log instead, see [`Proxy::fail_to_connect`].
    fn suppress_proxy_warn_log(
        &self,
        _session: &Session,
        _ctx: &RequestContext,
        _error: &Error,
        _context: ProxyWarnLogContext,
    ) -> bool {
        true
    }

    /// Takes note that the request uses the connection, and turns a target away whose certificate
    /// is none of those that the upstream takes, before anything is sent there.
    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        _reused: bool,
        _peer: &HttpPeer,
        _socket: RawFd,
        digest: Option<&Digest>,
        ctx: &mut RequestContext,
    ) -> pingora::Result<()> {
        ctx.kept = Use::of(digest);
        let upstream = ctx.upstream.as_ref();
        upstream.map_or(Ok(()), |upstream| upstream.check(digest))
    }

    /// Tells the upstream about the client, then rewrites the path and changes the headers as
    /// the route asks.
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut RequestContext,
    ) -> pingora::Result<()> {
        let consumer = ctx.consumer.as_deref();
        // Room for every header added below at once, rather than growing the maps for some.
        let added = ctx
            .route
            .as_ref()
            .map_or(0, |route| route.request_headers.added());
        upstream_request.reserve(headers::FORWARDED_HEADERS + added)?;
        headers::set_forwarded(
            upstream_request,
            &ctx.client,
            ctx.tls,
            &ctx.request_id,
            consumer,
        )?;
        let Some(route) = &ctx.route else {
            return Ok(());
        };
        let (request, facts) = (session.req_header(), ctx.facts());
        if let Some(service) = route.auth.as_ref().and_then(|auth| auth.forward.as_ref()) {
            // Once more, as a client can name them in `Connection` to have them left out.
            for name in service.reserved() {
                upstream_request.remove_header(name.name());
                for value in request.headers.get_all(name.name()) {
                    upstream_request.append_header(name, value.clone())?;
                }
            }
        }
        if let Some(target) = &ctx.target {
            upstream_request.set_raw_path(target)?;
        }
        route
            .request_headers
            .apply(upstream_request, request, &facts)
    }

    /// Asks the client to close the connection when the listener drains, puts the error page of
    /// the route in place of an error of the upstream, leaves streams and partial content
    /// uncompressed, and changes the headers as the route asks.
    async fn response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut RequestContext,
    ) -> pingora::Result<()> {
        if session.is_process_shutting_down() {
            session.set_keepalive(None);
        }
        // An HTTP/1.0 upstream does not turn the response into HTTP/1.0, which would make HTTP/1.1
        // clients give up keep-alive; Pingora frames the body for HTTP/1.1 already.
        if response.version < Version::HTTP_11 {
            response.set_version(Version::HTTP_11);
        }
        if let Some(page) = self.replacement_page(ctx, response.status.as_u16()) {
            errors::replace_content(response, page)?;
            ctx.replacement = Some(page.body.clone());
        }
        let Some(route) = &ctx.route else {
            return Ok(());
        };
        if route.compress {
            compress::skip_unsuitable(session, response);
        }
        route
            .response_headers
            .finish(response, session.req_header(), &ctx.facts())
    }

    /// Sends the error page that takes the place of the content of the upstream, once that has
    /// arrived in full, so that the connection to the upstream can be used again, and tells how
    /// long to wait before the content goes out under the bandwidth limit of the route.
    async fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut RequestContext,
    ) -> pingora::Result<Option<Duration>> {
        self.count_bytes(session, ctx);
        if session.was_upgraded() {
            stay(ctx)?;
        }
        if ctx.replacement.is_some() {
            *body = ctx.replacement.take_if(|_| end_of_stream);
        }
        let (Some(pace), Some(content)) = (&mut ctx.pace, body) else {
            return Ok(None);
        };
        Ok(pace.wait(content.len(), Instant::now()))
    }
}

impl Proxy {
    /// Checks the access rules, the limits and the authentication of `route` for the request, in
    /// this order: the address of the client, the length of the body, the requests in progress
    /// and the rate, the credentials, the consumers that the route lets through, and the limits
    /// that count by consumer. Returns why the request is turned away, if it is.
    async fn admit(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        route: &CompiledRoute,
    ) -> Option<Rejection> {
        if !route.access.is_open() && !ctx.client.ip.is_some_and(|ip| route.access.admits(ip)) {
            return Some(Rejection::Refused);
        }
        if let Some(limit) = route.max_body_size
            && request::content_length(session.req_header()).is_some_and(|length| length > limit)
        {
            return Some(Rejection::TooLarge);
        }
        // Limits that count by consumer come after the authentication, the others before it.
        let rejection = limit_requests(session, ctx, route, false);
        if rejection.is_some() {
            return rejection;
        }
        let auth = route.auth.as_ref()?;
        if let Err(rejection) = self.authenticate(session, ctx, auth).await {
            return Some(rejection);
        }
        limit_requests(session, ctx, route, true)
    }

    /// Checks the request against `auth`, the authentication of its route, and notes its
    /// consumer. The headers that only the authentication service may set hold what it says from
    /// then on, whatever the client sent.
    async fn authenticate(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        auth: &Authentication,
    ) -> Result<(), Rejection> {
        if let Some(service) = &auth.forward {
            let request = session.req_header_mut();
            for name in service.reserved() {
                request.remove_header(name.name());
            }
        }
        let grant = auth
            .check(session.req_header(), &ctx.facts())
            .await
            .map_err(|refusal| Rejection::from_auth(refusal, auth))?;
        ctx.counter = grant.account.map(|account| account.counter(&self.listener));
        ctx.consumer = grant.consumer;
        let cookies = grant.cookies.into_iter();
        ctx.own_headers
            .extend(cookies.map(|cookie| (SET_COOKIE.clone(), cookie)));
        let request = session.req_header_mut();
        for (name, value) in grant.headers {
            request
                .append_header(&name, value)
                .map_err(Rejection::Unanswered)?;
        }
        if auth.allows(ctx.consumer.as_deref()) {
            Ok(())
        } else {
            Err(Rejection::Forbidden)
        }
    }

    /// Counts the bytes that have come and gone since the last time: for the consumer of the
    /// request, if it is one of the configuration. Returns what counts.
    fn count_bytes<'a>(&'a self, session: &Session, ctx: &'a mut RequestContext) -> &'a Counter {
        let counter = ctx.counter.as_ref().unwrap_or(&self.strangers);
        let now = [session.body_bytes_read(), session.body_bytes_sent()].map(|bytes| bytes as u64);
        for ((direction, now), before) in [Direction::Up, Direction::Down]
            .into_iter()
            .zip(now)
            .zip(&mut ctx.passed)
        {
            counter.add(direction, now.saturating_sub(*before));
            *before = now;
        }
        counter
    }

    /// Answers a request that `route` turns away, and notes why.
    async fn turn_away(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        route: &CompiledRoute,
        rejection: Rejection,
    ) -> pingora::Result<()> {
        let (status, reason) = (rejection.status(), rejection.reason());
        let request_id = ctx.request_id.as_str();
        if matches!(rejection, Rejection::Unanswered(_)) {
            tracing::warn!(
                listener = %self.listener, route = %route.name, status, request_id = %request_id,
                "request failed: {reason}"
            );
        } else {
            tracing::debug!(
                listener = %self.listener, route = %route.name, status, request_id = %request_id,
                "request turned away: {reason}"
            );
        }
        ctx.turned_away = Some(reason);
        if let Rejection::Answered(answer) = rejection {
            let (mut response, content) = *answer;
            self.finish_answer(session, ctx, &mut response)?;
            return errors::send(session, response, content).await;
        }
        let headers = rejection_headers(&rejection, route);
        self.answer_error(session, ctx, status, headers).await
    }

    /// Answers the request as `refusal` says, and notes why.
    async fn refuse(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        refusal: errors::Refusal,
    ) -> pingora::Result<()> {
        ctx.turned_away = Some(refusal.reason.into());
        let headers = refusal.header.into_iter().collect();
        self.answer_error(session, ctx, refusal.status, headers)
            .await
    }

    /// Answers the request with `status`, an error, and `headers`: with the page that its route
    /// or the listener sets for the status, or a plain one. The header changes of the route
    /// apply, such as the CORS headers that let browsers read the answer, except on routes with
    /// files, whose changes are for the files.
    async fn answer_error(
        &self,
        session: &mut Session,
        ctx: &RequestContext,
        status: u16,
        headers: Vec<(&'static str, HeaderValue)>,
    ) -> pingora::Result<()> {
        let answer = errors::Answer {
            status,
            page: self.error_page(ctx, status),
            id: &ctx.request_id,
        };
        let (mut response, body) = answer.build(session.req_header())?;
        for (name, value) in headers {
            response.append_header(name, value)?;
        }
        self.finish_answer(session, ctx, &mut response)?;
        errors::send(session, response, body).await
    }

    /// Completes `response`, an answer that Wormway gives in place of what the route is for: with
    /// what it tells the client itself and the header changes of the route, except on routes
    /// with files, whose changes are for the files.
    fn finish_answer(
        &self,
        session: &Session,
        ctx: &RequestContext,
        response: &mut ResponseHeader,
    ) -> pingora::Result<()> {
        match &ctx.route {
            Some(route) if !matches!(route.handler, Handler::Files(_)) => {
                let (request, facts) = (session.req_header(), ctx.facts());
                route.response_headers.finish(response, request, &facts)
            }
            _ => headers::add_own(response, &ctx.own_headers),
        }
    }

    /// Returns the error page for `status`: that of the route of the request, or else that of
    /// the listener.
    fn error_page<'a>(&self, ctx: &'a RequestContext, status: u16) -> Option<&'a Page> {
        ctx.route
            .as_ref()
            .and_then(|route| route.error_pages.get(status))
            .or_else(|| {
                ctx.snapshot
                    .error_pages(self.listener.as_str())?
                    .get(status)
            })
            .map(|page| &**page)
    }

    /// Returns the error page that takes the place of a response of the upstream with `status`,
    /// if the route asks for that and there is one.
    fn replacement_page<'a>(&self, ctx: &'a RequestContext, status: u16) -> Option<&'a Page> {
        ctx.route
            .as_ref()
            .filter(|route| route.intercept_errors && status >= 400)?;
        self.error_page(ctx, status)
    }

    /// Picks another target for a request whose new connection was closed or reset before the
    /// response header with `e`, if the upstream has `retry_on_reset` and retries and targets
    /// left. Counts the failed attempt in the metrics then, since the request goes on.
    fn retry_reset(&self, session: &Session, ctx: &mut RequestContext, e: &Error) -> bool {
        let (Some(upstream), Some(target)) = (ctx.upstream.clone(), ctx.tried.last()) else {
            return false;
        };
        if !upstream.retry_on_reset() || ctx.retries >= upstream.retries() {
            return false;
        }
        tracing::debug!(
            listener = %self.listener,
            upstream = %upstream.name(),
            target = %target.addr,
            "connection closed before the response: {}; trying another target",
            describe(e)
        );
        if !pick_another(session, ctx, &upstream) {
            return false;
        }
        upstream.attempts.record(attempt_result(Some(e)));
        ctx.counted = true;
        true
    }

    /// Picks another target for a request that the current one answered with `status`, if the
    /// upstream retries that status, the request can be sent again, and retries and targets are
    /// left. The answer counts as a failure of the target then, for the passive health checks
    /// and the metrics.
    fn pass_over(&self, session: &Session, status: u16, ctx: &mut RequestContext) -> bool {
        let Some(upstream) = ctx.upstream.clone() else {
            return false;
        };
        if !upstream.retries_status(status)
            || ctx.retries >= upstream.retries()
            || !repeatable(session)
        {
            return false;
        }
        let answered = ctx.tried.last().cloned();
        if !pick_another(session, ctx, &upstream) {
            return false;
        }
        if let Some(target) = answered {
            tracing::debug!(
                listener = %self.listener,
                upstream = %upstream.name(),
                target = %target.addr,
                "answered with status {status}; trying another target"
            );
            let error = Error::new(HTTPStatus(status));
            upstream.runtime.failed(&target, &error);
        }
        upstream.attempts.record("error");
        ctx.counted = true;
        ctx.passed_over = true;
        true
    }

    /// Logs a request that failed with `error`, at a level that follows where the failure came
    /// from: a warning for the upstream and for answers Wormway chose, such as 503 without a
    /// usable target; debug for clients that went away and for requests that the limits of
    /// their route turned away; an error for the rest.
    fn log_failure(&self, error: &Error, ctx: &RequestContext, status: u16) {
        let route = OrDash(ctx.route.as_ref().map(|route| route.name.as_str()));
        let request_id = ctx.request_id.as_str();
        // Such as a body that grew past the limit while it came in: a mistake of the client.
        if let Some(reason) = &ctx.turned_away {
            tracing::debug!(
                listener = %self.listener, route = %route, status, request_id = %request_id,
                "request turned away: {reason}"
            );
            return;
        }
        let upstream = ctx
            .upstream
            .as_ref()
            .map(|upstream| upstream.name().as_str());
        let upstream = OrDash(upstream);
        let target = ctx.tried.last().map(|target| target.addr.to_string());
        let target = OrDash(target.as_deref());
        let reason = describe(error);
        match (error.etype(), error.esource()) {
            (_, ErrorSource::Downstream) => tracing::debug!(
                listener = %self.listener, route = %route, status, request_id = %request_id,
                "client went away: {reason}"
            ),
            (HTTPStatus(_), _) | (_, ErrorSource::Upstream) => tracing::warn!(
                listener = %self.listener, route = %route, upstream = %upstream,
                target = %target, status, request_id = %request_id, "request failed: {reason}"
            ),
            _ => tracing::error!(
                listener = %self.listener, route = %route, upstream = %upstream,
                target = %target, status, request_id = %request_id, "request failed: {reason}"
            ),
        }
    }

    /// Returns what `access_log` keeps of a request that ended with `status`, and with `error`
    /// if it failed.
    fn record(
        &self,
        access_log: &AccessLog,
        session: &Session,
        error: Option<&Error>,
        ctx: &RequestContext,
        status: u16,
    ) -> Record {
        let request = session.req_header();
        let header = |name: &str| {
            let value = request.headers.get(name)?;
            Some(String::from_utf8_lossy(value.as_bytes()).into_owned())
        };
        let host = match request.uri.authority() {
            Some(authority) => Some(authority.as_str().to_owned()),
            None => header("host"),
        };
        let handler = ctx.route.as_ref().map(|route| &route.handler);
        let uri = match handler {
            Some(Handler::Subscription(_)) => subscription::without_token(request),
            _ => String::from_utf8_lossy(request::target(request)).into_owned(),
        };
        let tls = session
            .digest()
            .and_then(|digest| digest.ssl_digest.as_ref())
            .map(|ssl| ssl.version.replace('_', "."));
        Record {
            time: SystemTime::now(),
            client_ip: ctx.client.ip,
            client_port: ctx.client.port,
            proxy_ip: ctx.client.proxy.as_ref().map(|proxy| proxy.ip),
            method: Some(request.method.as_str().to_owned()),
            host,
            uri: Some(uri),
            protocol: protocol(request.version),
            status,
            request_bytes: session.body_bytes_read() as u64,
            response_bytes: session.body_bytes_sent() as u64,
            duration: ctx.started.elapsed(),
            listener: self.listener.clone(),
            route: ctx.route.as_ref().map(|route| route.name.clone()),
            upstream: ctx
                .upstream
                .as_ref()
                .map(|upstream| upstream.name().clone()),
            target: ctx.tried.last().map(endpoint),
            upstream_duration: ctx.upstream_duration,
            consumer: ctx.consumer.clone(),
            request_id: Some(ctx.request_id.as_str().to_owned()),
            user_agent: header("user-agent"),
            referer: header("referer"),
            tls,
            request_headers: access_log
                .request_headers(|name| Some(request.headers.get(name)?.as_bytes())),
            response_headers: access_log.response_headers(|name| {
                let response = session.response_written()?;
                Some(response.headers.get(name)?.as_bytes())
            }),
            error: match &ctx.turned_away {
                Some(reason) => Some(reason.clone().into_owned()),
                None => error.map(describe),
            },
        }
    }
}

/// Shows a value of the log that may be missing, as `-` then.
struct OrDash<'a>(Option<&'a str>);

impl fmt::Display for OrDash<'_> {
    /// Writes the value, or `-`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.unwrap_or("-"))
    }
}

/// Returns the status of the response to a request, or 499 when the client left before one,
/// as Nginx logs it.
fn response_status(session: &Session) -> u16 {
    session
        .response_written()
        .map_or(499, |response| response.status.as_u16())
}

/// Returns the name of HTTP `version` as request lines write it.
fn protocol(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

/// Answers with the redirect of `target` to `location`, with the changes of `response_headers`.
async fn redirect(
    session: &mut Session,
    target: &RedirectTarget,
    location: HeaderValue,
    response_headers: &HeaderEdits,
    facts: &Facts<'_>,
) -> pingora::Result<()> {
    let mut response = ResponseHeader::build(target.status, Some(3))?;
    response.insert_header("Location", location)?;
    response.insert_header("Content-Length", "0")?;
    response_headers.finish(&mut response, session.req_header(), facts)?;
    session
        .write_response_header(Box::new(response), true)
        .await
}

/// Answers with `fixed`. A body goes as plain text unless `response_headers` set another type,
/// and not at all for a HEAD request.
async fn respond(
    session: &mut Session,
    fixed: &FixedResponse,
    response_headers: &HeaderEdits,
    facts: &Facts<'_>,
) -> pingora::Result<()> {
    let request = session.req_header();
    let body = fixed.body(request, facts);
    let mut response = ResponseHeader::build(fixed.status, Some(3))?;
    // 204 and 304 have no body, and 204 no length either.
    let bodiless = matches!(fixed.status, 204 | 304);
    if !bodiless {
        response.insert_header("Content-Length", body.len())?;
    }
    if !body.is_empty() {
        response.insert_header("Content-Type", "text/plain; charset=utf-8")?;
    }
    response_headers.finish(&mut response, request, facts)?;
    let send_body = !bodiless && !body.is_empty() && request.method != Method::HEAD;
    session
        .write_response_header(Box::new(response), !send_body)
        .await?;
    if send_body {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(())
}

/// Why the access rules, the limits or the authentication of a route turn a request away.
enum Rejection {
    /// The route does not let the address of the client through: 403.
    Refused,
    /// The route has as many requests in progress as it allows: 503.
    Busy,
    /// The request body is larger than the route allows: 413.
    TooLarge,
    /// The key of the request has used up its requests for now: 429, with the time to wait.
    Limited(Duration),
    /// The consumer has used up its traffic, or too many wrong passwords came from the client:
    /// 429, with why.
    Later(&'static str),
    /// The request shows no credentials of a consumer in a way the route takes, or wrong ones:
    /// 401, with why.
    Unauthenticated(&'static str),
    /// The client shows no certificate of a consumer, with why, and HTTP has no challenge that
    /// asks for one: 403.
    Uncertified(&'static str),
    /// The consumer of the request may not use the route: 403.
    Forbidden,
    /// The authentication service of the route has this answer for the client.
    Answered(Box<(ResponseHeader, Bytes)>),
    /// The authentication service gave no verdict: 502, or 504 when it ran out of time.
    Unanswered(Box<Error>),
}

impl Rejection {
    /// Returns the status of the answer.
    fn status(&self) -> u16 {
        match self {
            Self::Busy => 503,
            Self::TooLarge => 413,
            Self::Limited(_) | Self::Later(_) => 429,
            Self::Unauthenticated(_) => 401,
            Self::Refused | Self::Uncertified(_) | Self::Forbidden => 403,
            Self::Answered(answer) => answer.0.status.as_u16(),
            Self::Unanswered(error) => error_status(error),
        }
    }

    /// Returns the reason, for the logs.
    fn reason(&self) -> Cow<'static, str> {
        Cow::Borrowed(match self {
            Self::Refused => "address not allowed",
            Self::Busy => "concurrency limit reached",
            Self::TooLarge => "request body larger than max_body_size",
            Self::Limited(_) => "rate limit reached",
            Self::Later(reason) | Self::Unauthenticated(reason) | Self::Uncertified(reason) => {
                reason
            }
            Self::Forbidden => "consumer not allowed",
            Self::Answered(_) => "answered by the authentication service",
            Self::Unanswered(error) => {
                return format!("authentication service: {}", describe(error)).into();
            }
        })
    }

    /// Turns `refusal`, by the authentication `auth`, into a rejection.
    fn from_auth(refusal: Refusal, auth: &Authentication) -> Self {
        match refusal {
            Refusal::Credentials(reason) if auth.challenges.is_empty() => Self::Uncertified(reason),
            Refusal::Credentials(reason) => Self::Unauthenticated(reason),
            Refusal::Later(reason) => Self::Later(reason),
            Refusal::Answered(answer) => Self::Answered(answer),
            Refusal::Unanswered(error) => Self::Unanswered(error),
        }
    }
}

/// Ends an upgraded connection, which can go on for days, once its consumer may not come in any
/// longer or has used up its traffic.
fn stay(ctx: &mut RequestContext) -> pingora::Result<()> {
    let Some(account) = ctx.counter.as_ref().and_then(Counter::account) else {
        return Ok(());
    };
    account.check(SystemTime::now()).map_err(|refusal| {
        ctx.turned_away = Some(refusal.as_str().into());
        Error::explain(HTTPStatus(403), refusal.as_str())
    })
}

/// Counts the request against the limits of `route` on the requests in progress and on their
/// rate: those that count by consumer if `by_consumer`, otherwise the others. Returns the
/// rejection when one of them is reached.
fn limit_requests(
    session: &Session,
    ctx: &mut RequestContext,
    route: &CompiledRoute,
    by_consumer: bool,
) -> Option<Rejection> {
    let counts_now = |key: &LimitKey| (*key == LimitKey::Consumer) == by_consumer;
    if let Some(limiter) = &route.concurrency_limit
        && counts_now(limiter.key())
    {
        let consumer = ctx.consumer.as_deref();
        let key = limit_key(session, &ctx.client, limiter.key(), consumer);
        ctx.admitted = Some(match limiter.enter(&key) {
            Some(place) => place,
            None => return Some(Rejection::Busy),
        });
    }
    let limiter = route.rate_limit.as_ref()?;
    if !counts_now(limiter.key()) {
        return None;
    }
    let consumer = ctx.consumer.as_deref();
    let key = limit_key(session, &ctx.client, limiter.key(), consumer);
    let standing = limiter.check(&key, Instant::now());
    ctx.own_headers.extend(limiter.headers(&standing));
    let wait = standing.wait?;
    telemetry::rate_limited(&route.name);
    Some(Rejection::Limited(wait))
}

/// Returns the headers that go with `rejection` on `route`: how long to wait after too many
/// requests, and the ways to authenticate when credentials are missing or wrong.
fn rejection_headers(
    rejection: &Rejection,
    route: &CompiledRoute,
) -> Vec<(&'static str, HeaderValue)> {
    match rejection {
        Rejection::Limited(wait) => {
            vec![("Retry-After", HeaderValue::from(limit::retry_after(*wait)))]
        }
        Rejection::Unauthenticated(_) => route
            .auth
            .iter()
            .flat_map(|auth| &auth.challenges)
            .map(|challenge| ("WWW-Authenticate", challenge.clone()))
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether the response to the request of `session` has started, other than with an interim one.
fn answered(session: &Session) -> bool {
    session.response_written().is_some_and(|response| {
        !response.status.is_informational() || response.status == StatusCode::SWITCHING_PROTOCOLS
    })
}

/// Whether [`Proxy::response_body_filter`] gets to see the end of the content of `response`, the
/// answer of an upstream to the request of `session`, or needs not. It sees none without
/// content, and with HTTP/2 only the header tells whether there is any, or trailers instead of
/// an end; an exchange over HTTP/2 can end early at no cost, though.
fn content_follows(session: &Session, response: &ResponseHeader) -> bool {
    if session.req_header().method == Method::HEAD {
        return true;
    }
    let length = response.headers.get(http::header::CONTENT_LENGTH);
    response.version != Version::HTTP_2 && length.is_none_or(|length| length != "0")
}

/// Returns what a limit counts the request by: the client IP address, the value of a header,
/// `consumer`, or the client IP address when the request has no such value.
fn limit_key<'a>(
    session: &'a Session,
    client: &Client,
    key: &LimitKey,
    consumer: Option<&'a str>,
) -> Key<'a> {
    let value = match key {
        LimitKey::Route => return Key::Route,
        LimitKey::Header(name) => session
            .req_header()
            .headers
            .get(name.as_str())
            .map(HeaderValue::as_bytes),
        LimitKey::Consumer => consumer.map(str::as_bytes),
        LimitKey::ClientIp => None,
    };
    match value {
        Some(value) => Key::Value(value),
        // Without an IP address, as over a Unix socket, the requests count together.
        None => client.ip.map_or(Key::Route, Key::Ip),
    }
}

/// Returns the status of the answer to a request that failed with `e`, or 0 when the client is
/// gone: Pingora's choice, except 504 for upstream timeouts.
pub(crate) fn error_status(e: &Error) -> u16 {
    match (e.etype(), e.esource()) {
        (HTTPStatus(code), _) => *code,
        (
            ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout,
            ErrorSource::Upstream,
        ) => 504,
        (_, ErrorSource::Upstream) => 502,
        // The rest of the request did not come in time.
        (ErrorType::ReadTimedout, ErrorSource::Downstream) => 408,
        (
            ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed,
            ErrorSource::Downstream,
        ) => 0,
        (_, ErrorSource::Downstream) => 400,
        (_, ErrorSource::Internal | ErrorSource::Unset) => 500,
    }
}

/// Counts a request that ended with `status` after `duration` in the traffic of all requests,
/// of its route and of the upstream of its route, the last with the time the upstream took.
/// Statuses of 500 and above are errors.
fn count_traffic(ctx: &RequestContext, status: u16, duration: Duration) {
    let second = stats::second();
    let error = status >= 500;
    ctx.snapshot.all.record(second, error, Some(duration));
    if let Some(route) = &ctx.route {
        route.stats.record(second, error, Some(duration));
    }
    if let Some(upstream) = &ctx.upstream {
        upstream.stats.record(second, error, ctx.upstream_duration);
    }
}

/// Answers an HTTP-01 challenge with the key authorization of its token, as plain text.
async fn answer_challenge(session: &mut Session, answer: String) -> pingora::Result<()> {
    let mut response = ResponseHeader::build(200, Some(2))?;
    response.insert_header("Content-Length", answer.len().to_string())?;
    response.insert_header("Content-Type", "text/plain")?;
    session
        .write_response_header(Box::new(response), false)
        .await?;
    session
        .write_response_body(Some(answer.into_bytes().into()), true)
        .await
}

/// Returns the result of an attempt at a target that ended with `error`, if any, for the
/// metrics: `timeout` or `error` when the target failed, as 504 or 502 answer it, otherwise
/// `ok`.
pub(crate) fn attempt_result(error: Option<&Error>) -> &'static str {
    match error {
        Some(e) if *e.esource() == ErrorSource::Upstream && error_status(e) == 504 => "timeout",
        Some(e) if *e.esource() == ErrorSource::Upstream => "error",
        _ => "ok",
    }
}

/// Picks a target of `upstream` that the request has not tried for its next attempt; `false`
/// when there is none.
fn pick_another(session: &Session, ctx: &mut RequestContext, upstream: &CompiledUpstream) -> bool {
    let tried = &ctx.tried;
    let next = upstream
        .runtime
        .select(&selection_key(session, ctx, upstream), |target| {
            !tried.iter().any(|seen| seen.addr == target.addr)
        });
    let Some(next) = next else {
        return false;
    };
    ctx.retries += 1;
    ctx.next = Some(next);
    true
}

/// Whether `e` says that the target closed or reset the connection before its response header:
/// what Pingora retries over reused connections only, or a system error while sending the
/// request. Like Pingora, TLS errors are left out.
fn dropped(e: &Error) -> bool {
    if *e.esource() != ErrorSource::Upstream {
        return false;
    }
    e.retry == RetryType::ReusedOnly
        || *e.etype() == ErrorType::WriteError
            && e.root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.raw_os_error().is_some())
}

/// Whether the request of `session` can be sent to an upstream again: its method is idempotent,
/// its body is still there, and no response has started.
fn repeatable(session: &Session) -> bool {
    session.response_written().is_none()
        && session.req_header().method.is_idempotent()
        && !session.as_ref().retry_buffer_truncated()
}

/// Returns what consistent hashing hashes for a request to `upstream`; empty for other ways of
/// balancing.
fn selection_key(session: &Session, ctx: &RequestContext, upstream: &CompiledUpstream) -> Vec<u8> {
    upstream.hash_key().map_or_else(Vec::new, |key| {
        key_value(session.req_header(), &ctx.client, key)
    })
}

/// Returns the value of `key` in `request`, sent by `client`, or the IP address of the client
/// when the request does not have the key.
fn key_value(request: &RequestHeader, client: &Client, key: &HashKey) -> Vec<u8> {
    let found = match key {
        HashKey::ClientIp => None,
        HashKey::Uri => Some(request::target(request)),
        HashKey::Header(name) => request
            .headers
            .get(name.as_str())
            .map(|value| value.as_bytes()),
        HashKey::Cookie(name) => request::cookie(&request.headers, name),
    };
    match found {
        Some(key) => key.to_vec(),
        None => client.ip.map(ip_key).unwrap_or_default(),
    }
}

/// Returns who the client is by the certificate that it showed the listener, if it showed one.
fn identity(session: &Session) -> Option<Arc<ClientIdentity>> {
    let tls = session.digest()?.ssl_digest.as_ref()?;
    tls.extension.get::<Arc<ClientIdentity>>().cloned()
}

/// Returns the address that the connection of a request comes from: that of the client, or of a
/// proxy in front.
fn peer(session: &Session) -> Option<SocketAddr> {
    session
        .client_addr()
        .and_then(|addr| addr.as_inet())
        .copied()
}
