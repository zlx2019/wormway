//! Routes ready to serve requests: what each does with a request, and what it changes on the
//! way.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroU32;
use std::sync::Arc;

use bytes::Bytes;
use http::HeaderValue;
use pingora::http::RequestHeader;
use wormway_core::config::{
    Action, BandwidthLimit, ByteSize, HashKey, Issue, Name, Placeholder, ProxyProtocol, Redirect,
    Respond, Route, RouteTimeouts, SplitPart, Template, TextRegex,
};
use wormway_core::net::AccessList;
use wormway_runtime::Handover;
use wormway_share::{Shares, Subscription};

use crate::auth::{Authentication, Consumers};
use crate::errors::ErrorPages;
use crate::fetch::Fetcher;
use crate::files::FileServer;
use crate::forward_auth::ForwardAuth;
use crate::headers::HeaderEdits;
use crate::limit::{ConcurrencyLimiter, RateLimiter};
use crate::request;
use crate::stats::Window;
use crate::subscription::Sharing;
use crate::telemetry::{ConnectionMetrics, RequestMetrics};
use crate::template::{Facts, PathRewrite};
use crate::upstream::CompiledUpstream;
use crate::websocket::Entry;

/// A route ready to serve requests.
pub(crate) struct CompiledRoute {
    /// Name of the route, for the logs and the metrics.
    pub(crate) name: Name,
    /// What the route does with a request.
    pub(crate) handler: Handler,
    /// The regular expressions among the path conditions, whose groups placeholders name.
    pub(crate) regexes: Box<[TextRegex]>,
    /// Changes to the path of the requests sent to the upstream, or of the files looked up.
    pub(crate) rewrite: Option<PathRewrite>,
    /// Changes to the headers of the requests sent to the upstream.
    pub(crate) request_headers: HeaderEdits,
    /// Changes to the headers of the responses.
    pub(crate) response_headers: HeaderEdits,
    /// The pages sent with errors, before those of the listener.
    pub(crate) error_pages: ErrorPages,
    /// Whether they take the place of the errors of the upstream as well.
    pub(crate) intercept_errors: bool,
    /// Whether responses are compressed.
    pub(crate) compress: bool,
    /// Time limits of the requests to the upstream, in place of those of the upstream.
    pub(crate) timeouts: RouteTimeouts,
    /// Whether the requests go to the access log.
    pub(crate) access_log: bool,
    /// The traffic of the route, kept while the route keeps its name.
    pub(crate) stats: Arc<Window>,
    /// The rate limit, whose buckets are kept while its settings stay the same.
    pub(crate) rate_limit: Option<Arc<RateLimiter>>,
    /// The limit on the requests in progress, which are counted across configurations while the
    /// route keeps its name and counts by the same key.
    pub(crate) concurrency_limit: Option<ConcurrencyLimiter>,
    /// How fast responses are sent, if limited.
    pub(crate) bandwidth_limit: Option<BandwidthLimit>,
    /// The largest request body in bytes, if limited.
    pub(crate) max_body_size: Option<u64>,
    /// Which client addresses may use the route.
    pub(crate) access: AccessList,
    /// The authentication, if the route asks for one.
    pub(crate) auth: Option<Authentication>,
    /// The request metrics, one for each HTTP listener of the route.
    metrics: Box<[RequestMetrics]>,
    /// How connections are passed on, for a route that takes those instead of requests.
    pub(crate) passed_on: Option<PassedOn>,
}

/// How a route passes connections, or flows of datagrams, on.
pub(crate) struct PassedOn {
    /// How the upstream is told the address of the client, if it is.
    pub(crate) proxy_protocol: Option<ProxyProtocol>,
    /// How many datagrams the upstream answers each one of the client with, if that is known.
    pub(crate) responses: Option<NonZeroU32>,
    /// The connection metrics, one for each listener of the route.
    metrics: Box<[ConnectionMetrics]>,
}

impl PassedOn {
    /// Returns the connection metrics of the route on `listener`, if the route is on it.
    pub(crate) fn metrics(&self, listener: &Name) -> Option<&ConnectionMetrics> {
        self.metrics
            .iter()
            .find(|metrics| metrics.listener() == listener)
    }
}

/// What the routes of a configuration share.
pub(crate) struct Shared<'a> {
    /// Its upstreams.
    pub(crate) upstreams: &'a BTreeMap<Name, Arc<CompiledUpstream>>,
    /// Its consumers and JWT settings.
    pub(crate) consumers: &'a Arc<Consumers>,
    /// What sends the questions to authentication services.
    pub(crate) fetcher: &'a Arc<Fetcher>,
    /// What tells the consumers how to use the proxies.
    pub(crate) shares: &'a Shares,
    /// Passes connections to them.
    pub(crate) handover: &'a Handover,
}

/// What a route needs from the file system.
#[derive(Default)]
pub(crate) struct Loaded {
    /// Its files, if it answers with files.
    pub(crate) files: Option<Arc<FileServer>>,
    /// Its error pages.
    pub(crate) error_pages: ErrorPages,
    /// Its subscription, if it answers with one.
    pub(crate) subscription: Option<Subscription>,
}

/// What a route does with a request.
pub(crate) enum Handler {
    /// Forward it to this upstream.
    Upstream(Arc<CompiledUpstream>),
    /// Forward it to one of several upstreams.
    Split(Split),
    /// Answer with a redirect.
    Redirect(RedirectTarget),
    /// Answer with a fixed response.
    Respond(FixedResponse),
    /// Answer with a file.
    Files(Arc<FileServer>),
    /// Answer with what a consumer needs to use the proxies.
    Subscription(Box<Sharing>),
    /// Have one of them go on with the connection.
    Proxy(Entry),
}

impl CompiledRoute {
    /// Compiles route `name` of `listeners`, which pass connections on if `passes_on`, with what
    /// it takes of what the routes share and what was `loaded` for it from the file system. It
    /// keeps the traffic and the requests in progress of `running`, the route of the same name in
    /// effect, and its rate limit if the settings are the same. The route passed validation, so
    /// this fails only if the validation rules miss a case.
    pub(crate) fn new(
        name: &Name,
        route: &Route,
        (listeners, passes_on): (&[&Name], bool),
        shared: &Shared<'_>,
        running: Option<&CompiledRoute>,
        loaded: Loaded,
    ) -> Result<Self, Issue> {
        let at = |field: &str| format!("routes.{name}{field}");
        let find = |upstream: &Name, field: &str| {
            let problem = || Issue::new(at(field), format!("unknown upstream \"{upstream}\""));
            let found = shared.upstreams.get(upstream);
            found.cloned().ok_or_else(problem)
        };
        let handler = match route.action() {
            Some(Action::Upstream(upstream)) => Handler::Upstream(find(upstream, ".upstream")?),
            Some(Action::Split(parts)) => {
                let find = |part: &SplitPart| {
                    let upstream = find(&part.upstream, ".split")?;
                    Ok((upstream, u64::from(part.weight)))
                };
                let parts = parts.iter().map(find).collect::<Result<_, _>>()?;
                Handler::Split(Split::new(parts, route.split_key.clone()))
            }
            Some(Action::Redirect(redirect)) => Handler::Redirect(
                RedirectTarget::new(redirect)
                    .map_err(|problem| Issue::new(at(".redirect.to"), problem))?,
            ),
            Some(Action::Respond(respond)) => Handler::Respond(
                FixedResponse::new(respond)
                    .map_err(|problem| Issue::new(at(".respond.body"), problem))?,
            ),
            Some(Action::Files(_)) => match loaded.files {
                Some(files) => Handler::Files(files),
                None => return Err(Issue::new(at(".files"), "the files were not loaded")),
            },
            Some(Action::Subscription(_)) => match loaded.subscription {
                Some(subscription) => Handler::Subscription(Box::new(Sharing {
                    shares: shared.shares.clone(),
                    subscription,
                })),
                None => return Err(Issue::new(at(".subscription"), "it was not loaded")),
            },
            Some(Action::Proxy(proxy)) => Handler::Proxy(Entry {
                proxy: proxy.clone(),
                handover: shared.handover.clone(),
            }),
            None => {
                let problem = "set exactly one of upstream, split, redirect, respond, files, subscription and proxy";
                return Err(Issue::new(at(""), problem));
            }
        };
        let rewrite = route
            .rewrite
            .as_ref()
            .map(PathRewrite::new)
            .transpose()
            .map_err(|problem| Issue::new(at(".rewrite.path"), problem))?;
        let request_headers = HeaderEdits::new(&route.request_headers)
            .map_err(|problem| Issue::new(at(".request_headers"), problem))?;
        let response_headers = HeaderEdits::new(&route.response_headers)
            .map_err(|problem| Issue::new(at(".response_headers"), problem))?;
        let rate_limit = route.rate_limit.as_ref().map(|settings| {
            running
                .and_then(|running| running.rate_limit.as_ref())
                .filter(|limiter| limiter.serves(settings))
                .cloned()
                .unwrap_or_else(|| Arc::new(RateLimiter::new(settings)))
        });
        let auth = match &route.auth {
            Some(auth) => {
                let service = match &auth.forward {
                    Some(settings) => {
                        let upstream = find(&settings.upstream, ".auth.forward.upstream")?;
                        let service = ForwardAuth::new(settings, upstream, shared.fetcher.clone());
                        Some(service.map_err(|problem| Issue::new(at(".auth.forward"), problem))?)
                    }
                    None => None,
                };
                Some(Authentication::new(name, auth, shared.consumers, service)?)
            }
            None => None,
        };
        let listeners = || listeners.iter().map(|listener| (*listener).clone());
        let (requests, connections) = if passes_on {
            let metrics = |listener| ConnectionMetrics::new(listener, Some(name.clone()));
            (Box::default(), Some(listeners().map(metrics).collect()))
        } else {
            let metrics = |listener| RequestMetrics::new(listener, Some(name.clone()));
            (listeners().map(metrics).collect(), None)
        };
        Ok(Self {
            name: name.clone(),
            handler,
            regexes: route.r#match.path_regexes().cloned().collect(),
            rewrite,
            request_headers,
            response_headers,
            error_pages: loaded.error_pages,
            intercept_errors: route.intercept_errors(),
            compress: route.compress(),
            timeouts: route.timeouts,
            access_log: route.access_log(),
            stats: running.map_or_else(Arc::default, |running| running.stats.clone()),
            rate_limit,
            concurrency_limit: route.concurrency_limit.as_ref().map(|settings| {
                let running = running.and_then(|running| running.concurrency_limit.as_ref());
                ConcurrencyLimiter::new(settings, running)
            }),
            bandwidth_limit: route.bandwidth_limit,
            max_body_size: route.max_body_size.map(ByteSize::bytes),
            access: route.access.list(),
            auth,
            metrics: requests,
            passed_on: connections.map(|metrics| PassedOn {
                proxy_protocol: route.proxy_protocol,
                responses: route.responses,
                metrics,
            }),
        })
    }

    /// Returns the request metrics of the route on `listener`, if the route is on it.
    pub(crate) fn metrics(&self, listener: &Name) -> Option<&RequestMetrics> {
        self.metrics
            .iter()
            .find(|metrics| metrics.listener() == listener)
    }

    /// Returns the upstream that a request goes to on a route that forwards requests. When
    /// several share them, `draw` decides, which gets the key that keeps requests together, if
    /// the route has one.
    pub(crate) fn upstream(
        &self,
        draw: impl FnOnce(Option<&HashKey>) -> u64,
    ) -> Option<&Arc<CompiledUpstream>> {
        match &self.handler {
            Handler::Upstream(upstream) => Some(upstream),
            Handler::Split(split) => split.pick(draw(split.key.as_ref())),
            Handler::Redirect(_)
            | Handler::Respond(_)
            | Handler::Files(_)
            | Handler::Subscription(_)
            | Handler::Proxy(_) => None,
        }
    }

    /// Returns the upstream called `name`, if requests of the route can go there.
    pub(crate) fn upstream_named(&self, name: &Name) -> Option<&Arc<CompiledUpstream>> {
        let is_it = |upstream: &&Arc<CompiledUpstream>| upstream.name() == name;
        match &self.handler {
            Handler::Upstream(upstream) => Some(upstream).filter(is_it),
            Handler::Split(split) => {
                let mut taking = split.parts.iter().filter(|(_, weight)| *weight > 0);
                taking.find_map(|(upstream, _)| Some(upstream).filter(is_it))
            }
            Handler::Redirect(_)
            | Handler::Respond(_)
            | Handler::Files(_)
            | Handler::Subscription(_)
            | Handler::Proxy(_) => None,
        }
    }
}

/// Upstreams that share the requests of a route by weight.
pub(crate) struct Split {
    /// The upstreams and their weights.
    parts: Vec<(Arc<CompiledUpstream>, u64)>,
    /// The sum of the weights.
    total: u64,
    /// What keeps requests on the same side.
    key: Option<HashKey>,
}

impl Split {
    /// Shares requests among `parts`, those with the same `key`, if set, always the same way.
    fn new(parts: Vec<(Arc<CompiledUpstream>, u64)>, key: Option<HashKey>) -> Self {
        Self {
            total: parts.iter().map(|(_, weight)| weight).sum(),
            parts,
            key,
        }
    }

    /// Returns the upstream that `draw`, any number, falls to: each has a range of the numbers
    /// as wide as its weight, in order. So a number that falls to the first one still does when
    /// its share grows.
    fn pick(&self, draw: u64) -> Option<&Arc<CompiledUpstream>> {
        // At most the total, which fits.
        let place = (u128::from(draw) * u128::from(self.total)) >> 64;
        let mut place = u64::try_from(place).unwrap_or_default();
        self.parts.iter().find_map(|(upstream, weight)| {
            if place < *weight {
                return Some(upstream);
            }
            place -= weight;
            None
        })
    }
}

/// Hashes `key`, which keeps requests on the same side of a split, the same way every time, also
/// after a restart.
pub(crate) fn stable_hash(key: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    hasher.finish()
}

/// Where a redirect sends the client, and with which status.
pub(crate) struct RedirectTarget {
    /// The target.
    to: Template,
    /// Whether the target names the host of the request.
    needs_host: bool,
    /// The status code.
    pub(crate) status: u16,
}

impl RedirectTarget {
    /// Takes the target and the status of `redirect`.
    fn new(redirect: &Redirect) -> Result<Self, String> {
        let to = redirect.target()?;
        let needs_host = to.placeholders().any(|part| *part == Placeholder::Host);
        Ok(Self {
            needs_host,
            to,
            status: redirect.status(),
        })
    }

    /// Returns the location for `request`, or `None` if the target needs a host name and the
    /// request has no usable one.
    pub(crate) fn location(
        &self,
        request: &RequestHeader,
        facts: &Facts<'_>,
    ) -> Option<HeaderValue> {
        if self.needs_host && request::plain_host(request).is_none() {
            return None;
        }
        HeaderValue::from_bytes(&facts.fill_url(&self.to, request)).ok()
    }
}

/// A fixed answer.
pub(crate) struct FixedResponse {
    /// The status code.
    pub(crate) status: u16,
    /// The body.
    body: Body,
}

/// The body of a fixed answer.
enum Body {
    /// The same for every request.
    Fixed(Bytes),
    /// Filled in for each request.
    Filled(Template),
}

impl FixedResponse {
    /// Takes the status and the body of `respond`.
    fn new(respond: &Respond) -> Result<Self, String> {
        let body: Template = respond.body.parse().map_err(|error| format!("{error}"))?;
        Ok(Self {
            status: respond.status,
            body: match body.as_text() {
                Some(text) => Body::Fixed(text.to_owned().into()),
                None => Body::Filled(body),
            },
        })
    }

    /// Returns the body for `request`.
    pub(crate) fn body(&self, request: &RequestHeader, facts: &Facts<'_>) -> Bytes {
        match &self.body {
            Body::Fixed(body) => body.clone(),
            Body::Filled(template) => facts.fill(template, request).into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Client;
    use crate::headers::RequestId;

    /// The location of the redirect to `to` for a request for `host` and `uri`.
    fn location(to: &str, host: Option<&str>, uri: &str) -> Option<String> {
        let redirect = Redirect {
            to: to.to_owned(),
            status: Some(301),
        };
        let mut request = RequestHeader::build("GET", uri.as_bytes(), None).unwrap();
        if let Some(host) = host {
            request.insert_header("Host", host).unwrap();
        }
        let facts = Facts {
            client: &Client::default(),
            identity: None,
            tls: false,
            id: &RequestId::new(),
            consumer: None,
            own: &[],
            regexes: &[],
        };
        let target = RedirectTarget::new(&redirect).unwrap();
        assert_eq!(target.status, 301);
        let location = target.location(&request, &facts)?;
        Some(location.to_str().unwrap().to_owned())
    }

    /// Every number falls to an upstream with a weight, as often as its share says, and what
    /// falls to the first one still does when its share grows.
    #[tokio::test]
    async fn splits_by_weight() {
        let mut upstreams = Vec::new();
        for name in ["canary", "stable", "off"] {
            upstreams.push(upstream(name).await);
        }
        let split = |canary: u64| {
            let weights = [canary, 100 - canary, 0];
            Split::new(upstreams.iter().cloned().zip(weights).collect(), None)
        };
        let (small, large) = (split(5), split(20));
        let name = |split: &Split, draw| split.pick(draw).unwrap().name().to_string();
        let mut canary = 0;
        for step in 0..1000_u64 {
            let draw = step * (u64::MAX / 999);
            if name(&small, draw) == "canary" {
                canary += 1;
                assert_eq!(name(&large, draw), "canary");
            }
            assert_ne!(name(&large, draw), "off");
        }
        assert_eq!(canary, 50);
        assert_eq!(name(&small, u64::MAX), "stable");
    }

    /// An upstream called `name` with one target.
    async fn upstream(name: &str) -> Arc<CompiledUpstream> {
        use crate::upstream::{Connect, UpstreamRuntime};
        use wormway_core::config::{Upstream, UpstreamProtocol};
        let settings: Upstream = serde_json::from_str(r#"{"targets":["127.0.0.1:1"]}"#).unwrap();
        let connect = Arc::new(Connect::new(UpstreamProtocol::H1, None, &[], None));
        let runtime = UpstreamRuntime::new(&name.parse().unwrap(), &settings, None, &connect)
            .await
            .unwrap();
        Arc::new(CompiledUpstream::new(
            runtime,
            &settings,
            connect,
            Arc::default(),
        ))
    }

    /// Placeholders take the host name and the request target.
    #[test]
    fn builds_locations() {
        let https = "https://{host}{uri}";
        assert_eq!(
            location(https, Some("example.com:80"), "/a?b=1").as_deref(),
            Some("https://example.com/a?b=1")
        );
        assert_eq!(
            location(https, Some("[::1]"), "/").as_deref(),
            Some("https://[::1]/")
        );
        assert_eq!(
            location("https://example.org/new", None, "/old").as_deref(),
            Some("https://example.org/new")
        );
    }

    /// Without a plain host name there is no location that needs one.
    #[test]
    fn needs_plain_host_names() {
        for host in [None, Some("evil.com/x"), Some("a b")] {
            assert_eq!(location("https://{host}{uri}", host, "/"), None, "{host:?}");
            assert!(location("/login?from={uri}", host, "/a").is_some());
        }
    }
}
