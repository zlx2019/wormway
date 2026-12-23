//! Routes ready to serve requests: what each does with a request, and what it changes on the
//! way.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use bytes::Bytes;
use http::HeaderValue;
use pingora::http::RequestHeader;
use wormway_core::config::{
    Action, ByteSize, Issue, Name, Placeholder, Redirect, Respond, Route, RouteTimeouts, Template,
    TextRegex,
};
use wormway_core::net::AccessList;

use crate::auth::{Authentication, Consumers};
use crate::errors::ErrorPages;
use crate::files::FileServer;
use crate::headers::HeaderEdits;
use crate::limit::RateLimiter;
use crate::request;
use crate::stats::Window;
use crate::telemetry::RequestMetrics;
use crate::template::{Facts, PathRewrite};
use crate::upstream::CompiledUpstream;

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
    /// The most requests in progress at once, if limited.
    pub(crate) concurrency_limit: Option<usize>,
    /// The requests in progress while the route limits them, counted across configurations
    /// while the route keeps its name.
    pub(crate) inflight: Arc<AtomicUsize>,
    /// The largest request body in bytes, if limited.
    pub(crate) max_body_size: Option<u64>,
    /// Which client addresses may use the route.
    pub(crate) access: AccessList,
    /// The authentication, if the route asks for one.
    pub(crate) auth: Option<Authentication>,
    /// The request metrics, one for each listener of the route.
    metrics: Box<[RequestMetrics]>,
}

/// What a route needs from the file system.
#[derive(Default)]
pub(crate) struct Loaded {
    /// Its files, if it answers with files.
    pub(crate) files: Option<Arc<FileServer>>,
    /// Its error pages.
    pub(crate) error_pages: ErrorPages,
}

/// What a route does with a request.
pub(crate) enum Handler {
    /// Forward it to this upstream.
    Upstream(Arc<CompiledUpstream>),
    /// Answer with a redirect.
    Redirect(RedirectTarget),
    /// Answer with a fixed response.
    Respond(FixedResponse),
    /// Answer with a file.
    Files(Arc<FileServer>),
}

impl CompiledRoute {
    /// Compiles route `name` of `listeners`, with its upstream from `upstreams`, its
    /// authentication with `consumers` and what was `loaded` for it from the file system. It keeps the traffic and the requests in progress of `running`, the route of the same
    /// name in effect, and its rate limit if the settings are the same. The route passed
    /// validation, so this fails only if the validation rules miss a case.
    pub(crate) fn new(
        name: &Name,
        route: &Route,
        listeners: &[&Name],
        upstreams: &BTreeMap<Name, Arc<CompiledUpstream>>,
        consumers: &Arc<Consumers>,
        running: Option<&CompiledRoute>,
        loaded: Loaded,
    ) -> Result<Self, Issue> {
        let at = |field: &str| format!("routes.{name}{field}");
        let handler = match route.action() {
            Some(Action::Upstream(upstream)) => match upstreams.get(upstream) {
                Some(runtime) => Handler::Upstream(runtime.clone()),
                None => {
                    let problem = format!("unknown upstream \"{upstream}\"");
                    return Err(Issue::new(at(".upstream"), problem));
                }
            },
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
            None => {
                let problem = "set exactly one of upstream, redirect, respond and files";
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
        let auth = route
            .auth
            .as_ref()
            .map(|auth| Authentication::new(name, auth, consumers))
            .transpose()?;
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
            concurrency_limit: route.concurrency_limit.map(|limit| limit as usize),
            inflight: running.map_or_else(Arc::default, |running| running.inflight.clone()),
            max_body_size: route.max_body_size.map(ByteSize::bytes),
            access: route.access.list(),
            auth,
            metrics: listeners
                .iter()
                .map(|listener| RequestMetrics::new((*listener).clone(), Some(name.clone())))
                .collect(),
        })
    }

    /// Returns the request metrics of the route on `listener`, if the route is on it.
    pub(crate) fn metrics(&self, listener: &Name) -> Option<&RequestMetrics> {
        self.metrics
            .iter()
            .find(|metrics| metrics.listener() == listener)
    }

    /// Returns the upstream of a route that forwards requests.
    pub(crate) fn upstream(&self) -> Option<&Arc<CompiledUpstream>> {
        match &self.handler {
            Handler::Upstream(upstream) => Some(upstream),
            Handler::Redirect(_) | Handler::Respond(_) | Handler::Files(_) => None,
        }
    }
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
            tls: false,
            id: &RequestId::new(),
            consumer: None,
            regexes: &[],
        };
        let target = RedirectTarget::new(&redirect).unwrap();
        assert_eq!(target.status, 301);
        let location = target.location(&request, &facts)?;
        Some(location.to_str().unwrap().to_owned())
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
