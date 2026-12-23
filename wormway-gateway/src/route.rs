//! Routes ready to serve requests: what each does with a request, and what it changes on the
//! way.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use wormway_core::config::{
    Action, ByteSize, Issue, Name, Redirect, RedirectPart, Respond, Rewrite, Route, RouteTimeouts,
};
use wormway_core::net::AccessList;

use crate::auth::{Authentication, Consumers};
use crate::errors::ErrorPages;
use crate::files::FileServer;
use crate::headers::HeaderEdits;
use crate::limit::RateLimiter;
use crate::stats::Window;
use crate::telemetry::RequestMetrics;
use crate::upstream::CompiledUpstream;

/// A route ready to serve requests.
pub(crate) struct CompiledRoute {
    /// Name of the route, for the logs and the metrics.
    pub(crate) name: Name,
    /// What the route does with a request.
    pub(crate) handler: Handler,
    /// Changes to the path of the requests sent to the upstream.
    pub(crate) rewrite: Option<Rewrite>,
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
            Some(Action::Respond(respond)) => Handler::Respond(FixedResponse::new(respond)),
            Some(Action::Files(_)) => match loaded.files {
                Some(files) => Handler::Files(files),
                None => return Err(Issue::new(at(".files"), "the files were not loaded")),
            },
            None => {
                let problem = "set exactly one of upstream, redirect, respond and files";
                return Err(Issue::new(at(""), problem));
            }
        };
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
            rewrite: route.rewrite.clone(),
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
    /// The target, in pieces.
    parts: Vec<Part>,
    /// The status code.
    pub(crate) status: u16,
}

/// A piece of the target of a redirect.
enum Part {
    /// Text, written as it is.
    Text(Box<str>),
    /// The host name of the request, without the port.
    Host,
    /// The path and the query of the request, as sent.
    Uri,
}

impl RedirectTarget {
    /// Splits the target of `redirect` into its pieces.
    fn new(redirect: &Redirect) -> Result<Self, String> {
        let parts = redirect
            .parts()?
            .into_iter()
            .map(|part| match part {
                RedirectPart::Text(text) => Part::Text(text.into()),
                RedirectPart::Host => Part::Host,
                RedirectPart::Uri => Part::Uri,
            })
            .collect();
        Ok(Self {
            parts,
            status: redirect.status(),
        })
    }

    /// Returns the location for a request to `host` with request target `uri`, or `None` if
    /// the target needs a host name and the request has no usable one.
    pub(crate) fn location(&self, host: Option<&str>, uri: &[u8]) -> Option<Vec<u8>> {
        let mut location = Vec::new();
        for part in &self.parts {
            match part {
                Part::Text(text) => location.extend_from_slice(text.as_bytes()),
                Part::Host => {
                    // The Host header comes from the client: only a host name may go into the
                    // location, not a path, a query or another URL.
                    let host = host.filter(|host| is_host_name(host))?;
                    location.extend_from_slice(host.as_bytes());
                }
                Part::Uri => location.extend_from_slice(uri),
            }
        }
        Some(location)
    }
}

/// Whether `host` can stand in a URL as a host: letters, digits, `-`, `.` and `_`, or an IPv6
/// address in brackets.
fn is_host_name(host: &str) -> bool {
    let ipv6 = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|address| address.parse::<std::net::Ipv6Addr>().is_ok());
    ipv6 || (!host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')))
}

/// A fixed answer.
pub(crate) struct FixedResponse {
    /// The status code.
    pub(crate) status: u16,
    /// The body.
    pub(crate) body: Box<[u8]>,
}

impl FixedResponse {
    /// Takes the status and the body of `respond`.
    fn new(respond: &Respond) -> Self {
        Self {
            status: respond.status,
            body: respond.body.as_bytes().into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The redirect to `to`.
    fn target(to: &str) -> RedirectTarget {
        let redirect = Redirect {
            to: to.to_owned(),
            status: Some(301),
        };
        RedirectTarget::new(&redirect).unwrap()
    }

    /// The location as text.
    fn location(target: &RedirectTarget, host: Option<&str>, uri: &str) -> Option<String> {
        let location = target.location(host, uri.as_bytes())?;
        Some(String::from_utf8(location).unwrap())
    }

    /// Placeholders take the host name and the request target; the status stays.
    #[test]
    fn builds_locations() {
        let https = target("https://{host}{uri}");
        assert_eq!(https.status, 301);
        assert_eq!(
            location(&https, Some("example.com"), "/a?b=1").as_deref(),
            Some("https://example.com/a?b=1")
        );
        assert_eq!(
            location(&https, Some("[::1]"), "/").as_deref(),
            Some("https://[::1]/")
        );
        let fixed = target("https://example.org/new");
        assert_eq!(
            location(&fixed, None, "/old").as_deref(),
            Some("https://example.org/new")
        );
    }

    /// Without a host name, or with one that is not a plain host name, there is no location.
    #[test]
    fn needs_plain_host_names() {
        let https = target("https://{host}{uri}");
        for host in [
            None,
            Some(""),
            Some("evil.com/x"),
            Some("a b"),
            Some("[nope]"),
        ] {
            assert_eq!(location(&https, host, "/"), None, "{host:?}");
        }
    }
}
