//! Authentication by a service outside, such as Authelia, Authentik or oauth2-proxy, that is
//! asked about every request.

use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST, SET_COOKIE};
use http::{HeaderName, HeaderValue, Version};
use pingora::http::{CasedHeaderName, RequestHeader, ResponseHeader};
use pingora::{Error, HTTPStatus};
use wormway_core::config::{self, RouteTimeouts};

use crate::auth::{Grant, Refusal};
use crate::fetch::Fetcher;
use crate::headers;
use crate::proxy::attempt_result;
use crate::request;
use crate::stats;
use crate::template::Facts;
use crate::upstream::CompiledUpstream;

/// Headers that belong to one message or connection, so that they are not passed on.
const OWN_HEADERS: [&str; 10] = [
    "connection",
    "content-length",
    "expect",
    "http2-settings",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
/// Headers that ask for a part of what the request is for, or for nothing if it did not change:
/// the service would answer the question that way.
const CONDITIONAL_HEADERS: [&str; 6] = [
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "range",
];
/// How many headers a question has besides those of the request.
const ADDED_HEADERS: usize = headers::FORWARDED_HEADERS + 5;

/// Asks an authentication service about the requests of a route.
pub(crate) struct ForwardAuth {
    /// The upstream of the service.
    upstream: Arc<CompiledUpstream>,
    /// The path to ask for.
    path: Box<[u8]>,
    /// Headers of the answer that go on to the upstream of the route.
    copied: Vec<CasedHeaderName>,
    /// The header of the answer that names the consumer.
    consumer: Option<CasedHeaderName>,
    /// Sends the questions.
    fetcher: Arc<Fetcher>,
}

impl ForwardAuth {
    /// Takes `settings`, whose service is `upstream`, asked through `fetcher`. Header names
    /// passed validation, so this fails only if the validation rules and the HTTP types
    /// disagree.
    pub(crate) fn new(
        settings: &config::ForwardAuth,
        upstream: Arc<CompiledUpstream>,
        fetcher: Arc<Fetcher>,
    ) -> Result<Self, String> {
        let parse = |name: &config::HeaderName| {
            HeaderName::from_bytes(name.as_str().as_bytes())
                .map(CasedHeaderName::from)
                .map_err(|error| format!("header name {name:?}: {error}"))
        };
        Ok(Self {
            upstream,
            path: settings.path.as_bytes().into(),
            copied: settings
                .copy_headers
                .iter()
                .map(parse)
                .collect::<Result<_, _>>()?,
            consumer: settings.consumer_header.as_ref().map(parse).transpose()?,
            fetcher,
        })
    }

    /// Returns the headers that nobody but the service may set.
    pub(crate) fn reserved(&self) -> impl Iterator<Item = &CasedHeaderName> {
        self.copied.iter().chain(&self.consumer)
    }

    /// Asks the service about `request`, and its other targets as often as its upstream allows
    /// when one does not answer, or with a status that the upstream retries.
    pub(crate) async fn ask(
        &self,
        request: &RequestHeader,
        facts: &Facts<'_>,
    ) -> Result<Grant, Refusal> {
        let started = Instant::now();
        let answer = match self.question(request, facts) {
            Ok(question) => self.send(&question).await,
            // Such as a request target that cannot go into a header.
            Err(error) => {
                let problem = "a request that the authentication service cannot be asked about";
                return Err(Refusal::Unanswered(Error::because(
                    HTTPStatus(400),
                    problem,
                    error,
                )));
            }
        };
        let failed = match &answer {
            Ok((response, _)) => response.status.is_server_error(),
            Err(_) => true,
        };
        let took = Some(started.elapsed());
        self.upstream.stats.record(stats::second(), failed, took);
        match answer {
            Ok((response, content)) => self.verdict(response, content),
            Err(error) => Err(Refusal::Unanswered(error)),
        }
    }

    /// Sends `question` to a target of the service, then to others while it fails and there are
    /// retries left, and returns the last answer.
    async fn send(&self, question: &RequestHeader) -> pingora::Result<(ResponseHeader, Bytes)> {
        let upstream = &self.upstream;
        let mut tried = Vec::new();
        let mut last = Err(Error::explain(
            HTTPStatus(503),
            "no target of the authentication service available",
        ));
        while tried.len() <= upstream.retries() as usize {
            let untried = |target: &pingora::lb::Backend| !tried.contains(&target.addr);
            let Some(picked) = upstream.runtime.select(&[], untried) else {
                break;
            };
            let sent = Instant::now();
            let peer = upstream.peer(&picked.target, &RouteTimeouts::default())?;
            let answer = self.fetcher.fetch(&peer, question).await.map_err(|error| {
                // So that it is answered and logged as an error of an upstream.
                error.into_up()
            });
            let retried = match &answer {
                Ok((response, _)) => {
                    let status = response.status.as_u16();
                    upstream
                        .retries_status(status)
                        .then(|| Error::new_up(HTTPStatus(status)))
                }
                Err(_) => None,
            };
            let failure = retried.as_ref().or(answer.as_ref().err());
            let failure = failure.map(|error| &**error);
            upstream.attempts.record(attempt_result(failure));
            let Some(failure) = failure else {
                upstream.runtime.passed(&picked.target, sent);
                return answer;
            };
            upstream.runtime.failed(&picked.target, failure);
            tried.push(picked.target.addr);
            last = answer;
        }
        last
    }

    /// Returns the question about `request`: a GET request with its headers that tells its
    /// method and target, in the names that Traefik and Caddy use and in those of Nginx setups.
    fn question(
        &self,
        request: &RequestHeader,
        facts: &Facts<'_>,
    ) -> pingora::Result<RequestHeader> {
        let room = request.headers.len() + ADDED_HEADERS;
        let mut question = RequestHeader::build("GET", &self.path, Some(room))?;
        for (name, value) in &request.headers {
            let left_out = [&OWN_HEADERS[..], &CONDITIONAL_HEADERS];
            if !left_out.iter().any(|names| names.contains(&name.as_str())) {
                question.append_header(name.clone(), value.clone())?;
            }
        }
        if !question.headers.contains_key(HOST)
            && let Some(authority) = request.uri.authority()
        {
            question.insert_header("Host", authority.as_str())?;
        }
        headers::set_forwarded(&mut question, facts.client, facts.tls, facts.id, None)?;
        let method = request.method.as_str();
        let target = request::target(request);
        question.insert_header("X-Forwarded-Method", method)?;
        question.insert_header("X-Forwarded-Uri", target)?;
        question.insert_header("X-Original-Method", method)?;
        let scheme: &[u8] = if facts.client.tls(facts.tls) {
            b"https://"
        } else {
            b"http://"
        };
        let host = question.headers.get("x-forwarded-host");
        let host = host.map_or(&b""[..], HeaderValue::as_bytes);
        let url = [scheme, host, target].concat();
        question.insert_header("X-Original-URL", url)?;
        Ok(question)
    }

    /// Reads the verdict in `response`, whose content is `content`.
    fn verdict(&self, mut response: ResponseHeader, content: Bytes) -> Result<Grant, Refusal> {
        if !response.status.is_success() {
            for name in OWN_HEADERS {
                response.remove_header(name);
            }
            response.set_version(Version::HTTP_11);
            return match response.insert_header(CONTENT_LENGTH, content.len()) {
                Ok(()) => Err(Refusal::Answered(Box::new((response, content)))),
                Err(error) => Err(Refusal::Unanswered(error)),
            };
        }
        let consumer = self.consumer.as_ref().and_then(|name| {
            let value = response.headers.get(name.name())?.as_bytes();
            let consumer = std::str::from_utf8(value).ok()?;
            (!consumer.is_empty()).then(|| consumer.to_owned())
        });
        let values = |name: &HeaderName| response.headers.get_all(name).iter().cloned();
        Ok(Grant {
            consumer,
            account: None,
            headers: self
                .copied
                .iter()
                .flat_map(|name| values(name.name()).map(move |value| (name.clone(), value)))
                .collect(),
            cookies: values(&SET_COOKIE).collect(),
        })
    }
}
