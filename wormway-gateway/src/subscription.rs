//! Routes with a subscription, which tell the apps of the consumers how to use the proxies.

use http::HeaderValue;
use pingora::http::{Method, RequestHeader, ResponseHeader};
use pingora::proxy::Session;
use wormway_core::config::Name;
use wormway_share::{Asked, Shares, Subscription};

use crate::request;
use crate::route::CompiledRoute;
use crate::template::Facts;

/// What a route with a subscription has to tell.
pub(crate) struct Sharing {
    /// Knows the consumers and the listeners.
    pub(crate) shares: Shares,
    /// What the route tells about them.
    pub(crate) subscription: Subscription,
}

/// An error to answer a request with that gets no subscription.
pub(crate) struct Refusal {
    /// 400, 404, 405 or 429.
    pub(crate) status: u16,
    /// A header that goes with it.
    pub(crate) header: Option<(&'static str, HeaderValue)>,
    /// Why, for the logs.
    pub(crate) reason: &'static str,
}

/// Answers the request of `session`, about which Wormway knows `facts`, with what `sharing`, that
/// of `route`, has for the consumer whose token the path ends with. Returns the consumer, or the
/// error to answer the request with.
pub(crate) async fn serve(
    session: &mut Session,
    route: &CompiledRoute,
    sharing: &Sharing,
    facts: &Facts<'_>,
) -> pingora::Result<Result<Name, Refusal>> {
    let request = session.req_header();
    if request.method != Method::GET && request.method != Method::HEAD {
        return Ok(Err(Refusal {
            status: 405,
            header: Some(("Allow", HeaderValue::from_static("GET, HEAD"))),
            reason: "method not allowed",
        }));
    }
    let asked = Asked {
        scheme: if facts.client.tls(facts.tls) {
            "https"
        } else {
            "http"
        },
        authority: request::authority(request),
        path: request.uri.path(),
        query: request.uri.query(),
        headers: &request.headers,
        from: facts.client.ip,
    };
    let answer = match sharing.shares.answer(&sharing.subscription, &asked) {
        Ok(answer) => answer,
        Err(refusal) => {
            let status = match refusal {
                wormway_share::Refusal::Unknown => 404,
                wormway_share::Refusal::TooManyGuesses => 429,
                wormway_share::Refusal::Unreadable => 400,
            };
            return Ok(Err(Refusal {
                status,
                header: None,
                reason: refusal.reason(),
            }));
        }
    };
    let mut response = ResponseHeader::build(200, Some(answer.headers.len() + 1))?;
    for (name, value) in answer.headers {
        response.insert_header(name, value)?;
    }
    response.insert_header("Content-Length", answer.content.len())?;
    let facts = Facts {
        consumer: Some(answer.consumer.as_str()),
        ..*facts
    };
    route
        .response_headers
        .finish(&mut response, request, &facts)?;
    let has_body = request.method != Method::HEAD;
    session
        .write_response_header(Box::new(response), !has_body)
        .await?;
    if has_body {
        session
            .write_response_body(Some(answer.content), true)
            .await?;
    }
    Ok(Ok(answer.consumer))
}

/// Returns the path and the query of `request` without the token, which is as good as a password:
/// for the logs.
pub(crate) fn without_token(request: &RequestHeader) -> String {
    let target = String::from_utf8_lossy(request::target(request));
    let (path, query) = match target.find('?') {
        Some(at) => target.split_at(at),
        None => (&*target, ""),
    };
    let front = path.rsplit_once('/').map_or("", |(front, _)| front);
    format!("{front}/***{query}")
}
