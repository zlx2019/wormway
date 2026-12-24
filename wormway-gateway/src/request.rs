//! What the gateway reads from the header of a request.

use pingora::http::{HMap, RequestHeader};
use wormway_core::routing::{self, RequestHeaders};

/// Returns the host and the port of a request as sent: from the request target in absolute form or
/// the `:authority` of HTTP/2, otherwise from the `Host` header.
pub(crate) fn authority(request: &RequestHeader) -> Option<&str> {
    match request.uri.authority() {
        Some(authority) => Some(authority.as_str()),
        None => request.headers.get("host")?.to_str().ok(),
    }
}

/// Returns the host name of a request: from the request target in absolute form or the
/// `:authority` of HTTP/2, otherwise from the `Host` header.
pub(crate) fn host(request: &RequestHeader) -> Option<&str> {
    let authority = match request.uri.host() {
        Some(host) => host,
        None => request.headers.get("host")?.to_str().ok()?,
    };
    Some(routing::host_name(authority))
}

/// Returns the host name of a request if it can stand in a URL as a host: letters, digits, `-`,
/// `.` and `_`, or an IPv6 address in brackets. The client chooses it, and must not get to
/// choose a path, a query or another URL along with it.
pub(crate) fn plain_host(request: &RequestHeader) -> Option<&str> {
    host(request).filter(|host| is_plain_host(host))
}

/// Whether `host` can stand in a URL as a host.
fn is_plain_host(host: &str) -> bool {
    let ipv6 = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|address| address.parse::<std::net::Ipv6Addr>().is_ok());
    ipv6 || (!host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')))
}

/// Returns the path and the query of a request as sent.
pub(crate) fn target(request: &RequestHeader) -> &[u8] {
    let raw = request.raw_path();
    if raw.starts_with(b"/") {
        return raw;
    }
    // An absolute-form target: its path and query only.
    request
        .uri
        .path_and_query()
        .map_or(b"/", |target| target.as_str().as_bytes())
}

/// Returns the query of a request as sent, without the `?`; empty without one.
pub(crate) fn query(request: &RequestHeader) -> &[u8] {
    let target = target(request);
    match target.iter().position(|&b| b == b'?') {
        Some(at) => &target[at + 1..],
        None => b"",
    }
}

/// Returns the value of cookie `name` in `headers`, as sent.
pub(crate) fn cookie<'a>(headers: &'a HMap, name: &str) -> Option<&'a [u8]> {
    headers
        .get_all("cookie")
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b';'))
        .find_map(|pair| {
            let pair = pair.trim_ascii();
            let (key, value) = pair.split_at(pair.iter().position(|&b| b == b'=')?);
            (key == name.as_bytes()).then_some(&value[1..])
        })
}

/// Returns the length of the request body that `Content-Length` announces, if it does.
pub(crate) fn content_length(request: &RequestHeader) -> Option<u64> {
    request
        .headers
        .get(http::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The headers of a request, as the router reads them.
pub(crate) struct Headers<'a>(pub(crate) &'a HMap);

impl RequestHeaders for Headers<'_> {
    /// Whether one of the values of the header passes `test`.
    fn any(&self, name: &str, test: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        self.0
            .get_all(name)
            .iter()
            .any(|value| test(value.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request for `target` with a `Host` header if `host` is set.
    fn request(target: &str, host: Option<&str>) -> RequestHeader {
        let mut request = RequestHeader::build("GET", target.as_bytes(), None).unwrap();
        if let Some(host) = host {
            request.insert_header("Host", host).unwrap();
        }
        request
    }

    /// Only plain host names and IPv6 addresses in brackets can go into a URL.
    #[test]
    fn needs_plain_host_names() {
        let plain = |host| plain_host(&request("/", host)).map(str::to_owned);
        assert_eq!(
            plain(Some("example.com:8080")).as_deref(),
            Some("example.com")
        );
        assert_eq!(plain(Some("[::1]:80")).as_deref(), Some("[::1]"));
        for host in [
            None,
            Some(""),
            Some("evil.com/x"),
            Some("a b"),
            Some("[nope]"),
        ] {
            assert_eq!(plain(host), None, "{host:?}");
        }
    }

    /// The query is what follows the first question mark, as sent.
    #[test]
    fn splits_the_query() {
        for (target, expected) in [
            ("/a?b=1&c=%20", "b=1&c=%20"),
            ("/a?b=1?c", "b=1?c"),
            ("/a?", ""),
            ("/a", ""),
        ] {
            assert_eq!(
                query(&request(target, None)),
                expected.as_bytes(),
                "{target}"
            );
        }
    }
}
