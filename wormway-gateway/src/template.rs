//! Fills in the placeholders of templates, such as `https://{host}{uri}`, with what a request
//! holds.

use std::borrow::Cow;
use std::cell::OnceCell;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use http::HeaderValue;
use pingora::http::{CasedHeaderName, RequestHeader};
use regex::bytes::Captures;
use wormway_core::config::{CertField, Part, Placeholder, Rewrite, Template, TextRegex};
use wormway_core::routing::{
    encode_path, has_dot_segments, normalize_path, raw_param, rewrite_path,
};
use wormway_tls::ClientIdentity;

use crate::client::Client;
use crate::headers::RequestId;
use crate::request;

/// What Wormway knows about a request besides its header.
#[derive(Clone, Copy)]
pub(crate) struct Facts<'a> {
    /// Who sent it.
    pub(crate) client: &'a Client,
    /// The certificate that the client showed the listener, if any.
    pub(crate) identity: Option<&'a ClientIdentity>,
    /// Whether the connection of the client has TLS.
    pub(crate) tls: bool,
    /// Its ID.
    pub(crate) id: &'a RequestId,
    /// The consumer that the authentication of the route found.
    pub(crate) consumer: Option<&'a str>,
    /// Headers for the client besides those of the response: the cookies of the authentication
    /// service of the route, and where the client stands with its rate limit.
    pub(crate) own: &'a [(CasedHeaderName, HeaderValue)],
    /// The regular expressions among the path conditions of its route.
    pub(crate) regexes: &'a [TextRegex],
}

impl Facts<'_> {
    /// Returns `template` with its placeholders filled in for `request`, the request as the
    /// client sent it. Those without a value stand for nothing.
    pub(crate) fn fill(&self, template: &Template, request: &RequestHeader) -> Vec<u8> {
        self.fill_with(template, request, None)
    }

    /// Does what [`Facts::fill`] does, with `groups` for the numbered groups, instead of those
    /// of the path.
    pub(crate) fn fill_with(
        &self,
        template: &Template,
        request: &RequestHeader,
        groups: Option<&Captures<'_>>,
    ) -> Vec<u8> {
        let path = OnceCell::new();
        let path = || path.get_or_init(|| normalize_path(request.uri.path().as_bytes()));
        // The groups of the first regular expression that the path matches: the router tells the
        // route, not which of its conditions the path met.
        let of_path = OnceCell::new();
        let of_path = || {
            of_path
                .get_or_init(|| self.regexes.iter().find_map(|regex| regex.captures(path())))
                .as_ref()
        };
        let mut filled = Vec::new();
        for part in template.parts() {
            let placeholder = match part {
                Part::Text(text) => {
                    filled.extend_from_slice(text.as_bytes());
                    continue;
                }
                Part::Value(placeholder) => placeholder,
            };
            // The path is decoded, and may hold anything: it goes back the way a URL holds it.
            let encoded = |group: Option<regex::bytes::Match<'_>>| {
                group.map(|group| Cow::from(encode_path(group.as_bytes()).into_bytes()))
            };
            let value: Option<Cow<'_, [u8]>> = match placeholder {
                Placeholder::Group(number) => match groups {
                    Some(groups) => groups.get(*number).map(|group| group.as_bytes().into()),
                    None => encoded(of_path().and_then(|groups| groups.get(*number))),
                },
                Placeholder::PathGroup(name) => {
                    encoded(of_path().and_then(|groups| groups.name(name)))
                }
                Placeholder::Path => Some(encode_path(path()).into_bytes().into()),
                other => self.value(other, request),
            };
            filled.extend_from_slice(value.as_deref().unwrap_or_default());
        }
        filled
    }

    /// Returns what `placeholder`, other than the path and its groups, stands for.
    fn value<'r>(
        &'r self,
        placeholder: &Placeholder,
        request: &'r RequestHeader,
    ) -> Option<Cow<'r, [u8]>> {
        let text = |text: &'r str| Some(Cow::from(text.as_bytes()));
        match placeholder {
            Placeholder::Scheme if self.client.tls(self.tls) => text("https"),
            Placeholder::Scheme => text("http"),
            Placeholder::Host => text(request::plain_host(request)?),
            Placeholder::Uri => Some(request::target(request).into()),
            Placeholder::Query => Some(request::query(request).into()),
            Placeholder::Method => text(request.method.as_str()),
            Placeholder::ClientIp => Some(self.client.ip?.to_string().into_bytes().into()),
            Placeholder::RequestId => text(self.id.as_str()),
            Placeholder::Consumer => text(self.consumer?),
            Placeholder::ClientCert(field) => {
                let identity = self.identity?;
                match field {
                    CertField::Whole => {
                        let encoded = BASE64.encode(&identity.certificate);
                        Some(format!(":{encoded}:").into_bytes().into())
                    }
                    CertField::Subject => text(&identity.subject),
                    CertField::Name => text(&identity.name),
                    CertField::Serial => text(&identity.serial),
                    CertField::Fingerprint => text(&identity.fingerprint),
                }
            }
            Placeholder::Header(name) => {
                Some(request.headers.get(name.as_str())?.as_bytes().into())
            }
            Placeholder::Cookie(name) => Some(request::cookie(&request.headers, name)?.into()),
            Placeholder::Param(name) => Some(raw_param(request::query(request), name)?.into()),
            Placeholder::Path | Placeholder::Group(_) | Placeholder::PathGroup(_) => None,
        }
    }

    /// Returns `template`, a URL or a path, filled in for `request`. Bytes that a URL cannot
    /// hold, such as a space from a header, come out as `%XX`.
    pub(crate) fn fill_url(&self, template: &Template, request: &RequestHeader) -> Vec<u8> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let filled = self.fill(template, request);
        if filled.iter().all(u8::is_ascii_graphic) {
            return filled;
        }
        let mut url = Vec::with_capacity(filled.len() + 8);
        for byte in filled {
            if byte.is_ascii_graphic() {
                url.push(byte);
            } else {
                let (high, low) = (usize::from(byte >> 4), usize::from(byte & 0xF));
                url.extend([b'%', HEX[high], HEX[low]]);
            }
        }
        url
    }

    /// Returns `template`, the value of a header, filled in for `request`, or `None` if it comes
    /// out empty or as something that a header cannot hold.
    pub(crate) fn fill_header(
        &self,
        template: &Template,
        request: &RequestHeader,
    ) -> Option<HeaderValue> {
        let filled = self.fill(template, request);
        if filled.is_empty() {
            return None;
        }
        HeaderValue::from_bytes(&filled).ok()
    }
}

/// How a route changes the path of a request.
pub(crate) enum PathRewrite {
    /// It takes away a prefix, adds one, or both.
    Prefix(Rewrite),
    /// It sets a new path, and a query if the template holds a `?`.
    Path(Template),
}

impl PathRewrite {
    /// Takes the settings of `rewrite`. They passed validation, so this fails only if the
    /// validation rules miss a case.
    pub(crate) fn new(rewrite: &Rewrite) -> Result<Self, String> {
        Ok(match rewrite.template() {
            Some(template) => Self::Path(template?),
            None => Self::Prefix(rewrite.clone()),
        })
    }

    /// Returns the path and the query to ask the upstream for in place of those of `request`,
    /// encoded, or `None` for a request that would lead out of the path that is set here.
    pub(crate) fn target(&self, request: &RequestHeader, facts: &Facts<'_>) -> Option<Vec<u8>> {
        let query = request::query(request);
        let (mut target, own_query) = match self {
            Self::Prefix(rewrite) => {
                let path = normalize_path(request.uri.path().as_bytes());
                let path = encode_path(&rewrite_path(&path, rewrite)).into_bytes();
                (path, false)
            }
            Self::Path(template) => {
                let mut target = facts.fill_url(template, request);
                if strays(&target) {
                    return None;
                }
                if target.last() == Some(&b'?') {
                    // The query of the request is not wanted.
                    target.pop();
                    return Some(target);
                }
                let own_query = target.contains(&b'?');
                (target, own_query)
            }
        };
        if !query.is_empty() {
            target.push(if own_query { b'&' } else { b'?' });
            target.extend_from_slice(query);
        }
        Some(target)
    }

    /// Returns the path to look a file up by in place of that of `request`, decoded, or `None` for
    /// a request that would lead out of the path that is set here.
    pub(crate) fn path(&self, request: &RequestHeader, facts: &Facts<'_>) -> Option<Vec<u8>> {
        match self {
            Self::Prefix(rewrite) => {
                let path = normalize_path(request.uri.path().as_bytes());
                Some(rewrite_path(&path, rewrite))
            }
            Self::Path(template) => {
                let target = facts.fill_url(template, request);
                (!strays(&target)).then(|| normalize_path(path_of(&target)).into_owned())
            }
        }
    }
}

/// Whether a request has put something into the path of `target`, such as `..` from a header, that
/// leads elsewhere.
fn strays(target: &[u8]) -> bool {
    has_dot_segments(path_of(target))
}

/// Returns the path of `target`, which may have a query.
fn path_of(target: &[u8]) -> &[u8] {
    target.split(|&b| b == b'?').next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request of the tests.
    fn request(target: &str) -> RequestHeader {
        let mut request = RequestHeader::build("GET", target.as_bytes(), None).unwrap();
        for (name, value) in [
            ("Host", "Example.com:8080"),
            ("X-Tenant", "acme inc"),
            ("Cookie", "a=1; session=xyz"),
        ] {
            request.insert_header(name, value).unwrap();
        }
        request
    }

    /// Calls `test` with facts whose route has the path expressions `regexes`.
    fn with_facts<T>(regexes: &[&str], test: impl FnOnce(&Facts<'_>) -> T) -> T {
        let regexes: Vec<TextRegex> = regexes.iter().map(|regex| regex.parse().unwrap()).collect();
        let client = Client {
            ip: Some("192.0.2.1".parse().unwrap()),
            ..Client::default()
        };
        let identity = ClientIdentity {
            certificate: b"certificate".to_vec(),
            subject: "CN=laptop, O=Acme Inc".to_owned(),
            name: "laptop".to_owned(),
            serial: "0abc".to_owned(),
            fingerprint: "00ff".to_owned(),
        };
        test(&Facts {
            client: &client,
            identity: Some(&identity),
            tls: true,
            id: &RequestId::new(),
            consumer: Some("alice"),
            own: &[],
            regexes: &regexes,
        })
    }

    /// `template` filled in for a request for `target` on a route with `regexes`.
    fn fill(template: &str, target: &str, regexes: &[&str]) -> String {
        with_facts(regexes, |facts| {
            let filled = facts.fill(&template.parse().unwrap(), &request(target));
            String::from_utf8(filled).unwrap()
        })
    }

    /// Every placeholder stands for its part of the request, or for nothing.
    #[test]
    fn fills_in_placeholders() {
        let target = "/a%20b/../c%2Fd/?x=1&y=a%20b";
        for (template, expected) in [
            (
                "{scheme}://{host}{uri}",
                "https://Example.com/a%20b/../c%2Fd/?x=1&y=a%20b",
            ),
            ("{path}|{query}", "/c/d/|x=1&y=a%20b"),
            ("{method} {client_ip} {consumer}", "GET 192.0.2.1 alice"),
            ("{header.x-tenant}|{header.X-None}", "acme inc|"),
            ("{cookie.session}{cookie.none}", "xyz"),
            ("{query.y}|{query.z}", "a%20b|"),
            ("{client_cert}", ":Y2VydGlmaWNhdGU=:"),
            (
                "{client_cert.subject}|{client_cert.name}",
                "CN=laptop, O=Acme Inc|laptop",
            ),
            (
                "{client_cert.serial}|{client_cert.fingerprint}",
                "0abc|00ff",
            ),
            ("{{host} {}", "{host} {}"),
        ] {
            assert_eq!(fill(template, target, &[]), expected, "{template}");
        }
    }

    /// Groups come from the first expression that the path matches, encoded again; without one,
    /// and for groups that took no part, they stand for nothing.
    #[test]
    fn fills_in_path_groups() {
        let regexes = ["^/none/(.*)$", "^/(?<kind>[a-z]+)/(.*?)(\\.html)?$", "(.)"];
        assert_eq!(
            fill("/{path.kind}.php?id={2}{3}", "/blog/a%3Fb%0Ac", &regexes),
            "/blog.php?id=a%3Fb%0Ac"
        );
        assert_eq!(fill("{2}{3}", "/blog/x.html", &regexes), "x.html");
        assert_eq!(fill("[{1}]", "/", &["^/a(.*)"]), "[]");
    }

    /// URLs hold no spaces or line breaks, whatever the request holds, and headers nothing that
    /// is not part of one line.
    #[test]
    fn keeps_urls_and_headers_whole() {
        with_facts(&[], |facts| {
            let request = request("/");
            let url = |text: &str| facts.fill_url(&text.parse().unwrap(), &request);
            assert_eq!(url("/{header.X-Tenant}/é"), b"/acme%20inc/%C3%A9");
            let header = |text: &str| facts.fill_header(&text.parse().unwrap(), &request);
            assert_eq!(header("t={header.X-Tenant}").unwrap(), "t=acme inc");
            assert_eq!(header("{header.X-None}"), None);
            assert_eq!(header("a\nb"), None);
        });
    }

    /// Prefix changes keep the query; a new path takes the query after its own one, or drops it
    /// after a lone question mark. Files are looked up by the decoded path.
    #[test]
    fn rewrites_targets() {
        let rewrite = |strip: Option<&str>, path: Option<&str>| {
            PathRewrite::new(&Rewrite {
                strip_prefix: strip.map(str::to_owned),
                path: path.map(str::to_owned),
                ..Rewrite::default()
            })
            .unwrap()
        };
        with_facts(&["^/a/([^/]+)"], |facts| {
            for (strip, path, asked, target, file) in [
                (Some("/a"), None, "/a/b%20c?x=1", "/b%20c?x=1", "/b c"),
                (
                    None,
                    Some("/n/{1}"),
                    "/a/b%20c/d?x=1",
                    "/n/b%20c?x=1",
                    "/n/b c",
                ),
                (
                    None,
                    Some("/n.php?id={1}"),
                    "/a/b?x=1",
                    "/n.php?id=b&x=1",
                    "/n.php",
                ),
                (None, Some("/n.php?id={1}"), "/a/b", "/n.php?id=b", "/n.php"),
                (None, Some("/n?"), "/a/b?x=1", "/n", "/n"),
                (
                    None,
                    Some("{path}.html"),
                    "/a//b?x",
                    "/a/b.html?x",
                    "/a/b.html",
                ),
                (None, Some("/n"), "/a/b?", "/n", "/n"),
            ] {
                let rewrite = rewrite(strip, path);
                let request = request(asked);
                let text = |bytes: Option<Vec<u8>>| String::from_utf8(bytes.unwrap()).unwrap();
                assert_eq!(text(rewrite.target(&request, facts)), target, "{path:?}");
                assert_eq!(text(rewrite.path(&request, facts)), file, "{path:?}");
            }
        });
    }

    /// Nothing that a request holds leads out of a new path, and dots elsewhere are fine.
    #[test]
    fn keeps_to_the_new_path() {
        with_facts(&["^/a(.*)$"], |facts| {
            for (path, asked, strays) in [
                ("/n/{1}", "/a../secret", true),
                ("/n/{query.of}/x", "/a?of=..", true),
                ("/n/{query.of}/x", "/a?of=%2e%2e%2fsecret", true),
                ("/n{uri}", "/a/../../secret", true),
                ("/n{1}", "/a../secret", false),
                ("/n?of={query.of}", "/a?of=x/../secret", false),
                ("/n{path}", "/a/../../secret", false),
            ] {
                let path = Some(path.to_owned());
                let rewrite = PathRewrite::new(&Rewrite {
                    path: path.clone(),
                    ..Rewrite::default()
                })
                .unwrap();
                let request = request(asked);
                assert_eq!(
                    rewrite.target(&request, facts).is_none(),
                    strays,
                    "{path:?}"
                );
                assert_eq!(rewrite.path(&request, facts).is_none(), strays, "{path:?}");
            }
        });
    }
}
