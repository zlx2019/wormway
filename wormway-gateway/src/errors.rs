//! The answers to requests that Wormway turns away or cannot serve: the page that the route or
//! the listener sets for the status, or a plain one in the form that the client asks for.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http::header::ACCEPT;
use http::{HeaderValue, StatusCode};
use pingora::http::{Method, RequestHeader, ResponseHeader};
use pingora::proxy::Session;
use wormway_core::config::{self, ErrorStatus, Issue};

use crate::files;
use crate::headers::RequestId;

/// The largest page: it stays in memory.
const MAX_PAGE: u64 = 1024 * 1024;

/// Why a request does not get what its route is for, and how to answer it.
pub(crate) struct Refusal {
    /// The status, which is that of an error.
    pub(crate) status: u16,
    /// A header that goes with it.
    pub(crate) header: Option<(&'static str, HeaderValue)>,
    /// Why, for the logs.
    pub(crate) reason: &'static str,
}

/// The error pages of a route or a listener, read into memory.
#[derive(Default)]
pub(crate) struct ErrorPages(BTreeMap<ErrorStatus, Arc<Page>>);

/// An error page.
pub(crate) struct Page {
    /// The content.
    pub(crate) body: Bytes,
    /// Its media type, from the extension of its file.
    pub(crate) content_type: &'static str,
}

impl ErrorPages {
    /// Reads `pages`, the setting at `at`, with paths relative to `base`. It reads the file
    /// system: call it on the blocking pool.
    pub(crate) fn load(
        at: &str,
        pages: &config::ErrorPages,
        base: &Path,
    ) -> Result<Self, Vec<Issue>> {
        let mut read = BTreeMap::new();
        let mut issues = Vec::new();
        for (status, path) in pages {
            match Page::read(&base.join(path)) {
                Ok(page) => {
                    read.insert(*status, Arc::new(page));
                }
                Err(problem) => issues.push(Issue::new(format!("{at}.{status}"), problem)),
            }
        }
        if issues.is_empty() {
            Ok(Self(read))
        } else {
            Err(issues)
        }
    }

    /// Returns the page for `status`: its own, or else that of its class.
    pub(crate) fn get(&self, status: u16) -> Option<&Arc<Page>> {
        let class = u8::try_from(status / 100).ok()?;
        self.0
            .get(&ErrorStatus::Code(status))
            .or_else(|| self.0.get(&ErrorStatus::Class(class)))
    }
}

impl Page {
    /// Reads the page at `path`, or tells why it cannot be used.
    fn read(path: &Path) -> Result<Self, String> {
        let shown = path.display();
        let failed = |error| format!("cannot read {shown}: {error}");
        let file = std::fs::File::open(path).map_err(failed)?;
        let mut body = Vec::new();
        // One byte more than allowed tells that there is more.
        file.take(MAX_PAGE + 1)
            .read_to_end(&mut body)
            .map_err(failed)?;
        if body.len() as u64 > MAX_PAGE {
            return Err(format!("{shown} is larger than 1 MiB"));
        }
        Ok(Self {
            body: body.into(),
            content_type: files::content_type(path),
        })
    }
}

/// An answer to a request that Wormway does not serve.
pub(crate) struct Answer<'a> {
    /// The status, from 400 to 599.
    pub(crate) status: u16,
    /// The page set for the status, if any.
    pub(crate) page: Option<&'a Page>,
    /// The ID of the request, which a plain page shows, to find it in the logs.
    pub(crate) id: &'a RequestId,
}

impl Answer<'_> {
    /// Returns the header of the answer to `request`, and the body.
    pub(crate) fn build(
        &self,
        request: &RequestHeader,
    ) -> pingora::Result<(ResponseHeader, Bytes)> {
        let (content_type, body) = match self.page {
            Some(page) => (page.content_type, page.body.clone()),
            None => {
                let form = Form::of(request);
                (form.content_type(), form.write(self.status, self.id))
            }
        };
        let mut response = ResponseHeader::build(self.status, Some(6))?;
        response.insert_header("Content-Type", HeaderValue::from_static(content_type))?;
        response.insert_header("Content-Length", body.len())?;
        // The next request may well be served: this answer must not take its place.
        response.insert_header("Cache-Control", HeaderValue::from_static("no-store"))?;
        Ok((response, body))
    }
}

/// Sends `response` with `body` as the answer to the request of `session`, without the body for
/// a HEAD request.
pub(crate) async fn send(
    session: &mut Session,
    response: ResponseHeader,
    body: Bytes,
) -> pingora::Result<()> {
    let bodiless = body.is_empty() || session.req_header().method == Method::HEAD;
    session
        .write_response_header(Box::new(response), bodiless)
        .await?;
    if bodiless {
        return Ok(());
    }
    session.write_response_body(Some(body), true).await
}

/// Puts `page` in place of the content that `response`, an error of the upstream, announces.
pub(crate) fn replace_content(response: &mut ResponseHeader, page: &Page) -> pingora::Result<()> {
    // What describes the content of the upstream.
    for name in [
        "content-encoding",
        "content-language",
        "content-range",
        "accept-ranges",
        "etag",
        "last-modified",
        "trailer",
        "transfer-encoding",
    ] {
        response.remove_header(name);
    }
    response.insert_header("Content-Type", HeaderValue::from_static(page.content_type))?;
    response.insert_header("Content-Length", page.body.len())
}

/// The form of a plain page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// For browsers.
    Html,
    /// For clients that ask for JSON.
    Json,
    /// For the others.
    Text,
}

impl Form {
    /// Returns the form that `request` asks for: browsers name HTML, API clients JSON.
    fn of(request: &RequestHeader) -> Self {
        let mut json = false;
        for accept in request.headers.get_all(ACCEPT) {
            let accept = accept.as_bytes();
            if holds(accept, b"text/html") {
                return Self::Html;
            }
            json |= holds(accept, b"json");
        }
        if json { Self::Json } else { Self::Text }
    }

    /// Returns the media type.
    fn content_type(self) -> &'static str {
        match self {
            Self::Html => "text/html; charset=utf-8",
            Self::Json => "application/json",
            Self::Text => "text/plain; charset=utf-8",
        }
    }

    /// Writes the page for `status`, with `id` to find the request in the logs. Neither comes
    /// from the client, so nothing needs escaping.
    fn write(self, status: u16, id: &RequestId) -> Bytes {
        let reason = StatusCode::from_u16(status)
            .ok()
            .and_then(|status| status.canonical_reason())
            .unwrap_or("Error");
        let id = id.as_str();
        match self {
            Self::Html => format!(
                "<!doctype html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n\
                 <meta name=\"viewport\" content=\"width=device-width\">\n\
                 <title>{status} {reason}</title>\n\
                 <style>:root{{color-scheme:light dark}}body{{font:1rem/1.5 system-ui,sans-serif;\
                 max-width:32rem;margin:20vh auto;padding:0 1rem}}small{{opacity:.6}}</style>\n\
                 <h1>{status} {reason}</h1>\n<p><small>Request ID: {id}</small></p>\n</html>\n"
            ),
            Self::Json => {
                format!("{{\"status\":{status},\"error\":\"{reason}\",\"request_id\":\"{id}\"}}\n")
            }
            Self::Text => format!("{status} {reason}\nrequest id: {id}\n"),
        }
        .into()
    }
}

/// Whether `text` holds `part`, given in lowercase, in any case.
fn holds(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len())
        .any(|window| window.eq_ignore_ascii_case(part))
}

/// Reads the error pages of `settings`, each with the path of its setting, relative to `base`,
/// on the blocking pool. They come back in the same order.
pub(crate) async fn load(
    settings: Vec<(String, config::ErrorPages)>,
    base: PathBuf,
) -> Vec<Result<ErrorPages, Vec<Issue>>> {
    let count = settings.len();
    let read = tokio::task::spawn_blocking(move || {
        settings
            .iter()
            .map(|(at, pages)| ErrorPages::load(at, pages, &base))
            .collect()
    });
    read.await.unwrap_or_else(|error| {
        let problem = format!("cannot read the error pages: {error}");
        (0..count)
            .map(|_| Err(vec![Issue::new("error_pages", problem.clone())]))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request that accepts `accept`, if set.
    fn request(accept: Option<&str>) -> RequestHeader {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        if let Some(accept) = accept {
            request.insert_header("Accept", accept).unwrap();
        }
        request
    }

    /// Browsers get HTML, clients that ask for JSON get JSON, and others a line of text; each
    /// with the status and the ID of the request.
    #[test]
    fn writes_plain_pages() {
        let id = RequestId::new();
        for (accept, form, start) in [
            (
                Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                "text/html; charset=utf-8",
                "<!doctype html>",
            ),
            (
                Some("application/json, text/plain, */*"),
                "application/json",
                "{\"status\":404,\"error\":\"Not Found\"",
            ),
            (Some("application/problem+JSON"), "application/json", "{"),
            (Some("*/*"), "text/plain; charset=utf-8", "404 Not Found\n"),
            (None, "text/plain; charset=utf-8", "404 Not Found\n"),
        ] {
            let answer = Answer {
                status: 404,
                page: None,
                id: &id,
            };
            let (response, body) = answer.build(&request(accept)).unwrap();
            assert_eq!(response.status, 404);
            assert_eq!(response.headers["content-type"], form, "{accept:?}");
            let length = response.headers["content-length"].to_str().unwrap();
            assert_eq!(length, body.len().to_string());
            assert!(!response.headers.contains_key("server"));
            let body = std::str::from_utf8(&body).unwrap();
            assert!(body.starts_with(start), "{body}");
            assert!(body.contains(id.as_str()), "{body}");
        }
    }

    /// Pages are found by status, then by class, and sent as they are with the type of their
    /// file.
    #[test]
    fn prefers_the_page_of_the_status() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("404.html"), "<p>gone</p>").unwrap();
        std::fs::write(dir.path().join("4xx.json"), "{}").unwrap();
        let settings = toml(r#"{ 404 = "404.html", 4xx = "4xx.json" }"#);
        let pages = ErrorPages::load("routes.app.error_pages", &settings, dir.path()).unwrap();
        let body = |status| pages.get(status).map(|page| page.body.clone());
        assert_eq!(body(404).as_deref(), Some(&b"<p>gone</p>"[..]));
        assert_eq!(body(403).as_deref(), Some(&b"{}"[..]));
        assert_eq!((body(500), body(200), body(4)), (None, None, None));
        let answer = Answer {
            status: 403,
            page: pages.get(403).map(|page| &**page),
            id: &RequestId::new(),
        };
        let (response, body) = answer.build(&request(Some("text/html"))).unwrap();
        assert_eq!(response.headers["content-type"], "application/json");
        assert_eq!(&*body, b"{}");
    }

    /// Files that are missing or too large are reported at their setting, all of them at once.
    #[test]
    fn reports_unusable_pages() {
        let dir = tempfile::tempdir().unwrap();
        let max = usize::try_from(MAX_PAGE).unwrap();
        std::fs::write(dir.path().join("large.html"), vec![b'x'; max + 1]).unwrap();
        std::fs::write(dir.path().join("fits.html"), vec![b'x'; max]).unwrap();
        let settings = toml(r#"{ 404 = "none.html", 500 = "fits.html", 5xx = "large.html" }"#);
        let issues = ErrorPages::load("routes.app.error_pages", &settings, dir.path())
            .err()
            .unwrap();
        let paths: Vec<&str> = issues.iter().map(|issue| issue.path.as_str()).collect();
        assert_eq!(
            paths,
            ["routes.app.error_pages.404", "routes.app.error_pages.5xx"]
        );
        assert!(issues[0].message.contains("none.html"), "{issues:?}");
        assert!(
            issues[1].message.contains("larger than 1 MiB"),
            "{issues:?}"
        );
    }

    /// The error pages of a TOML table.
    fn toml(pages: &str) -> config::ErrorPages {
        let text = format!(
            "version = 1\n[routes.app]\nrespond = {{ status = 200 }}\nerror_pages = {pages}\n"
        );
        let config = wormway_core::config::Config::from_toml(&text).unwrap();
        config.routes["app"].error_pages.clone()
    }
}
