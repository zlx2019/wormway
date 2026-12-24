//! What a route does with the requests it takes: forward them to an upstream, redirect them,
//! answer them, serve files or subscriptions, or let clients into a proxy, and the changes made to
//! requests and responses on the way.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::{HeaderName, HeaderValue, Name, Subscription, Template, TextRegex};

/// What a route does with a request, from [`super::Route::action`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action<'a> {
    /// Forward it to this upstream.
    Upstream(&'a Name),
    /// Forward it to one of these upstreams.
    Split(&'a [SplitPart]),
    /// Send the client elsewhere.
    Redirect(&'a Redirect),
    /// Answer it with a fixed response.
    Respond(&'a Respond),
    /// Answer it with a file from a directory.
    Files(&'a Files),
    /// Answer it with what a consumer needs to use the proxies.
    Subscription(&'a Subscription),
    /// Have this listener go on with the connection, over WebSocket.
    Proxy(&'a Name),
}

/// An upstream that shares the requests of a route with others.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SplitPart {
    /// The upstream.
    pub upstream: Name,
    /// Its share of the requests relative to the others; 0 for none.
    pub weight: u32,
}

/// An answer that sends the client elsewhere.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    /// Where to: a URL or a path, with placeholders for what the request holds, such as
    /// `"https://{host}{uri}"`, or `"/new/{1}"` for the first group of the regular expression that
    /// the path matched. A request without a usable host name gets 400 if `{host}` is needed.
    pub to: String,
    /// Status code: 301 or 308 for a permanent move, 302, 303 or 307 for a temporary one; 307
    /// and 308 keep the method and the body. Default: 302.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

impl Redirect {
    /// Default of `status`.
    pub const DEFAULT_STATUS: u16 = 302;
    /// Status codes a redirect can have.
    pub const STATUSES: [u16; 5] = [301, 302, 303, 307, 308];

    /// Returns the status code in effect.
    pub fn status(&self) -> u16 {
        self.status.unwrap_or(Self::DEFAULT_STATUS)
    }

    /// Returns `to` with its placeholders, or tells what is wrong with it.
    pub fn target(&self) -> Result<Template, String> {
        url_template(&self.to, "must be a URL or a path")
    }
}

/// Parses `text`, a URL or a path with placeholders, which `expected` describes, or tells what is
/// wrong with it.
fn url_template(text: &str, expected: &str) -> Result<Template, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{expected}, in visible ASCII characters without spaces"
        ));
    }
    let template: Template = text.parse().map_err(|error| format!("{error}"))?;
    if template.has_braces() {
        return Err("has a \"{\" or \"}\" that is not part of a placeholder".to_owned());
    }
    Ok(template)
}

/// A fixed answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Respond {
    /// Status code, from 200 to 599.
    pub status: u16,
    /// Body, empty by default, with placeholders such as `{client_ip}`; `{{host}` stands for the
    /// text `{host}`. A body is sent as `text/plain; charset=utf-8` unless `response_headers` set
    /// another `Content-Type`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
}

/// Files from a directory, as a web server sends them. The path of a request, after `rewrite`,
/// names a file under `root`: `/css/site.css` is `css/site.css` in it. Paths with a segment that
/// starts with `.`, such as `/.git/config` or `/.env`, have no file, except under `.well-known`.
/// GET and HEAD requests only, with conditional and range requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Files {
    /// The directory, relative to the configuration file unless absolute. It may not hold the
    /// configuration file, the data directory or the access log. Symbolic links in it are
    /// followed, to anywhere.
    pub root: PathBuf,
    /// Files to try, in order, for a path that names a directory and ends with `/`. Default:
    /// `["index.html"]`; `[]` for none. A path that names a directory without the `/` is
    /// redirected to the path with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<Vec<String>>,
    /// Extensions to try, in order, for a path that names no file, such as `["html"]`: `/about`
    /// is `about.html` then, before a directory `about` is looked at. Default: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    /// A file under `root`, such as `"/index.html"`, sent with status 200 for paths that have
    /// no file: the page of a single-page application, which routes them in the browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// A file under `root`, such as `"/404.html"`, sent with status 404 for paths that have no
    /// file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_found: Option<String>,
    /// Send the copy of a file compressed ahead of time next to it, `site.css.br`,
    /// `site.css.zst` or `site.css.gz`, to clients that accept Brotli, zstd or gzip, in this
    /// order of preference. Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precompressed: Option<bool>,
}

impl Files {
    /// Default of `index`.
    pub const DEFAULT_INDEX: &str = "index.html";

    /// Returns the index files in effect.
    pub fn index(&self) -> Vec<&str> {
        match &self.index {
            Some(index) => index.iter().map(String::as_str).collect(),
            None => vec![Self::DEFAULT_INDEX],
        }
    }

    /// Whether copies compressed ahead of time are sent.
    pub fn precompressed(&self) -> bool {
        self.precompressed.unwrap_or(false)
    }
}

/// Changes to the path of the requests sent to the upstream, or of the files looked up: either
/// `strip_prefix` and `add_prefix`, which apply to the normalized path and leave the query, or
/// `path`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    /// Removed from the start of the path when the path is at or below it, such as `/v1`:
    /// `/v1/users` becomes `/users`, and `/v10` stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_prefix: Option<String>,
    /// Added in front of the path, after `strip_prefix`, such as `/api`: `/users` becomes
    /// `/api/users`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_prefix: Option<String>,
    /// The new path, with placeholders, such as `"/article.php?id={1}"` for the first group of the
    /// regular expression that the path matched. The query of the request comes after the one
    /// written here, unless this ends with `?`. Requests that would put a segment `.` or `..` into
    /// it get 400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl Rewrite {
    /// Returns `path` with its placeholders, if it is set, or tells what is wrong with it.
    pub fn template(&self) -> Option<Result<Template, String>> {
        let path = self.path.as_ref()?;
        let expected = "must be a path that starts with \"/\" or {path}";
        if !path.starts_with('/') && !path.starts_with("{path}") {
            return Some(Err(expected.to_owned()));
        }
        Some(url_template(path, expected))
    }
}

/// Changes to the headers of a message, made in this order: `remove`, `replace`, `set`, `add`.
///
/// The values to set and add may hold placeholders for what the request holds, such as
/// `{client_ip}` or `{header.X-Tenant}`; `{{host}` stands for the text `{host}`. A value that comes
/// out empty is not sent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HeaderRules {
    /// Headers to remove.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove: Vec<HeaderName>,
    /// Parts of values to replace, by header, such as
    /// `{ Location = { regex = "^http://app.internal/", with = "https://{host}/" } }`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub replace: BTreeMap<HeaderName, HeaderReplace>,
    /// Headers to set, replacing the values they have.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<HeaderName, HeaderValue>,
    /// Values to add after the ones the headers have.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub add: BTreeMap<HeaderName, HeaderValue>,
}

impl HeaderRules {
    /// Whether there is no change.
    pub fn is_empty(&self) -> bool {
        self.remove.is_empty()
            && self.replace.is_empty()
            && self.set.is_empty()
            && self.add.is_empty()
    }
}

/// A change to the values that a header has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HeaderReplace {
    /// What to replace: every match of this regular expression, in each value of the header.
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub regex: TextRegex,
    /// What takes its place, with placeholders; `{1}` stands for the first group of `regex`.
    pub with: HeaderValue,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A redirect to `to`.
    fn redirect(to: &str) -> Redirect {
        Redirect {
            to: to.to_owned(),
            status: None,
        }
    }

    /// Targets are URLs or paths with placeholders.
    #[test]
    fn reads_redirect_targets() {
        let target = redirect("https://{host}:8443{uri}").target().unwrap();
        assert_eq!(target.placeholders().count(), 2);
        assert_eq!(redirect("/").target().unwrap().as_text(), Some("/"));
        assert_eq!(redirect("https://example.com").status(), 302);
        for to in ["", "/a b", "/é", "https://{host", "https://host}/", "{}"] {
            assert!(redirect(to).target().is_err(), "{to}");
        }
        let error = redirect("https://{hots}/").target().unwrap_err();
        assert!(
            error.starts_with("has an unknown placeholder {hots}"),
            "{error}"
        );
    }

    /// New paths start with a slash or the path of the request.
    #[test]
    fn reads_new_paths() {
        let rewrite = |path: &str| Rewrite {
            path: Some(path.to_owned()),
            ..Rewrite::default()
        };
        for path in ["/", "/new/{1}", "/a.php?id={path.id}", "{path}/index.html"] {
            assert!(matches!(rewrite(path).template(), Some(Ok(_))), "{path}");
        }
        for path in ["", "new", "{1}", "https://example.com/", "/a b", "/{"] {
            assert!(matches!(rewrite(path).template(), Some(Err(_))), "{path}");
        }
    }
}
