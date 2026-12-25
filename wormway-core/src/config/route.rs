//! Routes: which requests, or connections, of the listeners go to which upstream.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use serde::de::value::MapAccessDeserializer;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{
    AccessRules, Action, BandwidthLimit, ByteSize, ConcurrencyLimit, Config, ErrorPages, Files,
    HashKey, HeaderName, HeaderRules, IpNet, Listener, Method, Name, Protocol, RateLimit, Redirect,
    Respond, Rewrite, RouteAuth, RouteTimeouts, SplitPart, Subscription,
};

/// A rule of the HTTP listeners: the requests it matches go to its upstream, or to one of
/// several, or get a redirect, a fixed response, files, a subscription or a proxy. Exactly one of
/// `upstream`, `split`, `redirect`, `respond`, `files`, `subscription` and `proxy` is set.
///
/// On listeners with protocol `tcp`, `tls` or `udp`, which the route names in `listeners`, it takes
/// whole connections, or flows of datagrams, instead of requests, by their client address and,
/// with TLS, by the host name that the client asks for, and passes them on to `upstream` or
/// `split`. Settings that need HTTP are for HTTP listeners only.
///
/// When several routes match a request, they are compared in this order, and the first
/// difference decides:
///
/// 1. the higher `priority`;
/// 2. an exact host, then a wildcard host, then any host;
/// 3. an exact path, then a regular expression, then a path prefix, longer prefixes first, then
///    any path;
/// 4. a route with methods before one without;
/// 5. the route with more conditions on headers, parameters of the query and client addresses;
/// 6. the route name in alphabetical order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Listeners whose requests, or connections, the route sees: either HTTP listeners, or those
    /// that pass connections on. Without it, every HTTP listener.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<Name>,
    /// Precedence over the other routes that match a request: higher first. Default: 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub priority: i32,
    /// Which requests the route takes. Without it, every request.
    #[serde(default, skip_serializing_if = "RouteMatch::is_any")]
    pub r#match: RouteMatch,
    /// Upstream that serves the requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<Name>,
    /// Upstreams that share the requests by weight, such as
    /// `[{ upstream = "canary", weight = 5 }, { upstream = "stable", weight = 95 }]` to try a new
    /// version on some of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split: Vec<SplitPart>,
    /// What keeps requests on the same side of `split`: those with the same key, written like
    /// `hash_key` of upstreams, go to the same upstream, also when the weights grow. A request
    /// without the key goes by its client IP address. Default: each request goes on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_key: Option<HashKey>,
    /// A redirect to answer the requests with, such as
    /// `{ to = "https://{host}{uri}", status = 301 }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<Redirect>,
    /// A fixed response to answer the requests with, such as
    /// `{ status = 503, body = "down for maintenance" }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub respond: Option<Respond>,
    /// Files from a directory to answer the requests with, such as
    /// `{ root = "dist", fallback = "/index.html" }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Files>,
    /// What the consumers need to use the proxies, for their apps to fetch, such as `{}` or
    /// `{ title = "My proxies" }`. It takes a path to itself, such as `paths = ["/sub/"]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<Subscription>,
    /// The listener with protocol `trojan`, `vless` or `tunnel` whose clients come in here over
    /// WebSocket, such as `"chat"`: next to a website at the same address, or through a CDN. It
    /// decides who they are and where they may go, and counts and logs what they do. It takes a
    /// path that nobody else knows, such as `paths = ["/chat-7f3a"]`: requests that ask for no
    /// WebSocket get 404 there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<Name>,
    /// Changes to the path of the requests sent to the upstream, or of the files looked up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<Rewrite>,
    /// Changes to the headers of the requests sent to the upstream. They come after the
    /// `X-Forwarded-*`, `X-Real-IP` and `X-Request-Id` headers that Wormway sets, so they can
    /// change or remove those too.
    #[serde(default, skip_serializing_if = "HeaderRules::is_empty")]
    pub request_headers: HeaderRules,
    /// Changes to the headers of the responses, whether they come from the upstream or from the
    /// route. On a route with files, as with `add_header` of Nginx, only responses with status
    /// 200, 206, 304 and the redirects of directories get them: a cache time set for the files
    /// must not keep a 404 in browsers and caches.
    #[serde(default, skip_serializing_if = "HeaderRules::is_empty")]
    pub response_headers: HeaderRules,
    /// Compress responses with gzip, Brotli or zstd, the first that the client accepts, when
    /// their type is text-like. Streams of server-sent events and gRPC are left alone. Default:
    /// `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compress: Option<bool>,
    /// Write the requests of the route to the access log, when `log.access` turns it on.
    /// Default: `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_log: Option<bool>,
    /// Files to send with the errors that Wormway answers with, such as
    /// `{ 404 = "errors/404.html", 5xx = "errors/50x.html" }`, relative to the configuration
    /// file, before those of the listener.
    #[serde(default, skip_serializing_if = "ErrorPages::is_empty")]
    pub error_pages: ErrorPages,
    /// Send the error page for a status, of the route or of the listener, in place of what the
    /// upstream answers with that status too. Statuses without a page stay as they are.
    /// Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercept_errors: Option<bool>,
    /// Tell the upstream the address of the client with the PROXY protocol, `"v1"` or `"v2"`, at
    /// the start of every connection, or, with `"v2"`, of every datagram. Only on routes of
    /// listeners with protocol `tcp`, `tls` or `udp`; upstreams of HTTP routes learn it from
    /// `X-Forwarded-For`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<ProxyProtocol>,
    /// How many datagrams the upstream answers each one of the client with, on listeners with
    /// protocol `udp`, such as 1 for DNS: the flow then ends once they have come, instead of
    /// after the idle time, and a target that sends none in that time counts as failed.
    /// Default: unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responses: Option<NonZeroU32>,
    /// Time limits of the requests to the upstream, in place of those of the upstream, such as
    /// `{ read = "5m" }` for slow reports.
    #[serde(default, skip_serializing_if = "RouteTimeouts::is_default")]
    pub timeouts: RouteTimeouts,
    /// How many requests each client, or another key, may make per period, such as
    /// `{ requests = 100, per = "1s" }`; more are answered with 429.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimit>,
    /// The most requests in progress at once, for the whole route, such as `500`, or for each
    /// client or another key, such as `{ requests = 10, key = "client_ip" }`; more are answered
    /// with 503 right away.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency_limit: Option<ConcurrencyLimit>,
    /// How fast each response is sent at most, such as `{ rate = "1MiB", after = "10MiB" }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_limit: Option<BandwidthLimit>,
    /// The largest request body, such as `"10MiB"`; larger ones are answered with 413. Without
    /// it, any size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_size: Option<ByteSize>,
    /// Which client addresses may use the route; requests of the others get 403.
    #[serde(default, skip_serializing_if = "AccessRules::is_empty")]
    pub access: AccessRules,
    /// Who may use the route: requests must show the credentials of a consumer, such as
    /// `{ api_key = true, jwt = "main" }`, or get 401.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<RouteAuth>,
}

/// Version of the PROXY protocol that an upstream is told the address of the client with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    /// Version 1, a line of text.
    V1,
    /// Version 2, binary.
    V2,
}

impl Route {
    /// Returns what the route does, or `None` unless exactly one of `upstream`, `split`,
    /// `redirect`, `respond`, `files`, `subscription` and `proxy` is set, which validation rules
    /// out.
    pub fn action(&self) -> Option<Action<'_>> {
        let split = (!self.split.is_empty()).then_some(Action::Split(&self.split));
        let mut set = [
            self.upstream.as_ref().map(Action::Upstream),
            split,
            self.redirect.as_ref().map(Action::Redirect),
            self.respond.as_ref().map(Action::Respond),
            self.files.as_ref().map(Action::Files),
            self.subscription.as_ref().map(Action::Subscription),
            self.proxy.as_ref().map(Action::Proxy),
        ]
        .into_iter()
        .flatten();
        let action = set.next()?;
        set.next().is_none().then_some(action)
    }

    /// Whether the route is on listener `name` with the settings `listener`: one that it names,
    /// or any HTTP listener if it names none.
    pub fn is_on(&self, name: &Name, listener: &Listener) -> bool {
        if self.listeners.is_empty() {
            listener.protocol == Protocol::Http
        } else {
            self.listeners.contains(name)
        }
    }

    /// Whether the route takes whole connections instead of requests, as its listeners in
    /// `config` do.
    pub fn passes_on(&self, config: &Config) -> bool {
        self.listeners
            .iter()
            .filter_map(|name| config.listeners.get(name))
            .any(|listener| listener.protocol.passes_on())
    }

    /// Whether the route takes flows of datagrams, as its listeners in `config` do.
    pub fn takes_datagrams(&self, config: &Config) -> bool {
        self.listeners
            .iter()
            .filter_map(|name| config.listeners.get(name))
            .any(|listener| listener.protocol == Protocol::Udp)
    }

    /// Whether the route forwards requests to an upstream.
    pub fn forwards(&self) -> bool {
        self.upstream.is_some() || !self.split.is_empty()
    }

    /// Returns the upstreams that the route forwards requests to.
    pub fn upstreams(&self) -> impl Iterator<Item = &Name> {
        let split = self.split.iter().map(|part| &part.upstream);
        self.upstream.iter().chain(split)
    }

    /// Whether responses are compressed.
    pub fn compress(&self) -> bool {
        self.compress.unwrap_or(false)
    }

    /// Whether error pages take the place of the errors of the upstream.
    pub fn intercept_errors(&self) -> bool {
        self.intercept_errors.unwrap_or(false)
    }

    /// Whether the requests go to the access log.
    pub fn access_log(&self) -> bool {
        self.access_log.unwrap_or(true)
    }
}

/// Whether a priority is the default one, which is not written out.
fn is_zero(priority: &i32) -> bool {
    *priority == 0
}

/// Conditions on a request. A request matches when it meets every condition that is set.
///
/// Paths are compared after normalization: every `%XX` decoded, `.` and `..` segments resolved
/// and repeated slashes merged, so that `/a/../admin/` and `/admin%2F` both count as paths
/// under `/admin/`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RouteMatch {
    /// Host names, such as `example.com`, or `*.example.com` for one label in front of
    /// `example.com`. Without it, any host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<HostPattern>,
    /// Paths: a prefix such as `"/api/"`, an exact path such as `{ exact = "/" }`, or a regular
    /// expression such as `{ regex = "^/v[0-9]+/" }`. Without it, any path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<PathPattern>,
    /// Methods, such as `["GET", "HEAD"]`. Without it, any method.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<Method>,
    /// Conditions on headers, by name: a value that one of the values of the header must equal,
    /// `{ regex = "..." }` for one that it must match, `true` for a header that must be present,
    /// or `false` for one that must be absent.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<HeaderName, ValueCondition>,
    /// Conditions on the parameters of the query, by name, such as `{ page = true }` for
    /// `/list?page=2`, written like those on headers. Names and values are compared after
    /// decoding `%XX` and `+`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, ValueCondition>,
    /// Networks of the client addresses, such as `["10.0.0.0/8"]`. Without it, any client.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_ips: Vec<IpNet>,
}

impl RouteMatch {
    /// Whether no condition is set, so that every request matches.
    pub fn is_any(&self) -> bool {
        self.hosts.is_empty()
            && self.paths.is_empty()
            && self.methods.is_empty()
            && self.headers.is_empty()
            && self.query.is_empty()
            && self.client_ips.is_empty()
    }

    /// Returns the regular expressions among the paths, in order.
    pub fn path_regexes(&self) -> impl Iterator<Item = &TextRegex> {
        self.paths.iter().filter_map(|path| match path {
            PathPattern::Regex(regex) => Some(regex),
            PathPattern::Prefix(_) | PathPattern::Exact(_) => None,
        })
    }
}

/// A path condition of a route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathPattern {
    /// Paths that start with this text, written as a string. A prefix compares characters, not
    /// path segments, so `/api` also matches `/apis`.
    Prefix(String),
    /// This path only, written as `{ exact = "/" }`.
    Exact(String),
    /// Paths in which this regular expression finds a match, written as `{ regex = "..." }`. It
    /// is not anchored: `^` and `$` tie it to the start and the end of the path.
    Regex(TextRegex),
}

/// The table form of a path condition.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathTable {
    /// An exact path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exact: Option<String>,
    /// A regular expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    regex: Option<TextRegex>,
}

impl Serialize for PathPattern {
    /// Writes a prefix as a string and the other kinds as a table.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let table = match self {
            Self::Prefix(prefix) => return serializer.serialize_str(prefix),
            Self::Exact(path) => PathTable {
                exact: Some(path.clone()),
                regex: None,
            },
            Self::Regex(regex) => PathTable {
                exact: None,
                regex: Some(regex.clone()),
            },
        };
        table.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PathPattern {
    /// Reads either form.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(PathVisitor)
    }
}

/// Reads a path condition from a string or a table.
struct PathVisitor;

impl<'de> Visitor<'de> for PathVisitor {
    type Value = PathPattern;

    /// Describes both forms for error messages.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a path prefix such as \"/api/\", or a table with exact or regex")
    }

    /// The prefix form.
    fn visit_str<E: de::Error>(self, text: &str) -> Result<PathPattern, E> {
        Ok(PathPattern::Prefix(text.to_owned()))
    }

    /// The table form, with exactly one kind.
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<PathPattern, A::Error> {
        match PathTable::deserialize(MapAccessDeserializer::new(map))? {
            PathTable {
                exact: Some(path),
                regex: None,
            } => Ok(PathPattern::Exact(path)),
            PathTable {
                exact: None,
                regex: Some(regex),
            } => Ok(PathPattern::Regex(regex)),
            _ => Err(de::Error::custom(
                "expected exactly one of `exact` and `regex`",
            )),
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PathPattern {
    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "PathPattern".into()
    }

    /// A prefix, or a table with one kind.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A path prefix such as \"/api/\", an exact path such as { exact = \"/\" }, or a regular expression such as { regex = \"^/v[0-9]+/\" }.",
            "anyOf": [
                { "type": "string" },
                {
                    "type": "object",
                    "properties": {
                        "exact": { "description": "This path only.", "type": "string" }
                    },
                    "required": ["exact"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "regex": {
                            "description": "Paths in which this regular expression finds a match; ^ and $ anchor it.",
                            "type": "string"
                        }
                    },
                    "required": ["regex"],
                    "additionalProperties": false
                }
            ]
        })
    }
}

/// A regular expression over the bytes of a path or a value, in the syntax of the Rust `regex`
/// crate. It runs in time linear in the length of the text, whatever the expression.
///
/// Texts come from clients and need not be UTF-8, so `.` and `[^/]` stand for any byte, line
/// breaks included: otherwise `/admin/%FF` or `/admin/%0A` would escape a route for
/// `^/admin/.*$`. `(?i)` and classes such as `\w` know ASCII only, unless `(?u)` asks for Unicode.
#[derive(Clone, Debug)]
pub struct TextRegex(regex::bytes::Regex);

impl TextRegex {
    /// Returns the expression as written.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Whether the expression finds a match in `text`, which may hold bytes that are not UTF-8.
    pub fn is_match(&self, text: &[u8]) -> bool {
        self.0.is_match(text)
    }

    /// Returns the groups of the first match in `text`, if there is one.
    pub fn captures<'t>(&self, text: &'t [u8]) -> Option<regex::bytes::Captures<'t>> {
        self.0.captures(text)
    }

    /// Returns `text` with what `replacement` writes for the groups of each match in its place;
    /// `text` itself if nothing matches.
    pub fn replace_all<'t>(
        &self,
        text: &'t [u8],
        replacement: impl FnMut(&regex::bytes::Captures<'_>) -> Vec<u8>,
    ) -> Cow<'t, [u8]> {
        self.0.replace_all(text, replacement)
    }

    /// Whether the expression has a group with number `group`; the whole match is number 0.
    pub fn has_group(&self, group: usize) -> bool {
        group < self.0.captures_len()
    }

    /// Whether the expression has a group called `name`.
    pub fn has_group_named(&self, name: &str) -> bool {
        self.0.capture_names().any(|group| group == Some(name))
    }
}

impl PartialEq for TextRegex {
    /// Compares the expressions as written.
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for TextRegex {}

impl FromStr for TextRegex {
    type Err = InvalidRegex;

    /// Compiles the expression.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        regex::bytes::RegexBuilder::new(s)
            .unicode(false)
            .dot_matches_new_line(true)
            .build()
            .map(Self)
            .map_err(|error| InvalidRegex(error.to_string()))
    }
}

impl Serialize for TextRegex {
    /// Writes the expression as written.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TextRegex {
    /// Reads and compiles the expression, so that a mistake is reported where it is written.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(de::Error::custom)
    }
}

/// Error for a regular expression that does not compile, with the message of the compiler.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid regular expression: {0}")]
pub struct InvalidRegex(pub String);

/// A condition on the values of a header or of a parameter of the query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValueCondition {
    /// One of the values equals this text, written as a string. The comparison is exact, case
    /// included.
    Equals(String),
    /// This regular expression finds a match in one of the values, written as
    /// `{ regex = "..." }`. It is not anchored.
    Regex(TextRegex),
    /// There is a value, written as `true`, or there is none, written as `false`.
    Present(bool),
}

impl ValueCondition {
    /// Whether the condition holds, given `any`, which tells whether one of the values passes a
    /// test.
    pub fn holds(&self, any: impl FnOnce(&mut dyn FnMut(&[u8]) -> bool) -> bool) -> bool {
        match self {
            Self::Equals(text) => any(&mut |value| value == text.as_bytes()),
            Self::Regex(regex) => any(&mut |value| regex.is_match(value)),
            Self::Present(present) => any(&mut |_| true) == *present,
        }
    }
}

/// The table form of a condition on values.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValueTable {
    /// The regular expression.
    regex: TextRegex,
}

impl Serialize for ValueCondition {
    /// Writes the value, the table or the boolean.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Equals(value) => serializer.serialize_str(value),
            Self::Regex(regex) => ValueTable {
                regex: regex.clone(),
            }
            .serialize(serializer),
            Self::Present(present) => serializer.serialize_bool(*present),
        }
    }
}

impl<'de> Deserialize<'de> for ValueCondition {
    /// Reads any of the forms.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ValueConditionVisitor)
    }
}

/// Reads a condition on values from a string, a table or a boolean.
struct ValueConditionVisitor;

impl<'de> Visitor<'de> for ValueConditionVisitor {
    type Value = ValueCondition;

    /// Describes the forms for error messages.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "a value, a table with regex, or true or false for a value that is present or absent",
        )
    }

    /// A value to equal.
    fn visit_str<E: de::Error>(self, text: &str) -> Result<ValueCondition, E> {
        Ok(ValueCondition::Equals(text.to_owned()))
    }

    /// A regular expression to match.
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<ValueCondition, A::Error> {
        let table = ValueTable::deserialize(MapAccessDeserializer::new(map))?;
        Ok(ValueCondition::Regex(table.regex))
    }

    /// Whether there must be a value.
    fn visit_bool<E: de::Error>(self, present: bool) -> Result<ValueCondition, E> {
        Ok(ValueCondition::Present(present))
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ValueCondition {
    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ValueCondition".into()
    }

    /// A value, a table with a regular expression, or a boolean.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A value to equal, { regex = \"...\" } for one to match, or true or false for a value that is present or absent.",
            "anyOf": [
                { "type": "string" },
                { "type": "boolean" },
                {
                    "type": "object",
                    "properties": {
                        "regex": {
                            "description": "A regular expression that finds a match in the value; ^ and $ anchor it.",
                            "type": "string"
                        }
                    },
                    "required": ["regex"],
                    "additionalProperties": false
                }
            ]
        })
    }
}

/// A host name that a route matches: exact, such as `example.com`, or with a wildcard first
/// label, such as `*.example.com`.
///
/// Host names are case-insensitive, so patterns are kept in lowercase. A wildcard stands for
/// exactly one label: `*.example.com` matches `a.example.com` but neither `example.com` nor
/// `a.b.example.com`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostPattern(String);

impl HostPattern {
    /// Maximum length of the host name after `*.`, as in DNS.
    pub const MAX_LEN: usize = 253;

    /// Returns the pattern in lowercase.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the host name after `*.` of a wildcard pattern, such as `example.com`.
    pub fn wildcard_suffix(&self) -> Option<&str> {
        self.0.strip_prefix("*.")
    }
}

/// Whether `name` is a host name: labels of 1 to 63 characters from letters, digits, `-` and
/// `_`, separated by dots, with at most [`HostPattern::MAX_LEN`] characters in all. IPv4
/// addresses pass too.
fn is_host_name(name: &str) -> bool {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    name.len() <= HostPattern::MAX_LEN && name.split('.').all(label_ok)
}

impl TryFrom<String> for HostPattern {
    type Error = InvalidHostPattern;

    /// Accepts a host name with an optional `*.` in front, and lowercases it.
    fn try_from(mut value: String) -> Result<Self, Self::Error> {
        if !is_host_name(value.strip_prefix("*.").unwrap_or(&value)) {
            return Err(InvalidHostPattern(value));
        }
        value.make_ascii_lowercase();
        Ok(Self(value))
    }
}

impl FromStr for HostPattern {
    type Err = InvalidHostPattern;

    /// Parses a pattern, see [`HostPattern`] for the rules.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.to_owned())
    }
}

impl From<HostPattern> for String {
    /// Returns the pattern in lowercase.
    fn from(pattern: HostPattern) -> Self {
        pattern.0
    }
}

impl fmt::Display for HostPattern {
    /// Writes the pattern in lowercase.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for HostPattern {
    /// Inlined: a named definition would add nothing to a plain string pattern.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "HostPattern".into()
    }

    /// A host name with an optional `*.` in front; keep in sync with `is_host_name`.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^(\\*\\.)?[A-Za-z0-9_-]{1,63}(\\.[A-Za-z0-9_-]{1,63})*$",
            "maxLength": 255
        })
    }
}

/// Error for a string that is not a valid [`HostPattern`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid host {0:?}, expected a host name such as \"example.com\" or \"*.example.com\"")]
pub struct InvalidHostPattern(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    /// A route that names no listener is on every HTTP listener and on no other; one that names
    /// listeners is on those, and takes connections if they pass them on.
    #[test]
    fn is_on_its_listeners() {
        let config = Config::from_toml(
            r#"
            version = 1
            [listeners.web]
            listen = ["127.0.0.1:80"]
            protocol = "http"
            [listeners.db]
            listen = ["127.0.0.1:5432"]
            protocol = "tcp"
            [listeners.sni]
            listen = ["127.0.0.1:443"]
            protocol = "tls"
            [routes.db]
            listeners = ["db"]
            split = [{ upstream = "a", weight = 1 }, { upstream = "b", weight = 2 }]
            [routes.web]
            upstream = "a"
            [upstreams.a]
            targets = ["127.0.0.1:1"]
            [upstreams.b]
            targets = ["127.0.0.1:2"]
            "#,
        )
        .unwrap();
        let on = |route: &Route| -> Vec<&str> {
            let on = config
                .listeners
                .iter()
                .filter(|(name, listener)| route.is_on(name, listener));
            on.map(|(name, _)| name.as_str()).collect()
        };
        let route = |name: &str| &config.routes[name];
        assert_eq!(on(route("web")), ["web"]);
        assert_eq!(on(route("db")), ["db"]);
        assert!(!route("web").passes_on(&config));
        assert!(route("db").passes_on(&config));
        let upstreams: Vec<&str> = route("db").upstreams().map(Name::as_str).collect();
        assert_eq!(upstreams, ["a", "b"]);
    }

    /// Host names, IPv4 addresses and wildcards are accepted and lowercased.
    #[test]
    fn accepts_host_names_and_wildcards() {
        for (text, expected) in [
            ("example.com", "example.com"),
            ("API.Example.COM", "api.example.com"),
            ("*.example.com", "*.example.com"),
            ("*.Example.com", "*.example.com"),
            ("localhost", "localhost"),
            ("127.0.0.1", "127.0.0.1"),
            ("my_service.internal", "my_service.internal"),
        ] {
            assert_eq!(text.parse::<HostPattern>().unwrap().as_str(), expected);
        }
        let wildcard: HostPattern = "*.example.com".parse().unwrap();
        assert_eq!(wildcard.wildcard_suffix(), Some("example.com"));
        let exact: HostPattern = "example.com".parse().unwrap();
        assert_eq!(exact.wildcard_suffix(), None);
    }

    /// Empty labels, wildcards other than a whole first label, ports and other characters are
    /// rejected.
    #[test]
    fn rejects_malformed_patterns() {
        let long_label = format!("{}.com", "a".repeat(64));
        let too_long = vec!["a".repeat(63); 4].join(".") + ".com";
        for text in [
            "",
            "*",
            "*.",
            "a*.example.com",
            "a.*.example.com",
            "**.example.com",
            ".example.com",
            "example.com.",
            "example..com",
            "example.com:80",
            "[::1]",
            "exa mple.com",
            "例子.com",
            &long_label,
            &too_long,
        ] {
            assert_eq!(
                text.parse::<HostPattern>(),
                Err(InvalidHostPattern(text.to_owned())),
                "{text:?}"
            );
        }
    }

    /// Reads the conditions of a TOML route table.
    fn conditions(text: &str) -> Result<RouteMatch, toml::de::Error> {
        toml::from_str::<Route>(&format!("upstream = \"app\"\n{text}")).map(|route| route.r#match)
    }

    /// Paths come as prefixes, exact paths and regular expressions, and are written back in
    /// the form they were read.
    #[test]
    fn reads_and_writes_path_kinds() {
        let read = conditions(
            r#"match = { paths = ["/api/", { exact = "/" }, { regex = "^/v[0-9]+/" }] }"#,
        )
        .unwrap();
        assert_eq!(read.paths[0], PathPattern::Prefix("/api/".to_owned()));
        assert_eq!(read.paths[1], PathPattern::Exact("/".to_owned()));
        let PathPattern::Regex(regex) = &read.paths[2] else {
            panic!("expected a regex, got {:?}", read.paths[2]);
        };
        assert_eq!(regex.as_str(), "^/v[0-9]+/");
        assert!(regex.is_match(b"/v2/users"));
        assert!(!regex.is_match(b"/api/v2/"));

        let json = serde_json::to_string(&read).unwrap();
        assert_eq!(
            json,
            r#"{"paths":["/api/",{"exact":"/"},{"regex":"^/v[0-9]+/"}]}"#
        );
        assert_eq!(serde_json::from_str::<RouteMatch>(&json).unwrap(), read);
    }

    /// Regular expressions see bytes: no byte that a client may send escapes `.` or a negated
    /// class. Text beyond ASCII still matches as written, and `(?u)` turns Unicode on.
    #[test]
    fn matches_any_bytes() {
        let matches = |regex: &str, text: &[u8]| {
            let regex: TextRegex = regex.parse().unwrap();
            assert_eq!(serde_json::to_value(&regex).unwrap(), regex.as_str());
            regex.is_match(text)
        };
        for path in [
            &b"/admin/\xFF"[..],
            b"/admin/x\ny",
            b"/admin/\n",
            b"/admin/\xE4\xBD",
        ] {
            assert!(matches("^/admin/.*$", path), "{path:?}");
            assert!(matches("^/admin/[^/]+$", path), "{path:?}");
        }
        assert!(matches("^/été$", "/été".as_bytes()));
        assert!(matches(r"(?u)^/\w{3}$", "/été".as_bytes()));
        assert!(!matches(r"^/\w{3}$", "/été".as_bytes()));
    }

    /// A table needs exactly one kind, and regular expressions must compile.
    #[test]
    fn rejects_malformed_paths() {
        for text in [
            r#"match = { paths = [{}] }"#,
            r#"match = { paths = [{ exact = "/", regex = "/" }] }"#,
            r#"match = { paths = [{ prefix = "/" }] }"#,
            r#"match = { paths = [3] }"#,
        ] {
            assert!(conditions(text).is_err(), "{text}");
        }
        let error = conditions(r#"match = { paths = [{ regex = "^/v[0-9+/" }] }"#).unwrap_err();
        assert!(
            error.message().starts_with("invalid regular expression"),
            "{error}"
        );
        assert!(error.span().is_some(), "{error}");
    }

    /// Methods are uppercased; conditions on headers and on the query are values, regular
    /// expressions or booleans, written back in the form they were read.
    #[test]
    fn reads_methods_and_headers() {
        let read = conditions(
            r#"match = { methods = ["get", "POST"], headers = { "X-Canary" = "1", Authorization = true, "X-Debug" = false } }"#,
        )
        .unwrap();
        let methods: Vec<&str> = read.methods.iter().map(Method::as_str).collect();
        assert_eq!(methods, ["GET", "POST"]);
        let headers: Vec<(&str, &ValueCondition)> = read
            .headers
            .iter()
            .map(|(name, condition)| (name.as_str(), condition))
            .collect();
        assert_eq!(
            headers,
            [
                ("Authorization", &ValueCondition::Present(true)),
                ("X-Canary", &ValueCondition::Equals("1".to_owned())),
                ("X-Debug", &ValueCondition::Present(false)),
            ]
        );
        assert_eq!(
            serde_json::to_string(&read.headers).unwrap(),
            r#"{"Authorization":true,"X-Canary":"1","X-Debug":false}"#
        );

        let read = conditions(
            r#"match = { headers = { "User-Agent" = { regex = "(?i)bot" } }, query = { page = true, lang = "zh CN" }, client_ips = ["10.0.0.0/8"] }"#,
        )
        .unwrap();
        assert!(!read.is_any());
        let json = serde_json::to_string(&read).unwrap();
        assert_eq!(
            json,
            r#"{"headers":{"User-Agent":{"regex":"(?i)bot"}},"query":{"lang":"zh CN","page":true},"client_ips":["10.0.0.0/8"]}"#
        );
        assert_eq!(serde_json::from_str::<RouteMatch>(&json).unwrap(), read);

        for text in [
            r#"match = { headers = { "X-Canary" = { regex = "(" } } }"#,
            r#"match = { headers = { "X-Canary" = { exact = "1" } } }"#,
            r#"match = { headers = { "X Canary" = "1" } }"#,
            r#"match = { headers = { "X-Canary" = 1 } }"#,
            r#"match = { methods = ["GET POST"] }"#,
        ] {
            assert!(conditions(text).is_err(), "{text}");
        }
    }

    /// Actions and modifiers are read, written back in the same form, and the action is the
    /// one field of upstream, redirect, respond, files and the others that is set.
    #[test]
    fn reads_and_writes_actions_and_modifiers() {
        let route: Route = toml::from_str(
            r#"
            upstream = "api"
            rewrite = { strip_prefix = "/v1", add_prefix = "/api" }
            request_headers = { remove = ["X-Debug"], set = { "X-Env" = "prod" }, add = { "X-Tag" = "a" } }
            response_headers = { set = { "Strict-Transport-Security" = "max-age=63072000" } }
            compress = true
            "#,
        )
        .unwrap();
        let api: Name = "api".parse().unwrap();
        assert_eq!(route.action(), Some(Action::Upstream(&api)));
        assert!(route.compress());
        let json = serde_json::to_string(&route).unwrap();
        assert_eq!(
            json,
            r#"{"upstream":"api","rewrite":{"strip_prefix":"/v1","add_prefix":"/api"},"request_headers":{"remove":["X-Debug"],"set":{"X-Env":"prod"},"add":{"X-Tag":"a"}},"response_headers":{"set":{"Strict-Transport-Security":"max-age=63072000"}},"compress":true}"#
        );
        assert_eq!(serde_json::from_str::<Route>(&json).unwrap(), route);
        let toml = toml::to_string(&route).unwrap();
        assert_eq!(toml::from_str::<Route>(&toml).unwrap(), route);

        let redirect: Route = toml::from_str(r#"redirect = { to = "/new" }"#).unwrap();
        assert_eq!(
            redirect.action(),
            Some(Action::Redirect(&Redirect {
                to: "/new".to_owned(),
                status: None,
            }))
        );
        assert!(!redirect.compress());
        let both: Route = toml::from_str("upstream = \"api\"\nrespond = { status = 200 }").unwrap();
        assert_eq!(both.action(), None);
        let both: Route =
            toml::from_str("upstream = \"api\"\nfiles = { root = \"dist\" }").unwrap();
        assert_eq!(both.action(), None);
        assert_eq!(Route::default().action(), None);
        assert!(!redirect.forwards() && both.forwards());
        let proxy: Route = toml::from_str("proxy = \"api\"").unwrap();
        assert_eq!(proxy.action(), Some(Action::Proxy(&api)));
        assert!(!proxy.forwards());

        let split: Route = toml::from_str(
            r#"
            split = [{ upstream = "canary", weight = 5 }, { upstream = "api", weight = 95 }]
            split_key = { cookie = "session" }
            "#,
        )
        .unwrap();
        let Some(Action::Split(parts)) = split.action() else {
            panic!("{:?}", split.action());
        };
        assert_eq!((parts[1].upstream.as_str(), parts[1].weight), ("api", 95));
        assert!(split.forwards());
        let toml = toml::to_string(&split).unwrap();
        assert_eq!(toml::from_str::<Route>(&toml).unwrap(), split);

        let bad_value = r#"response_headers = { set = { "X-A" = "a\nb" } }"#;
        let error = toml::from_str::<Route>(bad_value).unwrap_err();
        assert!(
            error.message().starts_with("invalid header value"),
            "{error}"
        );
    }

    /// Files are read and written back in the same form, with the defaults of the fields left
    /// out.
    #[test]
    fn reads_and_writes_files() {
        let route: Route = toml::from_str(r#"files = { root = "dist" }"#).unwrap();
        let Some(Action::Files(files)) = route.action() else {
            panic!("{:?}", route.action());
        };
        assert_eq!(files.root, std::path::Path::new("dist"));
        assert_eq!(files.index(), ["index.html"]);
        assert_eq!((&files.fallback, &files.not_found), (&None, &None));
        assert!(!files.precompressed());
        assert_eq!(
            serde_json::to_string(&route).unwrap(),
            r#"{"files":{"root":"dist"}}"#
        );

        let route: Route = toml::from_str(
            r#"files = { root = "/srv/site", index = ["index.htm", "index.html"], not_found = "/404.html", precompressed = true }"#,
        )
        .unwrap();
        let Some(Action::Files(files)) = route.action() else {
            panic!("{:?}", route.action());
        };
        assert_eq!(files.index(), ["index.htm", "index.html"]);
        assert_eq!(files.not_found.as_deref(), Some("/404.html"));
        assert!(files.precompressed());
        let json = serde_json::to_string(&route).unwrap();
        assert_eq!(
            json,
            r#"{"files":{"root":"/srv/site","index":["index.htm","index.html"],"not_found":"/404.html","precompressed":true}}"#
        );
        assert_eq!(serde_json::from_str::<Route>(&json).unwrap(), route);
        let toml = toml::to_string(&route).unwrap();
        assert_eq!(toml::from_str::<Route>(&toml).unwrap(), route);

        let none: Route = toml::from_str(r#"files = { root = "dist", index = [] }"#).unwrap();
        let Some(Action::Files(files)) = none.action() else {
            panic!("{:?}", none.action());
        };
        assert!(files.index().is_empty());
        assert!(toml::from_str::<Route>(r#"files = { root = "dist", spa = true }"#).is_err());
        assert!(toml::from_str::<Route>(r#"files = { index = [] }"#).is_err());
    }

    /// Limits are read and written back in the same form; sizes need a unit.
    #[test]
    fn reads_and_writes_limits() {
        let route: Route = toml::from_str(
            r#"
            upstream = "api"
            rate_limit = { requests = 100, per = "1s" }
            concurrency_limit = 50
            bandwidth_limit = { rate = "1MiB", after = "10MiB" }
            max_body_size = "10MiB"
            "#,
        )
        .unwrap();
        let rate_limit = route.rate_limit.as_ref().unwrap();
        assert_eq!(
            (rate_limit.requests, rate_limit.per.get().as_secs()),
            (100, 1)
        );
        assert_eq!(route.concurrency_limit.as_ref().unwrap().requests, 50);
        let bandwidth = route.bandwidth_limit.unwrap();
        assert_eq!(
            (bandwidth.rate.bytes(), bandwidth.after()),
            (1 << 20, 10 << 20)
        );
        assert_eq!(route.max_body_size.map(ByteSize::bytes), Some(10 << 20));
        let json = serde_json::to_string(&route).unwrap();
        assert_eq!(
            json,
            r#"{"upstream":"api","rate_limit":{"requests":100,"per":"1s"},"concurrency_limit":50,"bandwidth_limit":{"rate":"1MiB","after":"10MiB"},"max_body_size":"10MiB"}"#
        );
        assert_eq!(serde_json::from_str::<Route>(&json).unwrap(), route);
        let toml = toml::to_string(&route).unwrap();
        assert_eq!(toml::from_str::<Route>(&toml).unwrap(), route);

        let error =
            toml::from_str::<Route>("upstream = \"api\"\nmax_body_size = 1024").unwrap_err();
        assert!(error.message().contains("invalid type"), "{error}");
    }
}
