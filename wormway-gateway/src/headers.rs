//! Header changes: the headers that tell upstreams about the client, the IDs of requests, and
//! the header rules of routes.

use std::borrow::Cow;
use std::cell::Cell;
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use http::{HeaderName, HeaderValue};
use pingora::http::{CasedHeaderName, RequestHeader, ResponseHeader};
use rustls::crypto::SecureRandom;
use wormway_core::config::{self, HeaderRules, Template, TextRegex};

use crate::client::Client;
use crate::template::Facts;

/// The header rules of a route, parsed once for every request.
#[derive(Default)]
pub(crate) struct HeaderEdits {
    /// Headers to remove.
    remove: Vec<HeaderName>,
    /// Parts of values to replace, with the case to write the names of the headers in, worked
    /// out once.
    replace: Vec<(CasedHeaderName, TextRegex, Template)>,
    /// Headers to set, replacing their values, likewise.
    set: Vec<(CasedHeaderName, Value)>,
    /// Values to add, likewise.
    add: Vec<(CasedHeaderName, Value)>,
}

/// A value for a header.
enum Value {
    /// The same for every request.
    Fixed(HeaderValue),
    /// Filled in for each request.
    Filled(Template),
}

impl Value {
    /// Returns the value for `request`, or `None` if it comes out empty.
    fn of(&self, request: &RequestHeader, facts: &Facts<'_>) -> Option<HeaderValue> {
        match self {
            Self::Fixed(value) => Some(value.clone()),
            Self::Filled(template) => facts.fill_header(template, request),
        }
    }
}

impl HeaderEdits {
    /// Parses `rules`. They passed validation, so this fails only if the validation rules and
    /// the HTTP types disagree.
    pub(crate) fn new(rules: &HeaderRules) -> Result<Self, String> {
        let pairs =
            |values: &std::collections::BTreeMap<config::HeaderName, config::HeaderValue>| {
                values
                    .iter()
                    .map(|(name, value)| Ok((parse_name(name)?.into(), parse_value(value)?)))
                    .collect::<Result<Vec<_>, String>>()
            };
        let replace = rules.replace.iter().map(|(name, replace)| {
            let with = parse_template(&replace.with)?;
            Ok((parse_name(name)?.into(), replace.regex.clone(), with))
        });
        Ok(Self {
            remove: rules
                .remove
                .iter()
                .map(parse_name)
                .collect::<Result<_, _>>()?,
            replace: replace.collect::<Result<_, String>>()?,
            set: pairs(&rules.set)?,
            add: pairs(&rules.add)?,
        })
    }

    /// How many headers the changes add at most.
    pub(crate) fn added(&self) -> usize {
        self.set.len() + self.add.len()
    }

    /// Completes `response`, the answer to `request`: adds what Wormway tells the client itself,
    /// then makes the changes.
    pub(crate) fn finish(
        &self,
        response: &mut ResponseHeader,
        request: &RequestHeader,
        facts: &Facts<'_>,
    ) -> pingora::Result<()> {
        add_own(response, facts.own)?;
        self.apply(response, request, facts)
    }

    /// Makes the changes to `headers`: removes, then replaces, then sets, then adds. Values with
    /// placeholders are filled in for `request`, the request as the client sent it.
    pub(crate) fn apply(
        &self,
        headers: &mut impl EditHeaders,
        request: &RequestHeader,
        facts: &Facts<'_>,
    ) -> pingora::Result<()> {
        for name in &self.remove {
            headers.remove(name);
        }
        for (name, regex, with) in &self.replace {
            let values = headers.values(name.name());
            let mut changed = false;
            let replaced: Vec<HeaderValue> = values
                .iter()
                .map(|value| {
                    let new = regex.replace_all(value.as_bytes(), |groups| {
                        facts.fill_with(with, request, Some(groups))
                    });
                    match new {
                        Cow::Borrowed(_) => value.clone(),
                        // What a header cannot hold stays as it was.
                        Cow::Owned(new) => HeaderValue::from_bytes(&new).map_or_else(
                            |_| value.clone(),
                            |new| {
                                changed = true;
                                new
                            },
                        ),
                    }
                })
                .collect();
            if changed {
                headers.remove(name.name());
                for value in replaced {
                    headers.append(name, value)?;
                }
            }
        }
        for (name, value) in &self.set {
            match value.of(request, facts) {
                Some(value) => headers.insert(name, value)?,
                None => headers.remove(name.name()),
            }
        }
        for (name, value) in &self.add {
            if let Some(value) = value.of(request, facts) {
                headers.append(name, value)?;
            }
        }
        Ok(())
    }
}

/// Puts `own`, the headers that Wormway tells the client itself, into `response`: cookies next to
/// those that are there, and the others in place of what is.
pub(crate) fn add_own(
    response: &mut ResponseHeader,
    own: &[(CasedHeaderName, HeaderValue)],
) -> pingora::Result<()> {
    for (name, value) in own {
        if *name.name() == http::header::SET_COOKIE {
            response.append_header(name, value.clone())?;
        } else {
            response.insert_header(name, value.clone())?;
        }
    }
    Ok(())
}

/// Parses a header name of the configuration.
fn parse_name(name: &config::HeaderName) -> Result<HeaderName, String> {
    HeaderName::from_bytes(name.as_str().as_bytes())
        .map_err(|error| format!("header name {name:?}: {error}"))
}

/// Parses a header value of the configuration.
fn parse_value(value: &config::HeaderValue) -> Result<Value, String> {
    let template = parse_template(value)?;
    match template.as_text() {
        Some(text) => HeaderValue::from_str(text)
            .map(Value::Fixed)
            .map_err(|error| format!("header value {value:?}: {error}")),
        None => Ok(Value::Filled(template)),
    }
}

/// Parses the placeholders of a header value of the configuration.
fn parse_template(value: &config::HeaderValue) -> Result<Template, String> {
    value
        .as_str()
        .parse()
        .map_err(|error| format!("header value {value:?} {error}"))
}

/// The header changes that requests and responses share. Pingora keeps the case of header
/// names for HTTP/1.1, so changes go through it rather than through the header map.
pub(crate) trait EditHeaders {
    /// Returns every value of header `name`.
    fn values(&self, name: &HeaderName) -> Vec<HeaderValue>;
    /// Removes every value of header `name`.
    fn remove(&mut self, name: &HeaderName);
    /// Replaces every value of header `name` with `value`.
    fn insert(&mut self, name: &CasedHeaderName, value: HeaderValue) -> pingora::Result<()>;
    /// Adds `value` after the values of header `name`.
    fn append(&mut self, name: &CasedHeaderName, value: HeaderValue) -> pingora::Result<()>;
}

impl EditHeaders for RequestHeader {
    /// Returns the values.
    fn values(&self, name: &HeaderName) -> Vec<HeaderValue> {
        self.headers.get_all(name).iter().cloned().collect()
    }

    /// Removes the header.
    fn remove(&mut self, name: &HeaderName) {
        self.remove_header(name);
    }

    /// Replaces the header.
    fn insert(&mut self, name: &CasedHeaderName, value: HeaderValue) -> pingora::Result<()> {
        self.insert_header(name, value)
    }

    /// Adds a value.
    fn append(&mut self, name: &CasedHeaderName, value: HeaderValue) -> pingora::Result<()> {
        self.append_header(name, value).map(|_| ())
    }
}

impl EditHeaders for ResponseHeader {
    /// Returns the values.
    fn values(&self, name: &HeaderName) -> Vec<HeaderValue> {
        self.headers.get_all(name).iter().cloned().collect()
    }

    /// Removes the header.
    fn remove(&mut self, name: &HeaderName) {
        self.remove_header(name);
    }

    /// Replaces the header.
    fn insert(&mut self, name: &CasedHeaderName, value: HeaderValue) -> pingora::Result<()> {
        self.insert_header(name, value)
    }

    /// Adds a value.
    fn append(&mut self, name: &CasedHeaderName, value: HeaderValue) -> pingora::Result<()> {
        self.append_header(name, value).map(|_| ())
    }
}

/// The headers that [`set_forwarded`] sets, parsed once rather than for every request.
static X_FORWARDED_FOR: CasedHeaderName =
    CasedHeaderName::from_static("x-forwarded-for", "X-Forwarded-For");
static X_REAL_IP: CasedHeaderName = CasedHeaderName::from_static("x-real-ip", "X-Real-IP");
static X_FORWARDED_PROTO: CasedHeaderName =
    CasedHeaderName::from_static("x-forwarded-proto", "X-Forwarded-Proto");
static X_FORWARDED_HOST: CasedHeaderName =
    CasedHeaderName::from_static("x-forwarded-host", "X-Forwarded-Host");
static X_CONSUMER: CasedHeaderName = CasedHeaderName::from_static("x-consumer", "X-Consumer");
static X_REQUEST_ID: CasedHeaderName = CasedHeaderName::from_static("x-request-id", "X-Request-Id");
/// How many headers [`set_forwarded`] adds at most.
pub(crate) const FORWARDED_HEADERS: usize = 6;

/// Sets the headers that tell the upstream about `client`, replacing those the client sent, which
/// nothing vouches for: `X-Real-IP` with its address, `X-Forwarded-For` with its address and
/// those of the trusted proxies after it, `X-Forwarded-Proto` with `https` if it used TLS, with the
/// listener if `tls` and otherwise with a trusted proxy that says so, `X-Forwarded-Host` with the
/// host it asked for, which a trusted proxy may tell, `X-Request-Id` with `id`, and `X-Consumer`
/// with `consumer`, the consumer that the authentication of the route found, if any.
pub(crate) fn set_forwarded(
    request: &mut RequestHeader,
    client: &Client,
    tls: bool,
    id: &RequestId,
    consumer: Option<&str>,
) -> pingora::Result<()> {
    match client.ip {
        Some(ip) => {
            let mut ipv4 = [0; 15];
            let ipv6;
            let address = match ip {
                IpAddr::V4(ip) => ipv4_text(ip, &mut ipv4),
                IpAddr::V6(ip) => {
                    ipv6 = ip.to_string();
                    ipv6.as_bytes()
                }
            };
            match &client.proxy {
                Some(proxy) => {
                    request.insert_header(&X_FORWARDED_FOR, proxy.forwarded_for.as_bytes())?;
                }
                None => request.insert_header(&X_FORWARDED_FOR, address)?,
            }
            request.insert_header(&X_REAL_IP, address)?;
        }
        None => {
            request.remove_header(X_FORWARDED_FOR.name());
            request.remove_header(X_REAL_IP.name());
        }
    }
    let proto = if client.tls(tls) { "https" } else { "http" };
    request.insert_header(&X_FORWARDED_PROTO, HeaderValue::from_static(proto))?;
    if client.proxy.is_none() || !request.headers.contains_key(X_FORWARDED_HOST.name()) {
        // The Host header, or the authority of an HTTP/2 request that has none.
        let host = match request.headers.get(http::header::HOST) {
            Some(host) => Some(host.clone()),
            None => request
                .uri
                .authority()
                .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok()),
        };
        match host {
            Some(host) => request.insert_header(&X_FORWARDED_HOST, host)?,
            None => {
                request.remove_header(X_FORWARDED_HOST.name());
            }
        }
    }
    match consumer {
        Some(consumer) => request.insert_header(&X_CONSUMER, consumer.as_bytes())?,
        None => {
            request.remove_header(X_CONSUMER.name());
        }
    }
    request.insert_header(&X_REQUEST_ID, id.as_str())
}

/// Writes `ip` into `text` and returns it; by hand, as `Display` takes several times longer.
fn ipv4_text(ip: Ipv4Addr, text: &mut [u8; 15]) -> &[u8] {
    let mut len = 0;
    for (index, octet) in ip.octets().into_iter().enumerate() {
        if index > 0 {
            text[len] = b'.';
            len += 1;
        }
        if octet >= 100 {
            text[len] = b'0' + octet / 100;
            len += 1;
        }
        if octet >= 10 {
            text[len] = b'0' + octet / 10 % 10;
            len += 1;
        }
        text[len] = b'0' + octet % 10;
        len += 1;
    }
    &text[..len]
}

/// The ID of a request: 128 unpredictable bits in lowercase hex, like `$request_id` of Nginx.
pub(crate) struct RequestId([u8; 32]);

impl RequestId {
    /// Draws a new ID: a keyed hash of a counter of the thread, taken twice for 128 bits. The
    /// standard library draws the keys from the system once per thread, so that a request does
    /// not wait for a system call, as it would with the generator of aws-lc.
    pub(crate) fn new() -> Self {
        thread_local! {
            static KEYS: RandomState = RandomState::new();
            static COUNT: Cell<u64> = const { Cell::new(0) };
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let count = COUNT.with(|count| {
            let current = count.get();
            count.set(current.wrapping_add(1));
            current
        });
        let (high, low) =
            KEYS.with(|keys| (keys.hash_one((count, 0_u8)), keys.hash_one((count, 1_u8))));
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&high.to_le_bytes());
        bytes[8..].copy_from_slice(&low.to_le_bytes());
        let mut hex = [0; 32];
        let (pairs, _) = hex.as_chunks_mut::<2>();
        for (pair, byte) in pairs.iter_mut().zip(bytes) {
            *pair = [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0xF)]];
        }
        Self(hex)
    }

    /// Returns a number made of half of the ID, as unpredictable as the ID itself.
    pub(crate) fn number(&self) -> u64 {
        let half = self.0.first_chunk::<8>().copied().unwrap_or_default();
        // Hex digits carry half their bits: spread them over the whole range.
        u64::from_le_bytes(half).wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    /// Returns the ID as text.
    pub(crate) fn as_str(&self) -> &str {
        // Hex digits are always UTF-8.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

/// The random generator of aws-lc, through the crypto provider of rustls.
pub(crate) fn random() -> &'static dyn SecureRandom {
    static RANDOM: LazyLock<&'static dyn SecureRandom> =
        LazyLock::new(|| rustls::crypto::aws_lc_rs::default_provider().secure_random);
    *RANDOM
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Proxied;

    /// Parses a name or a value of the configuration.
    fn parse<T: std::str::FromStr<Err: std::fmt::Debug>>(text: &str) -> T {
        text.parse().unwrap()
    }

    /// Removes come first, then sets, then adds, and the other headers stay.
    #[test]
    fn edits_headers_in_order() {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        request.insert_header("X-Debug", "1").unwrap();
        request.insert_header("X-Env", "dev").unwrap();
        request.insert_header("X-Tag", "a").unwrap();
        request.insert_header("Accept", "*/*").unwrap();
        let rules = HeaderRules {
            remove: vec![parse("x-debug"), parse("X-Env")],
            set: [(parse("X-Env"), parse("prod"))].into(),
            add: [(parse("X-Tag"), parse("b"))].into(),
            ..HeaderRules::default()
        };
        apply(&rules, &mut request);
        let values = |name: &str| -> Vec<&str> {
            request
                .headers
                .get_all(name)
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect()
        };
        assert!(values("x-debug").is_empty());
        assert_eq!(values("x-env"), ["prod"]);
        assert_eq!(values("x-tag"), ["a", "b"]);
        assert_eq!(values("accept"), ["*/*"]);
    }

    /// Applies `rules` to `headers`, for a request from alice for example.com/a.
    fn apply(rules: &HeaderRules, headers: &mut impl EditHeaders) {
        let mut request = RequestHeader::build("GET", b"/a", None).unwrap();
        request.insert_header("Host", "example.com").unwrap();
        let facts = Facts {
            client: &Client::default(),
            identity: None,
            tls: true,
            id: &RequestId::new(),
            consumer: Some("alice"),
            own: &[],
            regexes: &[],
        };
        HeaderEdits::new(rules)
            .unwrap()
            .apply(headers, &request, &facts)
            .unwrap();
    }

    /// Values are filled in, those that come out empty are not sent, and replacements change
    /// the values that they match, each on its own.
    #[test]
    fn fills_in_and_replaces_values() {
        let mut response = ResponseHeader::build(302, None).unwrap();
        for (name, value) in [
            ("Location", "http://app.internal:8080/login"),
            ("Set-Cookie", "a=1; Domain=app.internal; Path=/"),
            ("Set-Cookie", "b=2"),
            ("X-Client", "old"),
        ] {
            response.append_header(name, value).unwrap();
        }
        let rules: HeaderRules = serde_json::from_str(
            r#"{
                "replace": {
                    "location": {"regex": "^http://app\\.internal(:[0-9]+)?/", "with": "{scheme}://{host}/"},
                    "Set-Cookie": {"regex": "(?i)(domain=)app\\.internal", "with": "{1}{host}"},
                    "X-None": {"regex": "a", "with": "b"}
                },
                "set": {"X-Consumer": "{consumer}", "X-Client": "{client_ip}", "X-Json": "{\"a\":1}"},
                "add": {"X-Path": "{path}", "X-Empty": "{header.X-None}"}
            }"#,
        )
        .unwrap();
        apply(&rules, &mut response);
        let values = |name: &str| -> Vec<&str> {
            response
                .headers
                .get_all(name)
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect()
        };
        assert_eq!(values("location"), ["https://example.com/login"]);
        assert_eq!(
            values("set-cookie"),
            ["a=1; Domain=example.com; Path=/", "b=2"]
        );
        assert_eq!(values("x-consumer"), ["alice"]);
        assert_eq!(values("x-json"), ["{\"a\":1}"]);
        assert_eq!(values("x-path"), ["/a"]);
        for name in ["x-none", "x-client", "x-empty"] {
            assert!(values(name).is_empty(), "{name}");
        }
    }

    /// The forwarding headers replace those of the client, and the host comes from the Host
    /// header; the consumer replaces the one the client claims, or removes it.
    #[test]
    fn replaces_forwarding_headers() {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        request.insert_header("Host", "example.com:8080").unwrap();
        request.insert_header("X-Forwarded-For", "6.6.6.6").unwrap();
        request.insert_header("X-Real-IP", "6.6.6.6").unwrap();
        request.insert_header("X-Request-Id", "chosen").unwrap();
        request.insert_header("X-Consumer", "mallory").unwrap();
        let id = RequestId::new();
        let client = |ip: &str| Client {
            ip: Some(ip.parse().unwrap()),
            ..Client::default()
        };
        let ipv4 = client("10.0.0.1");
        set_forwarded(&mut request, &ipv4, true, &id, Some("alice")).unwrap();
        let value = |name: &str| request.headers[name].to_str().unwrap().to_owned();
        assert_eq!(value("x-forwarded-for"), "10.0.0.1");
        assert_eq!(value("x-real-ip"), "10.0.0.1");
        assert_eq!(value("x-forwarded-proto"), "https");
        assert_eq!(value("x-forwarded-host"), "example.com:8080");
        assert_eq!(value("x-request-id"), id.as_str());
        assert_eq!(value("x-consumer"), "alice");

        set_forwarded(&mut request, &ipv4, true, &id, None).unwrap();
        assert!(!request.headers.contains_key("x-consumer"));

        let ipv6 = client("2001:db8::1");
        set_forwarded(&mut request, &ipv6, true, &id, None).unwrap();
        assert_eq!(request.headers["x-forwarded-for"], "2001:db8::1");
        assert_eq!(request.headers["x-real-ip"], "2001:db8::1");

        set_forwarded(&mut request, &Client::default(), true, &id, None).unwrap();
        assert!(!request.headers.contains_key("x-forwarded-for"));
        assert!(!request.headers.contains_key("x-real-ip"));
    }

    /// What a trusted proxy tells about the client goes on to the upstream: the addresses it
    /// came through, whether it used TLS and the host it asked for.
    #[test]
    fn keeps_what_trusted_proxies_tell() {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        request.insert_header("Host", "internal").unwrap();
        request
            .insert_header("X-Forwarded-Host", "example.com")
            .unwrap();
        request
            .insert_header("X-Forwarded-For", "6.6.6.6, 192.0.2.1")
            .unwrap();
        request.insert_header("X-Forwarded-Proto", "https").unwrap();
        let mut client = Client {
            ip: Some("192.0.2.1".parse().unwrap()),
            port: None,
            proxy: Some(Proxied {
                ip: "10.0.0.9".parse().unwrap(),
                forwarded_for: "192.0.2.1, 10.0.0.9".into(),
                tls: Some(true),
            }),
        };
        let id = RequestId::new();
        set_forwarded(&mut request, &client, false, &id, None).unwrap();
        let value = |request: &RequestHeader, name: &str| {
            request.headers[name].to_str().unwrap().to_owned()
        };
        assert_eq!(value(&request, "x-forwarded-for"), "192.0.2.1, 10.0.0.9");
        assert_eq!(value(&request, "x-real-ip"), "192.0.2.1");
        assert_eq!(value(&request, "x-forwarded-proto"), "https");
        assert_eq!(value(&request, "x-forwarded-host"), "example.com");

        // A proxy that tells neither: what Wormway sees itself.
        request.remove_header("x-forwarded-host");
        if let Some(proxy) = &mut client.proxy {
            proxy.tls = None;
        }
        set_forwarded(&mut request, &client, false, &id, None).unwrap();
        assert_eq!(value(&request, "x-forwarded-proto"), "http");
        assert_eq!(value(&request, "x-forwarded-host"), "internal");
    }

    /// IPv4 addresses come out as `Display` writes them.
    #[test]
    fn writes_ipv4_addresses() {
        for text in [
            "0.0.0.0",
            "10.0.0.1",
            "192.168.100.9",
            "203.0.113.70",
            "255.255.255.255",
        ] {
            let ip: Ipv4Addr = text.parse().unwrap();
            assert_eq!(ipv4_text(ip, &mut [0; 15]), text.as_bytes());
        }
    }

    /// IDs are 32 lowercase hex digits and differ between requests.
    #[test]
    fn draws_request_ids() {
        let first = RequestId::new();
        let second = RequestId::new();
        assert_eq!(first.as_str().len(), 32);
        assert!(
            first
                .as_str()
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_ne!(first.as_str(), second.as_str());
    }

    /// IDs do not repeat within a thread, nor between threads, whose keys differ.
    #[test]
    fn request_ids_do_not_repeat() {
        let draw = |count: usize| -> Vec<String> {
            (0..count)
                .map(|_| RequestId::new().as_str().to_owned())
                .collect()
        };
        let mut seen: std::collections::HashSet<String> = draw(100_000).into_iter().collect();
        assert_eq!(seen.len(), 100_000);
        let threads: Vec<_> = (0..4)
            .map(|_| std::thread::spawn(move || draw(20_000)))
            .collect();
        for thread in threads {
            seen.extend(thread.join().unwrap());
        }
        assert_eq!(seen.len(), 180_000);
    }
}
