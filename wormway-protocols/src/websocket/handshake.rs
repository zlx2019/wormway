//! How a connection gets to speak WebSocket: a request of HTTP/1.1 that asks for it, and the answer
//! that agrees, as in section 4 of RFC 6455.

use std::sync::Arc;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::header::{
    AsHeaderName, CONNECTION, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION,
    UPGRADE,
};
use http::request::Parts;
use http::{HeaderValue, Method, Version};
use tokio::io::{AsyncRead, AsyncWrite};

use super::frames::{Header, Kind, MAX_HEADER};
use super::stream::Stream;
use crate::random;

/// What the key of a client is hashed with, for an answer that nobody gives by accident.
const SALT: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// The version that there is.
const VERSION: &str = "13";
/// How many bytes a key has.
const KEY: usize = 16;
/// The longest part of the first line of an answer that the logs get.
const MAX_REASON: usize = 100;

/// Returns what a server shows a client that has sent `key`.
fn proof(key: &str) -> String {
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, format!("{key}{SALT}").as_bytes());
    STANDARD.encode(hash)
}

/// A request of a client that wants to speak WebSocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// What proves that the server has understood it.
    proof: String,
    /// The first bytes of the client, and the header that they came in, which it wants to see
    /// again.
    early: Option<(HeaderValue, Vec<u8>)>,
}

/// Why a request does not get a connection that speaks WebSocket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It does not ask for one.
    Other,
    /// It asks for another version of it.
    Version,
    /// It makes no sense.
    Malformed,
}

impl Refusal {
    /// Returns the status to answer the request with.
    pub fn status(self) -> u16 {
        match self {
            Self::Other => 404,
            Self::Version => 426,
            Self::Malformed => 400,
        }
    }

    /// Returns the header that goes with it, if there is one: that tells which version there is.
    pub fn header(self) -> Option<(&'static str, HeaderValue)> {
        let version = ("Sec-WebSocket-Version", HeaderValue::from_static(VERSION));
        (self == Self::Version).then_some(version)
    }

    /// Returns why, for the logs.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Other => "no request for WebSocket",
            Self::Version => "unknown version of WebSocket",
            Self::Malformed => "malformed request for WebSocket",
        }
    }
}

impl Asked {
    /// Reads what `request` asks for.
    pub fn read(request: &Parts) -> Result<Self, Refusal> {
        let asks = lists(request, CONNECTION, "upgrade") && lists(request, UPGRADE, "websocket");
        if request.version != Version::HTTP_11 || !asks {
            return Err(Refusal::Other);
        }
        if request.method != Method::GET {
            return Err(Refusal::Malformed);
        }
        match header(request, SEC_WEBSOCKET_VERSION) {
            Some(VERSION) => {}
            Some(_) => return Err(Refusal::Version),
            None => return Err(Refusal::Malformed),
        }
        let key = header(request, SEC_WEBSOCKET_KEY).filter(|key| {
            let key = STANDARD.decode(key);
            key.is_ok_and(|key| key.len() == KEY)
        });
        let early = request.headers.get(SEC_WEBSOCKET_PROTOCOL);
        Ok(Self {
            proof: proof(key.ok_or(Refusal::Malformed)?),
            early: early.and_then(|value| Some((value.clone(), read_early(value)?))),
        })
    }

    /// Returns the headers of the answer, which has status 101.
    pub fn answer(&self) -> impl Iterator<Item = (&'static str, HeaderValue)> {
        // Base64 can always be in a header.
        let proof = HeaderValue::from_str(&self.proof).ok();
        let early = self.early.as_ref().map(|(value, _)| value.clone());
        [
            ("Upgrade", Some(HeaderValue::from_static("websocket"))),
            ("Connection", Some(HeaderValue::from_static("Upgrade"))),
            ("Sec-WebSocket-Accept", proof),
            ("Sec-WebSocket-Protocol", early),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
    }

    /// Speaks WebSocket over `inner` now that the answer is out. The client has sent `received`
    /// behind its request.
    pub fn speak<S: AsyncRead + AsyncWrite + Unpin>(self, inner: S, received: &[u8]) -> Stream<S> {
        let early = self.early.map(|(_, early)| early).unwrap_or_default();
        if early.is_empty() {
            return Stream::of_client(inner, received.to_vec());
        }
        // As if they had come in the first frame, with a mask that changes nothing.
        let header = Header {
            kind: Kind::Data,
            length: early.len() as u64,
            mask: Some([0; 4]),
        };
        let mut room = [0; MAX_HEADER];
        let length = header.write(&mut room);
        Stream::of_client(inner, [&room[..length], &early, received].concat())
    }
}

/// Whether the headers called `name` of `request`, which are lists, have `token` among them.
fn lists(request: &Parts, name: impl AsHeaderName, token: &str) -> bool {
    let values = request.headers.get_all(name).iter();
    let mut tokens = values
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','));
    tokens.any(|value| value.trim().eq_ignore_ascii_case(token))
}

/// Returns the header called `name` of `request`, if it is text.
fn header(request: &Parts, name: impl AsHeaderName) -> Option<&str> {
    request.headers.get(name)?.to_str().ok()
}

/// Returns the bytes that `value` stands for, unless it is the name of a protocol. They are in
/// Base64, which some write in one way and some in another.
fn read_early(value: &HeaderValue) -> Option<Vec<u8>> {
    let digits = value.as_bytes().iter().filter(|digit| **digit != b'=');
    let digits = digits.map(|digit| match digit {
        b'+' => b'-',
        b'/' => b'_',
        digit => *digit,
    });
    let early = URL_SAFE_NO_PAD.decode(digits.collect::<Vec<_>>()).ok()?;
    (!early.is_empty()).then_some(early)
}

/// What a client asks a server for, the same for each of its connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The request without its last headers, which are others every time.
    request: Arc<str>,
    /// How many bytes may go with it.
    pub(super) early_data: usize,
}

impl Target {
    /// Asks for `path`, which may have a query, at `host`, which has a port if that is not the
    /// usual one, with more `headers`. All of these have to be such that they can stand in a
    /// request. Up to `early_data` bytes go with it, which the server has to know about.
    pub fn new<'a>(
        host: &str,
        path: &str,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
        early_data: usize,
    ) -> Self {
        let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n");
        request.push_str(&format!("Sec-WebSocket-Version: {VERSION}\r\n"));
        Self {
            request: request.into(),
            early_data,
        }
    }

    /// Returns a request that `early` bytes go with, and what the answer has to show.
    pub(super) fn ask(&self, early: &[u8]) -> (Vec<u8>, Expected) {
        let mut key = [0; KEY];
        // It only has to be another one every time.
        let _ = random::fill(&mut key);
        let key = STANDARD.encode(key);
        let mut request = format!("{}Sec-WebSocket-Key: {key}\r\n", self.request);
        if !early.is_empty() {
            request.push_str("Sec-WebSocket-Protocol: ");
            URL_SAFE_NO_PAD.encode_string(early, &mut request);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        (request.into_bytes(), Expected(proof(&key)))
    }
}

/// What the answer to a request has to show.
#[derive(Debug)]
pub(super) struct Expected(String);

impl Expected {
    /// Returns what is wrong with an answer that starts with `head`, up to its empty line, if
    /// something is.
    pub(super) fn problem(&self, head: &[u8]) -> Option<String> {
        let head = String::from_utf8_lossy(head);
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or_default();
        let version = first.strip_prefix("HTTP/1.");
        let status = version.and_then(|rest| Some(rest.split_once(' ')?.1.trim()));
        let Some(status) = status else {
            return Some("the server does not speak HTTP/1.1".to_owned());
        };
        if status.split(' ').next() != Some("101") {
            let status: String = status.chars().take(MAX_REASON).collect();
            return Some(format!("the server says: {status}"));
        }
        let mut headers = lines.filter_map(|line| line.split_once(':'));
        let shows = headers.any(|(name, value)| {
            name.eq_ignore_ascii_case("sec-websocket-accept") && value.trim() == self.0
        });
        (!shows).then(|| "the server has not agreed to WebSocket".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use http::Request;

    use super::*;

    /// The key of the example in RFC 6455.
    const SAMPLE: &str = "dGhlIHNhbXBsZSBub25jZQ==";

    /// A request with `headers` in place of those that a client sends, or besides them.
    fn request(headers: &[(&'static str, &str)]) -> Parts {
        let (mut parts, ()) = Request::get("/chat").body(()).unwrap().into_parts();
        for (name, value) in [
            ("host", "example.com"),
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "WebSocket"),
            ("sec-websocket-version", VERSION),
            ("sec-websocket-key", SAMPLE),
        ]
        .iter()
        .chain(headers)
        {
            parts.headers.insert(*name, value.parse().unwrap());
        }
        parts
    }

    /// The answer proves that the request was understood, as in the example of RFC 6455.
    #[test]
    fn answers_requests() {
        let asked = Asked::read(&request(&[])).unwrap();
        let answer: Vec<_> = asked.answer().collect();
        let expected = [
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        ];
        let expected = expected.map(|(name, value)| (name, HeaderValue::from_static(value)));
        assert_eq!(answer, expected);
    }

    /// Only what asks for this version in the right way gets a connection. Others hear what is
    /// wrong, or nothing if they want something else.
    #[test]
    fn refuses_other_requests() {
        let refused = |parts: &Parts| Asked::read(parts).unwrap_err();
        for headers in [
            [("connection", "keep-alive")],
            [("upgrade", "h2c")],
            [("connection", "upgrades")],
        ] {
            assert_eq!(refused(&request(&headers)), Refusal::Other, "{headers:?}");
        }
        let mut old = request(&[]);
        old.version = Version::HTTP_10;
        assert_eq!(refused(&old), Refusal::Other);
        for version in ["8", "14", "13, 8"] {
            let parts = request(&[("sec-websocket-version", version)]);
            assert_eq!(refused(&parts), Refusal::Version, "{version}");
        }
        for key in ["", "c2hvcnQ=", "dGhlIHNhbXBsZSBub25jZQ", "?"] {
            let parts = request(&[("sec-websocket-key", key)]);
            assert_eq!(refused(&parts), Refusal::Malformed, "{key}");
        }
        for missing in ["sec-websocket-key", "sec-websocket-version"] {
            let mut parts = request(&[]);
            parts.headers.remove(missing);
            assert_eq!(refused(&parts), Refusal::Malformed, "{missing}");
        }
        let mut post = request(&[]);
        post.method = Method::POST;
        assert_eq!(refused(&post), Refusal::Malformed);
        let refusals = [Refusal::Other, Refusal::Version, Refusal::Malformed];
        assert_eq!(refusals.map(Refusal::status), [404, 426, 400]);
        let version = ("Sec-WebSocket-Version", HeaderValue::from_static("13"));
        assert_eq!(refusals.map(Refusal::header), [None, Some(version), None]);
    }

    /// Bytes that come with the request are read however they are written, and the client sees the
    /// header again, but not a protocol that nobody knows.
    #[test]
    fn takes_early_data() {
        let read = |value: &str| {
            let asked = Asked::read(&request(&[("sec-websocket-protocol", value)])).unwrap();
            let shown = asked.answer().find(|(name, _)| name.ends_with("Protocol"));
            let shown = shown.map(|(_, shown)| shown.to_str().unwrap().to_owned());
            (asked.early.map(|(_, early)| early), shown)
        };
        for value in ["-_-_AQ", "+/+/AQ==", "-_-_AQ=="] {
            let early = vec![0xfb, 0xff, 0xbf, 0x01];
            assert_eq!(read(value), (Some(early), Some(value.to_owned())));
        }
        for value in ["", "v1.chat.example", "AQID, BQ", "A"] {
            assert_eq!(read(value), (None, None), "{value}");
        }
    }

    /// Requests have what they are to have, and another key every time.
    #[test]
    fn asks_servers() {
        let headers = [("User-Agent", "Test/1.0"), ("X-Pass", "a b")];
        let target = Target::new("example.com:8443", "/chat?id=1", headers, 0);
        let (first, expected) = target.ask(b"");
        let first = String::from_utf8(first).unwrap();
        let (start, key) = first.split_once("Sec-WebSocket-Key: ").unwrap();
        assert_eq!(
            start,
            "GET /chat?id=1 HTTP/1.1\r\nHost: example.com:8443\r\nUser-Agent: Test/1.0\r\n\
             X-Pass: a b\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n"
        );
        let key = key.strip_suffix("\r\n\r\n").unwrap();
        assert_eq!(STANDARD.decode(key).unwrap().len(), KEY);
        assert_eq!(expected.0, proof(key));

        let (second, _) = target.ask(&[0xfb, 0xff, 0xbf, 0x01]);
        let second = String::from_utf8(second).unwrap();
        assert!(!second.contains(key), "{second}");
        assert!(second.ends_with("\r\nSec-WebSocket-Protocol: -_-_AQ\r\n\r\n"));
    }

    /// Only an answer that shows the right proof is one to go on with. The others tell why not.
    #[test]
    fn checks_answers() {
        let expected = Expected(proof(SAMPLE));
        let agreed = "HTTP/1.1 101 Switching Protocols\r\nX: y\r\n\
                      sec-websocket-accept:s3pPLMBiTxaQ9kYGzzhZRbK+xOo= ";
        assert_eq!(expected.problem(agreed.as_bytes()), None);
        let long = format!("HTTP/1.1 500 {}", "x".repeat(200));
        let short = format!("the server says: 500 {}", "x".repeat(MAX_REASON - 4));
        for (answer, problem) in [
            (
                &*agreed.to_ascii_uppercase(),
                "the server has not agreed to WebSocket",
            ),
            (
                "HTTP/1.1 101 Switching Protocols",
                "the server has not agreed to WebSocket",
            ),
            (
                "HTTP/1.1 404 Not Found\r\nX: y",
                "the server says: 404 Not Found",
            ),
            ("HTTP/1.0 403", "the server says: 403"),
            (&long, &short),
            ("HTTP/1.1", "the server does not speak HTTP/1.1"),
            ("SSH-2.0-OpenSSH", "the server does not speak HTTP/1.1"),
        ] {
            let said = expected.problem(answer.as_bytes());
            assert_eq!(said.as_deref(), Some(problem), "{answer}");
        }
    }
}
