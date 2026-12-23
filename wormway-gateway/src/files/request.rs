//! What a request asks of a file: its path, its conditions (RFC 9110 §13), the range it wants
//! (§14) and the codings it accepts. The answers depend on the file, so they come once it is
//! open.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::HeaderMap;
use http::header::{
    ACCEPT_ENCODING, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE,
    RANGE,
};
use pingora::http::{Method, RequestHeader};
use wormway_core::routing::normalize_path;

/// The last time an HTTP date can name: the end of the year 9999.
const LAST_DATE: Duration = Duration::from_secs(253_402_300_799);

/// What a request asks of a file.
pub(super) struct Ask {
    /// The path of the file under the root: the normalized path of the request, rewritten.
    pub(super) path: Vec<u8>,
    /// Whether the path of the request ends with `/`, so that it names a directory.
    pub(super) slash: bool,
    /// Whether the request is a HEAD request, which gets no content.
    pub(super) head: bool,
    /// The conditions on the file.
    pub(super) conditions: Conditions,
    /// The range wanted by a GET request; other methods get no ranges.
    pub(super) range: Option<RangeHeaders>,
    /// Whether the client accepts each of [`Coding::ALL`].
    pub(super) codings: [bool; 3],
}

impl Ask {
    /// Reads what `request`, a GET or HEAD request, asks, with `rewritten` in place of its path
    /// if set. The codings are read only if the route sends copies compressed ahead of time.
    pub(super) fn new(
        request: &RequestHeader,
        rewritten: Option<Vec<u8>>,
        precompressed: bool,
    ) -> Self {
        let normal = normalize_path(request.uri.path().as_bytes());
        let slash = normal.ends_with(b"/");
        let path = rewritten.unwrap_or_else(|| normal.into_owned());
        let headers = &request.headers;
        let head = request.method == Method::HEAD;
        let range = match headers.get(RANGE) {
            Some(range) if !head => Some(RangeHeaders {
                range: range.as_bytes().into(),
                if_range: headers.get(IF_RANGE).map(|value| value.as_bytes().into()),
            }),
            _ => None,
        };
        let codings = match headers.get(ACCEPT_ENCODING) {
            Some(accepted) if precompressed => {
                Coding::ALL.map(|coding| accepts(accepted.as_bytes(), coding.name()))
            }
            _ => [false; 3],
        };
        Self {
            path,
            slash,
            head,
            conditions: Conditions::new(headers),
            range,
            codings,
        }
    }

    /// Returns the codings the client accepts, in order of preference.
    pub(super) fn codings(&self) -> impl Iterator<Item = Coding> + '_ {
        Coding::ALL
            .into_iter()
            .zip(self.codings)
            .filter_map(|(coding, accepted)| accepted.then_some(coding))
    }
}

/// The headers of a request for part of a file.
pub(super) struct RangeHeaders {
    /// `Range`.
    range: Box<[u8]>,
    /// `If-Range`: send the part only if the file is still the one it names.
    if_range: Option<Box<[u8]>>,
}

/// A coding of the copies of files compressed ahead of time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Coding {
    /// Brotli, in `.br` files.
    Brotli,
    /// Zstandard, in `.zst` files.
    Zstd,
    /// Gzip, in `.gz` files.
    Gzip,
}

impl Coding {
    /// Every coding, in order of preference: the smallest copies first.
    pub(super) const ALL: [Self; 3] = [Self::Brotli, Self::Zstd, Self::Gzip];

    /// Returns the name of the coding in `Accept-Encoding` and `Content-Encoding`.
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Brotli => "br",
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
        }
    }

    /// Returns the extension that the copy adds to the name of the file.
    pub(super) fn extension(self) -> &'static str {
        match self {
            Self::Brotli => "br",
            Self::Zstd => "zst",
            Self::Gzip => "gz",
        }
    }
}

/// Whether the `Accept-Encoding` value `accepted` accepts `coding`: named with a weight above
/// zero, or not named while `*` has one. `x-gzip` stands for `gzip`.
fn accepts(accepted: &[u8], coding: &str) -> bool {
    let mut any = false;
    for item in accepted.split(|&b| b == b',') {
        let mut parts = item.split(|&b| b == b';');
        let name = parts.next().unwrap_or_default().trim_ascii();
        let weighted = parts.all(|parameter| !is_zero_weight(parameter.trim_ascii()));
        let named = name.eq_ignore_ascii_case(coding.as_bytes())
            || (coding == "gzip" && name.eq_ignore_ascii_case(b"x-gzip"));
        if named {
            return weighted;
        }
        if name == b"*" {
            any = weighted;
        }
    }
    any
}

/// Whether `parameter`, of an item of `Accept-Encoding`, is a weight of zero, such as `q=0` or
/// `q=0.000`.
fn is_zero_weight(parameter: &[u8]) -> bool {
    let Some((name, value)) = parameter.split_first_chunk::<2>() else {
        return false;
    };
    name.eq_ignore_ascii_case(b"q=")
        && value.first() == Some(&b'0')
        && value[1..].iter().all(|&b| b == b'.' || b == b'0')
}

/// The validators of a file: its entity tag and the time it changed, as HTTP sends them.
pub(super) struct Validators {
    /// The strong entity tag, in quotes.
    pub(super) tag: String,
    /// The time of the last change, in whole seconds.
    pub(super) modified: SystemTime,
}

impl Validators {
    /// Returns the validators of a file of `len` bytes that changed at `modified`, compressed
    /// ahead of time in `coding` if it is a copy, or `None` for a time that HTTP cannot send.
    pub(super) fn new(modified: SystemTime, len: u64, coding: Option<Coding>) -> Option<Self> {
        let since = modified.duration_since(UNIX_EPOCH).ok()?;
        if since > LAST_DATE {
            return None;
        }
        // Nanoseconds, so that a file written twice within a second gets a new tag; a copy
        // gets the name of its coding, so that its tag differs from those of the others.
        let tag = match coding {
            None => format!("\"{:x}-{len:x}\"", since.as_nanos()),
            Some(coding) => format!("\"{:x}-{len:x}-{}\"", since.as_nanos(), coding.name()),
        };
        Some(Self {
            tag,
            modified: UNIX_EPOCH + Duration::from_secs(since.as_secs()),
        })
    }

    /// Returns `Last-Modified`.
    pub(super) fn last_modified(&self) -> String {
        httpdate::fmt_http_date(self.modified)
    }
}

/// What the conditions of a request decide.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Send the file.
    Send,
    /// The client has the file already: 304.
    NotModified,
    /// A condition is false: 412.
    Failed,
}

/// The conditions of a request on the file.
#[derive(Default)]
pub(super) struct Conditions {
    /// `If-Match`.
    if_match: Option<Box<[u8]>>,
    /// `If-Unmodified-Since`, if it is a date.
    if_unmodified_since: Option<SystemTime>,
    /// `If-None-Match`.
    if_none_match: Option<Box<[u8]>>,
    /// `If-Modified-Since`, if it is a date.
    if_modified_since: Option<SystemTime>,
}

impl Conditions {
    /// Reads the conditions in `headers`. Dates that do not parse count as absent, as RFC 9110
    /// asks.
    fn new(headers: &HeaderMap) -> Self {
        let tags = |name| {
            headers
                .get(name)
                .map(|value: &http::HeaderValue| value.as_bytes().into())
        };
        let date = |name| {
            headers
                .get(name)
                .and_then(|value: &http::HeaderValue| http_date(value.as_bytes()))
        };
        Self {
            if_match: tags(IF_MATCH),
            if_unmodified_since: date(IF_UNMODIFIED_SINCE),
            if_none_match: tags(IF_NONE_MATCH),
            if_modified_since: date(IF_MODIFIED_SINCE),
        }
    }

    /// Decides on a file with `validators`, in the order of RFC 9110 §13.2.2. A file without
    /// validators passes `If-Match: *` and fails the other tags.
    pub(super) fn check(&self, validators: Option<&Validators>) -> Verdict {
        let tag = validators.map(|validators| validators.tag.as_bytes());
        let modified = validators.map(|validators| validators.modified);
        if let Some(wanted) = &self.if_match {
            if !matches_any(wanted, tag, Comparison::Strong) {
                return Verdict::Failed;
            }
        } else if let (Some(since), Some(modified)) = (self.if_unmodified_since, modified)
            && modified > since
        {
            return Verdict::Failed;
        }
        if let Some(unwanted) = &self.if_none_match {
            if matches_any(unwanted, tag, Comparison::Weak) {
                return Verdict::NotModified;
            }
        } else if let (Some(since), Some(modified)) = (self.if_modified_since, modified)
            && modified <= since
        {
            return Verdict::NotModified;
        }
        Verdict::Send
    }
}

/// How entity tags compare (RFC 9110 §8.8.3.2).
#[derive(Clone, Copy)]
enum Comparison {
    /// Neither tag is weak and the two are the same.
    Strong,
    /// The two are the same once `W/` is left aside.
    Weak,
}

/// Whether `list`, the value of `If-Match` or `If-None-Match`, is `*` or names `tag`, the tag
/// of the file if it has one. A list that does not parse names nothing after the error.
fn matches_any(list: &[u8], tag: Option<&[u8]>, comparison: Comparison) -> bool {
    if list.trim_ascii() == b"*" {
        return true;
    }
    let Some(tag) = tag else {
        return false;
    };
    let mut rest = list;
    loop {
        rest = rest.trim_ascii_start();
        if let Some(after) = rest.strip_prefix(b",") {
            rest = after;
            continue;
        }
        if rest.is_empty() {
            return false;
        }
        let (weak, quoted) = match rest.strip_prefix(b"W/") {
            Some(quoted) => (true, quoted),
            None => (false, rest),
        };
        // The tag ends at its second quote: commas may stand inside it.
        let Some(end) = quoted
            .strip_prefix(b"\"")
            .and_then(|inside| inside.iter().position(|&b| b == b'"'))
        else {
            return false;
        };
        let candidate = &quoted[..end + 2];
        let same = candidate == tag;
        match comparison {
            Comparison::Strong if same && !weak => return true,
            Comparison::Weak if same => return true,
            _ => {}
        }
        rest = &quoted[end + 2..];
    }
}

/// Parses an HTTP date, in any of the three forms of RFC 9110 §5.6.7.
fn http_date(value: &[u8]) -> Option<SystemTime> {
    httpdate::parse_http_date(std::str::from_utf8(value).ok()?).ok()
}

/// The part of a file that a request gets.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Span {
    /// All of it: 200.
    Whole,
    /// The bytes from the first to the last, both included: 206.
    Part(u64, u64),
    /// A range outside the file, or one that does not parse: 416.
    Unsatisfiable,
}

/// Returns the part of a file of `len` bytes with `validators` that `range`, the `Range` and
/// `If-Range` headers of a GET request, asks for. A range with a unit other than bytes, more
/// than one range, and an `If-Range` that the file does not match get the whole file, as RFC
/// 9110 allows.
pub(super) fn span(
    range: Option<&RangeHeaders>,
    validators: Option<&Validators>,
    len: u64,
) -> Span {
    let Some(RangeHeaders { range, if_range }) = range else {
        return Span::Whole;
    };
    if let Some(if_range) = if_range
        && !still_matches(if_range, validators)
    {
        return Span::Whole;
    }
    let Some(set) = strip_prefix_ignore_case(range.trim_ascii(), b"bytes=") else {
        return Span::Whole;
    };
    let mut specs = set
        .split(|&b| b == b',')
        .map(<[u8]>::trim_ascii)
        .filter(|spec| !spec.is_empty());
    match (specs.next(), specs.next()) {
        (Some(spec), None) => part(spec, len),
        (Some(_), Some(_)) => Span::Whole,
        (None, _) => Span::Unsatisfiable,
    }
}

/// Whether `if_range` names the file as it is: its strong entity tag, or exactly the time it
/// changed.
fn still_matches(if_range: &[u8], validators: Option<&Validators>) -> bool {
    let Some(validators) = validators else {
        return false;
    };
    let if_range = if_range.trim_ascii();
    if if_range.starts_with(b"\"") || if_range.starts_with(b"W/") {
        return if_range == validators.tag.as_bytes();
    }
    http_date(if_range) == Some(validators.modified)
}

/// Returns `text` without `prefix`, which is compared whatever its case.
fn strip_prefix_ignore_case<'a>(text: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (start, rest) = text.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// Returns the part of a file of `len` bytes that `spec`, one range of bytes, names:
/// `first-last`, `first-` or `-suffix`.
fn part(spec: &[u8], len: u64) -> Span {
    let Some(dash) = spec.iter().position(|&b| b == b'-') else {
        return Span::Unsatisfiable;
    };
    let (first, last) = (spec[..dash].trim_ascii(), spec[dash + 1..].trim_ascii());
    if first.is_empty() {
        // The last `suffix` bytes.
        return match number(last) {
            Some(suffix) if suffix > 0 && len > 0 => {
                Span::Part(len.saturating_sub(suffix), len - 1)
            }
            _ => Span::Unsatisfiable,
        };
    }
    let Some(first) = number(first) else {
        return Span::Unsatisfiable;
    };
    let last = if last.is_empty() {
        u64::MAX
    } else {
        match number(last) {
            Some(last) if last >= first => last,
            _ => return Span::Unsatisfiable,
        }
    };
    if first >= len {
        return Span::Unsatisfiable;
    }
    Span::Part(first, last.min(len - 1))
}

/// Parses a decimal number; one too large for 64 bits counts as the largest.
fn number(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        digits
            .iter()
            .try_fold(0_u64, |n, &digit| {
                n.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
            })
            .unwrap_or(u64::MAX),
    )
}

#[cfg(test)]
mod tests {
    use wormway_testing::garbled;

    use super::*;

    /// The validators of a file of 1000 bytes changed at 1000.5 seconds after the epoch.
    fn validators() -> Validators {
        Validators::new(UNIX_EPOCH + Duration::from_millis(1_000_500), 1000, None).unwrap()
    }

    /// The conditions of `headers`, given as pairs.
    fn conditions(headers: &[(&str, &str)]) -> Conditions {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.insert(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        Conditions::new(&map)
    }

    /// The span that a `Range`, and maybe an `If-Range`, asks of a file of `len` bytes with
    /// [`validators`].
    fn span_of(range: &str, if_range: Option<&str>, len: u64) -> Span {
        let headers = RangeHeaders {
            range: range.as_bytes().into(),
            if_range: if_range.map(|value| value.as_bytes().into()),
        };
        span(Some(&headers), Some(&validators()), len)
    }

    /// Tags use nanoseconds and the length in hex, with the coding of a copy; the date is in
    /// whole seconds.
    #[test]
    fn makes_validators() {
        let file = validators();
        assert_eq!(file.tag, "\"e8f2727500-3e8\"");
        assert_eq!(file.last_modified(), "Thu, 01 Jan 1970 00:16:40 GMT");
        let copy = Validators::new(UNIX_EPOCH, 7, Some(Coding::Brotli)).unwrap();
        assert_eq!(copy.tag, "\"0-7-br\"");
        assert!(Validators::new(UNIX_EPOCH - Duration::from_secs(1), 7, None).is_none());
        assert!(
            Validators::new(UNIX_EPOCH + LAST_DATE + Duration::from_secs(1), 7, None).is_none()
        );
    }

    /// `If-Match` and `If-Unmodified-Since` fail the request with 412, `If-None-Match` and
    /// `If-Modified-Since` answer it with 304; the tags come before the dates.
    #[test]
    fn checks_conditions() {
        let file = validators();
        let tag = file.tag.as_str();
        let weak = format!("W/{tag}");
        let listed = format!("\"x\", {tag}");
        let quoted_comma = format!("\"a,b\", {tag}");
        let cases: [(&[(&str, &str)], Verdict); 14] = [
            (&[], Verdict::Send),
            (&[("if-match", "*")], Verdict::Send),
            (&[("if-match", &listed)], Verdict::Send),
            (&[("if-match", &weak)], Verdict::Failed),
            (&[("if-match", "\"x\"")], Verdict::Failed),
            (
                &[("if-unmodified-since", "Thu, 01 Jan 1970 00:16:40 GMT")],
                Verdict::Send,
            ),
            (
                &[("if-unmodified-since", "Thu, 01 Jan 1970 00:16:39 GMT")],
                Verdict::Failed,
            ),
            (&[("if-none-match", &weak)], Verdict::NotModified),
            (&[("if-none-match", &quoted_comma)], Verdict::NotModified),
            (&[("if-none-match", "*")], Verdict::NotModified),
            (&[("if-none-match", "\"x\"")], Verdict::Send),
            // The tag decides, not the date.
            (
                &[
                    ("if-none-match", "\"x\""),
                    ("if-modified-since", "Thu, 01 Jan 1970 00:16:40 GMT"),
                ],
                Verdict::Send,
            ),
            (
                &[("if-modified-since", "Thursday, 01-Jan-70 00:16:40 GMT")],
                Verdict::NotModified,
            ),
            (
                &[("if-modified-since", "Thu, 01 Jan 1970 00:16:39 GMT")],
                Verdict::Send,
            ),
        ];
        for (headers, verdict) in cases {
            assert_eq!(
                conditions(headers).check(Some(&file)),
                verdict,
                "{headers:?}"
            );
        }
        assert_eq!(
            conditions(&[("if-modified-since", "yesterday")]).check(Some(&file)),
            Verdict::Send
        );
        assert_eq!(conditions(&[("if-match", "*")]).check(None), Verdict::Send);
        assert_eq!(
            conditions(&[("if-none-match", tag)]).check(None),
            Verdict::Send
        );
    }

    /// One range of bytes gets that part, clamped to the file; more than one, another unit or
    /// a stale `If-Range` get the whole file; the rest is unsatisfiable.
    #[test]
    fn reads_ranges() {
        let file = validators();
        let date = file.last_modified();
        let cases = [
            ("bytes=0-99", None, Span::Part(0, 99)),
            ("bytes=900-", None, Span::Part(900, 999)),
            ("bytes=-100", None, Span::Part(900, 999)),
            ("bytes=-5000", None, Span::Part(0, 999)),
            (
                "bytes=990-99999999999999999999999",
                None,
                Span::Part(990, 999),
            ),
            ("Bytes=1-1 ,", None, Span::Part(1, 1)),
            ("bytes = 1-1", None, Span::Whole),
            ("bytes=0-1, 5-6", None, Span::Whole),
            ("items=0-1", None, Span::Whole),
            ("bytes=0-1", Some(file.tag.as_str()), Span::Part(0, 1)),
            ("bytes=0-1", Some(date.as_str()), Span::Part(0, 1)),
            ("bytes=0-1", Some("\"stale\""), Span::Whole),
            (
                "bytes=0-1",
                Some("Thu, 01 Jan 1970 00:16:41 GMT"),
                Span::Whole,
            ),
            ("bytes=1000-", None, Span::Unsatisfiable),
            ("bytes=5-4", None, Span::Unsatisfiable),
            ("bytes=-0", None, Span::Unsatisfiable),
            ("bytes=a-b", None, Span::Unsatisfiable),
            ("bytes=", None, Span::Unsatisfiable),
            ("bytes=5", None, Span::Unsatisfiable),
        ];
        for (range, if_range, expected) in cases {
            assert_eq!(
                span_of(range, if_range, 1000),
                expected,
                "{range} {if_range:?}"
            );
        }
        let weak = format!("W/{}", file.tag);
        assert_eq!(span_of("bytes=0-1", Some(&weak), 1000), Span::Whole);
        assert_eq!(span_of("bytes=-1", None, 0), Span::Unsatisfiable);
        assert_eq!(span(None, Some(&file), 1000), Span::Whole);
    }

    /// Whatever the headers hold, a part is one of the file.
    #[test]
    fn puts_up_with_any_header() {
        let values = [
            "bytes=0-499",
            "Bytes = -500, 0-0",
            "bytes=18446744073709551615-",
            "W/\"a\", \"3e8-3e8\"",
            "gzip;q=0.5, *;q=0.000, br",
            "Thu, 01 Jan 1970 00:16:40 GMT",
        ];
        for value in garbled(&values, 20_000) {
            for len in [0, 1, 1000, u64::MAX] {
                let range = RangeHeaders {
                    range: value.clone().into(),
                    if_range: None,
                };
                if let Span::Part(first, last) = span(Some(&range), None, len) {
                    assert!(first <= last && last < len, "{value:?} {len}");
                }
            }
            still_matches(&value, Some(&validators()));
            matches_any(&value, Some(b"\"3e8-3e8\""), Comparison::Strong);
            accepts(&value, "gzip");
        }
    }

    /// Codings count when named with a weight above zero, or through `*`.
    #[test]
    fn reads_accepted_codings() {
        let cases: [(&str, [bool; 3]); 7] = [
            ("gzip, deflate, br, zstd", [true, true, true]),
            ("GZIP", [false, false, true]),
            ("br;q=0, gzip;q=0.5", [false, false, true]),
            ("x-gzip", [false, false, true]),
            ("*", [true, true, true]),
            ("*;q=0.1, zstd;q=0.000", [true, false, true]),
            ("identity", [false, false, false]),
        ];
        for (accepted, expected) in cases {
            let found = Coding::ALL.map(|coding| accepts(accepted.as_bytes(), coding.name()));
            assert_eq!(found, expected, "{accepted}");
        }
    }
}
