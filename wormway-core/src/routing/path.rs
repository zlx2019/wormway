//! Request paths: the normal form in which routes compare them, the rewrites of the paths sent
//! to upstreams, and the paths whose files are never sent.

use std::borrow::Cow;

use crate::config::Rewrite;

/// Bytes that a URL path holds as they are: besides letters and digits, the separators and the
/// characters that RFC 3986 allows in a path segment.
const PATH_BYTES: &[u8] = b"/-._~!$&'()*+,;=:@";

/// Returns `path` in the form that routes compare: every `%XX` decoded, `%2F` included, then
/// `.` and `..` segments resolved and repeated slashes merged, as Nginx does. A `..` above the
/// root stays at the root, and a `%` without two hex digits after it stays as it is.
///
/// Without this, `/public/../admin/` or `/admin%2Fusers` would escape the rules of a route for
/// `/admin/`. The result is bytes, since decoding may produce bytes that are not UTF-8. A path
/// that is in this form already, or that does not start with `/`, such as `*` in `OPTIONS *`,
/// comes back as it is, without copying.
pub fn normalize_path(path: &[u8]) -> Cow<'_, [u8]> {
    if !path.starts_with(b"/") || is_normal(path) {
        return Cow::Borrowed(path);
    }
    Cow::Owned(resolve(&decode(path)))
}

/// Whether `path`, which starts with `/`, needs no change: no `%`, no `.` or `..` segment and
/// no empty segment except the last one.
fn is_normal(path: &[u8]) -> bool {
    if path.contains(&b'%') {
        return false;
    }
    let mut segments = path[1..].split(|&b| b == b'/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        if segment == b"." || segment == b".." || (segment.is_empty() && !last) {
            return false;
        }
    }
    true
}

/// Decodes every `%XX` of `path`; a `%` without two hex digits after it is kept.
pub(super) fn decode(path: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(path.len());
    let mut i = 0;
    while i < path.len() {
        if path[i] == b'%'
            && let Some(high) = path.get(i + 1).and_then(hex_value)
            && let Some(low) = path.get(i + 2).and_then(hex_value)
        {
            decoded.push(high << 4 | low);
            i += 3;
        } else {
            decoded.push(path[i]);
            i += 1;
        }
    }
    decoded
}

/// Returns the value of a hex digit.
fn hex_value(digit: &u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Resolves the `.` and `..` segments of `path`, which starts with `/`, and drops its empty
/// segments. The result ends with `/` when `path` ends with `/` or with a `.` or `..` segment.
fn resolve(path: &[u8]) -> Vec<u8> {
    let mut resolved = Vec::with_capacity(path.len());
    // Whether the last segment stands for a directory, so that the result ends with "/".
    let mut directory = false;
    for segment in path[1..].split(|&b| b == b'/') {
        directory = matches!(segment, b"" | b"." | b"..");
        match segment {
            b"" | b"." => {}
            b".." => {
                let parent = resolved.iter().rposition(|&b| b == b'/').unwrap_or(0);
                resolved.truncate(parent);
            }
            _ => {
                resolved.push(b'/');
                resolved.extend_from_slice(segment);
            }
        }
    }
    if directory || resolved.is_empty() {
        resolved.push(b'/');
    }
    resolved
}

/// Returns the path that `rewrite` makes of `path`, a normalized path: `strip_prefix` removed
/// if `path` is at or below it, then `add_prefix` put in front, with one slash between the two. A
/// path stripped to nothing becomes `/`, or `add_prefix` as written. A path that does not start
/// with `/`, such as `*`, stays as it is.
pub fn rewrite_path(path: &[u8], rewrite: &Rewrite) -> Vec<u8> {
    if !path.starts_with(b"/") {
        return path.to_vec();
    }
    let rest = rewrite
        .strip_prefix
        .as_deref()
        .and_then(|prefix| below(path, prefix.as_bytes()))
        .unwrap_or(path);
    let prefix = rewrite.add_prefix.as_deref().unwrap_or_default().as_bytes();
    if rest.is_empty() {
        return if prefix.is_empty() {
            b"/".to_vec()
        } else {
            prefix.to_vec()
        };
    }
    let prefix = &prefix[..prefix
        .iter()
        .rposition(|&b| b != b'/')
        .map_or(0, |last| last + 1)];
    let rest = &rest[rest.iter().position(|&b| b != b'/').unwrap_or(rest.len())..];
    let mut rewritten = Vec::with_capacity(prefix.len() + 1 + rest.len());
    rewritten.extend_from_slice(prefix);
    rewritten.push(b'/');
    rewritten.extend_from_slice(rest);
    rewritten
}

/// Returns the rest of `path` behind `prefix`, if the prefix ends where a segment does. `/app` is
/// none of `/apple`, and none of `/app../x`, whose rest would lead out of what comes in front.
fn below<'a>(path: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let rest = path.strip_prefix(prefix)?;
    let whole = prefix.ends_with(b"/") || rest.is_empty() || rest.starts_with(b"/");
    whole.then_some(rest)
}

/// Whether `path`, encoded or not, has a segment `.` or `..`, with which it names something else
/// than it seems to.
pub fn has_dot_segments(path: &[u8]) -> bool {
    decode(path)
        .split(|&b| b == b'/')
        .any(|segment| matches!(segment, b"." | b".."))
}

/// Whether `path`, a normalized path, has a segment that starts with `.`, other than
/// `.well-known`: routes with files never send those, such as `/.git/config` or `/.env`.
pub fn is_hidden(path: &[u8]) -> bool {
    path.split(|&b| b == b'/')
        .any(|segment| segment.starts_with(b".") && segment != b".well-known")
}

/// Percent-encodes the bytes of `path` that a URL path cannot hold as they are, `%` included, so
/// that the result names exactly the bytes of `path`. Decoded slashes stay slashes.
pub fn encode_path(path: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(path.len());
    for &byte in path {
        if byte.is_ascii_alphanumeric() || PATH_BYTES.contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0xF)]));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use wormway_testing::garbled;

    use super::*;

    /// Segments that start with "." are hidden, except ".well-known".
    #[test]
    fn finds_hidden_segments() {
        for path in [
            "/.env",
            "/.git/config",
            "/a/.htpasswd",
            "/.well-known/.secret",
            "/a/.b/",
        ] {
            assert!(is_hidden(path.as_bytes()), "{path}");
        }
        for path in [
            "/",
            "/index.html",
            "/a.b/c.",
            "/.well-known/security.txt",
            "/a/.well-known/x",
        ] {
            assert!(!is_hidden(path.as_bytes()), "{path}");
        }
    }

    /// Normalizes a path given as text.
    fn normal(path: &str) -> Cow<'_, [u8]> {
        normalize_path(path.as_bytes())
    }

    /// Paths in normal form, and paths that do not start with "/", are borrowed unchanged.
    #[test]
    fn leaves_normal_paths_alone() {
        for path in [
            "/",
            "/a",
            "/a/",
            "/a/b.c",
            "/.well-known/x",
            "/a/..b",
            "/a/...",
            "*",
            "",
        ] {
            assert!(
                matches!(normal(path), Cow::Borrowed(p) if p == path.as_bytes()),
                "{path:?}"
            );
        }
    }

    /// Dot segments resolve, never above the root, and repeated slashes merge.
    #[test]
    fn resolves_dot_segments_and_slashes() {
        for (path, expected) in [
            ("//", "/"),
            ("//a//b//", "/a/b/"),
            ("/a/./b", "/a/b"),
            ("/a/.", "/a/"),
            ("/a/b/..", "/a/"),
            ("/a/..", "/"),
            ("/..", "/"),
            ("/../../a", "/a"),
            ("/public/../admin/", "/admin/"),
            ("/a/b/../../c/./d/", "/c/d/"),
        ] {
            assert_eq!(*normal(path), *expected.as_bytes(), "{path:?}");
        }
    }

    /// Whatever a request asks for, its path comes out normal, a rewrite puts it below the prefix
    /// that it adds, and nothing there leads elsewhere.
    #[test]
    fn normal_paths_lead_nowhere_else() {
        /// Whether no segment of `path` is `.` or `..`, and none but the last one is empty.
        fn leads_there(path: &[u8]) -> bool {
            let segments: Vec<&[u8]> = path[1..].split(|&b| b == b'/').collect();
            let (last, others) = segments.split_last().unwrap();
            others.iter().all(|segment| !segment.is_empty())
                && [others, &[*last]]
                    .concat()
                    .iter()
                    .all(|segment| !matches!(*segment, b"." | b".."))
        }

        let rewrite = Rewrite {
            strip_prefix: Some("/app".to_owned()),
            add_prefix: Some("/public".to_owned()),
            ..Rewrite::default()
        };
        let paths = [
            "/app/b/../c/./d//e/",
            "/app../%2e%2E/a%2Fb/%zz%",
            "/files/..%2f..%5c..",
            "/a%252e/%25/été?",
        ];
        for path in garbled(&paths, 20_000) {
            let normal = normalize_path(&path);
            if !path.starts_with(b"/") {
                assert_eq!(*normal, path);
                continue;
            }
            assert!(normal.starts_with(b"/") && leads_there(&normal), "{path:?}");
            let encoded = encode_path(&normal);
            assert_eq!(normalize_path(encoded.as_bytes()), normal, "{path:?}");
            let rewritten = rewrite_path(&normal, &rewrite);
            let below = rewritten.starts_with(b"/public") && leads_there(&rewritten);
            assert!(below, "{path:?}");
        }
    }

    /// Every escape decodes before the segments resolve, and broken escapes stay.
    #[test]
    fn decodes_escapes() {
        for (path, expected) in [
            ("/admin%2Fusers", &b"/admin/users"[..]),
            ("/admin%2fusers", b"/admin/users"),
            ("/%2e%2E/admin", b"/admin"),
            ("/a%2F..%2Fadmin", b"/admin"),
            ("/%C3%A9t%C3%A9", "/été".as_bytes()),
            ("/a%20b", b"/a b"),
            ("/a%25b", b"/a%b"),
            ("/%FF", b"/\xff"),
            ("/a%2", b"/a%2"),
            ("/a%zz", b"/a%zz"),
            ("/a%", b"/a%"),
        ] {
            assert_eq!(*normal(path), *expected, "{path:?}");
        }
    }

    /// The rewrite of `path` with `strip` and `add`, as text.
    fn rewritten(path: &str, strip: Option<&str>, add: Option<&str>) -> String {
        let rewrite = Rewrite {
            strip_prefix: strip.map(str::to_owned),
            add_prefix: add.map(str::to_owned),
            ..Rewrite::default()
        };
        String::from_utf8(rewrite_path(path.as_bytes(), &rewrite)).unwrap()
    }

    /// Prefixes are stripped and added with one slash between, and trailing slashes stay.
    #[test]
    fn rewrites_paths() {
        for (path, strip, add, expected) in [
            ("/v1/users", Some("/v1"), None, "/users"),
            ("/v1/users", Some("/v1/"), None, "/users"),
            ("/v1/users", Some("/v1"), Some("/api"), "/api/users"),
            ("/v1/users", Some("/v1/"), Some("/api/"), "/api/users"),
            ("/v1/users/", Some("/v1"), Some("/api"), "/api/users/"),
            ("/v1", Some("/v1"), None, "/"),
            ("/v1", Some("/v1"), Some("/api"), "/api"),
            ("/v1/", Some("/v1"), Some("/api"), "/api/"),
            ("/v2/users", Some("/v1"), Some("/api"), "/api/v2/users"),
            // Only whole segments go.
            ("/v10/users", Some("/v1"), None, "/v10/users"),
            ("/v1../x", Some("/v1"), Some("/api"), "/api/v1../x"),
            ("/v1../x", Some("/v1/"), None, "/v1../x"),
            ("/users", None, Some("/api"), "/api/users"),
            ("/", None, Some("/api"), "/api/"),
            ("/users", None, Some("/"), "/users"),
            ("*", Some("/v1"), Some("/api"), "*"),
        ] {
            assert_eq!(
                rewritten(path, strip, add),
                expected,
                "{path} {strip:?} {add:?}"
            );
        }
    }

    /// Dot segments are found however they are written, and dots elsewhere are none.
    #[test]
    fn finds_dot_segments() {
        for path in ["/..", "/a/./b", "../a", "/a/%2e%2E/b", "/a%2f..%2fb", "."] {
            assert!(has_dot_segments(path.as_bytes()), "{path}");
        }
        for path in ["", "/", "/a../b", "/.a/..b", "/...", "/a.b/%2e%2e%2e"] {
            assert!(!has_dot_segments(path.as_bytes()), "{path}");
        }
    }

    /// Bytes outside the path syntax are encoded, and decoding gives the same bytes back.
    #[test]
    fn encodes_paths() {
        let path = "/a b/été/?#%/~!$&'()*+,;=:@-._".as_bytes();
        let encoded = encode_path(path);
        assert_eq!(encoded, "/a%20b/%C3%A9t%C3%A9/%3F%23%25/~!$&'()*+,;=:@-._");
        assert_eq!(*normalize_path(encoded.as_bytes()), *path);
        assert_eq!(encode_path(b"/\xff\x00"), "/%FF%00");
    }
}
