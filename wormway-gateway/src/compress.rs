//! Response compression for routes with `compress = true`, through the compression module that
//! every Pingora proxy has but keeps off.
//!
//! The module picks the first algorithm of the `Accept-Encoding` of the client that it knows, and
//! compresses responses that are not encoded already. It would do so for most types; only those
//! that get much smaller are left to it.

use pingora::http::ResponseHeader;
use pingora::modules::http::compression::ResponseCompression;
use pingora::protocols::http::compression::Algorithm;
use pingora::proxy::Session;

/// Levels: the default of zlib for gzip, and levels for Brotli and zstd that compress about as
/// fast.
const LEVELS: [(Algorithm, u32); 3] = [
    (Algorithm::Gzip, 6),
    (Algorithm::Brotli, 4),
    (Algorithm::Zstd, 3),
];

/// The types of what is never compressed: streams of server-sent events, which the compressor would
/// hold back until it has enough data, and gRPC, which compresses on its own.
const STREAMS: [&str; 2] = ["text/event-stream", "application/grpc"];

/// The endings of the names of types that are written in a format for data as text.
const DATA_AS_TEXT: [&str; 4] = ["+json", "+text", "+xml", "+yaml"];

/// The types that are not named after text but are some, or get as much smaller: programs, and fonts
/// and icons that hold their content uncompressed.
const TEXT_LIKE: [&str; 21] = [
    "application/ecmascript",
    "application/graphql",
    "application/javascript",
    "application/json",
    "application/rtf",
    "application/sql",
    "application/toml",
    "application/vnd.apple.mpegurl",
    "application/vnd.ms-fontobject",
    "application/wasm",
    "application/x-javascript",
    "application/x-ndjson",
    "application/x-sh",
    "application/x-yaml",
    "application/xml",
    "application/yaml",
    "font/collection",
    "font/otf",
    "font/ttf",
    "image/vnd.microsoft.icon",
    "image/x-icon",
];

/// Turns compression on for the response of the request. It has to happen before the module
/// reads the request headers, which it does right after `early_request_filter`.
pub(crate) fn enable(session: &mut Session) {
    if let Some(module) = session
        .downstream_modules_ctx
        .get_mut::<ResponseCompression>()
    {
        for (algorithm, level) in LEVELS {
            module.adjust_algorithm_level(algorithm, level);
        }
    }
}

/// Turns compression off again for a response that stays as it is: one that would hardly get smaller,
/// a stream, or a part of the content, whose range counts uncompressed bytes.
pub(crate) fn skip_unsuitable(session: &mut Session, response: &ResponseHeader) {
    let content_type = response.headers.get(http::header::CONTENT_TYPE);
    let suitable = content_type
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_text_like);
    if suitable && response.status != http::StatusCode::PARTIAL_CONTENT {
        return;
    }
    if let Some(module) = session
        .downstream_modules_ctx
        .get_mut::<ResponseCompression>()
        && module.is_header_phase()
    {
        module.adjust_level(0);
    }
}

/// Whether a content of type `content_type`, which may have parameters, is text or gets as much
/// smaller as text does when it is compressed.
fn is_text_like(content_type: &str) -> bool {
    let (name, _) = content_type.split_once(';').unwrap_or((content_type, ""));
    let name = name.trim_ascii();
    let starts = |start: &str| {
        name.get(..start.len())
            .is_some_and(|own| own.eq_ignore_ascii_case(start))
    };
    let ends = |end: &str| {
        name.len()
            .checked_sub(end.len())
            .and_then(|at| name.get(at..))
            .is_some_and(|own| own.eq_ignore_ascii_case(end))
    };
    let is = |other: &str| name.eq_ignore_ascii_case(other);
    !STREAMS.into_iter().any(starts)
        && (starts("text/") || DATA_AS_TEXT.into_iter().any(ends) || TEXT_LIKE.into_iter().any(is))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text in the widest sense is worth it, streams and what is compressed by itself are not.
    #[test]
    fn knows_what_gets_smaller() {
        for name in [
            "text/html",
            "text/html; charset=utf-8",
            "Text/CSS;charset=utf-8",
            "application/json",
            "application/problem+json; charset=utf-8",
            "image/svg+xml",
            "application/wasm",
            "font/ttf",
        ] {
            assert!(is_text_like(name), "{name}");
        }
        for name in [
            "",
            "text",
            "text/event-stream",
            "text/event-stream; charset=utf-8",
            "application/grpc",
            "application/grpc+proto",
            "application/grpc+json",
            "application/grpc-web+json",
            "application/octet-stream",
            "application/zip",
            "application/pdf",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "font/woff2",
            "image/png",
            "video/mp4",
            "\u{e9}+json\u{e9}",
        ] {
            assert!(!is_text_like(name), "{name}");
        }
    }
}
