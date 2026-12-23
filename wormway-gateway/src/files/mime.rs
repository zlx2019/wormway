//! Media types of files, from their extensions: those of the `mime.types` of Nginx that the web
//! still uses, and the newer ones it lacks. Text is UTF-8.

use std::path::Path;

/// The type of files whose extension is not in the table.
const UNKNOWN: &str = "application/octet-stream";

/// The longest extension in the table, in bytes.
const LONGEST: usize = 11;

/// Returns the media type of the file at `path`, from its extension, whatever its case.
pub(crate) fn content_type(path: &Path) -> &'static str {
    let Some(extension) = path.extension().and_then(|extension| extension.to_str()) else {
        return UNKNOWN;
    };
    let mut lower = [0; LONGEST];
    let Some(lower) = lower.get_mut(..extension.len()) else {
        return UNKNOWN;
    };
    lower.copy_from_slice(extension.as_bytes());
    lower.make_ascii_lowercase();
    std::str::from_utf8(lower).map_or(UNKNOWN, by_extension)
}

/// Returns the media type of `extension`, in lower case.
fn by_extension(extension: &str) -> &'static str {
    match extension {
        // Pages, styles, scripts and data.
        "html" | "htm" | "shtml" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" | "cjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "jsonld" => "application/ld+json",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        "xml" => "text/xml; charset=utf-8",
        "xhtml" => "application/xhtml+xml",
        "atom" => "application/atom+xml",
        "rss" => "application/rss+xml",
        "txt" => "text/plain; charset=utf-8",
        "md" | "markdown" => "text/markdown; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "ics" => "text/calendar; charset=utf-8",
        "vtt" => "text/vtt; charset=utf-8",
        "yaml" | "yml" => "application/yaml",
        "toml" => "application/toml",
        // Images.
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "gif" => "image/gif",
        "heic" => "image/heic",
        "heif" => "image/heif",
        "ico" => "image/x-icon",
        "jpeg" | "jpg" => "image/jpeg",
        "jxl" => "image/jxl",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "tif" | "tiff" => "image/tiff",
        "webp" => "image/webp",
        // Fonts.
        "eot" => "application/vnd.ms-fontobject",
        "otf" => "font/otf",
        "ttf" => "font/ttf",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        // Audio.
        "aac" => "audio/aac",
        "flac" => "audio/flac",
        "m4a" => "audio/mp4",
        "mid" | "midi" => "audio/midi",
        "mp3" => "audio/mpeg",
        "oga" | "ogg" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "weba" => "audio/webm",
        // Video and streaming.
        "3gp" | "3gpp" => "video/3gpp",
        "avi" => "video/x-msvideo",
        "m3u8" => "application/vnd.apple.mpegurl",
        "m4v" => "video/x-m4v",
        "mov" => "video/quicktime",
        "mp4" => "video/mp4",
        "mpd" => "application/dash+xml",
        "mpeg" | "mpg" => "video/mpeg",
        "ogv" => "video/ogg",
        "ts" => "video/mp2t",
        "webm" => "video/webm",
        // 3D models.
        "glb" => "model/gltf-binary",
        "gltf" => "model/gltf+json",
        // Documents.
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "epub" => "application/epub+zip",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odt" => "application/vnd.oasis.opendocument.text",
        "pdf" => "application/pdf",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "rtf" => "application/rtf",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        // Archives and packages.
        "7z" => "application/x-7z-compressed",
        "apk" => "application/vnd.android.package-archive",
        "bz2" => "application/x-bzip2",
        "gz" => "application/gzip",
        "jar" => "application/java-archive",
        "rar" => "application/vnd.rar",
        "tar" => "application/x-tar",
        "xz" => "application/x-xz",
        "zip" => "application/zip",
        "zst" => "application/zstd",
        _ => UNKNOWN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The type of the file at `path`.
    fn of(path: &str) -> &'static str {
        content_type(Path::new(path))
    }

    /// Types come from the last extension, whatever its case; text is UTF-8.
    #[test]
    fn finds_types_by_extension() {
        assert_eq!(of("/index.html"), "text/html; charset=utf-8");
        assert_eq!(of("/assets/app-3f2a.JS"), "text/javascript; charset=utf-8");
        assert_eq!(of("/logo.SVG"), "image/svg+xml");
        assert_eq!(of("/backup.tar.gz"), "application/gzip");
        assert_eq!(of("/site.webmanifest"), "application/manifest+json");
        assert_eq!(of("/font.woff2"), "font/woff2");
    }

    /// Files without an extension, with an unknown one or with one longer than any in the
    /// table are binary data.
    #[test]
    fn falls_back_to_binary_data() {
        for path in [
            "/README",
            "/data.unknown",
            "/a.webmanifests",
            "/a.",
            "/.html",
        ] {
            assert_eq!(of(path), UNKNOWN, "{path}");
        }
    }

    /// No extension in the table is longer than the buffer that lowers its case.
    #[test]
    fn fits_the_longest_extension() {
        assert_eq!(by_extension("webmanifest"), "application/manifest+json");
        assert_eq!("webmanifest".len(), LONGEST);
    }
}
