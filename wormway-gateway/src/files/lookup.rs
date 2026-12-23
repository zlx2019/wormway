//! The part of serving a file that waits on the file system, run on the blocking pool: finding
//! the file under the root, opening it or its copy compressed ahead of time, deciding on the
//! conditions and the range of the request, and reading it.

use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use http::HeaderValue;
use wormway_core::routing::is_hidden;

use super::FileServer;
use super::mime;
use super::request::{self, Ask, Coding, Span, Validators, Verdict};

/// The most bytes read at once. Files up to this size are read with the lookup, larger ones a
/// chunk at a time as they are sent.
pub(super) const CHUNK: u64 = 64 * 1024;

/// What the lookup found for a request.
pub(super) enum Found {
    /// The response, with a file or about it.
    Reply(Reply),
    /// A directory, named without `/` at the end: the client is sent to the path with it.
    Directory,
    /// No file to send.
    Nothing,
    /// A file that cannot be read, and its path.
    Failed(io::Error, PathBuf),
}

/// A response with a file or about it, before it becomes a response header.
pub(super) struct Reply {
    /// 200, 206, 304, 404, 412 or 416.
    pub(super) status: u16,
    /// The headers.
    pub(super) headers: Vec<(&'static str, HeaderValue)>,
    /// The content.
    pub(super) body: Body,
}

/// The content of a response with a file.
pub(super) enum Body {
    /// None, as for HEAD requests, 304 and empty files.
    Empty,
    /// All of it, read with the lookup.
    Whole(Bytes),
    /// More than a chunk, read as it is sent.
    Stream {
        /// The file, at the first byte to send.
        file: File,
        /// How many bytes to send.
        remaining: u64,
    },
}

/// Finds the file that `ask` names under the root of `server`, or else the fallback of
/// `server`, and prepares the response.
pub(super) fn find(server: &FileServer, ask: &Ask) -> Found {
    let path = match locate(server, ask) {
        Ok(Place::File(path)) => path,
        Ok(Place::Directory) => return Found::Directory,
        Ok(Place::Nothing) => return fallback(server, ask),
        Err(failed) => return failed,
    };
    match reply(server, ask, &path, 200) {
        Ok(Some(reply)) => Found::Reply(reply),
        // Gone since it was found.
        Ok(None) => fallback(server, ask),
        Err(error) => Found::Failed(error, path),
    }
}

/// Where the path of a request leads under the root.
enum Place {
    /// A regular file.
    File(PathBuf),
    /// A directory, named without `/` at the end.
    Directory,
    /// Nothing that can be sent.
    Nothing,
}

/// Finds what `ask` names under the root of `server`: a regular file, the first one there with
/// one of the extensions of the route after its name, the first index file of a directory named
/// with `/` at the end, or a directory named without it. Paths with a NUL byte or a hidden
/// segment name nothing.
fn locate(server: &FileServer, ask: &Ask) -> Result<Place, Found> {
    let wanted = ask.path.as_slice();
    if !wanted.starts_with(b"/") || wanted.contains(&0) || is_hidden(wanted) {
        return Ok(Place::Nothing);
    }
    let path = server.root.join(relative(wanted));
    let meta = match stat(&path) {
        Ok(meta) => meta,
        Err(error) => return Err(Found::Failed(error, path)),
    };
    if meta.as_ref().is_some_and(Metadata::is_file) {
        return Ok(Place::File(path));
    }
    if !ask.slash {
        // Before the directory: sites are exported with both `blog.html` and `blog/`.
        for extension in &server.extensions {
            let file = with_extension(&path, extension);
            match stat(&file) {
                Ok(Some(meta)) if meta.is_file() => return Ok(Place::File(file)),
                Ok(_) => {}
                Err(error) => return Err(Found::Failed(error, file)),
            }
        }
    }
    if !meta.is_some_and(|meta| meta.is_dir()) {
        return Ok(Place::Nothing);
    }
    if !ask.slash {
        return Ok(Place::Directory);
    }
    for name in &server.index {
        let index = path.join(name);
        match stat(&index) {
            Ok(Some(meta)) if meta.is_file() => return Ok(Place::File(index)),
            Ok(_) => {}
            Err(error) => return Err(Found::Failed(error, index)),
        }
    }
    Ok(Place::Nothing)
}

/// Prepares the response with the fallback of `server`, for a path without a file, if the
/// route has one and it is there.
fn fallback(server: &FileServer, ask: &Ask) -> Found {
    let Some(fallback) = &server.fallback else {
        return Found::Nothing;
    };
    let path = server.root.join(relative(fallback.path.as_bytes()));
    let reply = stat(&path).and_then(|meta| match meta {
        Some(meta) if meta.is_file() => reply(server, ask, &path, fallback.status),
        _ => Ok(None),
    });
    match reply {
        Ok(Some(reply)) => Found::Reply(reply),
        Ok(None) => Found::Nothing,
        Err(error) => Found::Failed(error, path),
    }
}

/// Returns `path`, a request path that starts with `/`, relative to the root.
fn relative(path: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(path.strip_prefix(b"/").unwrap_or(path)))
}

/// Returns the metadata of `path`, through symbolic links, or `None` if no file is there,
/// which includes a path through a file as if it were a directory and a name too long.
fn stat(path: &Path) -> io::Result<Option<Metadata>> {
    match std::fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if is_missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether `error` means that no file is at the path.
fn is_missing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::InvalidFilename
    )
}

/// Prepares the response with the regular file at `path`, or its copy compressed ahead of
/// time, with `status`: 200, which the conditions and the range of the request apply to, or 404
/// for the page of paths without a file. `None` if the file is gone.
fn reply(server: &FileServer, ask: &Ask, path: &Path, status: u16) -> io::Result<Option<Reply>> {
    let Some(Opened { file, meta, coding }) = open(server, ask, path)? else {
        return Ok(None);
    };
    let len = meta.len();
    let validators = meta
        .modified()
        .ok()
        .and_then(|modified| Validators::new(modified, len, coding));
    let mut headers = Vec::with_capacity(8);
    if let Some(validators) = &validators {
        headers.push(("ETag", text(validators.tag.clone())?));
        headers.push(("Last-Modified", text(validators.last_modified())?));
    }
    if server.precompressed {
        headers.push(("Vary", HeaderValue::from_static("Accept-Encoding")));
    }
    let found = status == 200;
    let span = if found {
        match ask.conditions.check(validators.as_ref()) {
            Verdict::Send => request::span(ask.range.as_ref(), validators.as_ref(), len),
            Verdict::NotModified => return Ok(Some(empty(304, headers))),
            Verdict::Failed => return Ok(Some(empty(412, Vec::new()))),
        }
    } else {
        Span::Whole
    };
    let (status, first, count) = match span {
        Span::Whole => (status, 0, len),
        Span::Part(first, last) => {
            let range = format!("bytes {first}-{last}/{len}");
            headers.push(("Content-Range", text(range)?));
            (206, first, last - first + 1)
        }
        Span::Unsatisfiable => {
            let range = text(format!("bytes */{len}"))?;
            return Ok(Some(empty(416, vec![("Content-Range", range)])));
        }
    };
    if found {
        headers.push(("Accept-Ranges", HeaderValue::from_static("bytes")));
    }
    headers.push((
        "Content-Type",
        HeaderValue::from_static(mime::content_type(path)),
    ));
    if let Some(coding) = coding {
        headers.push(("Content-Encoding", HeaderValue::from_static(coding.name())));
    }
    headers.push(("Content-Length", HeaderValue::from(count)));
    let body = if ask.head || count == 0 {
        Body::Empty
    } else {
        read(file, first, count)?
    };
    Ok(Some(Reply {
        status,
        headers,
        body,
    }))
}

/// A response without content, with `headers`; all but 304 say that the content is empty.
fn empty(status: u16, mut headers: Vec<(&'static str, HeaderValue)>) -> Reply {
    if status != 304 {
        headers.push(("Content-Length", HeaderValue::from_static("0")));
    }
    Reply {
        status,
        headers,
        body: Body::Empty,
    }
}

/// Returns `value` as the value of a header.
fn text(value: String) -> io::Result<HeaderValue> {
    HeaderValue::try_from(value).map_err(io::Error::other)
}

/// A file opened to send.
struct Opened {
    /// The file.
    file: File,
    /// Its metadata, read once it was open.
    meta: Metadata,
    /// The coding of a copy compressed ahead of time.
    coding: Option<Coding>,
}

/// Opens the copy of the regular file at `path` compressed ahead of time in the first coding
/// that the client accepts, if the route sends such copies, one is there and the request wants
/// no range; otherwise the file itself. `None` if the file is gone or is no longer a regular
/// file.
fn open(server: &FileServer, ask: &Ask, path: &Path) -> io::Result<Option<Opened>> {
    if server.precompressed && ask.range.is_none() {
        for coding in ask.codings() {
            let copy = with_extension(path, coding.extension());
            // Only regular files: opening a FIFO would wait for something to write to it.
            if !stat(&copy)?.is_some_and(|meta| meta.is_file()) {
                continue;
            }
            if let Some((file, meta)) = open_regular(&copy)? {
                return Ok(Some(Opened {
                    file,
                    meta,
                    coding: Some(coding),
                }));
            }
        }
    }
    let opened = open_regular(path)?.map(|(file, meta)| Opened {
        file,
        meta,
        coding: None,
    });
    Ok(opened)
}

/// Returns `path` with `.extension` after its name: `app.js` becomes `app.js.br`.
fn with_extension(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

/// Opens the file at `path`, and returns it with its metadata if it is a regular file.
fn open_regular(path: &Path) -> io::Result<Option<(File, Metadata)>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if is_missing(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    Ok(meta.is_file().then_some((file, meta)))
}

/// Returns the `count` bytes of `file` from byte `first`: read now if they fit in a chunk,
/// otherwise left to read as they are sent.
fn read(mut file: File, first: u64, count: u64) -> io::Result<Body> {
    if first > 0 {
        file.seek(SeekFrom::Start(first))?;
    }
    if count > CHUNK {
        return Ok(Body::Stream {
            file,
            remaining: count,
        });
    }
    read_chunk(&mut file, count).map(Body::Whole)
}

/// Reads the next `count` bytes of `file`, a chunk at most. Fewer bytes are an error: the file
/// got shorter after its length was sent.
pub(super) fn read_chunk(file: &mut File, count: u64) -> io::Result<Bytes> {
    let mut chunk = Vec::with_capacity(count.min(CHUNK) as usize);
    file.take(count).read_to_end(&mut chunk)?;
    if chunk.len() as u64 != count {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "the file got shorter while it was sent",
        ));
    }
    Ok(Bytes::from(chunk))
}
