//! The part of serving a file that deals with the file system: finding the file under the root,
//! opening it or its copy compressed ahead of time, deciding on the conditions and the range of the
//! request, and reading it. That may take as long as the disk does, unless the lookup is told to go
//! no further than to what is in memory.

use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::{self, ErrorKind};
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use http::HeaderValue;
use wormway_core::routing::is_hidden;

use super::request::{self, Ask, Coding, Span, Validators, Verdict};
use super::{FileServer, memory, mime};

/// The most bytes read at once. A content up to this size may be read with the lookup, a larger one is
/// read a chunk at a time as it is sent.
pub(super) const CHUNK: u64 = 64 * 1024;

/// How far a lookup goes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    /// To what is in memory. Whatever is not fails, which says nothing about the file: somebody has to
    /// look for it on the disk.
    Memory,
    /// To the disk, on the blocking pool.
    Disk,
}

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

/// The headers of a response, by name.
type Headers = Vec<(&'static str, HeaderValue)>;

/// The status and the headers of a response, and the part of the file that is its content.
type Head = (u16, Headers, Range<u64>);

/// A response with a file or about it, before it becomes a response header.
pub(super) struct Reply {
    /// 200, 206, 304, 404, 412 or 416.
    pub(super) status: u16,
    /// The headers.
    pub(super) headers: Headers,
    /// The content.
    pub(super) body: Body,
}

/// The content of a response with a file.
pub(super) enum Body {
    /// None, as for HEAD requests, 304 and empty files.
    Empty,
    /// All of it, read with the lookup.
    Whole(Bytes),
    /// Part of a file or all of it, read as it is sent.
    File {
        /// The file.
        file: Arc<File>,
        /// The bytes of it to send.
        part: Range<u64>,
    },
}

/// What is at a path.
enum Entry {
    /// A regular file.
    File(Opened),
    /// A directory.
    Directory,
    /// Nothing, or something that is never sent.
    Nothing,
}

/// A regular file, open to be read.
struct Opened {
    /// Where it was found.
    path: PathBuf,
    /// The file.
    file: File,
    /// Its length, asked for once it was open, like the rest.
    len: u64,
    /// When it was changed, if the system knows.
    modified: Option<SystemTime>,
}

/// A lookup of the file for a request.
pub(super) struct Lookup<'a> {
    /// The files of the route.
    pub(super) server: &'a FileServer,
    /// What the request asks for.
    pub(super) ask: &'a Ask,
    /// How far it goes.
    pub(super) reach: Reach,
    /// The most bytes of a content to read with it, a chunk at most.
    pub(super) whole: u64,
}

impl Lookup<'_> {
    /// Finds the file that the request names under the root, or else the fallback of the route, and
    /// prepares the response.
    pub(super) fn find(&self) -> Found {
        let found = self.locate().and_then(|entry| match entry {
            Entry::File(opened) => self.reply(opened, 200),
            Entry::Directory => Ok(Found::Directory),
            Entry::Nothing => self.fallback(),
        });
        found.unwrap_or_else(|(error, path)| Found::Failed(error, path))
    }

    /// Finds what the request names under the root: a regular file, the first one there with one of
    /// the extensions of the route after its name, the first index file of a directory named with
    /// `/` at the end, or a directory named without it. Paths with a NUL byte or a hidden segment
    /// name nothing.
    fn locate(&self) -> Result<Entry, (io::Error, PathBuf)> {
        let (server, wanted) = (self.server, self.ask.path.as_slice());
        if !wanted.starts_with(b"/") || wanted.contains(&0) || is_hidden(wanted) {
            return Ok(Entry::Nothing);
        }
        let path = server.root.join(relative(wanted));
        let index = || self.first_file(server.index.iter().map(|name| path.join(name)));
        if self.ask.slash && wanted.ends_with(b"/") {
            // Only a directory is named like this, and nothing but its index files is sent.
            return index();
        }
        let entry = self.look(path.clone())?;
        match entry {
            Entry::File(_) => return Ok(entry),
            Entry::Directory if self.ask.slash => return index(),
            Entry::Directory | Entry::Nothing => {}
        }
        // Before the directory: sites are exported with both `blog.html` and `blog/`.
        let extensions = server.extensions.iter();
        match self.first_file(extensions.map(|extension| with_extension(&path, extension)))? {
            Entry::Nothing => Ok(entry),
            file => Ok(file),
        }
    }

    /// Opens the first regular file that is at one of `paths`.
    fn first_file(
        &self,
        paths: impl Iterator<Item = PathBuf>,
    ) -> Result<Entry, (io::Error, PathBuf)> {
        for path in paths {
            let entry = self.look(path)?;
            if matches!(entry, Entry::File(_)) {
                return Ok(entry);
            }
        }
        Ok(Entry::Nothing)
    }

    /// Prepares the response with the fallback of the route, for a path without a file, if the route
    /// has one and it is there.
    fn fallback(&self) -> Result<Found, (io::Error, PathBuf)> {
        let Some(fallback) = &self.server.fallback else {
            return Ok(Found::Nothing);
        };
        let path = self.server.root.join(relative(fallback.path.as_bytes()));
        match self.look(path)? {
            Entry::File(opened) => self.reply(opened, fallback.status),
            Entry::Directory | Entry::Nothing => Ok(Found::Nothing),
        }
    }

    /// Returns what is at `path`, through symbolic links, and opens it if it is a regular file.
    fn look(&self, path: PathBuf) -> Result<Entry, (io::Error, PathBuf)> {
        let looked = match self.reach {
            Reach::Memory => memory::open(&path).and_then(with_metadata),
            Reach::Disk => self.look_on_disk(&path),
        };
        match looked {
            Ok((meta, Some(file))) if meta.is_file() => Ok(Entry::File(Opened {
                path,
                file,
                len: meta.len(),
                modified: meta.modified().ok(),
            })),
            Ok((meta, _)) if meta.is_dir() => Ok(Entry::Directory),
            Ok(_) => Ok(Entry::Nothing),
            Err(error) if is_missing(&error) => Ok(Entry::Nothing),
            Err(error) => Err((error, path)),
        }
    }

    /// Returns the metadata of what is at `path`, and the file if it is a regular one: opening a FIFO
    /// would wait for something to write to it, and directories may not be open to everyone. Finds
    /// out whether the system tells what of the file is in memory, for the lookups to come.
    fn look_on_disk(&self, path: &Path) -> io::Result<(Metadata, Option<File>)> {
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() {
            return Ok((meta, None));
        }
        let file = File::open(path)?;
        self.server.memory.learn(path, &file);
        with_metadata(file)
    }

    /// Prepares the response with `opened`, or with its copy compressed ahead of time, with `status`:
    /// 200, which the conditions and the range of the request apply to, or 404 for the page of paths
    /// without a file.
    fn reply(&self, opened: Opened, status: u16) -> Result<Found, (io::Error, PathBuf)> {
        let content_type = HeaderValue::from_static(mime::content_type(&opened.path));
        let (opened, coding) = match self.compressed(&opened.path)? {
            Some((copy, coding)) => (copy, Some(coding)),
            None => (opened, None),
        };
        let head = self.head(&opened, content_type, coding, status);
        let Opened { path, file, .. } = opened;
        let reply = head.and_then(|(status, headers, part)| {
            let body = self.read(file, part)?;
            Ok(Reply {
                status,
                headers,
                body,
            })
        });
        reply.map(Found::Reply).map_err(|error| (error, path))
    }

    /// Opens the copy of the file at `path` compressed ahead of time in the first coding that the
    /// client accepts, if the route sends such copies, one is there and the request wants no range.
    fn compressed(&self, path: &Path) -> Result<Option<(Opened, Coding)>, (io::Error, PathBuf)> {
        if !self.server.precompressed || self.ask.range.is_some() {
            return Ok(None);
        }
        for coding in self.ask.codings() {
            if let Entry::File(copy) = self.look(with_extension(path, coding.extension()))? {
                return Ok(Some((copy, coding)));
            }
        }
        Ok(None)
    }

    /// Returns the status and the headers of the response with `opened`, of `content_type` and in
    /// `coding`, with `status`, and the part of the file that is its content.
    fn head(
        &self,
        opened: &Opened,
        content_type: HeaderValue,
        coding: Option<Coding>,
        status: u16,
    ) -> io::Result<Head> {
        let (ask, len) = (self.ask, opened.len);
        let validators = opened
            .modified
            .and_then(|modified| Validators::new(modified, len, coding));
        let mut headers = Vec::with_capacity(8);
        if let Some(validators) = &validators {
            headers.push(("ETag", text(validators.tag.clone())?));
            headers.push(("Last-Modified", text(validators.last_modified())?));
        }
        if self.server.precompressed {
            headers.push(("Vary", HeaderValue::from_static("Accept-Encoding")));
        }
        let found = status == 200;
        let span = if found {
            match ask.conditions.check(validators.as_ref()) {
                Verdict::Send => request::span(ask.range.as_ref(), validators.as_ref(), len),
                Verdict::NotModified => return Ok(empty(304, headers)),
                Verdict::Failed => return Ok(empty(412, Vec::new())),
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
                return Ok(empty(416, vec![("Content-Range", range)]));
            }
        };
        if found {
            headers.push(("Accept-Ranges", HeaderValue::from_static("bytes")));
        }
        headers.push(("Content-Type", content_type));
        if let Some(coding) = coding {
            headers.push(("Content-Encoding", HeaderValue::from_static(coding.name())));
        }
        headers.push(("Content-Length", HeaderValue::from(count)));
        let end = if ask.head { first } else { first + count };
        Ok((status, headers, first..end))
    }

    /// Returns `part` of `file`: read now if there is little enough of it, otherwise left to read as
    /// it is sent.
    fn read(&self, file: File, part: Range<u64>) -> io::Result<Body> {
        let count = part.end - part.start;
        if count == 0 {
            return Ok(Body::Empty);
        }
        if count > self.whole {
            let file = Arc::new(file);
            return Ok(Body::File { file, part });
        }
        read_chunk(&file, part.start, count, self.reach).map(Body::Whole)
    }
}

/// Returns `file` with its metadata.
fn with_metadata(file: File) -> io::Result<(Metadata, Option<File>)> {
    Ok((file.metadata()?, Some(file)))
}

/// Returns `path`, a request path that starts with `/`, relative to the root.
fn relative(path: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(path.strip_prefix(b"/").unwrap_or(path)))
}

/// Returns `path` with `.extension` after its name: `app.js` becomes `app.js.br`.
fn with_extension(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

/// Whether `error` means that no file is at the path, which includes a path through a file as if it
/// were a directory and a name too long.
fn is_missing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::InvalidFilename
    )
}

/// The start of a response without content, with `headers`; all but 304 say that the content is
/// empty.
fn empty(status: u16, mut headers: Headers) -> Head {
    if status != 304 {
        headers.push(("Content-Length", HeaderValue::from_static("0")));
    }
    (status, headers, 0..0)
}

/// Returns `value` as the value of a header.
fn text(value: String) -> io::Result<HeaderValue> {
    HeaderValue::try_from(value).map_err(io::Error::other)
}

/// Reads the `count` bytes of `file` from byte `first`, a chunk at most, going as far as `reach`.
/// Fewer bytes are an error: the file got shorter after its length was sent.
pub(super) fn read_chunk(file: &File, first: u64, count: u64, reach: Reach) -> io::Result<Bytes> {
    let mut chunk = vec![0; count.min(CHUNK) as usize];
    let read = match reach {
        Reach::Memory => memory::read(file, first, &mut chunk),
        Reach::Disk => file.read_exact_at(&mut chunk, first),
    };
    match read {
        Ok(()) => Ok(Bytes::from(chunk)),
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => {
            Err(io::Error::new(error.kind(), super::SHORTER))
        }
        Err(error) => Err(error),
    }
}
