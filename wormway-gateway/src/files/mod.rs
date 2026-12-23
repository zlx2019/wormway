//! Routes that answer with files from a directory, as a web server does: the index files of
//! directories, a page for the paths without a file, conditional and range requests, and copies
//! compressed ahead of time.
//!
//! Files are found, opened and read on the blocking pool: small ones with the lookup, larger
//! ones a chunk at a time, each read once the previous one is written, so that a slow client
//! holds one chunk at most.

mod lookup;
mod mime;
mod request;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http::HeaderValue;
use pingora::http::{Method, RequestHeader, ResponseHeader};
use pingora::proxy::Session;
use pingora::{Error, ErrorType};
use wormway_core::config::{Config, Files, Issue, Name};
use wormway_core::routing::{encode_path, normalize_path};

use self::lookup::{Body, Found, Reply};
pub(crate) use self::mime::content_type;
use self::request::Ask;
use crate::compress;
use crate::headers::add_own;
use crate::limit::Pace;
use crate::route::CompiledRoute;
use crate::template::Facts;

/// The files of a route, ready to serve.
pub(crate) struct FileServer {
    /// The directory, relative to the working directory unless absolute. Its path is resolved
    /// for each request, so that a symbolic link switched to a new release takes effect at once.
    root: PathBuf,
    /// The index files, tried in order.
    index: Vec<String>,
    /// The extensions tried in order for paths that name no file.
    extensions: Vec<String>,
    /// The file for paths without one.
    fallback: Option<Fallback>,
    /// Whether copies compressed ahead of time are sent.
    precompressed: bool,
}

/// The file sent for paths without one.
struct Fallback {
    /// Its path under the root, such as `/index.html`.
    path: String,
    /// 200 for the page of a single-page application, 404 for a page that says so.
    status: u16,
}

/// A path that no root may hold, and what it is.
type Protected = (&'static str, PathBuf);

impl FileServer {
    /// Takes `files`, the files of route `name`, with a root relative to `base`, the directory
    /// of the configuration file. The root must be a directory that holds none of `protected`.
    /// It reads the file system: call it on the blocking pool.
    fn load(
        name: &Name,
        files: &Files,
        base: &Path,
        protected: &[Protected],
    ) -> Result<Self, Issue> {
        let at = format!("routes.{name}.files.root");
        let root = base.join(&files.root);
        match std::fs::metadata(&root) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                let problem = format!("{} is not a directory", root.display());
                return Err(Issue::new(at, problem));
            }
            Err(error) => {
                let problem = format!("cannot read {}: {error}", root.display());
                return Err(Issue::new(at, problem));
            }
        }
        let inside = canonical(&root);
        if let Some((what, path)) = protected
            .iter()
            .find(|(_, path)| canonical(path).starts_with(&inside))
        {
            let problem = format!("holds {what}, {}, which must not be sent", path.display());
            return Err(Issue::new(at, problem));
        }
        let fallback = match (&files.fallback, &files.not_found) {
            (Some(path), _) => Some(Fallback {
                path: path.clone(),
                status: 200,
            }),
            (None, Some(path)) => Some(Fallback {
                path: path.clone(),
                status: 404,
            }),
            (None, None) => None,
        };
        Ok(Self {
            root,
            index: files.index().into_iter().map(str::to_owned).collect(),
            extensions: files.extensions.clone(),
            fallback,
            precompressed: files.precompressed(),
        })
    }
}

/// Loads the files of the routes of `config` that answer with files, with roots relative to
/// `base`, the directory of the configuration file, on the blocking pool.
pub(crate) async fn load(
    config: &Config,
    base: &Path,
) -> BTreeMap<Name, Result<Arc<FileServer>, Issue>> {
    let routes: Vec<(Name, Files)> = config
        .routes
        .iter()
        .filter_map(|(name, route)| Some((name.clone(), route.files.clone()?)))
        .collect();
    if routes.is_empty() {
        return BTreeMap::new();
    }
    let names: Vec<Name> = routes.iter().map(|(name, _)| name.clone()).collect();
    let protected = protected(config, base);
    let base = base.to_owned();
    let loaded = tokio::task::spawn_blocking(move || {
        routes
            .into_iter()
            .map(|(name, files)| {
                let server = FileServer::load(&name, &files, &base, &protected).map(Arc::new);
                (name, server)
            })
            .collect()
    })
    .await;
    loaded.unwrap_or_else(|error| {
        names
            .into_iter()
            .map(|name| {
                let at = format!("routes.{name}.files.root");
                let issue = Issue::new(at, format!("cannot check the directory: {error}"));
                (name, Err(issue))
            })
            .collect()
    })
}

/// Returns the paths of `config` that no root may hold, relative to `base`: the directory of
/// the configuration file, the data directory, with the database and the keys, and the access
/// log.
fn protected(config: &Config, base: &Path) -> Vec<Protected> {
    let directory = if base.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base
    };
    let mut protected = vec![
        (
            "the directory of the configuration file",
            directory.to_owned(),
        ),
        ("the data directory", base.join(&config.storage.data_dir)),
    ];
    if let Some(log) = config
        .log
        .access
        .as_ref()
        .and_then(|access| access.path.as_ref())
    {
        protected.push(("the access log", base.join(log)));
    }
    protected
}

/// Returns `path`, absolute and with the symbolic links resolved of the part of it that is
/// there: a data directory or an access log may not be there yet.
fn canonical(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let mut missing = Vec::new();
    let mut existing = absolute.as_path();
    loop {
        if let Ok(resolved) = std::fs::canonicalize(existing) {
            return missing
                .iter()
                .rev()
                .fold(resolved, |path, name| path.join(name));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                missing.push(name);
                existing = parent;
            }
            _ => return absolute,
        }
    }
}

/// An error to answer a request with, when there is no file to send.
pub(crate) struct Refusal {
    /// 403, 404, 405 or 500.
    pub(crate) status: u16,
    /// A header that goes with it.
    pub(crate) header: Option<(&'static str, HeaderValue)>,
}

impl Refusal {
    /// An error with `status` and no more to say.
    fn new(status: u16) -> Option<Self> {
        Some(Self {
            status,
            header: None,
        })
    }
}

/// Answers the request of `session`, about which Wormway knows `facts`, with a file of `files`,
/// the files of `route`, or returns the error to answer it with.
pub(crate) async fn serve(
    session: &mut Session,
    route: &CompiledRoute,
    files: &Arc<FileServer>,
    facts: &Facts<'_>,
) -> pingora::Result<Option<Refusal>> {
    let request = session.req_header();
    if request.method != Method::GET && request.method != Method::HEAD {
        return Ok(Some(Refusal {
            status: 405,
            header: Some(("Allow", HeaderValue::from_static("GET, HEAD"))),
        }));
    }
    let rewritten = match &route.rewrite {
        Some(rewrite) => match rewrite.path(request, facts) {
            Some(path) => Some(path),
            None => return Ok(Refusal::new(400)),
        },
        None => None,
    };
    let ask = Ask::new(request, rewritten, files.precompressed);
    let server = files.clone();
    let found = tokio::task::spawn_blocking(move || lookup::find(&server, &ask))
        .await
        .map_err(|error| {
            Error::because(ErrorType::InternalError, "the file lookup failed", error)
        })?;
    match found {
        Found::Reply(reply) => send(session, route, reply, facts).await?,
        Found::Directory => redirect(session, route, facts).await?,
        Found::Nothing => return Ok(Refusal::new(404)),
        Found::Failed(error, path) => {
            tracing::warn!(
                route = %route.name,
                path = %path.display(),
                "cannot read a file: {error}"
            );
            let status = if error.kind() == ErrorKind::PermissionDenied {
                403
            } else {
                500
            };
            return Ok(Refusal::new(status));
        }
    }
    Ok(None)
}

/// Sends the client that named a directory without `/` at the end to the path with it, with the
/// response headers of `route`.
async fn redirect(
    session: &mut Session,
    route: &CompiledRoute,
    facts: &Facts<'_>,
) -> pingora::Result<()> {
    let location = directory_location(session.req_header())?;
    let mut response = ResponseHeader::build(301, Some(3))?;
    response.insert_header("Location", location)?;
    response.insert_header("Content-Length", "0")?;
    route
        .response_headers
        .finish(&mut response, session.req_header(), facts)?;
    session
        .write_response_header(Box::new(response), true)
        .await
}

/// Returns where to send the client for a directory named without `/` at the end: the path of
/// `request` with `/`, and its query. The path is normalized and encoded again, so that
/// `//host` cannot turn into a URL of another host.
fn directory_location(request: &RequestHeader) -> pingora::Result<HeaderValue> {
    let mut location = encode_path(&normalize_path(request.uri.path().as_bytes()));
    location.push('/');
    if let Some(query) = request.uri.query() {
        location.push('?');
        location.push_str(query);
    }
    HeaderValue::try_from(location)
        .map_err(|error| Error::because(ErrorType::InternalError, "invalid location", error))
}

/// Sends `reply`, with the response headers of `route`, then its content.
async fn send(
    session: &mut Session,
    route: &CompiledRoute,
    reply: Reply,
    facts: &Facts<'_>,
) -> pingora::Result<()> {
    let mut response = ResponseHeader::build(reply.status, Some(reply.headers.len()))?;
    for (name, value) in reply.headers {
        response.insert_header(name, value)?;
    }
    if route.compress {
        compress::skip_unsuitable(session, &response);
    }
    if takes_route_headers(reply.status) {
        route
            .response_headers
            .finish(&mut response, session.req_header(), facts)?;
    } else {
        add_own(&mut response, facts.own)?;
    }
    let empty = matches!(reply.body, Body::Empty);
    session
        .write_response_header(Box::new(response), empty)
        .await?;
    let pace = route.bandwidth_limit.as_ref().map(Pace::new);
    match reply.body {
        Body::Empty => Ok(()),
        Body::Whole(content) => write(session, content, pace).await,
        Body::Stream { file, remaining } => stream(session, route, file, remaining, pace).await,
    }
}

/// Sends all of `content`, in pieces under `pace`.
async fn write(
    session: &mut Session,
    mut content: Bytes,
    pace: Option<Pace>,
) -> pingora::Result<()> {
    if let Some(mut pace) = pace {
        let most = usize::try_from(pace.piece()).unwrap_or(usize::MAX);
        while content.len() > most {
            let piece = content.split_to(most);
            wait(&mut pace, piece.len()).await;
            session.write_response_body(Some(piece), false).await?;
        }
        wait(&mut pace, content.len()).await;
    }
    session.write_response_body(Some(content), true).await
}

/// Waits until `pace` lets the next `count` bytes go out.
async fn wait(pace: &mut Pace, count: usize) {
    if let Some(wait) = pace.wait(count, Instant::now()) {
        tokio::time::sleep(wait).await;
    }
}

/// Sends the next `remaining` bytes of `file` a chunk at a time, each read on the blocking pool
/// once the previous one is written, under `pace`. A read that fails ends the response early,
/// and the connection with it.
async fn stream(
    session: &mut Session,
    route: &CompiledRoute,
    mut file: File,
    mut remaining: u64,
    mut pace: Option<Pace>,
) -> pingora::Result<()> {
    let most = pace.as_ref().map_or(u64::MAX, Pace::piece);
    while remaining > 0 {
        let count = remaining.min(lookup::CHUNK).min(most);
        let (back, read) = tokio::task::spawn_blocking(move || {
            let read = lookup::read_chunk(&mut file, count);
            (file, read)
        })
        .await
        .map_err(|error| Error::because(ErrorType::InternalError, "a file read failed", error))?;
        file = back;
        let chunk = read.map_err(|error| {
            tracing::warn!(route = %route.name, "cannot read a file it sends: {error}");
            Error::because(ErrorType::FileReadError, "cannot read the file", error)
        })?;
        remaining -= count;
        if let Some(pace) = &mut pace {
            wait(pace, chunk.len()).await;
        }
        session
            .write_response_body(Some(chunk), remaining == 0)
            .await?;
    }
    Ok(())
}

/// Whether a response with a file gets the response headers of the route: a file, part of one,
/// or the news that the client has it already, as with `add_header` of Nginx. Errors go without
/// them, so that a cache time set for the files does not keep a 404 in browsers and caches.
fn takes_route_headers(status: u16) -> bool {
    matches!(status, 200 | 206 | 304)
}
