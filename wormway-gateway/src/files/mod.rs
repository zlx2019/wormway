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

use http::HeaderValue;
use pingora::http::{Method, RequestHeader, ResponseHeader};
use pingora::proxy::Session;
use pingora::{Error, ErrorType};
use wormway_core::config::{Config, Files, Issue, Name};
use wormway_core::routing::{encode_path, normalize_path};

use self::lookup::{Body, Found, Reply};
use self::request::Ask;
use crate::compress;
use crate::route::CompiledRoute;

/// The files of a route, ready to serve.
pub(crate) struct FileServer {
    /// The directory, relative to the working directory unless absolute. Its path is resolved
    /// for each request, so that a symbolic link switched to a new release takes effect at once.
    root: PathBuf,
    /// The index files, tried in order.
    index: Vec<String>,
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

/// Answers the request of `session` with a file of `files`, the files of `route`.
pub(crate) async fn serve(
    session: &mut Session,
    route: &CompiledRoute,
    files: &Arc<FileServer>,
) -> pingora::Result<()> {
    let request = session.req_header();
    if request.method != Method::GET && request.method != Method::HEAD {
        let allow = ("Allow", HeaderValue::from_static("GET, HEAD"));
        return answer(session, route, 405, Some(allow)).await;
    }
    let ask = Ask::new(request, route.rewrite.as_ref(), files.precompressed);
    let server = files.clone();
    let found = tokio::task::spawn_blocking(move || lookup::find(&server, &ask))
        .await
        .map_err(|error| {
            Error::because(ErrorType::InternalError, "the file lookup failed", error)
        })?;
    match found {
        Found::Reply(reply) => send(session, route, reply).await,
        Found::Directory => {
            let location = directory_location(session.req_header())?;
            answer(session, route, 301, Some(("Location", location))).await
        }
        Found::Nothing => answer(session, route, 404, None).await,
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
            answer(session, route, status, None).await
        }
    }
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
async fn send(session: &mut Session, route: &CompiledRoute, reply: Reply) -> pingora::Result<()> {
    let mut response = ResponseHeader::build(reply.status, Some(reply.headers.len()))?;
    for (name, value) in reply.headers {
        response.insert_header(name, value)?;
    }
    if route.compress {
        compress::skip_unsuitable(session, &response);
    }
    if takes_route_headers(reply.status) {
        route.response_headers.apply(&mut response)?;
    }
    let empty = matches!(reply.body, Body::Empty);
    session
        .write_response_header(Box::new(response), empty)
        .await?;
    match reply.body {
        Body::Empty => Ok(()),
        Body::Whole(content) => session.write_response_body(Some(content), true).await,
        Body::Stream { file, remaining } => stream(session, route, file, remaining).await,
    }
}

/// Sends the next `remaining` bytes of `file` a chunk at a time, each read on the blocking pool
/// once the previous one is written. A read that fails ends the response early, and the
/// connection with it.
async fn stream(
    session: &mut Session,
    route: &CompiledRoute,
    mut file: File,
    mut remaining: u64,
) -> pingora::Result<()> {
    while remaining > 0 {
        let count = remaining.min(lookup::CHUNK);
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
        session
            .write_response_body(Some(chunk), remaining == 0)
            .await?;
    }
    Ok(())
}

/// Answers with `status`, no content, `header` if any, and the response headers of `route` if
/// the status takes them.
async fn answer(
    session: &mut Session,
    route: &CompiledRoute,
    status: u16,
    header: Option<(&'static str, HeaderValue)>,
) -> pingora::Result<()> {
    let mut response = ResponseHeader::build(status, Some(3))?;
    response.insert_header("Content-Length", "0")?;
    if let Some((name, value)) = header {
        response.insert_header(name, value)?;
    }
    if takes_route_headers(status) {
        route.response_headers.apply(&mut response)?;
    }
    session
        .write_response_header(Box::new(response), true)
        .await
}

/// Whether a response of a route with files gets the response headers of the route: a file,
/// part of one, the news that the client has it already, or the redirect of a directory, as
/// with `add_header` of Nginx. Errors go without them, so that a cache time set for the files
/// does not keep a 404 in browsers and caches.
fn takes_route_headers(status: u16) -> bool {
    matches!(status, 200 | 206 | 301 | 304)
}
