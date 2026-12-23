//! The access log: one line per request or connection, as JSON, in the combined log format or in
//! one of its own, written by a thread of its own so that requests never wait for the output. Under load the thread writes
//! the lines in batches, so that requests do not wake it for each line.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::time::{Duration, Instant, SystemTime};

use wormway_core::config::{
    AccessLogFormat, AccessLogSettings, HeaderName, LogField, LogLine, Name, Part,
};
use wormway_core::time::{Fraction, LogTime};

/// Lines that may wait for the writer; more are dropped and counted.
const QUEUE: usize = 8192;
/// How long a busy writer gathers lines before writing them.
const BATCH: Duration = Duration::from_millis(20);
/// How often an idle writer looks whether it should open the file again.
const IDLE: Duration = Duration::from_secs(1);
/// Bytes of lines buffered before they are written.
const BUFFER: usize = 64 * 1024;
/// How long closing the log waits for the writer.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
/// Lines the writer could not keep up with.
const DROPPED_TOTAL: &str = "wormway_access_log_dropped_total";

/// The access log. Cloning it gives another handle to the same writer, which stops once every
/// handle is dropped.
#[derive(Clone)]
pub struct AccessLog {
    /// Requests waiting for the writer.
    queue: SyncSender<Entry>,
    /// Asks the writer to open the file again.
    reopen: Arc<AtomicBool>,
    /// The headers that the lines hold.
    headers: Arc<LoggedHeaders>,
}

/// The headers that the lines hold besides the fixed fields, in the order in which a record
/// keeps their values.
#[derive(Default)]
struct LoggedHeaders {
    /// Those of the requests.
    request: Vec<HeaderName>,
    /// Those of the responses.
    response: Vec<HeaderName>,
}

impl LoggedHeaders {
    /// Returns the headers that `settings` ask for: by name for JSON lines, and in the order of
    /// the placeholders for a line of its own.
    fn new(settings: &AccessLogSettings) -> Self {
        let mut headers = Self::default();
        match &settings.format {
            AccessLogFormat::Json => {
                headers.request.clone_from(&settings.request_headers);
                headers.response.clone_from(&settings.response_headers);
            }
            AccessLogFormat::Combined => {}
            AccessLogFormat::Line(line) => {
                for part in line.parts() {
                    match part {
                        Part::Value(LogField::RequestHeader(name)) => {
                            headers.request.push(name.clone());
                        }
                        Part::Value(LogField::ResponseHeader(name)) => {
                            headers.response.push(name.clone());
                        }
                        _ => {}
                    }
                }
            }
        }
        headers
    }
}

/// Returns what `value` finds for each of `names`.
fn values<'a>(
    names: &[HeaderName],
    value: impl Fn(&str) -> Option<&'a [u8]>,
) -> Box<[Option<String>]> {
    let text = |name: &HeaderName| {
        let value = value(name.as_str())?;
        Some(String::from_utf8_lossy(value).into_owned())
    };
    names.iter().map(text).collect()
}

/// What the writer takes from the queue.
#[expect(
    clippy::large_enum_variant,
    reason = "nearly every entry is a line; boxing it would cost every request an allocation"
)]
enum Entry {
    /// The record of a request.
    Line(Record),
    /// A request to write out every line before it, answered on the sender.
    Close(SyncSender<()>),
}

impl AccessLog {
    /// Opens the access log of `settings`, whose path is relative to `base`, the directory of
    /// the configuration file, and starts its writer, which writes times as `time` says.
    pub fn open(settings: &AccessLogSettings, time: LogTime, base: &Path) -> io::Result<Self> {
        let output = Output::open(settings.path.as_ref().map(|path| base.join(path)))?;
        metrics::describe_counter!(
            DROPPED_TOTAL,
            "Access log lines dropped because the writer could not keep up."
        );
        let (queue, waiting) = mpsc::sync_channel(QUEUE);
        let reopen = Arc::new(AtomicBool::new(false));
        let headers = Arc::new(LoggedHeaders::new(settings));
        let writer = Writer {
            output,
            format: settings.format.clone(),
            headers: headers.clone(),
            time,
            reopen: reopen.clone(),
            failing: false,
        };
        std::thread::Builder::new()
            .name("wormway-access-log".to_owned())
            .spawn(move || writer.run(waiting))?;
        Ok(Self {
            queue,
            reopen,
            headers,
        })
    }

    /// Returns the headers of a request that lines hold, for [`Record::request_headers`]:
    /// `value` finds the first value of a header by its name.
    pub fn request_headers<'a>(
        &self,
        value: impl Fn(&str) -> Option<&'a [u8]>,
    ) -> Box<[Option<String>]> {
        values(&self.headers.request, value)
    }

    /// Returns the headers of a response that lines hold, for [`Record::response_headers`]:
    /// `value` finds the first value of a header by its name.
    pub fn response_headers<'a>(
        &self,
        value: impl Fn(&str) -> Option<&'a [u8]>,
    ) -> Box<[Option<String>]> {
        values(&self.headers.response, value)
    }

    /// Opens the file again, for example after logrotate moved it, within a second. Lines go to
    /// standard output as before.
    pub fn reopen(&self) {
        self.reopen.store(true, Ordering::Relaxed);
    }

    /// Hands `record` to the writer, or drops and counts it when the writer is behind.
    pub fn write(&self, record: Record) {
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            self.queue.try_send(Entry::Line(record))
        {
            metrics::counter!(DROPPED_TOTAL).increment(1);
        }
    }

    /// Waits, up to a second, until the lines handed over so far are written, so that none is
    /// lost when the process exits. Lines handed over later are still written.
    pub fn close(&self) {
        let deadline = Instant::now() + CLOSE_TIMEOUT;
        let (done, written) = mpsc::sync_channel(1);
        let mut entry = Entry::Close(done);
        // The queue may be full for a moment; the writer empties it within a batch.
        loop {
            match self.queue.try_send(entry) {
                Ok(()) => break,
                Err(TrySendError::Full(back)) if Instant::now() < deadline => {
                    entry = back;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return,
            }
        }
        let _ = written.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
}

/// A server that a request or a connection went to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// An address.
    Ip(SocketAddr),
    /// A host name with a port, for another proxy to look up.
    Name(String),
    /// The path of a Unix socket.
    Unix(PathBuf),
}

impl std::fmt::Display for Endpoint {
    /// Writes the address the way the configuration does.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(address) => address.fmt(f),
            Self::Name(name) => f.write_str(name),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

/// What the access log keeps of a request, or of a connection that is passed on without looking
/// into it: such a connection counts as one request, and a proxy logs the destination that its
/// client asked for as `CONNECT host:port`, with the status that says how that went.
pub struct Record {
    /// When the request ended.
    pub time: SystemTime,
    /// Address of the client.
    pub client_ip: Option<IpAddr>,
    /// Port of the client, unless a header told its address.
    pub client_port: Option<u16>,
    /// The trusted proxy that sent the request for the client, if one did.
    pub proxy_ip: Option<IpAddr>,
    /// The method, if there is one.
    pub method: Option<String>,
    /// The host, from the `Host` header or the request target.
    pub host: Option<String>,
    /// The path and the query as sent, or the destination that a proxy was asked for.
    pub uri: Option<String>,
    /// The protocol, such as `HTTP/1.1` or `TCP`.
    pub protocol: &'static str,
    /// The status of the response, 499 when the client left before any.
    pub status: u16,
    /// Bytes of the request body, or those from the client.
    pub request_bytes: u64,
    /// Bytes of the response body, or those to the client.
    pub response_bytes: u64,
    /// From the request header to the end of the response.
    pub duration: Duration,
    /// The listener.
    pub listener: Name,
    /// The route, if one matched.
    pub route: Option<Name>,
    /// The upstream of the route, if it has one.
    pub upstream: Option<Name>,
    /// The last target the request went to.
    pub target: Option<Endpoint>,
    /// From choosing the first target to the response header of the last one.
    pub upstream_duration: Option<Duration>,
    /// The consumer that the authentication of the route found.
    pub consumer: Option<String>,
    /// The request ID, as sent to the upstream in `X-Request-Id`.
    pub request_id: Option<String>,
    /// The `User-Agent` header.
    pub user_agent: Option<String>,
    /// The `Referer` header.
    pub referer: Option<String>,
    /// The TLS version, such as `TLSv1.3`, for requests over TLS.
    pub tls: Option<String>,
    /// Why the request failed, if it did.
    pub error: Option<String>,
    /// The headers of the request that the lines hold.
    pub request_headers: Box<[Option<String>]>,
    /// The headers of the response that the lines hold.
    pub response_headers: Box<[Option<String>]>,
}

impl Record {
    /// Writes the record as one line of JSON, without the line break, with its time as `time`
    /// says, to the millisecond without a pattern, and with the values of `headers`, if there
    /// are any.
    fn json(&self, line: &mut String, time: &LogTime, headers: &LoggedHeaders) {
        let mut at = String::new();
        // Writing to a string does not fail.
        let _ = time.write(&mut at, self.time, Fraction::Millis);
        let mut object = JsonObject::new(line);
        object.string("time", Some(&at));
        object.string(
            "client_ip",
            self.client_ip.map(|ip| ip.to_string()).as_deref(),
        );
        object.number("client_port", self.client_port);
        object.string(
            "proxy_ip",
            self.proxy_ip.map(|ip| ip.to_string()).as_deref(),
        );
        object.string("method", self.method.as_deref());
        object.string("host", self.host.as_deref());
        object.string("uri", self.uri.as_deref());
        object.string("protocol", Some(self.protocol));
        object.number("status", Some(self.status));
        object.number("request_bytes", Some(self.request_bytes));
        object.number("response_bytes", Some(self.response_bytes));
        object.seconds("duration", Some(self.duration));
        object.string("listener", Some(self.listener.as_str()));
        object.string("route", self.route.as_ref().map(Name::as_str));
        object.string("upstream", self.upstream.as_ref().map(Name::as_str));
        object.string(
            "target",
            self.target.as_ref().map(Endpoint::to_string).as_deref(),
        );
        object.seconds("upstream_duration", self.upstream_duration);
        object.string("consumer", self.consumer.as_deref());
        object.string("request_id", self.request_id.as_deref());
        object.string("user_agent", self.user_agent.as_deref());
        object.string("referer", self.referer.as_deref());
        object.string("tls", self.tls.as_deref());
        object.string("error", self.error.as_deref());
        for (name, names, values) in [
            ("request_headers", &headers.request, &self.request_headers),
            (
                "response_headers",
                &headers.response,
                &self.response_headers,
            ),
        ] {
            if names.is_empty() {
                continue;
            }
            object.name(name);
            let mut inner = JsonObject::new(object.line);
            for (name, value) in names.iter().zip(values) {
                inner.string(name.as_str(), value.as_deref());
            }
            inner.close();
        }
        object.close();
    }

    /// Writes the record the way `format` says, without the line break, with its time as `time`
    /// says, to the millisecond without a pattern.
    fn line(&self, line: &mut String, format: &LogLine, time: &LogTime) {
        let mut request = self.request_headers.iter();
        let mut response = self.response_headers.iter();
        for part in format.parts() {
            let field = match part {
                Part::Text(text) => {
                    line.push_str(text);
                    continue;
                }
                Part::Value(field) => field,
            };
            match field {
                LogField::Time => {
                    let _ = time.write(line, self.time, Fraction::Millis);
                }
                LogField::ClientIp => push_value(line, self.client_ip),
                LogField::ClientPort => push_value(line, self.client_port),
                LogField::ProxyIp => push_value(line, self.proxy_ip),
                LogField::Method => push_text(line, self.method.as_deref()),
                LogField::Host => push_text(line, self.host.as_deref()),
                LogField::Uri => push_text(line, self.uri.as_deref()),
                LogField::Protocol => line.push_str(self.protocol),
                LogField::Status => push_value(line, Some(self.status)),
                LogField::RequestBytes => push_value(line, Some(self.request_bytes)),
                LogField::ResponseBytes => push_value(line, Some(self.response_bytes)),
                LogField::Duration => push_seconds(line, Some(self.duration)),
                LogField::Listener => line.push_str(self.listener.as_str()),
                LogField::Route => push_text(line, self.route.as_ref().map(Name::as_str)),
                LogField::Upstream => push_text(line, self.upstream.as_ref().map(Name::as_str)),
                LogField::Target => {
                    let target = self.target.as_ref().map(Endpoint::to_string);
                    push_text(line, target.as_deref());
                }
                LogField::UpstreamDuration => push_seconds(line, self.upstream_duration),
                LogField::Consumer => push_text(line, self.consumer.as_deref()),
                LogField::RequestId => push_text(line, self.request_id.as_deref()),
                LogField::UserAgent => push_text(line, self.user_agent.as_deref()),
                LogField::Referer => push_text(line, self.referer.as_deref()),
                LogField::Tls => push_text(line, self.tls.as_deref()),
                LogField::Error => push_text(line, self.error.as_deref()),
                // In the order of the placeholders, see `LoggedHeaders`.
                LogField::RequestHeader(_) => {
                    push_text(line, request.next().and_then(Option::as_deref));
                }
                LogField::ResponseHeader(_) => {
                    push_text(line, response.next().and_then(Option::as_deref));
                }
            }
        }
    }

    /// Writes the record in the combined log format of Nginx, without the line break:
    /// `client - consumer [time] "request" status bytes "referer" "user agent"`, the consumer in
    /// the place of the user of Basic authentication. The time keeps the layout of Nginx, in the
    /// time zone of `time`.
    fn combined(&self, line: &mut String, time: &LogTime) {
        let client = self.client_ip.map(|ip| ip.to_string());
        line.push_str(client.as_deref().unwrap_or("-"));
        line.push_str(" - ");
        push_escaped(line, self.consumer.as_deref().unwrap_or("-"));
        line.push_str(" [");
        let _ = time.write_common_log(line, self.time);
        line.push_str("] \"");
        push_text(line, self.method.as_deref());
        line.push(' ');
        push_text(line, self.uri.as_deref());
        let _ = write!(
            line,
            " {}\" {} {} \"",
            self.protocol, self.status, self.response_bytes
        );
        push_escaped(line, self.referer.as_deref().unwrap_or("-"));
        line.push_str("\" \"");
        push_escaped(line, self.user_agent.as_deref().unwrap_or("-"));
        line.push('"');
    }
}

/// Writes the fields of a JSON object.
struct JsonObject<'a> {
    /// The line.
    line: &'a mut String,
    /// Whether a field was written, so that the next one needs a comma.
    started: bool,
}

impl<'a> JsonObject<'a> {
    /// Opens the object at the end of `line`.
    fn new(line: &'a mut String) -> Self {
        line.push('{');
        Self {
            line,
            started: false,
        }
    }

    /// Writes the name of the next field.
    fn name(&mut self, name: &str) {
        if self.started {
            self.line.push(',');
        }
        self.started = true;
        let _ = write!(self.line, "\"{name}\":");
    }

    /// Writes a string field, or null.
    fn string(&mut self, name: &str, value: Option<&str>) {
        self.name(name);
        match value {
            Some(value) => push_json_string(self.line, value),
            None => self.line.push_str("null"),
        }
    }

    /// Writes a number field, or null.
    fn number(&mut self, name: &str, value: Option<impl std::fmt::Display>) {
        self.name(name);
        match value {
            Some(value) => {
                let _ = write!(self.line, "{value}");
            }
            None => self.line.push_str("null"),
        }
    }

    /// Writes a duration in seconds to the microsecond, or null.
    fn seconds(&mut self, name: &str, value: Option<Duration>) {
        self.name(name);
        match value {
            Some(value) => {
                let _ = write!(self.line, "{:.6}", value.as_secs_f64());
            }
            None => self.line.push_str("null"),
        }
    }

    /// Closes the object.
    fn close(self) {
        self.line.push('}');
    }
}

/// Writes `value`, or `-` without one.
fn push_value(line: &mut String, value: Option<impl std::fmt::Display>) {
    match value {
        Some(value) => {
            let _ = write!(line, "{value}");
        }
        None => line.push('-'),
    }
}

/// Writes `value` in seconds to the microsecond, or `-` without one.
fn push_seconds(line: &mut String, value: Option<Duration>) {
    match value {
        Some(value) => {
            let _ = write!(line, "{:.6}", value.as_secs_f64());
        }
        None => line.push('-'),
    }
}

/// Writes `value` escaped, or `-` without one.
fn push_text(line: &mut String, value: Option<&str>) {
    push_escaped(line, value.unwrap_or("-"));
}

/// Writes `value` as a JSON string.
fn push_json_string(line: &mut String, value: &str) {
    line.push('"');
    for character in value.chars() {
        match character {
            '"' => line.push_str("\\\""),
            '\\' => line.push_str("\\\\"),
            '\n' => line.push_str("\\n"),
            '\r' => line.push_str("\\r"),
            '\t' => line.push_str("\\t"),
            control if control < ' ' || control == '\u{7f}' => {
                let _ = write!(line, "\\u{:04x}", u32::from(control));
            }
            other => line.push(other),
        }
    }
    line.push('"');
}

/// Writes `value` as Nginx does in the quoted fields of its logs: `"`, `\`, control characters
/// and bytes beyond ASCII as `\xHH`.
fn push_escaped(line: &mut String, value: &str) {
    for byte in value.bytes() {
        if byte == b'"' || byte == b'\\' || !(0x20..0x7f).contains(&byte) {
            let _ = write!(line, "\\x{byte:02X}");
        } else {
            line.push(char::from(byte));
        }
    }
}

/// Writes the lines of the requests in the background.
struct Writer {
    /// Where the lines go.
    output: Output,
    /// Format of the lines.
    format: AccessLogFormat,
    /// The headers that the lines hold.
    headers: Arc<LoggedHeaders>,
    /// How the lines write times.
    time: LogTime,
    /// Set when the file should be opened again.
    reopen: Arc<AtomicBool>,
    /// Whether writing failed last time, so that a failure is logged once.
    failing: bool,
}

impl Writer {
    /// Writes the entries of `waiting` until every handle of the log is dropped. While lines
    /// keep coming, it writes what came every [`BATCH`] instead of waiting for the next line, so
    /// that requests need not wake it; once a whole batch brings nothing, it waits again.
    fn run(mut self, waiting: Receiver<Entry>) {
        let mut line = String::new();
        loop {
            let first = match waiting.recv_timeout(IDLE) {
                Ok(entry) => entry,
                Err(RecvTimeoutError::Timeout) => {
                    self.reopen_if_asked();
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let mut next = Some(first);
            loop {
                let mut taken = 0;
                while let Some(entry) = next.take().or_else(|| waiting.try_recv().ok()) {
                    self.take(entry, &mut line);
                    taken += 1;
                }
                let flushed = self.output.flush();
                self.outcome(flushed);
                self.reopen_if_asked();
                if taken == 0 {
                    break;
                }
                std::thread::sleep(BATCH);
            }
        }
    }

    /// Writes the line of a record, or answers a close once the lines before it are out.
    fn take(&mut self, entry: Entry, line: &mut String) {
        match entry {
            Entry::Line(record) => self.write(&record, line),
            Entry::Close(done) => {
                let flushed = self.output.flush();
                self.outcome(flushed);
                let _ = done.try_send(());
            }
        }
    }

    /// Opens the file again if that was asked for.
    fn reopen_if_asked(&mut self) {
        if self.reopen.swap(false, Ordering::Relaxed) {
            self.output.reopen();
        }
    }

    /// Writes the line of `record`, using `line` as a buffer.
    fn write(&mut self, record: &Record, line: &mut String) {
        line.clear();
        match &self.format {
            AccessLogFormat::Json => record.json(line, &self.time, &self.headers),
            AccessLogFormat::Combined => record.combined(line, &self.time),
            AccessLogFormat::Line(format) => record.line(line, format, &self.time),
        }
        line.push('\n');
        let written = self.output.write(line.as_bytes());
        self.outcome(written);
    }

    /// Logs the first failure to write and the recovery after it.
    fn outcome(&mut self, result: io::Result<()>) {
        match (result, self.failing) {
            (Err(error), false) => {
                tracing::error!(
                    "cannot write the access log: {error}; lines are lost until it works again"
                );
                self.failing = true;
            }
            (Ok(()), true) => {
                tracing::info!("the access log is written again");
                self.failing = false;
            }
            _ => {}
        }
    }
}

/// Where the lines of the access log go.
enum Output {
    /// Standard output.
    Stdout(BufWriter<io::Stdout>),
    /// A file, which can be opened again.
    File {
        /// Path of the file.
        path: PathBuf,
        /// The file.
        file: BufWriter<File>,
    },
}

impl Output {
    /// Opens the file at `path`, creating it and its directory if needed, or standard output
    /// without a path.
    fn open(path: Option<PathBuf>) -> io::Result<Self> {
        match path {
            Some(path) => {
                let file = open_file(&path).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("cannot open the access log {}: {error}", path.display()),
                    )
                })?;
                Ok(Self::File {
                    path,
                    file: BufWriter::with_capacity(BUFFER, file),
                })
            }
            None => Ok(Self::Stdout(BufWriter::with_capacity(BUFFER, io::stdout()))),
        }
    }

    /// Writes `bytes`.
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Stdout(out) => out.write_all(bytes),
            Self::File { file, .. } => file.write_all(bytes),
        }
    }

    /// Writes what is buffered.
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stdout(out) => out.flush(),
            Self::File { file, .. } => file.flush(),
        }
    }

    /// Opens the file again; on failure the lines keep going to the file open before.
    fn reopen(&mut self) {
        let Self::File { path, file } = self else {
            return;
        };
        if let Err(error) = file.flush() {
            tracing::warn!(path = %path.display(), "cannot write the access log: {error}");
        }
        match open_file(path) {
            Ok(opened) => *file = BufWriter::with_capacity(BUFFER, opened),
            Err(error) => tracing::error!(
                path = %path.display(),
                "cannot open the access log again: {error}; lines keep going to the file open before"
            ),
        }
    }
}

/// Opens `path` for appending, creating the file and its directory if needed.
fn open_file(path: &Path) -> io::Result<File> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        std::fs::create_dir_all(dir)?;
    }
    OpenOptions::new().create(true).append(true).open(path)
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use wormway_core::config::LogSettings;

    use super::*;

    /// A request with every field set, and a quote, a backslash, a tab and a non-ASCII
    /// character in the headers.
    fn record() -> Record {
        Record {
            time: UNIX_EPOCH + Duration::from_millis(1_761_696_000_123),
            client_ip: Some("::1".parse().unwrap()),
            client_port: Some(52000),
            proxy_ip: Some("10.0.0.9".parse().unwrap()),
            method: Some("GET".to_owned()),
            host: Some("api.local".to_owned()),
            uri: Some("/v1/users?q=a b".to_owned()),
            protocol: "HTTP/1.1",
            status: 200,
            request_bytes: 0,
            response_bytes: 1234,
            duration: Duration::from_micros(1_500),
            listener: "web".parse().unwrap(),
            route: Some("api".parse().unwrap()),
            upstream: Some("app".parse().unwrap()),
            target: Some(Endpoint::Ip("10.0.0.1:80".parse().unwrap())),
            upstream_duration: Some(Duration::from_micros(1_200)),
            consumer: Some("alice".to_owned()),
            request_id: Some("0123abcd".to_owned()),
            user_agent: Some("say \"hi\"\t\\ é".to_owned()),
            referer: None,
            tls: Some("TLSv1.3".to_owned()),
            error: None,
            request_headers: Box::default(),
            response_headers: Box::default(),
        }
    }

    /// The headers of the lines of format `format` that also ask for `request` and `response`.
    fn headers(format: &str, request: &[&str], response: &[&str]) -> LoggedHeaders {
        let parse = |names: &[&str]| names.iter().map(|name| name.parse().unwrap()).collect();
        LoggedHeaders::new(&AccessLogSettings {
            format: format.parse().unwrap(),
            request_headers: parse(request),
            response_headers: parse(response),
            path: None,
        })
    }

    /// JSON lines hold every field, nulls for those not set, and escaped strings.
    #[test]
    fn writes_json_lines() {
        let mut line = String::new();
        record().json(&mut line, &LogTime::default(), &LoggedHeaders::default());
        assert_eq!(
            line,
            r#"{"time":"2025-10-29T00:00:00.123Z","client_ip":"::1","client_port":52000,"proxy_ip":"10.0.0.9","method":"GET","host":"api.local","uri":"/v1/users?q=a b","protocol":"HTTP/1.1","status":200,"request_bytes":0,"response_bytes":1234,"duration":0.001500,"listener":"web","route":"api","upstream":"app","target":"10.0.0.1:80","upstream_duration":0.001200,"consumer":"alice","request_id":"0123abcd","user_agent":"say \"hi\"\t\\ é","referer":null,"tls":"TLSv1.3","error":null}"#
        );
    }

    /// JSON lines take the headers asked for in objects of their own, null for those missing.
    #[test]
    fn adds_headers_to_json_lines() {
        let headers = headers("json", &["X-Tenant", "X-None"], &["Age"]);
        let tenant = |name: &str| (name == "X-Tenant").then_some(&b"acme \"inc\""[..]);
        let record = Record {
            request_headers: values(&headers.request, tenant),
            response_headers: values(&headers.response, |_| None),
            ..record()
        };
        let mut line = String::new();
        record.json(&mut line, &LogTime::default(), &headers);
        let expected = r#""error":null,"request_headers":{"X-Tenant":"acme \"inc\"","X-None":null},"response_headers":{"Age":null}}"#;
        assert!(line.ends_with(expected), "{line}");
    }

    /// A line of its own holds what its placeholders name, each header at its place, `-` for
    /// what is missing, and text from requests escaped.
    #[test]
    fn writes_lines_of_their_own() {
        let format = "{time} {client_ip}:{client_port} {proxy_ip} \"{method} {uri} {protocol}\" {status} {request_bytes}/{response_bytes} {duration} {listener}/{route}/{upstream}/{target} {upstream_duration} {consumer} {request_id} \"{user_agent}\" {referer} {tls} {error} {response_header.Age} {header.B} {header.A} {host}";
        let headers = headers(format, &[], &[]);
        assert_eq!((headers.request.len(), headers.response.len()), (2, 1));
        let found = |name: &str| match name {
            "A" => Some(&b"1"[..]),
            "B" => Some(&b"x y\""[..]),
            _ => None,
        };
        let record = Record {
            request_headers: values(&headers.request, found),
            response_headers: values(&headers.response, found),
            ..record()
        };
        let AccessLogFormat::Line(format) = format.parse().unwrap() else {
            panic!("expected a line");
        };
        let mut line = String::new();
        record.line(&mut line, &format, &LogTime::default());
        assert_eq!(
            line,
            r#"2025-10-29T00:00:00.123Z ::1:52000 10.0.0.9 "GET /v1/users?q=a b HTTP/1.1" 200 0/1234 0.001500 web/api/app/10.0.0.1:80 0.001200 alice 0123abcd "say \x22hi\x22\x09\x5C \xC3\xA9" - TLSv1.3 - - x y\x22 1 api.local"#
        );
    }

    /// Combined lines look like those of Nginx, escaped the same way.
    #[test]
    fn writes_combined_lines() {
        let mut line = String::new();
        record().combined(&mut line, &LogTime::default());
        assert_eq!(
            line,
            r#"::1 - alice [29/Oct/2025:00:00:00 +0000] "GET /v1/users?q=a b HTTP/1.1" 200 1234 "-" "say \x22hi\x22\x09\x5C \xC3\xA9""#
        );
    }

    /// A time format changes the time of JSON lines; combined lines keep the layout of Nginx.
    #[test]
    fn writes_times_as_configured() {
        let settings = LogSettings {
            time_format: Some("%Y/%m/%d %H:%M:%S%.3f".parse().unwrap()),
            ..LogSettings::default()
        };
        let time = LogTime::new(&settings);
        let mut line = String::new();
        record().json(&mut line, &time, &LoggedHeaders::default());
        assert!(
            line.starts_with(r#"{"time":"2025/10/29 00:00:00.123","client_ip":"#),
            "{line}"
        );
        line.clear();
        record().combined(&mut line, &time);
        assert!(
            line.starts_with("::1 - alice [29/Oct/2025:00:00:00 +0000] \"GET "),
            "{line}"
        );
    }

    /// Lines reach the file; after the file is moved away and the log reopened, new lines go to
    /// a new file at the same path.
    #[test]
    fn reopens_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let settings = AccessLogSettings {
            format: AccessLogFormat::Combined,
            path: Some(PathBuf::from("logs/access.log")),
            ..AccessLogSettings::default()
        };
        let log = AccessLog::open(&settings, LogTime::default(), dir.path()).unwrap();
        let path = dir.path().join("logs/access.log");
        let moved = dir.path().join("logs/access.log.1");
        log.write(record());
        wait_for_lines(&path, 1);
        std::fs::rename(&path, &moved).unwrap();
        log.reopen();
        std::thread::sleep(IDLE + Duration::from_millis(200));
        log.write(record());
        wait_for_lines(&path, 1);
        assert_eq!(line_count(&moved), 1);
    }

    /// Once `close` returns, every line handed over before it is in the file, although the writer
    /// writes in batches.
    #[test]
    fn writes_every_line_before_closing() {
        let dir = tempfile::tempdir().unwrap();
        let settings = AccessLogSettings {
            format: AccessLogFormat::Combined,
            path: Some(PathBuf::from("access.log")),
            ..AccessLogSettings::default()
        };
        let log = AccessLog::open(&settings, LogTime::default(), dir.path()).unwrap();
        for _ in 0..1000 {
            log.write(record());
        }
        log.close();
        assert_eq!(line_count(&dir.path().join("access.log")), 1000);
    }

    /// Returns the number of lines in the file at `path`, 0 if it does not exist.
    fn line_count(path: &Path) -> usize {
        std::fs::read_to_string(path).map_or(0, |text| text.lines().count())
    }

    /// Waits up to 10 seconds for the file at `path` to have `count` lines.
    fn wait_for_lines(path: &Path, count: usize) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while line_count(path) < count {
            assert!(
                std::time::Instant::now() < deadline,
                "no line in {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
