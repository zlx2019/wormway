//! Static settings: read from the configuration file at startup, a restart applies changes.

use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::{AccessLogFormat, Duration, HeaderName, TimeFormat};

/// Process settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct ServerSettings {
    /// Worker threads of the data plane. `0` starts one per CPU core. Fewer threads use less CPU
    /// per request when the load is moderate, because each then sleeps and wakes up less often:
    /// with simultaneous multithreading (hyper-threading), one thread per physical core instead
    /// of one per hardware thread used about a third less CPU at moderate rates in Wormway's
    /// benchmarks, at the cost of a lower peak throughput.
    pub threads: usize,
    /// How long open connections may take to finish when Wormway shuts down or their listener is
    /// changed or removed. Connections still open after that are closed.
    pub shutdown_timeout: Duration,
    /// Connections that the system may hold for each listening socket until Wormway accepts
    /// them. The system caps it, on Linux at `net.core.somaxconn`. Default: 4096.
    pub backlog: NonZeroU32,
    /// On Linux, open one socket per worker thread on every listening address, and let the
    /// system spread new connections over them. Another process of the same user that does the
    /// same on an address shares its connections instead of failing to start. Listeners with
    /// `hysteria2` have one socket all the same: their clients may move to another address, and
    /// would end up at another socket. Ignored with a warning on other systems. Default: `false`.
    pub reuseport: bool,
    /// Idle connections to upstreams kept for reuse, per worker thread, by each listener: the
    /// least recently used beyond that are closed. Default: 128.
    pub upstream_keepalive_pool_size: NonZeroUsize,
}

impl ServerSettings {
    /// Default of `backlog`.
    pub const DEFAULT_BACKLOG: NonZeroU32 = NonZeroU32::new(4096).expect("not zero");
    /// Default of `upstream_keepalive_pool_size`.
    pub const DEFAULT_UPSTREAM_KEEPALIVE_POOL_SIZE: NonZeroUsize =
        NonZeroUsize::new(128).expect("not zero");
}

impl Default for ServerSettings {
    /// One thread per CPU core, 30 seconds to shut down, a backlog of 4096 without
    /// `SO_REUSEPORT`, and 128 idle upstream connections per thread.
    fn default() -> Self {
        Self {
            threads: 0,
            shutdown_timeout: Duration::from_secs(30),
            backlog: Self::DEFAULT_BACKLOG,
            reuseport: false,
            upstream_keepalive_pool_size: Self::DEFAULT_UPSTREAM_KEEPALIVE_POOL_SIZE,
        }
    }
}

/// Logging.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct LogSettings {
    /// Log filter in `tracing` directive syntax, such as `"info"` or
    /// `"info,wormway_runtime=debug"`.
    pub level: String,
    /// Output format.
    pub format: LogFormat,
    /// How the logs write times, the access log included: a strftime pattern such as
    /// `"%Y-%m-%d %H:%M:%S%.3f"`. RFC 3339 when not set. The combined access log keeps the
    /// layout of Nginx and only takes the time zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_format: Option<TimeFormat>,
    /// The time zone of the times in the logs.
    pub time_zone: TimeZone,
    /// The access log, one line per request. Off when not set; `[log.access]` turns it on with
    /// the defaults.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessLogSettings>,
}

impl Default for LogSettings {
    /// `info` level as plain text with times in UTC, without access log.
    fn default() -> Self {
        Self {
            level: "info".to_owned(),
            format: LogFormat::Text,
            time_format: None,
            time_zone: TimeZone::Utc,
            access: None,
        }
    }
}

/// The time zone of the times in the logs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum TimeZone {
    /// Coordinated Universal Time.
    #[default]
    Utc,
    /// The time zone of the system: the `TZ` environment variable, otherwise `/etc/localtime`.
    /// Changes to either take effect within a second.
    Local,
}

/// The access log. A thread of its own writes the lines, so requests never wait for it; lines
/// that it cannot keep up with are dropped and counted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct AccessLogSettings {
    /// Format of the lines. Default: `"json"`.
    pub format: AccessLogFormat,
    /// Headers of the requests to add to JSON lines, such as `["X-Tenant"]`, in the object
    /// `request_headers`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub request_headers: Vec<HeaderName>,
    /// Headers of the responses to add to JSON lines, such as `["Content-Type"]`, in the object
    /// `response_headers`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub response_headers: Vec<HeaderName>,
    /// File that the lines are added to, relative to the configuration file; standard output
    /// when not set. SIGUSR1 opens it again, after a tool such as logrotate moved it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

/// Log output format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable lines.
    #[default]
    Text,
    /// One JSON object per line.
    Json,
}

/// The Admin API and the dashboard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct AdminSettings {
    /// Address of the Admin API and the dashboard.
    pub listen: SocketAddr,
    /// File holding the Admin API token, created with a random token on first start if missing.
    /// A relative path is resolved against `storage.data_dir`.
    pub token_file: PathBuf,
}

impl Default for AdminSettings {
    /// Loopback port 9872, token in `admin.token`.
    fn default() -> Self {
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 9872)),
            token_file: PathBuf::from("admin.token"),
        }
    }
}

/// Where Wormway keeps its database and runtime state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct StorageSettings {
    /// Directory for the database and runtime state. A relative path is resolved against the
    /// directory of the configuration file.
    pub data_dir: PathBuf,
}

impl Default for StorageSettings {
    /// `data` next to the configuration file.
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data"),
        }
    }
}

/// ACME, which gets and renews the certificates that set `acme`, from Let's Encrypt or another
/// certificate authority. Using it agrees to the terms of service of the authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct AcmeSettings {
    /// The directory of the certificate authority: `letsencrypt`, `letsencrypt-staging`, or
    /// the HTTPS URL of the directory of another one.
    pub directory: String,
    /// An address the certificate authority may write to about the account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// PEM file with the certificate authorities that the HTTPS certificate of the directory
    /// is checked against, for private ACME servers; those of the system otherwise. Relative to
    /// the configuration file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
}

impl AcmeSettings {
    /// The directory of Let's Encrypt.
    pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
    /// The directory of the staging environment of Let's Encrypt, for tests.
    pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

    /// Returns the URL of the directory.
    pub fn directory_url(&self) -> &str {
        match self.directory.as_str() {
            "letsencrypt" => Self::LETSENCRYPT,
            "letsencrypt-staging" => Self::LETSENCRYPT_STAGING,
            url => url,
        }
    }
}

impl Default for AcmeSettings {
    /// Let's Encrypt, without an email address.
    fn default() -> Self {
        Self {
            directory: "letsencrypt".to_owned(),
            email: None,
            ca: None,
        }
    }
}

/// Where the dynamic settings come from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct ConfigSettings {
    /// Source of the dynamic settings: listeners, certificates and the other entity tables.
    pub source: ConfigSource,
}

/// Source of the dynamic settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ConfigSource {
    /// The database. Changes go through the Admin API or the dashboard and are kept as versions.
    /// Dynamic settings in the configuration file are ignored.
    #[default]
    Db,
    /// The configuration file. Edit it and send SIGHUP to reload; the dashboard is read-only.
    File,
}
