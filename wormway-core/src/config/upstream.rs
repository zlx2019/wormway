//! Upstreams: the servers that requests are balanced over.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::de::value::MapAccessDeserializer;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{Duration, Fingerprint, HeaderName, Name};

/// A group of servers that requests are balanced over.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// The servers. A server with weight 2 gets twice the share of one with weight 1.
    pub targets: Vec<Target>,
    /// How requests are spread over the targets. Default: `"round_robin"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance: Option<Balance>,
    /// What `consistent_hash` hashes. A request without it, such as one without the header,
    /// hashes its client IP address instead. Default: `"client_ip"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_key: Option<HashKey>,
    /// Time limits of the connections and requests to the targets.
    #[serde(default, skip_serializing_if = "Timeouts::is_default")]
    pub timeouts: Timeouts,
    /// How many other targets a request tries when it cannot connect, from 0 to
    /// [`Upstream::MAX_RETRIES`]. A request that reached a target is not sent to another one,
    /// unless `retry_on_reset` or `retry_on_status` allows it. Default: 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<u32>,
    /// Also send a request to another target, within `retries`, when the connection opened for
    /// it was closed or reset before the response header arrived, as when a target exits: for
    /// idempotent methods, such as GET, PUT and DELETE, and only while the request body can be
    /// sent again. The target may have started on such a request, so turn this on only if
    /// running a request twice is harmless; Nginx does this by default. Time limits never lead
    /// to another target. Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_on_reset: Option<bool>,
    /// Also send a request to another target, within `retries`, when a target answers with one of
    /// these statuses, such as `[502, 503, 504]`: for idempotent methods, and only while the
    /// request body can be sent again. The answer of the last target goes to the client,
    /// whatever its status. Default: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retry_on_status: Vec<u16>,
    /// Addresses of this machine to connect from, used in turn: to go out through one of
    /// several, or to have more ports than one address has. Default: the system chooses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bind: Vec<IpAddr>,
    /// Connect to the targets through this entry in `outbounds`, such as another proxy or a tunnel
    /// that leads into their network, where the host names of the targets are looked up then. For
    /// listeners with protocol `udp`, it has to take datagrams. Default: straight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<Name>,
    /// The protocol spoken with the targets. Default: `"h1"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<UpstreamProtocol>,
    /// Connect to the targets with TLS. `tls = {}` checks their certificates against the
    /// system's certificate authorities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<UpstreamTls>,
    /// Probe the targets at an interval and send requests only to those that pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<HealthCheck>,
    /// Keep requests away for a while from targets whose requests fail. Off when not set;
    /// `passive = {}` turns it on with the defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive: Option<PassiveCheck>,
}

impl Upstream {
    /// Default of `retries`.
    pub const DEFAULT_RETRIES: u32 = 1;
    /// Largest `retries`.
    pub const MAX_RETRIES: u32 = 10;

    /// Returns the balancing in effect.
    pub fn balance(&self) -> Balance {
        self.balance.unwrap_or_default()
    }

    /// Returns the key of `consistent_hash` in effect.
    pub fn hash_key(&self) -> HashKey {
        self.hash_key.clone().unwrap_or_default()
    }

    /// Returns the number of retries in effect.
    pub fn retries(&self) -> u32 {
        self.retries.unwrap_or(Self::DEFAULT_RETRIES)
    }

    /// Returns whether requests whose new connection was closed or reset go to another target.
    pub fn retry_on_reset(&self) -> bool {
        self.retry_on_reset.unwrap_or(false)
    }

    /// Returns the protocol in effect.
    pub fn protocol(&self) -> UpstreamProtocol {
        self.protocol.unwrap_or_default()
    }
}

/// The protocol spoken with the targets of an upstream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    /// HTTP/1.1.
    #[default]
    H1,
    /// HTTP/2 over TLS, agreed on during the handshake; needs `tls`. gRPC needs HTTP/2.
    H2,
    /// HTTP/2 without TLS, from the first byte (prior knowledge); not with `tls`.
    H2c,
}

/// TLS to the targets of an upstream. Relative paths are relative to the configuration file;
/// the files are read again on every change and on SIGHUP.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpstreamTls {
    /// Name sent to the targets (SNI) and that their certificates must have. Default: the host
    /// name of the target, or its IP address, which is checked against the IP addresses of the
    /// certificate and not sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Check the certificates of the targets. `false` accepts any certificate, so that anyone
    /// on the path can read and change the traffic. Default: `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<bool>,
    /// PEM file with the certificate authorities that the certificates of the targets must come
    /// from, in place of the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    /// Fingerprints of the certificates of the targets, such as `["sha256:..."]` with the digits
    /// that `openssl x509 -noout -fingerprint -sha256 -in cert.pem` prints. Those are trusted
    /// whoever issued them, whatever names they have and however old they are, such as ones that
    /// are signed by themselves, and no others.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pins: Vec<Fingerprint>,
    /// PEM file with the certificate chain, leaf first, that Wormway presents to targets that ask
    /// for one. Set together with `key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<PathBuf>,
    /// PEM file with the private key of `cert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
}

impl UpstreamTls {
    /// Whether the certificates of the targets are checked.
    pub fn verify(&self) -> bool {
        self.verify.unwrap_or(true)
    }
}

/// Active health checks: every target is probed at an interval, a target that fails gets no
/// requests until it passes again, and a new target is probed once before it gets any.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    /// How a target is probed.
    pub kind: HealthCheckKind,
    /// Port to probe in place of that of the target, such as a port for administration, or a TCP
    /// port next to a service on UDP. Not for targets that are Unix sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<NonZeroU16>,
    /// Path and query of the request of `"http"`. Default: `"/"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `Host` header of the request of `"http"`, such as `"api.internal"`. Default: `tls.sni`
    /// if set, otherwise the host name of the target or its IP address; with the port that is
    /// probed, unless it is 80, or 443 with TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Statuses that pass, for `"http"`. Default: 200 to 399.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Vec<u16>>,
    /// Time between the probes of a target. Default: `"5s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<Duration>,
    /// Longest wait for a probe, from connecting to the response header. Default: `"2s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
    /// Probes in a row that an unhealthy target must pass to get requests again. Default: 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthy: Option<u32>,
    /// Probes in a row that a healthy target must fail to get no more requests. Default: 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unhealthy: Option<u32>,
}

impl HealthCheck {
    /// Default of `path`.
    pub const DEFAULT_PATH: &str = "/";
    /// Default of `interval`.
    pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);
    /// Default of `timeout`.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
    /// Default of `healthy`.
    pub const DEFAULT_HEALTHY: u32 = 2;
    /// Default of `unhealthy`.
    pub const DEFAULT_UNHEALTHY: u32 = 3;

    /// Returns the path in effect.
    pub fn path(&self) -> &str {
        self.path.as_deref().unwrap_or(Self::DEFAULT_PATH)
    }

    /// Whether `status` passes.
    pub fn passes(&self, status: u16) -> bool {
        match &self.status {
            Some(statuses) => statuses.contains(&status),
            None => (200..400).contains(&status),
        }
    }

    /// Returns the interval in effect.
    pub fn interval(&self) -> Duration {
        self.interval.unwrap_or(Self::DEFAULT_INTERVAL)
    }

    /// Returns the timeout in effect.
    pub fn timeout(&self) -> Duration {
        self.timeout.unwrap_or(Self::DEFAULT_TIMEOUT)
    }

    /// Returns the number of passed probes in effect.
    pub fn healthy(&self) -> u32 {
        self.healthy.unwrap_or(Self::DEFAULT_HEALTHY)
    }

    /// Returns the number of failed probes in effect.
    pub fn unhealthy(&self) -> u32 {
        self.unhealthy.unwrap_or(Self::DEFAULT_UNHEALTHY)
    }
}

/// How a health check probes a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum HealthCheckKind {
    /// A TCP connection, without TLS.
    Tcp,
    /// A `GET` request with the protocol and the TLS settings of the upstream; a status in
    /// `status` passes.
    Http,
}

/// Passive health checks, as in Nginx: a target whose requests fail `max_fails` times within
/// `fail_timeout` gets no requests for `fail_timeout`. Failing means that the connection, its
/// TLS, sending the request or waiting for the response header failed or ran out of time; a
/// response passes whatever its status. When no other target is left, a target that is out
/// gets requests anyway, and is back once it answers one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PassiveCheck {
    /// Failures within `fail_timeout` that take a target out. Default: 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fails: Option<u32>,
    /// Time in which the failures count, and for which the target is out. Default: `"10s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_timeout: Option<Duration>,
}

impl PassiveCheck {
    /// Default of `max_fails`.
    pub const DEFAULT_MAX_FAILS: u32 = 1;
    /// Default of `fail_timeout`.
    pub const DEFAULT_FAIL_TIMEOUT: Duration = Duration::from_secs(10);

    /// Returns the number of failures in effect.
    pub fn max_fails(&self) -> u32 {
        self.max_fails.unwrap_or(Self::DEFAULT_MAX_FAILS)
    }

    /// Returns the fail timeout in effect.
    pub fn fail_timeout(&self) -> Duration {
        self.fail_timeout.unwrap_or(Self::DEFAULT_FAIL_TIMEOUT)
    }
}

/// How requests are spread over the targets of an upstream. Every way follows the weights.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    /// Each request goes to the next target in turn.
    #[default]
    RoundRobin,
    /// Each request goes to a target picked at random.
    Random,
    /// Each request goes to the target with the fewest requests in progress, relative to its
    /// weight.
    LeastConn,
    /// Requests with the same key, see `hash_key`, go to the same target, and adding or
    /// removing a target moves few keys.
    ConsistentHash,
}

/// What `consistent_hash` hashes: `"client_ip"`, `"uri"`, `{ header = "X-User" }` or
/// `{ cookie = "session" }`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum HashKey {
    /// The IP address of the client.
    #[default]
    ClientIp,
    /// The path and the query of the request, as sent.
    Uri,
    /// The value of a request header.
    Header(HeaderName),
    /// The value of a cookie.
    Cookie(String),
}

/// Time limits of the connections and requests to the targets of an upstream. A request that
/// runs out of time is answered with 504.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Time to connect to a target, TLS handshake included. Default: `"10s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect: Option<Duration>,
    /// Longest wait for the next data from a target, such as the response header. Default:
    /// `"60s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<Duration>,
    /// Longest wait for a target to take the next data of a request. Default: `"60s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<Duration>,
    /// How long an idle connection to a target is kept for the next request. Default: `"60s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle: Option<Duration>,
}

impl Timeouts {
    /// Default of `connect`.
    pub const DEFAULT_CONNECT: Duration = Duration::from_secs(10);
    /// Default of `read`.
    pub const DEFAULT_READ: Duration = Duration::from_secs(60);
    /// Default of `write`.
    pub const DEFAULT_WRITE: Duration = Duration::from_secs(60);
    /// Default of `idle`.
    pub const DEFAULT_IDLE: Duration = Duration::from_secs(60);

    /// Returns the connect timeout in effect.
    pub fn connect(&self) -> Duration {
        self.connect.unwrap_or(Self::DEFAULT_CONNECT)
    }

    /// Returns the read timeout in effect.
    pub fn read(&self) -> Duration {
        self.read.unwrap_or(Self::DEFAULT_READ)
    }

    /// Returns the write timeout in effect.
    pub fn write(&self) -> Duration {
        self.write.unwrap_or(Self::DEFAULT_WRITE)
    }

    /// Returns the idle timeout in effect.
    pub fn idle(&self) -> Duration {
        self.idle.unwrap_or(Self::DEFAULT_IDLE)
    }

    /// Whether every setting is left out.
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Time limits of a route, in place of those of its upstream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RouteTimeouts {
    /// Longest wait for the next data from the upstream. Default: `read` of the upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<Duration>,
    /// Longest wait for the upstream to take the next data of a request. Default: `write` of
    /// the upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<Duration>,
    /// Longest silence of both sides of a connection that is passed on as it is, on routes of
    /// listeners with protocol `tcp`, `tls` or `udp`, in place of `read` and `write`. Default:
    /// `"10m"`, and `"2m"` for the flows of `udp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle: Option<Duration>,
}

impl RouteTimeouts {
    /// Default of `idle` for connections.
    pub const DEFAULT_IDLE: Duration = Duration::from_secs(600);
    /// Default of `idle` for the flows of UDP: as long as address translation has to remember
    /// them at least (RFC 4787).
    pub const DEFAULT_IDLE_FLOW: Duration = Duration::from_secs(120);

    /// Returns the longest silence of a connection that is passed on as it is, or of a flow of
    /// datagrams.
    pub fn idle(&self, datagrams: bool) -> Duration {
        self.idle.unwrap_or(if datagrams {
            Self::DEFAULT_IDLE_FLOW
        } else {
            Self::DEFAULT_IDLE
        })
    }

    /// Whether every setting is left out.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// A server of an upstream. Written as its address, such as `"10.0.0.1:8080"`,
/// `"api.internal:8080"` or `"unix:/run/app.sock"`, or as a table with more settings, such as
/// `{ address = "10.0.0.1:8080", weight = 2 }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Address of the server.
    pub address: TargetAddress,
    /// Share of the requests relative to the other targets, from 1 to [`Target::MAX_WEIGHT`].
    pub weight: u32,
    /// Whether the target only gets requests that no other target can take, as when all of them
    /// are unhealthy or at their limit.
    pub backup: bool,
    /// The most requests in progress at the target at once, if limited. When every target is at
    /// its limit, requests get 503.
    pub concurrency_limit: Option<u32>,
}

impl Target {
    /// Weight of a target written as an address only.
    pub const DEFAULT_WEIGHT: u32 = 1;
    /// Largest weight. The load balancer keeps one slot per unit of weight, so the weight is
    /// bounded.
    pub const MAX_WEIGHT: u32 = 256;

    /// A target with the default settings.
    pub fn new(address: TargetAddress) -> Self {
        Self {
            address,
            weight: Self::DEFAULT_WEIGHT,
            backup: false,
            concurrency_limit: None,
        }
    }
}

/// Where a target is: an IP address and a port, a host name and a port, or a Unix socket. Host
/// names are resolved when the configuration is applied and every 30 seconds after; each of
/// their addresses becomes a target with the settings of the name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetAddress {
    /// An IP address and a port.
    Ip(SocketAddr),
    /// A host name, in lowercase, and a port.
    Name {
        /// The host name.
        host: String,
        /// The port.
        port: u16,
    },
    /// The absolute path of a Unix socket, written after `unix:`.
    Unix(PathBuf),
}

impl From<SocketAddr> for TargetAddress {
    /// The address itself.
    fn from(address: SocketAddr) -> Self {
        Self::Ip(address)
    }
}

impl FromStr for TargetAddress {
    type Err = InvalidTargetAddress;

    /// Parses `ip:port`, `[ipv6]:port`, `host:port` or `unix:/path`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Ok(address) = text.parse() {
            return Ok(Self::Ip(address));
        }
        let invalid = || InvalidTargetAddress(text.to_owned());
        if let Some(path) = text.strip_prefix("unix:") {
            // Quotes and backslashes would need escaping in logs and metrics.
            let plain = |b: u8| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\');
            if !Path::new(path).is_absolute() || !path.bytes().all(plain) {
                return Err(invalid());
            }
            return Ok(Self::Unix(path.into()));
        }
        let (host, port) = text.rsplit_once(':').ok_or_else(invalid)?;
        let port = port.parse().map_err(|_| invalid())?;
        if !is_host_name(host) {
            return Err(invalid());
        }
        Ok(Self::Name {
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

impl fmt::Display for TargetAddress {
    /// Writes the address in the form it is read.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(address) => address.fmt(f),
            Self::Name { host, port } => write!(f, "{host}:{port}"),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

impl Serialize for TargetAddress {
    /// Writes the address as a string.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for TargetAddress {
    /// Reads the address from a string.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(de::Error::custom)
    }
}

/// Whether `host` is a host name: dot-separated labels of 1 to 63 letters, digits, `-` and `_`,
/// not starting or ending with `-`, at most 253 characters in all, and not ending with a label of
/// digits only, which belongs to an IPv4 address.
pub(crate) fn is_host_name(host: &str) -> bool {
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    host.len() <= 253
        && host.split('.').all(label_ok)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
}

/// A target address that is neither an IP address with a port, a host name with a port nor the
/// absolute path of a Unix socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidTargetAddress(String);

impl fmt::Display for InvalidTargetAddress {
    /// Shows the address and the forms that are expected.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid address {:?}, expected an IP address or a host name with a port, such as \
             \"10.0.0.1:8080\" or \"api.internal:8080\", or a Unix socket such as \
             \"unix:/run/app.sock\"",
            self.0
        )
    }
}

impl std::error::Error for InvalidTargetAddress {}

/// The table form of a target.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetTable {
    /// Address of the server.
    address: TargetAddress,
    /// Share of the requests.
    #[serde(default = "default_weight", skip_serializing_if = "is_default_weight")]
    weight: u32,
    /// Whether the target is in reserve.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    backup: bool,
    /// The most requests in progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    concurrency_limit: Option<u32>,
}

/// Weight of a table without one.
fn default_weight() -> u32 {
    Target::DEFAULT_WEIGHT
}

/// Whether a weight is the default one, which is not written out.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature that serde asks for"
)]
fn is_default_weight(weight: &u32) -> bool {
    *weight == Target::DEFAULT_WEIGHT
}

impl Serialize for Target {
    /// Writes the address alone when the other settings are the defaults, the table otherwise.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if *self == Self::new(self.address.clone()) {
            return self.address.serialize(serializer);
        }
        TargetTable {
            address: self.address.clone(),
            weight: self.weight,
            backup: self.backup,
            concurrency_limit: self.concurrency_limit,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Target {
    /// Reads either form.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TargetVisitor)
    }
}

/// Reads a target from a string or a table.
struct TargetVisitor;

impl<'de> Visitor<'de> for TargetVisitor {
    type Value = Target;

    /// Describes both forms for error messages.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "an address such as \"10.0.0.1:8080\", or a table with address and more settings",
        )
    }

    /// The address form.
    fn visit_str<E: de::Error>(self, text: &str) -> Result<Target, E> {
        text.parse().map(Target::new).map_err(E::custom)
    }

    /// The table form.
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Target, A::Error> {
        let table = TargetTable::deserialize(MapAccessDeserializer::new(map))?;
        Ok(Target {
            address: table.address,
            weight: table.weight,
            backup: table.backup,
            concurrency_limit: table.concurrency_limit,
        })
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Target {
    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Target".into()
    }

    /// Either form; keep the weight bounds in sync with `Target`.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A server of an upstream: its address, such as \"10.0.0.1:8080\", \"api.internal:8080\" or \"unix:/run/app.sock\", or a table with more settings. Host names are resolved when the configuration is applied and every 30 seconds after, or by the proxy that the outbound of the upstream leads to.",
            "anyOf": [
                { "type": "string" },
                {
                    "type": "object",
                    "properties": {
                        "address": {
                            "description": "Address of the server.",
                            "type": "string"
                        },
                        "weight": {
                            "description": "Share of the requests relative to the other targets.",
                            "type": "integer",
                            "minimum": 1,
                            "maximum": Target::MAX_WEIGHT,
                            "default": Target::DEFAULT_WEIGHT
                        },
                        "backup": {
                            "description": "Give the target only the requests that no other target can take, as when all of them are unhealthy or at their limit.",
                            "type": "boolean",
                            "default": false
                        },
                        "concurrency_limit": {
                            "description": "The most requests in progress at the target at once. When every target is at its limit, requests get 503.",
                            "type": "integer",
                            "minimum": 1
                        }
                    },
                    "required": ["address"],
                    "additionalProperties": false
                }
            ]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads the targets of a TOML upstream.
    fn targets(text: &str) -> Result<Vec<Target>, toml::de::Error> {
        toml::from_str::<Upstream>(text).map(|upstream| upstream.targets)
    }

    /// The target at `address` with the default weight.
    fn target(address: &str) -> Target {
        Target::new(address.parse().unwrap())
    }

    /// Both forms are read, and a table without a weight gets the default one.
    #[test]
    fn reads_both_forms() {
        let read = targets(
            r#"targets = ["10.0.0.1:80", { address = "[::1]:8080", weight = 3 }, { address = "10.0.0.2:80" }]"#,
        )
        .unwrap();
        assert_eq!(
            read,
            [
                target("10.0.0.1:80"),
                Target {
                    weight: 3,
                    ..target("[::1]:8080")
                },
                target("10.0.0.2:80"),
            ]
        );
    }

    /// The default weight is written as the address alone, and both forms read back.
    #[test]
    fn writes_the_short_form_when_possible() {
        let upstream = Upstream {
            targets: vec![
                target("10.0.0.1:80"),
                Target {
                    weight: 2,
                    ..target("api.internal:80")
                },
                Target {
                    backup: true,
                    concurrency_limit: Some(20),
                    ..target("unix:/run/app.sock")
                },
            ],
            ..Upstream::default()
        };
        let json = serde_json::to_string(&upstream).unwrap();
        assert_eq!(
            json,
            r#"{"targets":["10.0.0.1:80",{"address":"api.internal:80","weight":2},{"address":"unix:/run/app.sock","backup":true,"concurrency_limit":20}]}"#
        );
        assert_eq!(serde_json::from_str::<Upstream>(&json).unwrap(), upstream);
        let toml = toml::to_string(&upstream).unwrap();
        assert_eq!(toml::from_str::<Upstream>(&toml).unwrap(), upstream);
    }

    /// Host names are kept in lowercase with their port; anything else that is not an IP
    /// address is rejected.
    #[test]
    fn reads_host_names() {
        assert_eq!(
            "API.internal:8080".parse::<TargetAddress>(),
            Ok(TargetAddress::Name {
                host: "api.internal".to_owned(),
                port: 8080
            })
        );
        assert!("my_service:80".parse::<TargetAddress>().is_ok());
        assert_eq!(
            "unix:/run/app.sock".parse::<TargetAddress>(),
            Ok(TargetAddress::Unix("/run/app.sock".into()))
        );
        for text in [
            "unix:",
            "unix:run/app.sock",
            "unix:/run/my app.sock",
            "unix:/run/\"app\".sock",
            "backend",
            "backend:",
            "backend:http",
            "backend:70000",
            "-backend:80",
            "back end:80",
            "a..b:80",
            "10.0.0.256:80",
            "::1:80",
            "[backend]:80",
            "http://backend:80",
        ] {
            assert!(text.parse::<TargetAddress>().is_err(), "{text}");
        }
    }

    /// Missing ports, unknown keys and other types are rejected with a message.
    #[test]
    fn rejects_malformed_targets() {
        let error = targets(r#"targets = ["backend"]"#).unwrap_err();
        assert!(
            error.message().starts_with("invalid address \"backend\""),
            "{error}"
        );
        assert!(targets(r#"targets = ["10.0.0.1"]"#).is_err());
        let error = targets(r#"targets = [{ address = "10.0.0.1", weight = 2 }]"#).unwrap_err();
        assert!(error.message().contains("invalid address"), "{error}");
        let error =
            targets(r#"targets = [{ address = "10.0.0.1:80", reserve = true }]"#).unwrap_err();
        assert!(
            error.message().contains("unknown field `reserve`"),
            "{error}"
        );
        let error = targets("targets = [80]").unwrap_err();
        assert!(error.message().contains("an address such as"), "{error}");
    }

    /// The protocol and the TLS settings are read and written back; an empty table turns TLS
    /// on with the defaults.
    #[test]
    fn reads_protocols_and_tls() {
        let text = r#"
            targets = ["10.0.0.1:443"]
            protocol = "h2"
            tls = { sni = "api.internal", ca = "certs/ca.pem", cert = "certs/wormway.crt", key = "certs/wormway.key" }
        "#;
        let upstream: Upstream = toml::from_str(text).unwrap();
        assert_eq!(upstream.protocol(), UpstreamProtocol::H2);
        let tls = upstream.tls.clone().unwrap();
        assert_eq!(tls.sni.as_deref(), Some("api.internal"));
        assert!(tls.verify());
        assert_eq!(tls.ca, Some(PathBuf::from("certs/ca.pem")));
        let toml = toml::to_string(&upstream).unwrap();
        assert_eq!(toml::from_str::<Upstream>(&toml).unwrap(), upstream);

        let plain: Upstream = toml::from_str("targets = []\ntls = {}").unwrap();
        assert_eq!(plain.protocol(), UpstreamProtocol::H1);
        assert_eq!(plain.tls, Some(UpstreamTls::default()));
        assert!(toml::from_str::<Upstream>("targets = []\ntls = { crt = \"a\" }").is_err());
    }

    /// Health checks are read and written back, with their defaults when left out.
    #[test]
    fn reads_health_checks() {
        let text = r#"
            targets = ["10.0.0.1:80"]
            health_check = { kind = "http", port = 9000, path = "/healthz", host = "api.internal", status = [200, 204], interval = "10s", timeout = "1s", healthy = 1, unhealthy = 5 }
            passive = { max_fails = 3, fail_timeout = "30s" }
        "#;
        let upstream: Upstream = toml::from_str(text).unwrap();
        let check = upstream.health_check.clone().unwrap();
        assert_eq!(check.kind, HealthCheckKind::Http);
        assert_eq!(check.port.map(NonZeroU16::get), Some(9000));
        assert_eq!(check.path(), "/healthz");
        assert!(check.passes(204));
        assert!(!check.passes(301));
        assert_eq!(check.interval(), Duration::from_secs(10));
        assert_eq!((check.healthy(), check.unhealthy()), (1, 5));
        let passive = upstream.passive.clone().unwrap();
        assert_eq!(passive.max_fails(), 3);
        assert_eq!(passive.fail_timeout(), Duration::from_secs(30));
        let toml = toml::to_string(&upstream).unwrap();
        assert_eq!(toml::from_str::<Upstream>(&toml).unwrap(), upstream);
        let json = serde_json::to_string(&upstream).unwrap();
        assert_eq!(serde_json::from_str::<Upstream>(&json).unwrap(), upstream);

        let text = r#"
            targets = ["10.0.0.1:80"]
            health_check = { kind = "tcp" }
            passive = {}
        "#;
        let plain: Upstream = toml::from_str(text).unwrap();
        let check = plain.health_check.unwrap();
        assert_eq!(check.path(), HealthCheck::DEFAULT_PATH);
        assert!(check.passes(200) && check.passes(399));
        assert!(!check.passes(199) && !check.passes(400));
        assert_eq!(check.timeout(), HealthCheck::DEFAULT_TIMEOUT);
        assert_eq!(check.healthy(), HealthCheck::DEFAULT_HEALTHY);
        assert_eq!(check.unhealthy(), HealthCheck::DEFAULT_UNHEALTHY);
        let passive = plain.passive.unwrap();
        assert_eq!(passive.max_fails(), PassiveCheck::DEFAULT_MAX_FAILS);
        assert_eq!(passive.fail_timeout(), PassiveCheck::DEFAULT_FAIL_TIMEOUT);

        let rejected = [
            "health_check = {}",
            "health_check = { kind = \"grpc\" }",
            "health_check = { kind = \"tcp\", port = 0 }",
            "health_check = { kind = \"tcp\", ports = [8081] }",
            "passive = { max_fails = 1, window = \"1s\" }",
        ];
        for setting in rejected {
            let text = format!("targets = []\n{setting}");
            assert!(toml::from_str::<Upstream>(&text).is_err(), "{setting}");
        }
    }

    /// Balancing, the hash key, the time limits and the retries are read and written back.
    #[test]
    fn reads_and_writes_the_settings() {
        let text = r#"
            targets = ["10.0.0.1:80"]
            balance = "consistent_hash"
            hash_key = { cookie = "session" }
            timeouts = { connect = "2s", idle = "5m" }
            retries = 0
            retry_on_reset = true
            retry_on_status = [502, 503]
            bind = ["192.0.2.1", "::1"]
        "#;
        let upstream: Upstream = toml::from_str(text).unwrap();
        assert_eq!(upstream.balance(), Balance::ConsistentHash);
        assert_eq!(upstream.hash_key(), HashKey::Cookie("session".to_owned()));
        assert_eq!(upstream.timeouts.connect(), Duration::from_secs(2));
        assert_eq!(upstream.timeouts.read(), Timeouts::DEFAULT_READ);
        assert_eq!(upstream.timeouts.idle(), Duration::from_secs(300));
        assert_eq!(upstream.retries(), 0);
        assert!(upstream.retry_on_reset());
        assert_eq!(upstream.retry_on_status, [502, 503]);
        assert_eq!(upstream.bind.len(), 2);
        let toml = toml::to_string(&upstream).unwrap();
        assert_eq!(toml::from_str::<Upstream>(&toml).unwrap(), upstream);
        let json = serde_json::to_string(&upstream).unwrap();
        assert_eq!(serde_json::from_str::<Upstream>(&json).unwrap(), upstream);

        let plain: Upstream = toml::from_str(r#"targets = ["10.0.0.1:80"]"#).unwrap();
        assert_eq!(plain.balance(), Balance::RoundRobin);
        assert_eq!(plain.hash_key(), HashKey::ClientIp);
        assert_eq!(plain.retries(), Upstream::DEFAULT_RETRIES);
        assert!(!plain.retry_on_reset());
        assert_eq!(plain.timeouts, Timeouts::default());
        for key in [r#""uri""#, r#"{ header = "X-User" }"#, r#""client_ip""#] {
            let text = format!("targets = [\"10.0.0.1:80\"]\nhash_key = {key}");
            assert!(toml::from_str::<Upstream>(&text).is_ok(), "{key}");
        }
        assert!(toml::from_str::<Upstream>("targets = []\nbalance = \"fastest\"").is_err());
        assert!(toml::from_str::<Upstream>("targets = []\nprotocol = \"h3\"").is_err());
        assert!(toml::from_str::<Upstream>("targets = []\ntimeouts = { total = \"1s\" }").is_err());
    }
}
