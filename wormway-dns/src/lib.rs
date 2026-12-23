//! Looks up the addresses of host names, for the destinations of the proxies: with the servers of
//! the system or others, over UDP, TCP, TLS or HTTPS, and with a cache that keeps answers for as
//! long as they say.
//!
//! IPv4 and IPv6 addresses are asked for at the same time. Once there are some of one kind, the
//! others get only a moment more, so that a server that never answers for one kind does not hold
//! everything up.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{Name, RecordType};
use hickory_resolver::system_conf::read_system_conf;
use rustls::ClientConfig;
use tokio::sync::Mutex;
use tokio::time::Instant;
use wormway_core::config::{DnsServer, DnsSettings, IpVersion};
use wormway_tls::{ClientSettings, client_config};

/// How long addresses of the other kind are waited for once there are some, as RFC 8305 has it.
const OTHER_KIND: Duration = Duration::from_millis(50);
/// How long the servers of the system stay as they were read when they do not answer: networks
/// change, and their servers with them.
const READ_AGAIN: Duration = Duration::from_secs(5);
/// Most addresses that the name of a server is asked at.
const MAX_SERVER_ADDRESSES: usize = 4;

/// Looks up host names. Clones share their cache.
#[derive(Clone)]
pub struct Resolver {
    /// What the clones share.
    shared: Arc<Shared>,
}

/// What the clones of a [`Resolver`] share.
struct Shared {
    /// How to look names up.
    settings: DnsSettings,
    /// The TLS settings for the servers; `None` for those that trust what the system does.
    tls: Option<ClientConfig>,
    /// What asks the servers, once a name was looked up.
    client: ArcSwapOption<Client>,
    /// Held while that is built.
    building: Mutex<()>,
}

/// What asks the servers.
struct Client {
    /// The resolver, with its cache.
    resolver: TokioResolver,
    /// When it was built.
    built: Instant,
}

impl Resolver {
    /// Looks names up as `settings` say. It does nothing until the first one.
    pub fn new(settings: DnsSettings) -> Self {
        Self::with_tls(settings, None)
    }

    /// Like [`Resolver::new`], with the TLS settings `tls` for the servers, if set.
    fn with_tls(settings: DnsSettings, tls: Option<ClientConfig>) -> Self {
        let shared = Shared {
            settings,
            tls,
            client: ArcSwapOption::empty(),
            building: Mutex::new(()),
        };
        Self {
            shared: Arc::new(shared),
        }
    }

    /// Returns the addresses of `name`, at least one, those of the preferred kind first. The name
    /// is one that [`DomainName`](wormway_core::config::DomainName) would take, in lowercase.
    pub async fn lookup(&self, name: &str) -> Result<Vec<IpAddr>, LookupError> {
        let settings = &self.shared.settings;
        if let Some(addresses) = settings.hosts.get(name) {
            return in_order(settings.prefer, addresses.clone());
        }
        let parsed = Name::from_ascii(name).map_err(|_| LookupError::NotFound)?;
        let client = self.client(None).await?;
        let found = match client.lookup(&parsed, settings.prefer).await {
            // Maybe other servers are in charge by now.
            Err(LookupError::Failed(_)) if client.built.elapsed() > READ_AGAIN => {
                let client = self.client(Some(&client)).await?;
                client.lookup(&parsed, settings.prefer).await?
            }
            found => found?,
        };
        in_order(settings.prefer, found)
    }

    /// Returns what asks the servers, built if there is none yet, or if there is only `old`.
    async fn client(&self, old: Option<&Arc<Client>>) -> Result<Arc<Client>, LookupError> {
        let shared = &self.shared;
        let is_old = |client: &Arc<Client>| old.is_some_and(|old| Arc::ptr_eq(old, client));
        if let Some(client) = shared.client.load_full().filter(|client| !is_old(client)) {
            return Ok(client);
        }
        let _building = shared.building.lock().await;
        if let Some(client) = shared.client.load_full().filter(|client| !is_old(client)) {
            return Ok(client);
        }
        let resolver = build(&shared.settings, shared.tls.clone()).await;
        let resolver = resolver.map_err(LookupError::Failed)?;
        let client = Arc::new(Client {
            resolver,
            built: Instant::now(),
        });
        shared.client.store(Some(client.clone()));
        Ok(client)
    }
}

/// Returns `addresses` with those of the version `prefer` first, or an error if there are none.
fn in_order(prefer: IpVersion, addresses: Vec<IpAddr>) -> Result<Vec<IpAddr>, LookupError> {
    let (mut first, second): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv4() == (prefer == IpVersion::Ipv4));
    first.extend(second);
    if first.is_empty() {
        return Err(LookupError::NotFound);
    }
    Ok(first)
}

impl Client {
    /// Returns the addresses of `name`, of both kinds unless those that are not of the version
    /// `prefer` take too long.
    async fn lookup(&self, name: &Name, prefer: IpVersion) -> Result<Vec<IpAddr>, LookupError> {
        let (first, second) = match prefer {
            IpVersion::Ipv4 => (RecordType::A, RecordType::AAAA),
            IpVersion::Ipv6 => (RecordType::AAAA, RecordType::A),
        };
        let mut first = Box::pin(self.ask(name, first));
        let mut second = Box::pin(self.ask(name, second));
        let (done, rest) = tokio::select! {
            biased;
            done = &mut first => (done, second),
            done = &mut second => (done, first),
        };
        match done {
            Ok(mut addresses) => {
                if let Ok(Ok(more)) = tokio::time::timeout(OTHER_KIND, rest).await {
                    addresses.extend(more);
                }
                Ok(addresses)
            }
            // There may still be some of the other kind.
            Err(error) => match rest.await {
                // Not to have any of one kind says less than what went wrong with the other.
                Err(LookupError::NotFound) => Err(error),
                other => other,
            },
        }
    }

    /// Returns the addresses in the records of type `kind` of `name`, at least one.
    async fn ask(&self, name: &Name, kind: RecordType) -> Result<Vec<IpAddr>, LookupError> {
        let found = self.resolver.lookup(name.clone(), kind).await?;
        let addresses = found.answers().iter();
        let addresses: Vec<_> = addresses.filter_map(|r| r.data.ip_addr()).collect();
        if addresses.is_empty() {
            return Err(LookupError::NotFound);
        }
        Ok(addresses)
    }
}

/// Builds what asks the servers of `settings`, with the TLS settings `tls` if set. The names of
/// servers are looked up by the system.
async fn build(settings: &DnsSettings, tls: Option<ClientConfig>) -> Result<TokioResolver, String> {
    let mut options = ResolverOpts::default();
    let (mut domain, mut search, mut servers) = (None, Vec::new(), Vec::new());
    let mut over_tls = false;
    for server in &settings.servers {
        match server {
            DnsServer::System => {
                let read = tokio::task::spawn_blocking(read_system_conf).await;
                let read = read.map_err(|error| error.to_string())?;
                let (config, system) = read.map_err(|error| {
                    format!("cannot read the DNS servers of the system: {error}")
                })?;
                options = system;
                domain = config.domain().cloned();
                search = config.search().to_vec();
                servers.extend_from_slice(config.name_servers());
            }
            DnsServer::Plain(address) => {
                let server = NameServerConfig::udp_and_tcp(address.ip());
                servers.push(at_port(server, address.port()));
            }
            DnsServer::Tls { host, port } => {
                over_tls = true;
                for ip in addresses(host).await? {
                    let server = NameServerConfig::tls(ip, host.as_str().into());
                    servers.push(at_port(server, *port));
                }
            }
            DnsServer::Https { host, port, path } => {
                over_tls = true;
                for ip in addresses(host).await? {
                    let path = Some(path.as_str().into());
                    let server = NameServerConfig::https(ip, host.as_str().into(), path);
                    servers.push(at_port(server, *port));
                }
            }
        }
    }
    let config = ResolverConfig::from_parts(domain, search, servers);
    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(options);
    if over_tls {
        let tls = match tls {
            Some(tls) => tls,
            None => {
                // Reads the authorities of the system.
                let read = || client_config(&ClientSettings::default());
                let read = tokio::task::spawn_blocking(read).await;
                (*read.map_err(|error| error.to_string())??).clone()
            }
        };
        builder = builder.with_tls_config(tls);
    }
    builder.build().map_err(|error| error.to_string())
}

/// Returns `server` with all of its connections to `port`.
fn at_port(mut server: NameServerConfig, port: u16) -> NameServerConfig {
    for connection in &mut server.connections {
        connection.port = port;
    }
    server
}

/// Returns the addresses of the server `host`, an IP address or a name.
async fn addresses(host: &str) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![ip]);
    }
    let found = tokio::net::lookup_host((host, 0)).await;
    let found = found.map_err(|error| format!("cannot look up the DNS server {host}: {error}"))?;
    let mut addresses: Vec<_> = found.map(|address| address.ip()).collect();
    addresses.dedup();
    addresses.truncate(MAX_SERVER_ADDRESSES);
    Ok(addresses)
}

/// Why there are no addresses of a name.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LookupError {
    /// The name does not exist, or has no address.
    #[error("no such host")]
    NotFound,
    /// No server gave an answer, with why.
    #[error("lookup failed: {0}")]
    Failed(String),
}

impl From<NetError> for LookupError {
    /// Tells a name without addresses from servers that do not answer.
    fn from(error: NetError) -> Self {
        if error.is_no_records_found() {
            Self::NotFound
        } else {
            Self::Failed(error.to_string())
        }
    }
}

#[cfg(test)]
mod tests;
