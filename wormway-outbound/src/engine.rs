//! The outbounds of each configuration, built with what their settings refer to: passwords,
//! authorities and certificates.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use quinn::crypto::rustls::QuicClientConfig;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;
use wormway_core::config::{
    self, ByteSize, Config, Issue, Name, OutboundGroup, OutboundProtocol, Protocol, Rule, Secret,
    TargetAddress, WebSocketClient,
};
use wormway_dns::Resolver;
use wormway_protocols::hysteria2::SignIn;
use wormway_protocols::shadowsocks::Password;
use wormway_protocols::websocket::Target;
use wormway_protocols::{Destination, Host, trojan, vless};
use wormway_quic::Salamander;
use wormway_runtime::{
    AgentsReport, BoxFuture, CrewReport, Engine, GroupReport, GroupsReport, Services, Staged,
};
use wormway_tls::{Certificates, ClientSettings, client_config};

use crate::dial::Sources;
use crate::group::{Fetch, Group};
use crate::hysteria2::{self, Hysteria2};
use crate::server::{Credentials, Server, Speaks};
use crate::socks5::MAX_CREDENTIAL;
use crate::trail::Trails;
use crate::tunnel::{Crew, Doors, Tunnel};
use crate::{Outbound, Way};

/// The application protocol of HTTP proxies.
pub(crate) const HTTP1: &[u8] = b"http/1.1";
/// The one that browsers would rather have, which proxies that look like a web server are offered
/// too.
const HTTP2: &[u8] = b"h2";
/// The one of Hysteria 2, which looks like a web server over QUIC.
const HTTP3: &[u8] = b"h3";
/// What requests for WebSocket say that they come from, unless their headers say something else.
const BROWSER: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";

/// The outbounds. Clones share them.
#[derive(Clone)]
pub struct Outbounds {
    /// What the clones share.
    shared: Arc<Shared>,
}

/// What the clones of [`Outbounds`] share.
struct Shared {
    /// Looks up the names of other proxies.
    resolver: Resolver,
    /// Reads the files of their TLS settings.
    certificates: Certificates,
    /// Those that every configuration has.
    fixed: [Arc<Outbound>; 2],
    /// Those of the configuration in effect.
    current: ArcSwap<Table>,
    /// Those of the configuration that was prepared last.
    prepared: ArcSwap<BTreeMap<Name, Arc<Outbound>>>,
    /// What has left for other proxies.
    trails: Trails,
    /// The TLS with the servers that have what groups fetch, once there is a group that needs it.
    checks: OnceLock<TlsConnector>,
}

/// Outbounds by their name, with what they were built from.
type Table = BTreeMap<Name, (Arc<Loaded>, Arc<Outbound>)>;

/// The settings of an outbound, and what they refer to.
#[derive(PartialEq)]
struct Loaded {
    /// The settings.
    settings: config::Outbound,
    /// The password.
    password: Option<String>,
    /// The password of Salamander.
    salamander: Option<String>,
    /// What is in the files of the TLS settings.
    tls: Option<ClientSettings>,
}

/// The TLS with another proxy: how to make the handshake, and the name that its certificate has to
/// have.
type Tls = (Arc<ClientConfig>, ServerName<'static>);

impl Outbounds {
    /// Creates the outbounds of configurations that have none: `direct` and `block`, which others
    /// have too. `resolver` looks up the names of other proxies, and the files of their TLS
    /// settings are relative to the configuration file of `certificates`.
    pub fn new(resolver: Resolver, certificates: Certificates) -> Self {
        let fixed = |name: &str, way| {
            let name = name.parse().expect("a sound name");
            Arc::new(Outbound::new(name, way))
        };
        Self {
            shared: Arc::new(Shared {
                resolver,
                certificates,
                fixed: [
                    fixed(Rule::DIRECT, Way::Direct(Arc::default())),
                    fixed(Rule::BLOCK, Way::Block),
                ],
                current: ArcSwap::default(),
                prepared: ArcSwap::default(),
                trails: Trails::default(),
                checks: OnceLock::new(),
            }),
        }
    }

    /// Adds the engine that builds the outbounds of each configuration, ahead of those that ask
    /// for them with [`Outbounds::find`], the listeners where the machines sign in that some lead
    /// to, and the reports of these and of the groups.
    pub fn register(&self, services: &mut Services) {
        services.add_engine(self.clone());
        services.register(Protocol::Tunnel, Doors::new(self.clone()));
        services.set_groups_report(self.clone());
        services.set_agents_report(self.clone());
    }

    /// Returns the outbound called `name` for an engine that prepares the same configuration. It
    /// is there for as long as somebody holds on to it, whatever comes after.
    pub fn find(&self, name: &str) -> Option<Arc<Outbound>> {
        let mut fixed = self.shared.fixed.iter();
        if let Some(fixed) = fixed.find(|outbound| outbound.name.as_str() == name) {
            return Some(fixed.clone());
        }
        self.shared.prepared.load().get(name).cloned()
    }

    /// Returns those who have signed in for the outbound in effect that is called `name`, if it is
    /// one that machines can sign in for.
    pub(crate) fn crew(&self, name: &str) -> Option<Arc<Crew>> {
        let current = self.shared.current.load();
        let (_, outbound) = current.get(name)?;
        outbound.tunnel().map(|tunnel| tunnel.crew().clone())
    }

    /// Returns what tells which outbounds something has gone through that comes in from this very
    /// process.
    pub fn trails(&self) -> &Trails {
        &self.shared.trails
    }

    /// Returns the outbound that connects straight to destinations, from any address.
    pub fn direct(&self) -> Arc<Outbound> {
        let [direct, _] = &self.shared.fixed;
        direct.clone()
    }

    /// Returns what looks up the names of other proxies, and those of the destinations of members
    /// that go straight there, for whoever has nothing else to look them up with.
    pub fn resolver(&self) -> &Resolver {
        &self.shared.resolver
    }

    /// Returns what reads the files that settings refer to.
    pub(crate) fn certificates(&self) -> &Certificates {
        &self.shared.certificates
    }

    /// Returns the outbound called `name` as `loaded` says, the running one if that is the same.
    /// It may read the authorities of the system.
    fn build(&self, name: &Name, loaded: Loaded) -> Result<(Arc<Loaded>, Arc<Outbound>), Issue> {
        let current = self.shared.current.load();
        if let Some((before, outbound)) = current.get(name)
            && **before == loaded
        {
            return Ok((before.clone(), outbound.clone()));
        }
        let way = self.way(name, &loaded)?;
        let outbound = Arc::new(Outbound::new(name.clone(), way));
        Ok((Arc::new(loaded), outbound))
    }

    /// Returns the `group` called `name` that has these `members`, the running one if nothing about
    /// it has changed, with its `settings`. It may read the authorities of the system.
    fn build_group(
        &self,
        name: &Name,
        settings: &config::Outbound,
        group: &OutboundGroup,
        members: Vec<Arc<Outbound>>,
    ) -> Result<(Arc<Loaded>, Arc<Outbound>), Issue> {
        let current = self.shared.current.load();
        let running = current.get(name).and_then(|(loaded, outbound)| {
            let group = outbound.group()?;
            Some((loaded, outbound, group))
        });
        if let Some((loaded, outbound, group)) = running
            && loaded.settings == *settings
            && group.consists_of(&members)
        {
            return Ok((loaded.clone(), outbound.clone()));
        }
        let fetch = self.fetch(group).map_err(|problem| {
            let at = format!("outbounds.{name}.group.url");
            Issue::new(at, problem)
        })?;
        let last = running.map(|(_, _, group)| &**group);
        let group = Group::new(members, group.pick(), Arc::new(fetch), last);
        let outbound = Outbound::new(name.clone(), Way::Group(Arc::new(group)));
        let loaded = Loaded {
            settings: settings.clone(),
            password: None,
            salamander: None,
            tls: None,
        };
        Ok((Arc::new(loaded), Arc::new(outbound)))
    }

    /// Returns what the members of `group` are looked at with.
    fn fetch(&self, group: &OutboundGroup) -> Result<Fetch, String> {
        let url = group.url();
        let server = destination(&url.server).ok_or("no such host or port")?;
        let tls = if url.is_https {
            let name = Server::tls_name(&server.host, None)?;
            Some((self.checks()?, name))
        } else {
            None
        };
        Ok(Fetch {
            url,
            is_usual: group.url.is_none(),
            server,
            tls,
            interval: group.interval().get(),
            limit: group.timeout().get(),
            resolver: self.shared.resolver.clone(),
        })
    }

    /// Returns what makes the TLS handshake with the servers that have what groups fetch.
    fn checks(&self) -> Result<TlsConnector, String> {
        if let Some(checks) = self.shared.checks.get() {
            return Ok(checks.clone());
        }
        let checks = client_config(&ClientSettings {
            alpn: vec![HTTP1.to_vec()],
            ..ClientSettings::default()
        });
        let checks = TlsConnector::from(checks?);
        Ok(self.shared.checks.get_or_init(|| checks).clone())
    }

    /// Returns where the outbound called `name` leads, as `loaded` says.
    fn way(&self, name: &Name, loaded: &Loaded) -> Result<Way, Issue> {
        let settings = &loaded.settings;
        let issue =
            |field: &str, problem: String| Issue::new(format!("outbounds.{name}.{field}"), problem);
        let sources = Sources::new(&settings.bind);
        if settings.protocol == OutboundProtocol::Direct {
            return Ok(Way::Direct(Arc::new(sources)));
        }
        if settings.protocol == OutboundProtocol::Tunnel {
            let password = loaded.password.as_deref();
            let password = password.ok_or_else(|| issue("password", "needed".to_owned()))?;
            let tunnel = Tunnel::new(self.crew_for(name, password), settings.udp());
            return Ok(Way::Tunnel(tunnel));
        }
        let server = settings.address.as_ref().and_then(destination);
        let server = server.ok_or_else(|| issue("address", "no such host or port".to_owned()))?;
        let tls = loaded.tls.as_ref().map(|client| {
            let sni = settings.tls.as_ref().and_then(|tls| tls.sni.as_deref());
            Ok((client_config(client)?, Server::tls_name(&server.host, sni)?))
        });
        let tls = tls.transpose().map_err(|problem| issue("tls", problem))?;
        let speaks = speaks(loaded, tls.as_ref());
        let websocket = settings.websocket.as_ref().map(|websocket| {
            let sni = settings.tls.as_ref().and_then(|tls| tls.sni.as_deref());
            target(websocket, sni, &server)
        });
        Ok(Way::Proxy(Arc::new(Server {
            websocket,
            at: server,
            resolver: self.shared.resolver.clone(),
            sources,
            tls: tls.map(|(config, name)| (TlsConnector::from(config), name)),
            speaks: speaks.map_err(|(field, problem)| issue(field, problem))?,
            datagrams: settings.udp(),
            trails: self.shared.trails.clone(),
        })))
    }

    /// Returns those who have signed in for the outbound called `name` with this `password`: they
    /// stay whatever else about it changes.
    fn crew_for(&self, name: &Name, password: &str) -> Arc<Crew> {
        let current = self.shared.current.load();
        let is_same = |loaded: &Loaded| loaded.password.as_deref() == Some(password);
        let last = current.get(name).filter(|(loaded, _)| is_same(loaded));
        let last = last.and_then(|(_, outbound)| outbound.tunnel());
        let crew = last.map(|tunnel| tunnel.crew().clone());
        crew.unwrap_or_else(|| Arc::new(Crew::new(password)))
    }

    /// Reads what `settings`, those of the outbound called `name`, refer to. All problems are
    /// returned.
    fn load(&self, name: &Name, settings: &config::Outbound) -> Result<Loaded, Vec<Issue>> {
        let certificates = &self.shared.certificates;
        let at = |field: &str| format!("outbounds.{name}.{field}");
        let mut issues = Vec::new();
        // Reads a secret, unless there is a `problem` with one of that length.
        let mut read = |field, secret: &Option<Secret>, problem: &dyn Fn(usize) -> Option<_>| {
            let text = secret.as_ref()?.read(certificates.base());
            let text = text.and_then(|text| problem(text.len()).map_or(Ok(text), Err));
            let text = text.map_err(|problem| issues.push(Issue::new(at(field), problem)));
            text.ok()
        };
        let password = read(
            "password",
            &settings.password,
            &|length| match settings.protocol {
                OutboundProtocol::Socks5 if length > MAX_CREDENTIAL => {
                    Some(format!("SOCKS5 takes at most {MAX_CREDENTIAL} bytes"))
                }
                OutboundProtocol::Tunnel if length < config::Tunnel::LEAST_PASSWORD => {
                    Some(config::Tunnel::SHORT_PASSWORD.to_owned())
                }
                _ => None,
            },
        );
        let salamander = &settings.hysteria2.salamander;
        let salamander = read("hysteria2.salamander", salamander, &|length| {
            let least = Salamander::SHORTEST;
            (length < least).then(|| format!("too short: servers take {least} bytes or more"))
        });
        let tls = settings.tls().and_then(|tls| {
            let client = certificates.read_client_settings(&tls, &at("tls"));
            let mut client = client.map_err(|problems| issues.extend(problems)).ok()?;
            client.alpn = match settings.protocol {
                OutboundProtocol::HttpProxy => vec![HTTP1.to_vec()],
                // As browsers do, since WebSocket starts with that.
                _ if settings.websocket.is_some() => vec![HTTP1.to_vec()],
                OutboundProtocol::Trojan | OutboundProtocol::Vless => {
                    vec![HTTP2.to_vec(), HTTP1.to_vec()]
                }
                OutboundProtocol::Hysteria2 => vec![HTTP3.to_vec()],
                _ => Vec::new(),
            };
            Some(client)
        });
        if !issues.is_empty() {
            return Err(issues);
        }
        Ok(Loaded {
            settings: settings.clone(),
            password,
            salamander,
            tls,
        })
    }

    /// Builds the outbounds with `settings`, for others to find. All problems are returned.
    fn build_all(&self, settings: &BTreeMap<Name, config::Outbound>) -> Result<Table, Vec<Issue>> {
        let mut table = Table::new();
        let mut prepared = BTreeMap::from([(self.direct().name.clone(), self.direct())]);
        let mut issues = Vec::new();
        let mut left: Vec<_> = settings.iter().collect();
        // Those that lead back to themselves, or to nobody, would be left over, but validation
        // rules them out.
        while !left.is_empty() {
            // Groups have to wait for their members.
            let is_ready = |(_, settings): &(&Name, &config::Outbound)| {
                let mut members = settings.group.iter().flat_map(|group| &group.members);
                members.all(|member| prepared.contains_key(member))
            };
            let (ready, waiting): (Vec<_>, Vec<_>) = left.into_iter().partition(is_ready);
            if ready.is_empty() {
                let unknown = |(name, _): &(&Name, _)| {
                    let at = format!("outbounds.{name}.group.members");
                    Issue::new(at, "not outbounds that lead somewhere else")
                };
                issues.extend(waiting.iter().map(unknown));
                break;
            }
            left = waiting;
            for (name, settings) in ready {
                let built = match &settings.group {
                    Some(group) => {
                        let members = group.members.iter();
                        let members = members.filter_map(|name| prepared.get(name).cloned());
                        let built = self.build_group(name, settings, group, members.collect());
                        built.map_err(|issue| vec![issue])
                    }
                    None => self.load(name, settings).and_then(|loaded| {
                        let built = self.build(name, loaded);
                        built.map_err(|issue| vec![issue])
                    }),
                };
                let outbound = match built {
                    Ok((loaded, outbound)) => {
                        table.insert(name.clone(), (loaded, outbound.clone()));
                        outbound
                    }
                    Err(problems) => {
                        issues.extend(problems);
                        // The configuration is turned down for them, not for those who miss it.
                        Arc::new(Outbound::new(name.clone(), Way::Block))
                    }
                };
                prepared.insert(name.clone(), outbound);
            }
        }
        self.shared.prepared.store(Arc::new(prepared));
        if issues.is_empty() {
            Ok(table)
        } else {
            Err(issues)
        }
    }
}

/// Returns the destination that is at `address`, if there can be one.
pub(crate) fn destination(address: &TargetAddress) -> Option<Destination> {
    match address {
        TargetAddress::Ip(address) => Destination::new(address.ip().into(), address.port()),
        TargetAddress::Name { host, port } => Destination::new(Host::parse(host)?, *port),
        // Validation rules them out.
        TargetAddress::Unix(_) => None,
    }
}

/// Returns what to ask the web server at `server` for that is in front of something else, as
/// `websocket` says. Its certificate is for `sni`, if that is set.
pub(crate) fn target(
    websocket: &WebSocketClient,
    sni: Option<&str>,
    server: &Destination,
) -> Target {
    let name = sni.map(|sni| format!("{sni}:{}", server.port));
    let name = name.unwrap_or_else(|| server.to_string());
    // Browsers leave the usual port out.
    let host = name.strip_suffix(":443").unwrap_or(&name);
    let host = websocket.host.as_deref().unwrap_or(host);
    let headers = websocket.headers.iter();
    let headers = headers.map(|(name, value)| (name.as_str(), value.as_str()));
    let is_named = |(name, _): (&str, _)| name.eq_ignore_ascii_case("user-agent");
    let browser = (!headers.clone().any(is_named)).then_some(("User-Agent", BROWSER));
    // Validation keeps it small.
    let early_data = usize::try_from(websocket.early_data()).unwrap_or_default();
    let headers = browser.into_iter().chain(headers);
    Target::new(host, websocket.path(), headers, early_data)
}

/// Returns what the proxy speaks that `loaded` is about, and what it wants to see, with the `tls`
/// for it. An error comes with the setting that it is about.
fn speaks(loaded: &Loaded, tls: Option<&Tls>) -> Result<Speaks, (&'static str, String)> {
    let settings = &loaded.settings;
    let password = loaded.password.as_deref();
    // Validation asks for one.
    let needed = || password.ok_or(("password", "needed".to_owned()));
    let credentials = || {
        let credentials = settings.username.clone().zip(password);
        credentials.map(|(username, password)| Credentials {
            username,
            password: password.to_owned(),
        })
    };
    Ok(match settings.protocol {
        OutboundProtocol::Direct | OutboundProtocol::Tunnel | OutboundProtocol::Group => {
            return Err(("protocol", "not that of a proxy".to_owned()));
        }
        OutboundProtocol::Socks5 => Speaks::Socks5 {
            credentials: credentials(),
            pipelining: settings.pipelining(),
        },
        OutboundProtocol::HttpProxy => Speaks::Http(credentials()),
        OutboundProtocol::Shadowsocks => {
            let password = Password::read(settings.method(), needed()?);
            let password = password.map_err(|error| ("password", error.to_string()))?;
            Speaks::Shadowsocks(Box::new(password))
        }
        OutboundProtocol::Trojan => Speaks::Trojan(Box::new(trojan::hash(needed()?))),
        OutboundProtocol::Vless => Speaks::Vless(vless::uuid_of(needed()?)),
        OutboundProtocol::Hysteria2 => {
            let tls = tls.ok_or(("tls", "needed".to_owned()))?;
            Speaks::Hysteria2(hysteria2(loaded, needed()?, tls)?)
        }
    })
}

/// Returns the server for Hysteria 2 that `loaded` is about, with the `password` and the `tls` for
/// it. An error comes with the setting that it is about.
fn hysteria2(
    loaded: &Loaded,
    password: &str,
    (config, name): &Tls,
) -> Result<Hysteria2, (&'static str, String)> {
    let settings = &loaded.settings.hysteria2;
    let bytes = |size: Option<ByteSize>| size.map_or(0, ByteSize::bytes);
    let crypto = QuicClientConfig::try_from(config.clone());
    let sign_in = SignIn {
        credentials: password.to_owned(),
        receives: bytes(settings.receive),
    };
    if sign_in.write().is_none() {
        let problem = "has characters that no header can have";
        return Err(("password", problem.to_owned()));
    }
    let salamander = loaded.salamander.as_ref();
    Ok(Hysteria2::new(hysteria2::Settings {
        crypto: Arc::new(crypto.map_err(|error| ("tls", error.to_string()))?),
        name: name.to_str().into_owned(),
        salamander: salamander.map(|password| Salamander::new(password.as_bytes())),
        sign_in,
        send: bytes(settings.send),
    }))
}

impl Engine for Outbounds {
    /// Builds the outbounds of `config`, those that have not changed excepted, which stay.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            let (outbounds, settings) = (self.clone(), config.outbounds.clone());
            // It reads files.
            let built = tokio::task::spawn_blocking(move || outbounds.build_all(&settings)).await;
            let built = built.map_err(|error| {
                let problem = format!("cannot read what the settings refer to: {error}");
                vec![Issue::new("outbounds", problem)]
            })??;
            let staged: Box<dyn Staged> = Box::new(Built {
                outbounds: self.clone(),
                table: Arc::new(built),
            });
            Ok(staged)
        })
    }
}

/// The outbounds of a configuration that has not taken effect yet.
struct Built {
    /// Where they go.
    outbounds: Outbounds,
    /// They.
    table: Arc<Table>,
}

impl Staged for Built {
    /// Keeps those that do not change in the next configuration, has the members of groups looked
    /// at, and sends the machines away that have signed in for something that is no longer there.
    /// Whoever uses the outbounds has got them already.
    fn commit(self: Box<Self>) {
        let Self { outbounds, table } = *self;
        for (_, outbound) in table.values() {
            if let Some(group) = outbound.group() {
                group.start();
            }
        }
        let last = outbounds.shared.current.swap(table);
        for (name, (_, outbound)) in last.iter() {
            let Some(tunnel) = outbound.tunnel() else {
                continue;
            };
            let crew = outbounds.crew(name.as_str());
            if !crew.is_some_and(|crew| Arc::ptr_eq(&crew, tunnel.crew())) {
                tunnel.crew().dismiss();
            }
        }
    }
}

impl AgentsReport for Outbounds {
    /// Returns those in effect that machines can sign in for.
    fn agents(&self) -> Vec<CrewReport> {
        let current = self.shared.current.load();
        let crews = current.iter().filter_map(|(name, (_, outbound))| {
            Some(CrewReport {
                outbound: name.clone(),
                agents: outbound.tunnel()?.report(),
            })
        });
        crews.collect()
    }
}

impl GroupsReport for Outbounds {
    /// Returns the groups in effect.
    fn groups(&self) -> Vec<GroupReport> {
        let current = self.shared.current.load();
        let groups = current.iter().filter_map(|(name, (_, outbound))| {
            Some(GroupReport {
                name: name.clone(),
                members: outbound.group()?.report(),
            })
        });
        groups.collect()
    }

    /// Looks at every member of the group in effect called `name`.
    fn look<'a>(&'a self, name: &'a Name) -> BoxFuture<'a, Option<GroupReport>> {
        Box::pin(async move {
            let (_, outbound) = self.shared.current.load().get(name)?.clone();
            let group = outbound.group()?;
            group.look(true).await;
            Some(GroupReport {
                name: name.clone(),
                members: group.report(),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use wormway_core::config::DnsSettings;

    use super::*;
    use crate::Kind;

    /// The outbounds of a configuration file in `dir`.
    fn outbounds(dir: &Path) -> Outbounds {
        Outbounds::new(
            Resolver::new(DnsSettings::default()),
            Certificates::new(dir),
        )
    }

    /// Parses a configuration.
    fn parse(text: &str) -> Config {
        Config::from_toml(&format!("version = 1\n{text}")).unwrap()
    }

    /// Writes a certificate authority to `file` in `dir`.
    fn write_authority(dir: &Path, file: &str) {
        let made = rcgen::generate_simple_self_signed(["proxy.test".to_owned()]).unwrap();
        std::fs::write(dir.join(file), made.cert.pem()).unwrap();
    }

    /// Web servers are asked for the host that leads to the proxy, by what looks like a browser,
    /// unless the settings say something else.
    #[test]
    fn asks_web_servers() {
        let asked = |address: &str, more: &str| {
            let text = format!(
                "[outbounds.a]\nprotocol = \"vless\"\npassword = \"secret\"\naddress = \"{address}\"\n{more}"
            );
            let settings = &parse(&text).outbounds["a"];
            let server = destination(settings.address.as_ref().unwrap()).unwrap();
            let sni = settings.tls.as_ref().and_then(|tls| tls.sni.as_deref());
            let websocket = settings.websocket.as_ref()?;
            Some(target(websocket, sni, &server))
        };
        let target = |host: &str, path: &str, headers: &[(&str, &str)], early_data| {
            Some(Target::new(host, path, headers.iter().copied(), early_data))
        };
        let browser = ("User-Agent", BROWSER);
        assert_eq!(asked("site.test:443", ""), None);
        for (address, more, host) in [
            ("site.test:443", "websocket = {}", "site.test"),
            ("site.test:8443", "websocket = {}", "site.test:8443"),
            ("[2001:db8::1]:443", "websocket = {}", "[2001:db8::1]"),
            (
                "192.0.2.1:2053",
                "websocket = {}\ntls = { sni = \"www.site.test\" }",
                "www.site.test:2053",
            ),
            (
                "192.0.2.1:443",
                "websocket = { host = \"cdn.test\" }\ntls = { sni = \"www.site.test\" }",
                "cdn.test",
            ),
        ] {
            let expected = target(host, "/", &[browser], 0);
            assert_eq!(asked(address, more), expected, "{address} {more}");
        }
        let more =
            r#"websocket = { path = "/a?b=c", early_data = "2KiB", headers = { X-Pass = "1" } }"#;
        let expected = target("site.test", "/a?b=c", &[browser, ("X-Pass", "1")], 2048);
        assert_eq!(asked("site.test:443", more), expected);
        let more = r#"websocket = { headers = { user-agent = "Test/1.0" } }"#;
        let expected = target("site.test", "/", &[("user-agent", "Test/1.0")], 0);
        assert_eq!(asked("site.test:443", more), expected);
    }

    /// The settings of two outbounds with files.
    const OFFICE: &str = r#"
        [outbounds.office]
        protocol = "socks5"
        address = "proxy.test:1080"
        username = "me"
        password = { file = "password" }
        tls = { ca = "authority.pem" }
        [outbounds.own]
        protocol = "direct"
        bind = ["127.0.0.1"]
    "#;

    /// Outbounds stay as long as nothing about them changes, neither their settings nor what is
    /// in their files, whatever else is prepared meanwhile.
    #[tokio::test]
    async fn keeps_what_does_not_change() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("password"), "secret").unwrap();
        write_authority(dir.path(), "authority.pem");
        let outbounds = outbounds(dir.path());
        assert_eq!(outbounds.find("direct").unwrap().kind(), Kind::Direct);
        assert_eq!(outbounds.find("block").unwrap().kind(), Kind::Block);
        assert_eq!(
            outbounds.find("direct").unwrap().id(),
            outbounds.direct().id()
        );
        assert!(outbounds.find("office").is_none());

        let apply = async |text: &str| {
            outbounds.prepare(&parse(text)).await.ok().unwrap().commit();
            ["office", "own"].map(|name| outbounds.find(name).unwrap().id())
        };
        let [office, own] = apply(OFFICE).await;
        let found = outbounds.find("office").unwrap();
        assert_eq!(
            (found.kind(), found.name().as_str()),
            (Kind::Proxy, "office")
        );
        assert!(!found.takes_datagrams(), "TLS does not cover them");
        assert_eq!(
            format!("{found:?}"),
            "Outbound { name: \"office\", kind: Proxy, .. }"
        );

        // A change that does not take effect.
        let other = parse(&OFFICE.replace("1080", "1081"));
        drop(outbounds.prepare(&other).await.ok().unwrap());
        assert_ne!(outbounds.find("office").unwrap().id(), office);
        assert_eq!(apply(OFFICE).await, [office, own]);

        std::fs::write(dir.path().join("password"), "another").unwrap();
        let [changed, stays] = apply(OFFICE).await;
        assert!(changed != office && stays == own);
        write_authority(dir.path(), "authority.pem");
        let [again, _] = apply(OFFICE).await;
        assert!(![office, changed].contains(&again));
        let [_, own_changed] = apply(&OFFICE.replace("127.0.0.1", "::1")).await;
        assert_ne!(own_changed, own);
    }

    /// Groups get their members wherever those are in the configuration, and stay as long as
    /// neither their settings nor the members change. What they know about members that stay is not
    /// lost with them.
    #[tokio::test]
    async fn groups_what_belongs_together() {
        const GROUPS: &str = r#"
            [outbounds.any]
            protocol = "group"
            group = { members = ["best", "direct"], pick = "first", url = "http://127.0.0.1:1/" }
            [outbounds.best]
            protocol = "group"
            group = { members = ["office", "own"], url = "http://127.0.0.1:1/", timeout = "1s" }
        "#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("password"), "secret").unwrap();
        write_authority(dir.path(), "authority.pem");
        let outbounds = outbounds(dir.path());
        let apply = async |text: &str| {
            let prepared = outbounds.prepare(&parse(text)).await;
            prepared.ok().unwrap().commit();
            ["any", "best", "own"].map(|name| outbounds.find(name).unwrap().id())
        };
        let text = format!("{GROUPS}{OFFICE}");
        let [any, best, own] = apply(&text).await;
        assert_eq!(apply(&text).await, [any, best, own]);
        let found = outbounds.find("any").unwrap();
        assert_eq!((found.kind(), found.takes_datagrams()), (Kind::Group, true));
        let members = |report: &GroupReport| -> Vec<String> {
            let members = report.members.iter();
            members.map(|member| member.name.to_string()).collect()
        };
        let report = outbounds.groups();
        assert_eq!(report.len(), 2);
        assert_eq!(members(&report[0]), ["best", "direct"]);
        assert_eq!(members(&report[1]), ["office", "own"]);

        // Nobody is there, which counts until the next look, unless a member is another one now.
        let checked = |report: GroupReport| -> Vec<bool> {
            let members = report.members.iter();
            members.map(|member| member.checked.is_some()).collect()
        };
        let name = "best".parse().unwrap();
        let report = outbounds.look(&name).await.unwrap();
        assert_eq!(checked(report), [true, true]);
        assert!(outbounds.look(&"office".parse().unwrap()).await.is_none());
        assert!(outbounds.look(&"nobody".parse().unwrap()).await.is_none());
        let changed = parse(&text.replace("127.0.0.1\"]", "::1\"]"));
        let staged = outbounds.prepare(&changed).await.ok().unwrap();
        let [any_next, best_next] = ["any", "best"].map(|name| outbounds.find(name).unwrap());
        assert!(any_next.id() != any && best_next.id() != best);
        let report = best_next.group().unwrap().report();
        let known: Vec<_> = report
            .iter()
            .map(|member| member.checked.is_some())
            .collect();
        assert_eq!(known, [true, false]);
        drop(staged);
        assert_eq!(apply(&text).await, [any, best, own]);
        let [_, best_changed, _] = apply(&text.replace("1s", "2s")).await;
        assert_ne!(best_changed, best);
        let alone = outbounds.prepare(&parse(OFFICE)).await;
        alone.ok().unwrap().commit();
        assert!(outbounds.groups().is_empty() && outbounds.find("any").is_none());
        assert_eq!(outbounds.find("own").unwrap().id(), own);
    }

    /// Everything that is wrong with files and secrets is reported at once, and no other engine
    /// misses the outbounds that it is about.
    #[tokio::test]
    async fn reports_all_problems() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("password"), "x".repeat(256)).unwrap();
        let outbounds = outbounds(dir.path());
        let more = r#"
            [outbounds.far]
            protocol = "http_proxy"
            address = "192.0.2.1:443"
            username = "me"
            password = { file = "none" }
            tls = { cert = "none.pem", key = "none.key" }
        "#;
        let prepared = outbounds.prepare(&parse(&format!("{OFFICE}{more}"))).await;
        let issues = prepared.err().unwrap();
        let paths: Vec<_> = issues.iter().map(|issue| issue.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "outbounds.far.password",
                "outbounds.far.tls.cert",
                "outbounds.office.password",
                "outbounds.office.tls.ca",
            ]
        );
        assert_eq!(issues[2].message, "SOCKS5 takes at most 255 bytes");
        assert!(
            ["far", "office", "own"]
                .map(|name| outbounds.find(name))
                .iter()
                .all(Option::is_some)
        );

        // HTTP takes longer ones.
        write_authority(dir.path(), "authority.pem");
        let http = OFFICE.replace("socks5", "http_proxy");
        assert!(outbounds.prepare(&parse(&http)).await.is_ok());

        // Text is no key, which only the older methods of Shadowsocks make of it.
        std::fs::write(dir.path().join("password"), "not a key").unwrap();
        let shadowsocks = |method| {
            parse(&format!(
                "[outbounds.far]\nprotocol = \"shadowsocks\"\naddress = \"192.0.2.1:8388\"\n\
                 method = \"{method}\"\npassword = {{ file = \"password\" }}\n"
            ))
        };
        let settings = shadowsocks("2022-blake3-aes-256-gcm");
        let issues = outbounds.prepare(&settings).await.err().unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].path, "outbounds.far.password");
        assert!(issues[0].message.contains("Base64"), "{}", issues[0]);
        let settings = shadowsocks("aes-256-gcm");
        assert!(outbounds.prepare(&settings).await.is_ok());
        assert!(outbounds.find("far").unwrap().takes_datagrams());

        std::fs::write(dir.path().join("password"), "two\nlines").unwrap();
        let hysteria2 = |salamander| {
            parse(&format!(
                "[outbounds.far]\nprotocol = \"hysteria2\"\naddress = \"192.0.2.1:443\"\n\
                 password = {{ file = \"password\" }}\ntls = {{ ca = \"authority.pem\" }}\n\
                 hysteria2 = {{ salamander = \"{salamander}\" }}\n"
            ))
        };
        for (salamander, path, problem) in [
            ("abc", "hysteria2.salamander", "too short"),
            ("abcd", "password", "has characters"),
        ] {
            let prepared = outbounds.prepare(&hysteria2(salamander)).await;
            let issues = prepared.err().unwrap();
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].path, format!("outbounds.far.{path}"));
            assert!(issues[0].message.contains(problem), "{}", issues[0]);
        }
        std::fs::write(dir.path().join("password"), "one line").unwrap();
        assert!(outbounds.prepare(&hysteria2("abcd")).await.is_ok());
        assert!(outbounds.find("far").unwrap().takes_datagrams());
    }
}
