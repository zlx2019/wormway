//! The outbounds of each configuration, built with what their settings refer to: passwords,
//! authorities and certificates.

use std::collections::BTreeMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio_rustls::TlsConnector;
use wormway_core::config::{self, Config, Issue, Name, OutboundProtocol, Rule, TargetAddress};
use wormway_dns::Resolver;
use wormway_protocols::shadowsocks::Password;
use wormway_protocols::{Destination, Host, trojan, vless};
use wormway_runtime::{BoxFuture, Engine, Services, Staged};
use wormway_tls::{Certificates, ClientSettings, client_config};

use crate::dial::Sources;
use crate::server::{Credentials, Server, Speaks};
use crate::socks5::MAX_CREDENTIAL;
use crate::trail::Trails;
use crate::{Outbound, Way};

/// The application protocol of HTTP proxies.
const HTTP1: &[u8] = b"http/1.1";
/// The one that browsers would rather have, which proxies that look like a web server are offered
/// too.
const HTTP2: &[u8] = b"h2";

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
    /// What is in the files of the TLS settings.
    tls: Option<ClientSettings>,
}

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
            }),
        }
    }

    /// Adds the engine that builds the outbounds of each configuration, ahead of those that ask
    /// for them with [`Outbounds::find`].
    pub fn register(&self, services: &mut Services) {
        services.add_engine(self.clone());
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

    /// Returns where the outbound called `name` leads, as `loaded` says.
    fn way(&self, name: &Name, loaded: &Loaded) -> Result<Way, Issue> {
        let Loaded {
            settings,
            password,
            tls,
        } = loaded;
        let at = |field: &str| format!("outbounds.{name}.{field}");
        let sources = Sources::new(&settings.bind);
        let password = password.as_deref();
        let credentials = settings.username.clone().zip(password);
        let credentials = credentials.map(|(username, password)| Credentials {
            username,
            password: password.to_owned(),
        });
        // Validation asks for one.
        let needed = || password.ok_or_else(|| Issue::new(at("password"), "needed"));
        let speaks = match settings.protocol {
            OutboundProtocol::Direct => return Ok(Way::Direct(Arc::new(sources))),
            OutboundProtocol::Socks5 => Speaks::Socks5 {
                credentials,
                pipelining: settings.pipelining(),
            },
            OutboundProtocol::HttpProxy => Speaks::Http(credentials),
            OutboundProtocol::Shadowsocks => {
                let password = Password::read(settings.method(), needed()?);
                let password =
                    password.map_err(|error| Issue::new(at("password"), error.to_string()))?;
                Speaks::Shadowsocks(Box::new(password))
            }
            OutboundProtocol::Trojan => Speaks::Trojan(Box::new(trojan::hash(needed()?))),
            OutboundProtocol::Vless => Speaks::Vless(vless::uuid_of(needed()?)),
        };
        let (host, port) = match &settings.address {
            Some(TargetAddress::Ip(address)) => (Some(address.ip().into()), address.port()),
            Some(TargetAddress::Name { host, port }) => (Host::parse(host), *port),
            // Validation rules them out.
            Some(TargetAddress::Unix(_)) | None => (None, 0),
        };
        let server = host.and_then(|host| Destination::new(host, port));
        let server = server.ok_or_else(|| Issue::new(at("address"), "no such host or port"))?;
        let tls = tls.as_ref().map(|client| {
            let sni = settings.tls.as_ref().and_then(|tls| tls.sni.as_deref());
            let name = Server::tls_name(&server.host, sni)?;
            Ok((TlsConnector::from(client_config(client)?), name))
        });
        Ok(Way::Proxy(Box::new(Server {
            at: server,
            resolver: self.shared.resolver.clone(),
            sources,
            tls: tls
                .transpose()
                .map_err(|problem: String| Issue::new(at("tls"), problem))?,
            speaks,
            datagrams: settings.udp(),
            trails: self.shared.trails.clone(),
        })))
    }

    /// Reads what `settings`, those of the outbound called `name`, refer to.
    fn load(&self, name: &Name, settings: &config::Outbound) -> Result<Loaded, Vec<Issue>> {
        let certificates = &self.shared.certificates;
        let at = |field: &str| format!("outbounds.{name}.{field}");
        let password = settings.password.as_ref().map(|password| {
            let password = password.read(certificates.base())?;
            if settings.protocol == OutboundProtocol::Socks5 && password.len() > MAX_CREDENTIAL {
                return Err("SOCKS5 takes at most 255 bytes".to_owned());
            }
            Ok(password)
        });
        let password = password.transpose();
        let password = password.map_err(|problem| vec![Issue::new(at("password"), problem)]);
        let tls = settings.tls().map(|tls| {
            let mut client = certificates.read_client_settings(&tls, &at("tls"))?;
            client.alpn = match settings.protocol {
                OutboundProtocol::HttpProxy => vec![HTTP1.to_vec()],
                OutboundProtocol::Trojan | OutboundProtocol::Vless => {
                    vec![HTTP2.to_vec(), HTTP1.to_vec()]
                }
                _ => Vec::new(),
            };
            Ok(client)
        });
        match (password, tls.transpose()) {
            (Ok(password), Ok(tls)) => Ok(Loaded {
                settings: settings.clone(),
                password,
                tls,
            }),
            (password, tls) => {
                let problems = [password.err(), tls.err()];
                Err(problems.into_iter().flatten().flatten().collect())
            }
        }
    }

    /// Builds the outbounds with `settings`, for others to find. All problems are returned.
    fn build_all(&self, settings: &BTreeMap<Name, config::Outbound>) -> Result<Table, Vec<Issue>> {
        let mut table = Table::new();
        let mut prepared = BTreeMap::new();
        let mut issues = Vec::new();
        for (name, settings) in settings {
            let loaded = self.load(name, settings);
            let built = loaded.and_then(|loaded| {
                let built = self.build(name, loaded);
                built.map_err(|issue| vec![issue])
            });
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
        self.shared.prepared.store(Arc::new(prepared));
        if issues.is_empty() {
            Ok(table)
        } else {
            Err(issues)
        }
    }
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
    /// Keeps those that do not change in the next configuration. Whoever uses them has got them
    /// already.
    fn commit(self: Box<Self>) {
        self.outbounds.shared.current.store(self.table);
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
    }
}
