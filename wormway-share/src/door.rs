//! The listeners that are proxies, as clients see them: where they are, and what clients show
//! there.

use std::path::Path;
use std::sync::Arc;

use wormway_accounts::Known;
use wormway_core::config::{
    Config, Listener, Name, Protocol, PublicAddress, PublicHost, ShadowsocksMethod,
};
use wormway_protocols::shadowsocks::Key;
use wormway_protocols::vless;
use wormway_tls::{CertificateInfo, Certificates};

use crate::node::{Login, Node, Pin, Speaks, Tls};

/// A listener that is a proxy.
pub(crate) struct Door {
    /// Its name.
    pub(crate) name: Name,
    /// The protocol that it speaks.
    pub(crate) protocol: Protocol,
    /// Where clients reach it, if its settings tell.
    public: Vec<PublicAddress>,
    /// The port that it listens on.
    port: u16,
    /// Whether only this machine gets to its addresses.
    is_local: bool,
    /// Whether clients have to say who they are.
    asks: bool,
    /// The consumers that may use it, or none if all may, as all may that nobody asks.
    consumers: Vec<Name>,
    /// Whether datagrams get through.
    udp: bool,
    /// The certificates that it can present, if it speaks TLS.
    certificates: Option<Vec<Presented>>,
    /// How it encrypts and its own key, if it speaks Shadowsocks.
    shadowsocks: Option<(ShadowsocksMethod, Option<String>)>,
    /// What hides it, if it speaks Hysteria 2 and something does.
    salamander: Option<Arc<str>>,
}

/// A certificate that a listener can present.
pub(crate) struct Presented {
    /// Its name in the configuration.
    name: Name,
    /// The hosts that it is going to cover, for as long as ACME has not issued it.
    planned: Vec<String>,
}

impl Presented {
    /// Takes the certificates that `listener` names from `config`, if it speaks TLS.
    pub(crate) fn of(config: &Config, listener: &Listener) -> Option<Vec<Self>> {
        let tls = listener.tls.as_ref()?;
        let presented = tls.certificates.iter().map(|name| {
            let settings = config.certificates.get(name);
            let acme = settings.and_then(|certificate| certificate.acme.as_ref());
            let planned = acme.iter().flat_map(|acme| &acme.domains);
            let planned = planned.map(ToString::to_string);
            Self {
                name: name.clone(),
                planned: planned.collect(),
            }
        });
        Some(presented.collect())
    }

    /// Returns what is known about it from `certificates`, those in effect.
    fn look_up(&self, certificates: &Certificates) -> Option<CertificateInfo> {
        certificates.info(&self.name)
    }

    /// Returns the first host that it covers, for clients to ask for: for a wildcard, one that it
    /// stands for.
    pub(crate) fn host(&self, certificates: &Certificates) -> Option<String> {
        let names = match self.look_up(certificates) {
            Some(info) => info.names,
            None => self.planned.clone(),
        };
        let plain = names.iter().find(|name| !name.starts_with("*."));
        let wildcard = || Some(format!("www.{}", names.first()?.strip_prefix("*.")?));
        plain.cloned().or_else(wildcard)
    }
}

impl Door {
    /// Takes `listener` called `name` from `config`, if it is a proxy. Secrets are read from files
    /// relative to `base`: a listener whose secrets cannot be read is left out, since the proxies
    /// turn such a configuration down.
    pub(crate) fn new(
        config: &Config,
        name: &Name,
        listener: &Listener,
        base: &Path,
    ) -> Option<Self> {
        if !listener.protocol.is_proxy() {
            return None;
        }
        let shadowsocks = match &listener.shadowsocks {
            Some(settings) => {
                let key = settings.key.as_ref().map(|key| key.read(base));
                Some((settings.method(), key.transpose().ok()?))
            }
            None => None,
        };
        let salamander = listener.hysteria2.salamander.as_ref();
        let salamander = salamander.map(|password| password.read(base));
        Some(Self {
            name: name.clone(),
            protocol: listener.protocol,
            public: listener.public.clone(),
            port: listener.listen.first()?.port(),
            is_local: listener.listen.iter().all(|at| at.ip().is_loopback()),
            asks: listener.proxy.auth(),
            consumers: listener.proxy.consumers.clone(),
            udp: listener.proxies_datagrams(),
            certificates: Presented::of(config, listener),
            shadowsocks,
            salamander: salamander.transpose().ok()?.map(Into::into),
        })
    }

    /// Whether what clients send there is encrypted, whatever else is said about it.
    pub(crate) fn encrypts(&self) -> bool {
        matches!(
            self.protocol,
            Protocol::Shadowsocks | Protocol::Trojan | Protocol::Vless | Protocol::Hysteria2
        )
    }

    /// Returns a host that leads there by the names of its certificates in `certificates`.
    pub(crate) fn certified_host(&self, certificates: &Certificates) -> Option<PublicHost> {
        let mut presented = self.certificates.iter().flatten();
        let host = presented.find_map(|one| one.host(certificates))?;
        host.parse().ok()
    }

    /// Returns the ways in for `member`, one for each public address, or one at `host` if there are
    /// none; nothing if the consumer may not use the listener, or what it would have to show is
    /// not known.
    pub(crate) fn nodes(
        &self,
        member: &Known,
        host: Option<&PublicHost>,
        certificates: &Certificates,
    ) -> Vec<Node> {
        let is_welcome =
            self.consumers.is_empty() || self.consumers.contains(member.account.name());
        let Some(speaks) = self.speaks(member).filter(|_| is_welcome) else {
            return Vec::new();
        };
        let node = |host: &PublicHost, port, more_ports, name| Node {
            name,
            listener: self.name.clone(),
            protocol: self.protocol,
            host: host.clone(),
            port,
            more_ports,
            udp: self.udp,
            tls: self.expected(host, certificates),
            speaks: speaks.clone(),
        };
        if self.public.is_empty() {
            // What only this machine gets to is nothing to tell others about.
            let host = host.filter(|host| !self.is_local || host.is_loopback());
            let name = self.name.to_string();
            return host
                .map(|host| node(host, self.port, Vec::new(), name))
                .into_iter()
                .collect();
        }
        let nodes = self.public.iter().map(|public| {
            let name = match &public.name {
                Some(name) => name.clone(),
                None if self.public.len() == 1 => self.name.to_string(),
                None => format!("{} ({})", self.name, public.host),
            };
            let port = public.port.unwrap_or(self.port);
            node(&public.host, port, public.more_ports.clone(), name)
        });
        nodes.collect()
    }

    /// Returns what an app of `member` speaks and shows, or `None` if that is not known.
    fn speaks(&self, member: &Known) -> Option<Speaks> {
        let password = || member.password.clone();
        let login = || {
            let login = |password| Login {
                user: member.account.name().clone(),
                password,
            };
            // Without a question there is nothing to show.
            if self.asks {
                Some(Some(login(password()?)))
            } else {
                Some(None)
            }
        };
        Some(match self.protocol {
            Protocol::Socks5 => Speaks::Socks5(login()?),
            // More apps can do this with TLS than SOCKS5.
            Protocol::Mixed if self.certificates.is_some() => Speaks::Http(login()?),
            Protocol::Mixed => Speaks::Socks5(login()?),
            Protocol::HttpProxy => Speaks::Http(login()?),
            Protocol::Shadowsocks => {
                let (method, key) = self.shadowsocks.as_ref()?;
                let password = match (key, self.asks) {
                    (Some(key), true) => {
                        format!("{key}:{}", Key::of_user(*method, &password()?))
                    }
                    (Some(key), false) => key.clone(),
                    (None, _) => password()?.to_string(),
                };
                Speaks::Shadowsocks {
                    method: *method,
                    password,
                }
            }
            Protocol::Trojan => Speaks::Trojan {
                password: password()?,
            },
            Protocol::Vless => Speaks::Vless {
                uuid: member.uuid.or_else(|| Some(vless::uuid_of(&password()?)))?,
            },
            Protocol::Hysteria2 => Speaks::Hysteria2 {
                password: password()?,
                salamander: self.salamander.clone(),
            },
            Protocol::Http | Protocol::Tcp | Protocol::Tls | Protocol::Udp => return None,
        })
    }

    /// Returns what an app that connects to `host` can expect of the certificate, if the listener
    /// speaks TLS: it presents the one of `certificates` that covers the host, or else its first.
    fn expected(&self, host: &PublicHost, certificates: &Certificates) -> Option<Tls> {
        let presented = self.certificates.as_ref()?;
        let pin = |info: &CertificateInfo| {
            info.is_self_signed().then_some(Pin {
                certificate: info.fingerprint,
                public_key: info.public_key,
            })
        };
        if let PublicHost::Name(name) = host {
            let known = presented.iter().filter_map(|one| one.look_up(certificates));
            if let Some(info) = known.into_iter().find(|info| info.covers(name.as_str())) {
                return Some(Tls {
                    name: Some(name.to_string()),
                    pin: pin(&info),
                });
            }
        }
        let first = presented.first();
        Some(Tls {
            name: first.and_then(|first| first.host(certificates)),
            pin: first
                .and_then(|first| first.look_up(certificates))
                .and_then(|info| pin(&info)),
        })
    }
}
