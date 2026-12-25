//! The listeners that are proxies or for tunnels, as others see them: where they are, at addresses
//! of their own or behind the web server of the gateway, and what clients show there.

use std::path::Path;
use std::sync::Arc;

use wormway_accounts::Known;
use wormway_core::config::{
    Config, Listener, Name, PortRange, Protocol, PublicAddress, PublicHost, ShadowsocksMethod,
};
use wormway_protocols::shadowsocks::Key;
use wormway_protocols::vless;
use wormway_tls::{CertificateInfo, Certificates};

use crate::front::Front;
use crate::node::{Login, Node, Pin, Speaks, Tls, WebSocket};
use crate::tunnel_link::TunnelLink;

/// A listener that is a proxy or for tunnels.
pub(crate) struct Door {
    /// Its name.
    pub(crate) name: Name,
    /// The protocol that it speaks.
    protocol: Protocol,
    /// Where clients reach it, if its settings tell.
    public: Vec<PublicAddress>,
    /// The port that it listens on and whether only this machine gets to its addresses, if it has
    /// some.
    own: Option<(u16, bool)>,
    /// The routes that lead to it over WebSocket.
    fronts: Vec<Front>,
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

    /// Returns the first host that one of `presented` covers, as `certificates` say.
    pub(crate) fn host_of(presented: &[Self], certificates: &Certificates) -> Option<PublicHost> {
        let mut hosts = presented.iter().filter_map(|one| one.host(certificates));
        hosts.next()?.parse().ok()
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
    /// Takes `listener` called `name` from `config`, if it is a proxy or for tunnels. Secrets are
    /// read from files relative to `base`: a listener whose secrets cannot be read is left out,
    /// since the proxies turn such a configuration down.
    pub(crate) fn new(
        config: &Config,
        name: &Name,
        listener: &Listener,
        base: &Path,
    ) -> Option<Self> {
        if !listener.protocol.is_proxy() && listener.protocol != Protocol::Tunnel {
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
        let is_local = || listener.listen.iter().all(|at| at.ip().is_loopback());
        let first = listener.listen.first();
        let routes = config.routes.values();
        let routes = routes.filter(|route| route.proxy.as_ref() == Some(name));
        Some(Self {
            name: name.clone(),
            protocol: listener.protocol,
            public: listener.public.clone(),
            own: first.map(|first| (first.port(), is_local())),
            fronts: routes
                .filter_map(|route| Front::new(config, route))
                .collect(),
            asks: listener.proxy.auth(),
            consumers: listener.proxy.consumers.clone(),
            udp: listener.proxies_datagrams(),
            certificates: Presented::of(config, listener),
            shadowsocks,
            salamander: salamander.transpose().ok()?.map(Into::into),
        })
    }

    /// Returns a host that leads there by the names of its certificates in `certificates`, or by
    /// the routes that lead there.
    pub(crate) fn host(&self, certificates: &Certificates) -> Option<PublicHost> {
        let presented = self.certificates.as_deref();
        let own = presented.and_then(|presented| Presented::host_of(presented, certificates));
        let mut fronts = self.fronts.iter();
        own.or_else(|| fronts.find_map(|front| front.host(certificates)))
    }

    /// Returns the ways in for `member`: to the addresses of the listener, one for each public one,
    /// or one at `host` if there are none, and through each route that leads there, likewise. It is
    /// nothing if the consumer may not use the listener, or what it would have to show is not
    /// known.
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
        let ways = self.ways(host, certificates).into_iter();
        let nodes = ways.map(|way| Node {
            name: way.name,
            listener: self.name.clone(),
            protocol: self.protocol,
            host: way.at.host,
            port: way.at.port,
            more_ports: way.at.more_ports,
            udp: self.udp,
            tls: way.tls,
            websocket: way.websocket,
            speaks: speaks.clone(),
        });
        nodes.collect()
    }

    /// Returns the links that machines sign in with as `login`, a name and a password, each with
    /// what sets it apart, if the listener is for tunnels. There is one for each way in, as
    /// [`nodes`](Self::nodes) has them.
    pub(crate) fn invite(
        &self,
        login: (&Name, &str),
        host: Option<&PublicHost>,
        certificates: &Certificates,
    ) -> Vec<(String, TunnelLink)> {
        if self.protocol != Protocol::Tunnel {
            return Vec::new();
        }
        let ways = self.ways(host, certificates).into_iter();
        let links = ways.filter_map(|way| {
            let web = way.tls.as_ref().zip(way.websocket.as_ref());
            let link = TunnelLink::new(login, (&way.at.host, way.at.port), web);
            Some((way.name, link?))
        });
        links.collect()
    }

    /// Returns the ways in, whoever takes them, see [`nodes`](Self::nodes).
    fn ways(&self, host: Option<&PublicHost>, certificates: &Certificates) -> Vec<WayIn> {
        let own = self.own.map(|(port, is_local)| Place {
            public: &self.public,
            // What only this machine gets to is nothing to tell others about.
            host: host.filter(|host| !is_local || host.is_loopback()),
            port,
        });
        let own: Vec<_> = own.iter().flat_map(Place::addresses).collect();
        let fronts = self.fronts.iter();
        let fronts = fronts.flat_map(|front| self.through(front, host, certificates));
        let fronts: Vec<_> = fronts.collect();
        let (several, several_through) = (own.len() > 1, fronts.len() > 1);
        let kind = (!own.is_empty()).then_some("WebSocket");
        let own = own.into_iter().map(|at| WayIn {
            name: self.label(&at, None, several),
            tls: self.expected(&at.host, certificates),
            websocket: None,
            at,
        });
        let through = fronts.into_iter().map(|(at, tls, websocket)| WayIn {
            name: self.label(&at, kind, several_through),
            tls,
            websocket: Some(websocket),
            at,
        });
        own.chain(through).collect()
    }

    /// Returns what apps call the way in at `at`: as its settings say, or else like the listener,
    /// with what `kind` of way it is if that has to be said, and with the host if there are
    /// `several`.
    fn label(&self, at: &Address, kind: Option<&str>, several: bool) -> String {
        let host = several.then(|| at.host.to_string());
        let notes: Vec<_> = kind.map(str::to_owned).into_iter().chain(host).collect();
        match &at.name {
            Some(name) => name.clone(),
            None if notes.is_empty() => self.name.to_string(),
            None => format!("{} ({})", self.name, notes.join(", ")),
        }
    }

    /// Returns the ways in through the route that `front` is: where they are, what clients can
    /// expect of the server there, and what they ask it for.
    fn through(
        &self,
        front: &Front,
        host: Option<&PublicHost>,
        certificates: &Certificates,
    ) -> Vec<(Address, Option<Tls>, WebSocket)> {
        let Some(path) = &front.path else {
            return Vec::new();
        };
        // Without addresses of its own, its public ones can only be those that lead to the route.
        let public = if self.own.is_none() && !self.public.is_empty() {
            &self.public
        } else {
            &front.public
        };
        let named = front.hosts.first();
        let host = named.or(host.filter(|host| front.suits(host)));
        let place = Place {
            public,
            host: host.filter(|host| !front.is_local || host.is_loopback()),
            port: front.port,
        };
        let ways = place.addresses().into_iter().filter_map(|at| {
            let asked = named.unwrap_or(&at.host);
            if !front.suits(asked) {
                return None;
            }
            let tls = front.is_encrypted(at.port).then(|| {
                let presented = front.certificates.as_deref();
                match presented.filter(|_| public.is_empty()) {
                    Some(presented) => expected(presented, asked, certificates),
                    // Others may have ended TLS there, with certificates of their own.
                    None => Tls {
                        name: match asked {
                            PublicHost::Name(name) => Some(name.to_string()),
                            PublicHost::Ip(_) => None,
                        },
                        pin: None,
                    },
                }
            });
            // Neither goes there without TLS.
            let needs_tls = matches!(self.protocol, Protocol::Trojan | Protocol::Tunnel);
            if tls.is_none() && needs_tls {
                return None;
            }
            let websocket = WebSocket {
                host: asked.clone(),
                path: path.clone(),
            };
            Some((at, tls, websocket))
        });
        ways.collect()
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
            Protocol::Http | Protocol::Tcp | Protocol::Tls | Protocol::Udp | Protocol::Tunnel => {
                return None;
            }
        })
    }

    /// Returns what an app that connects to `host` can expect of the certificate, if the listener
    /// speaks TLS.
    fn expected(&self, host: &PublicHost, certificates: &Certificates) -> Option<Tls> {
        let presented = self.certificates.as_deref()?;
        Some(expected(presented, host, certificates))
    }
}

/// A way into a listener.
struct WayIn {
    /// What apps call it.
    name: String,
    /// Where it is.
    at: Address,
    /// What to expect of the server there, if it speaks TLS.
    tls: Option<Tls>,
    /// What to ask the web server for that is in front, if there is one.
    websocket: Option<WebSocket>,
}

/// Where a listener is for those outside.
struct Place<'a> {
    /// The public addresses that settings tell.
    public: &'a [PublicAddress],
    /// The host that leads there otherwise, if one does.
    host: Option<&'a PublicHost>,
    /// The port that it listens on.
    port: u16,
}

/// An address that clients connect to.
struct Address {
    /// What they call it, if settings say so.
    name: Option<String>,
    /// The host.
    host: PublicHost,
    /// The port.
    port: u16,
    /// More ports that lead there.
    more_ports: Vec<PortRange>,
}

impl Place<'_> {
    /// Returns every address.
    fn addresses(&self) -> Vec<Address> {
        let host = self.host.filter(|_| self.public.is_empty());
        let implied = host.map(|host| Address {
            name: None,
            host: host.clone(),
            port: self.port,
            more_ports: Vec::new(),
        });
        let public = self.public.iter().map(|public| Address {
            name: public.name.clone(),
            host: public.host.clone(),
            port: public.port.unwrap_or(self.port),
            more_ports: public.more_ports.clone(),
        });
        implied.into_iter().chain(public).collect()
    }
}

/// Returns what an app that asks for `host` can expect of a listener with the certificates
/// `presented`: that presents the one that covers the host, or else its first, as `certificates`
/// know them.
fn expected(presented: &[Presented], host: &PublicHost, certificates: &Certificates) -> Tls {
    let pin = |info: &CertificateInfo| {
        info.is_self_signed().then_some(Pin {
            certificate: info.fingerprint,
            public_key: info.public_key,
        })
    };
    if let PublicHost::Name(name) = host {
        let mut known = presented.iter().filter_map(|one| one.look_up(certificates));
        if let Some(info) = known.find(|info| info.covers(name.as_str())) {
            return Tls {
                name: Some(name.to_string()),
                pin: pin(&info),
            };
        }
    }
    let first = presented.first();
    Tls {
        name: first.and_then(|first| first.host(certificates)),
        pin: first
            .and_then(|first| first.look_up(certificates))
            .and_then(|info| pin(&info)),
    }
}
