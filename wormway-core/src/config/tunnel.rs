//! Tunnels, as the machine that nobody can connect to has them.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::{
    DomainName, IpNet, Name, PortRange, Secret, TargetAddress, UpstreamTls, WebSocketClient,
};

/// A tunnel to another Wormway, for a machine that others cannot connect to, such as one behind
/// address translation. This one connects there and stays connected, and the other one gets to
/// destinations near this one that way, through an outbound with protocol `tunnel`: its upstreams
/// and its rules name that one like any other. What comes in goes straight to its destination,
/// whatever the rules of this Wormway say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    /// Where a listener with protocol `tunnel` of the other Wormway is, such as
    /// `"example.com:7443"`, or the web server in front of it with `websocket`.
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub address: TargetAddress,
    /// The name of the outbound there that leads here. Several machines can have the same one: the
    /// other Wormway gets to its destinations through any of them.
    pub name: Name,
    /// The password of that outbound: `{ file = "path" }` and `{ env = "NAME" }` refer to it, and
    /// `"text"` is the password itself. Both sides show that they know it, in a way that nobody in
    /// between can make use of, so it does not matter which certificate the other side has.
    pub password: Secret,
    /// Where the other side gets to, and nowhere else: `["192.168.1.10:5000", "nas.lan:80,443",
    /// "*.home.lan", "10.0.0.0/24", "127.0.0.1:3000-3999"]`. Without ports, any port will do. A
    /// name stands for all of its addresses, and the network of an address for names that lead
    /// there.
    pub allow: Vec<Allowed>,
    /// How to get to the other side. Default: `"auto"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TunnelTransport>,
    /// Connect over WebSocket, where a web server or a CDN is in front of the other Wormway, such
    /// as with `{ path = "/tunnel" }`: a route there names the listener in `proxy`. What goes over
    /// it is encrypted for the other Wormway alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub websocket: Option<WebSocketClient>,
    /// The TLS with that web server, only with `websocket`. Default: its certificate has to come
    /// from an authority that the system trusts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<UpstreamTls>,
    /// The outbound to connect through, such as the proxy of a company. Default: `"direct"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<Name>,
    /// Pass on datagrams as well. Default: `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

impl Tunnel {
    /// The shortest password. Somebody who stood in between once can try as many as there is time
    /// for, so it has to be one that is not found that way.
    pub const LEAST_PASSWORD: usize = 16;

    /// What is wrong with a password that is shorter.
    pub const SHORT_PASSWORD: &str =
        "must have at least 16 bytes, such as those that openssl rand -base64 24 prints";

    /// Returns how to get to the other side, as far as the other settings leave a choice.
    pub fn transport(&self) -> TunnelTransport {
        if self.websocket.is_some() || self.goes_through().is_some() {
            return TunnelTransport::Tcp;
        }
        self.transport.unwrap_or_default()
    }

    /// Returns the outbound to connect through, unless that is `direct`.
    pub fn goes_through(&self) -> Option<&Name> {
        let outbound = self.outbound.as_ref();
        outbound.filter(|outbound| outbound.as_str() != super::Rule::DIRECT)
    }

    /// Whether datagrams are passed on.
    pub fn udp(&self) -> bool {
        self.udp.unwrap_or(true)
    }
}

/// How a [`Tunnel`] gets to the other side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum TunnelTransport {
    /// Over QUIC, and over TLS if that does not get through.
    #[default]
    Auto,
    /// Over QUIC, which goes over UDP. It stays fast where much gets lost on the way.
    Quic,
    /// Over TLS, which goes over TCP. It takes less of the processor where nothing gets lost.
    Tcp,
}

impl fmt::Display for TunnelTransport {
    /// Writes the name that the configuration has for it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auto => "auto",
            Self::Quic => "quic",
            Self::Tcp => "tcp",
        })
    }
}

/// Where the other side of a [`Tunnel`] gets to: a host, such as `"192.168.1.10"`, `"nas.lan"` or
/// `"[fd00::10]"`, or several of them, as in `"10.0.0.0/24"` or `"*.home.lan"`. Ports may follow,
/// such as `"nas.lan:80,8000-8999"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Allowed {
    /// The host.
    host: AllowedHost,
    /// The ports, or none for all of them.
    ports: Vec<PortRange>,
}

/// The hosts of an [`Allowed`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum AllowedHost {
    /// Those with an address in this network.
    Net(IpNet),
    /// The one with this name.
    Name(DomainName),
    /// Those whose names are below this one.
    Below(DomainName),
}

impl Allowed {
    /// Whether the host called `name` may be reached at `port`, whatever its addresses are.
    pub fn has_name(&self, name: &str, port: u16) -> bool {
        let is_there = match &self.host {
            AllowedHost::Net(_) => false,
            AllowedHost::Name(allowed) => allowed.as_str() == name,
            AllowedHost::Below(parent) => name
                .strip_suffix(parent.as_str())
                .is_some_and(|below| below.len() > 1 && below.ends_with('.')),
        };
        is_there && self.has_port(port)
    }

    /// Whether the host at `ip` may be reached at `port`, whatever its name is.
    pub fn has_ip(&self, ip: IpAddr, port: u16) -> bool {
        matches!(&self.host, AllowedHost::Net(net) if net.contains(ip)) && self.has_port(port)
    }

    /// Whether `port` is one of the ports.
    fn has_port(&self, port: u16) -> bool {
        self.ports.is_empty() || self.ports.iter().any(|range| range.contains(port))
    }
}

impl FromStr for Allowed {
    type Err = InvalidAllowed;

    /// Parses a host, then a colon and ports with commas in between, if there are some. IPv6
    /// addresses and their networks have brackets in front of ports.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidAllowed(text.to_owned());
        let (host, ports) = if let Ok(net) = text.parse() {
            // IPv6 addresses without brackets have colons of their own.
            (AllowedHost::Net(net), None)
        } else if let Some(rest) = text.strip_prefix('[') {
            let (net, rest) = rest.split_once(']').ok_or_else(invalid)?;
            let net: IpNet = net.parse().map_err(|_| invalid())?;
            let ports = match rest {
                "" => None,
                rest => Some(rest.strip_prefix(':').ok_or_else(invalid)?),
            };
            (AllowedHost::Net(net), ports)
        } else {
            let (host, ports) = match text.split_once(':') {
                Some((host, ports)) => (host, Some(ports)),
                None => (text, None),
            };
            let host = match (host.parse(), host.strip_prefix("*.")) {
                (Ok(net), _) => AllowedHost::Net(net),
                (_, Some(parent)) => AllowedHost::Below(parent.parse().map_err(|_| invalid())?),
                (_, None) => AllowedHost::Name(host.parse().map_err(|_| invalid())?),
            };
            (host, ports)
        };
        let ports = ports.map(|ports| ports.split(',').map(str::parse).collect());
        let ports: Result<Vec<PortRange>, _> = ports.transpose().map(Option::unwrap_or_default);
        Ok(Self {
            host,
            ports: ports.map_err(|_| invalid())?,
        })
    }
}

impl TryFrom<String> for Allowed {
    type Error = InvalidAllowed;

    /// Parses the text, see [`Allowed::from_str`].
    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<Allowed> for String {
    /// Writes it the way it is read.
    fn from(allowed: Allowed) -> Self {
        allowed.to_string()
    }
}

impl fmt::Display for Allowed {
    /// Writes the host, and the ports if they matter.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            AllowedHost::Net(net) => {
                let net = net.to_string();
                if net.contains(':') && !self.ports.is_empty() {
                    write!(f, "[{net}]")?;
                } else {
                    f.write_str(&net)?;
                }
            }
            AllowedHost::Name(name) => write!(f, "{name}")?,
            AllowedHost::Below(parent) => write!(f, "*.{parent}")?,
        }
        for (index, range) in self.ports.iter().enumerate() {
            write!(f, "{}{range}", if index == 0 { ':' } else { ',' })?;
        }
        Ok(())
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Allowed {
    /// Inlined: a named definition would add nothing to a plain string.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Allowed".into()
    }

    /// Text without spaces.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({ "type": "string", "pattern": "^[^\\s]+$" })
    }
}

/// Error for text that is not an [`Allowed`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid destination {0:?}, expected an address, a network or a name, which ports may follow, such as \"192.168.1.10:5000\", \"10.0.0.0/24\", \"nas.lan:80,443\" or \"[fd00::10]:443\""
)]
pub struct InvalidAllowed(String);

#[cfg(test)]
mod tests {
    use super::*;

    /// Destinations are written back the way they were read, more or less.
    #[test]
    fn reads_and_writes_destinations() {
        for text in [
            "192.168.1.10:5000",
            "10.0.0.0/24",
            "10.0.0.0/24:80,8000-8999",
            "nas.lan:80,443",
            "nas",
            "*.home.lan",
            "*.home.lan:22",
            "fd00::10",
            "fd00::/64",
            "[fd00::/64]:443",
            "[fd00::10]:443,8443",
        ] {
            assert_eq!(text.parse::<Allowed>().unwrap().to_string(), text);
        }
        for (text, written) in [
            ("NAS.Lan.:80", "nas.lan:80"),
            ("[fd00::10]", "fd00::10"),
            ("127.0.0.1:3000-3000", "127.0.0.1:3000"),
        ] {
            assert_eq!(text.parse::<Allowed>().unwrap().to_string(), written);
        }
        for text in [
            "",
            ":80",
            "*",
            "*:80",
            "nas.lan:",
            "nas.lan:0",
            "nas.lan:80,",
            "nas lan",
            "nas.lan:http",
            "[fd00::10",
            "[fd00::10]443",
            "[nas.lan]:80",
            "10.0.0.0/33",
            "http://nas.lan",
            "a.*.lan",
        ] {
            let error = text.parse::<Allowed>().unwrap_err();
            assert!(error.to_string().contains(&format!("{text:?}")), "{text}");
        }
    }

    /// Names and addresses are told apart, and the ports count for both.
    #[test]
    fn knows_who_may_be_reached() {
        let allowed = |text: &str| text.parse::<Allowed>().unwrap();
        for (text, name, port, expected) in [
            ("nas.lan:80", "nas.lan", 80, true),
            ("nas.lan:80", "nas.lan", 81, false),
            ("nas.lan", "nas.lan", 81, true),
            ("nas.lan", "a.nas.lan", 80, false),
            ("nas.lan", "nas.la", 80, false),
            ("*.lan", "nas.lan", 80, true),
            ("*.lan", "a.nas.lan", 80, true),
            ("*.lan", "lan", 80, false),
            ("*.lan", ".lan", 80, false),
            ("*.lan", "wlan", 80, false),
            ("*.lan", "nas.wlan", 80, false),
            ("*.lan:443", "nas.lan", 80, false),
            ("10.0.0.0/8", "10.0.0.1", 80, false),
        ] {
            assert_eq!(
                allowed(text).has_name(name, port),
                expected,
                "{text} {name}"
            );
        }
        for (text, ip, port, expected) in [
            ("10.0.0.0/8:80,443", "10.1.2.3", 443, true),
            ("10.0.0.0/8:80,443", "10.1.2.3", 444, false),
            ("10.0.0.0/8:80,443", "11.1.2.3", 80, false),
            ("127.0.0.1", "127.0.0.1", 9, true),
            ("127.0.0.1", "127.0.0.2", 9, false),
            ("[fd00::/64]:443", "fd00::1", 443, true),
            ("[fd00::/64]:443", "fd00:0:0:1::1", 443, false),
            ("nas.lan", "10.0.0.1", 80, false),
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!(allowed(text).has_ip(ip, port), expected, "{text} {ip}");
        }
    }

    /// Tunnels are read and written back the same way, and what cannot go over QUIC does not.
    #[test]
    fn reads_and_writes_tunnels() {
        let text = r#"
            address = "Example.com:7443"
            name = "home"
            password = { file = "home.password" }
            allow = ["192.168.1.10:5000", "nas.lan"]
        "#;
        let tunnel: Tunnel = toml::from_str(text).unwrap();
        let json = serde_json::to_string(&tunnel).unwrap();
        assert_eq!(
            json,
            r#"{"address":"example.com:7443","name":"home","password":{"file":"home.password"},"allow":["192.168.1.10:5000","nas.lan"]}"#
        );
        assert_eq!(serde_json::from_str::<Tunnel>(&json).unwrap(), tunnel);
        assert!(tunnel.udp());
        for (more, transport) in [
            ("", TunnelTransport::Auto),
            ("outbound = \"direct\"", TunnelTransport::Auto),
            ("transport = \"quic\"\nudp = false", TunnelTransport::Quic),
            ("transport = \"tcp\"", TunnelTransport::Tcp),
            ("outbound = \"office\"", TunnelTransport::Tcp),
            (
                "websocket = { path = \"/tunnel\" }\ntls = {}",
                TunnelTransport::Tcp,
            ),
        ] {
            let tunnel: Tunnel = toml::from_str(&format!("{text}\n{more}\n")).unwrap();
            assert_eq!(tunnel.transport(), transport, "{more}");
            assert_eq!(tunnel.udp(), !more.contains("udp"));
        }
        assert_eq!(TunnelTransport::Tcp.to_string(), "tcp");
        assert!(toml::from_str::<Tunnel>("address = \"a:1\"\nname = \"b\"\n").is_err());
    }
}
