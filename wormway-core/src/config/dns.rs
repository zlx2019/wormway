//! How the host names of the destinations of proxies are looked up.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::DomainName;
use super::upstream::is_host_name;

/// How the names of the destinations of proxies are looked up. Answers are kept for as long as
/// they say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct DnsSettings {
    /// The servers to ask: `"system"` for those of the system, an address such as `"1.1.1.1"` or
    /// `"192.168.1.1:5353"`, `"tls://1.1.1.1"` for DNS over TLS, or
    /// `"https://dns.google/dns-query"` for DNS over HTTPS. Of several, those that answer fastest
    /// are asked most. The names of servers are looked up by the system. Default: `["system"]`.
    pub servers: Vec<DnsServer>,
    /// The addresses to try first for names that have both kinds: `"ipv4"` or `"ipv6"`. The
    /// others follow a quarter of a second later if those do not answer. Default: `"ipv4"`.
    pub prefer: IpVersion,
    /// Addresses of names that are not asked for, such as `{ "db.internal" = ["10.0.0.5"] }`.
    pub hosts: BTreeMap<DomainName, Vec<IpAddr>>,
}

impl Default for DnsSettings {
    /// The servers of the system, and IPv4 first.
    fn default() -> Self {
        Self {
            servers: vec![DnsServer::System],
            prefer: IpVersion::Ipv4,
            hosts: BTreeMap::new(),
        }
    }
}

/// A version of the Internet Protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum IpVersion {
    /// Version 4.
    Ipv4,
    /// Version 6.
    Ipv6,
}

/// A DNS server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum DnsServer {
    /// Those of the system, as `/etc/resolv.conf` lists them.
    System,
    /// One at this address, asked over UDP, or TCP for long answers.
    Plain(SocketAddr),
    /// One that is asked over TLS.
    Tls {
        /// Its host name or IP address, which its certificate is for.
        host: String,
        /// Its port.
        port: u16,
    },
    /// One that is asked over HTTPS.
    Https {
        /// Its host name or IP address, which its certificate is for.
        host: String,
        /// Its port.
        port: u16,
        /// The path to ask.
        path: String,
    },
}

impl DnsServer {
    /// The port of plain DNS.
    const PORT: u16 = 53;
    /// The port of DNS over TLS.
    const TLS_PORT: u16 = 853;
    /// The port of HTTPS.
    const HTTPS_PORT: u16 = 443;
}

/// Splits `text` into a host name or an IP address, without the brackets of IPv6, and a port,
/// which is `default` if there is none.
fn host_and_port(text: &str, default: u16) -> Option<(String, u16)> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Some((address.ip().to_string(), address.port()));
    }
    let bare = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'));
    if let Ok(ip) = bare.unwrap_or(text).parse::<IpAddr>() {
        return Some((ip.to_string(), default));
    }
    let (host, port) = match text.split_once(':') {
        Some((host, port)) => (host, port.parse().ok().filter(|port| *port > 0)?),
        None => (text, default),
    };
    is_host_name(host).then(|| (host.to_ascii_lowercase(), port))
}

impl FromStr for DnsServer {
    type Err = InvalidDnsServer;

    /// Parses a server, see [`DnsSettings::servers`] for the forms.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidDnsServer(text.to_owned());
        if text == "system" {
            return Ok(Self::System);
        }
        if let Some(rest) = text.strip_prefix("tls://") {
            let (host, port) = host_and_port(rest, Self::TLS_PORT).ok_or_else(invalid)?;
            return Ok(Self::Tls { host, port });
        }
        if let Some(rest) = text.strip_prefix("https://") {
            let (server, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
            let (host, port) = host_and_port(server, Self::HTTPS_PORT).ok_or_else(invalid)?;
            let plain = |b: u8| b.is_ascii_graphic() && !matches!(b, b'?' | b'#');
            if path.len() < 2 || !path.bytes().all(plain) {
                return Err(invalid());
            }
            let path = path.to_owned();
            return Ok(Self::Https { host, port, path });
        }
        if let Ok(address) = text.parse() {
            return Ok(Self::Plain(address));
        }
        let ip = text.parse().map_err(|_| invalid())?;
        Ok(Self::Plain(SocketAddr::new(ip, Self::PORT)))
    }
}

impl fmt::Display for DnsServer {
    /// Writes the server the way it is read, without ports that go without saying.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let write = |f: &mut fmt::Formatter<'_>, host: &str, port: u16, default: u16| {
            match (host.contains(':'), port == default) {
                (true, _) => write!(f, "[{host}]")?,
                (false, _) => f.write_str(host)?,
            }
            if port != default {
                write!(f, ":{port}")?;
            }
            Ok(())
        };
        match self {
            Self::System => f.write_str("system"),
            Self::Plain(address) if address.port() == Self::PORT => address.ip().fmt(f),
            Self::Plain(address) => address.fmt(f),
            Self::Tls { host, port } => {
                f.write_str("tls://")?;
                write(f, host, *port, Self::TLS_PORT)
            }
            Self::Https { host, port, path } => {
                f.write_str("https://")?;
                write(f, host, *port, Self::HTTPS_PORT)?;
                f.write_str(path)
            }
        }
    }
}

impl TryFrom<String> for DnsServer {
    type Error = InvalidDnsServer;

    /// Parses the server, see [`DnsServer::from_str`].
    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<DnsServer> for String {
    /// Writes the server, see the [`Display`](fmt::Display) implementation.
    fn from(server: DnsServer) -> Self {
        server.to_string()
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for DnsServer {
    /// Inlined: a named definition would add nothing to a plain string.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "DnsServer".into()
    }

    /// The forms of a server; the pattern only catches other kinds of text.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^(system|[0-9A-Fa-f.:]+|\\[[0-9A-Fa-f.:]+\\]:[0-9]+|tls://[^/]+|https://[^/]+/.+)$"
        })
    }
}

/// Error for text that is not a [`DnsServer`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid DNS server {0:?}, expected \"system\", an address such as \"1.1.1.1\" or \"192.168.1.1:5353\", \"tls://1.1.1.1\" or \"https://dns.google/dns-query\""
)]
pub struct InvalidDnsServer(String);

#[cfg(test)]
mod tests {
    use super::*;

    /// Servers are read in every form, with their ports, and written back the short way.
    #[test]
    fn reads_and_writes_servers() {
        for (text, written) in [
            ("system", "system"),
            ("1.1.1.1", "1.1.1.1"),
            ("1.1.1.1:53", "1.1.1.1"),
            ("192.168.1.1:5353", "192.168.1.1:5353"),
            ("2606:4700::1111", "2606:4700::1111"),
            ("[2606:4700::1111]:5353", "[2606:4700::1111]:5353"),
            ("tls://1.1.1.1", "tls://1.1.1.1"),
            ("tls://DNS.google:853", "tls://dns.google"),
            ("tls://[2606:4700::1111]", "tls://[2606:4700::1111]"),
            (
                "tls://[2606:4700::1111]:8853",
                "tls://[2606:4700::1111]:8853",
            ),
            (
                "https://dns.google/dns-query",
                "https://dns.google/dns-query",
            ),
            ("https://1.1.1.1:443/dns-query", "https://1.1.1.1/dns-query"),
            ("https://dns.test:8443/a/b", "https://dns.test:8443/a/b"),
        ] {
            let server: DnsServer = text.parse().unwrap();
            assert_eq!(server.to_string(), written);
            assert_eq!(written.parse::<DnsServer>().unwrap(), server, "{text}");
        }
        let https: DnsServer = "https://dns.google/dns-query".parse().unwrap();
        let expected = DnsServer::Https {
            host: "dns.google".to_owned(),
            port: 443,
            path: "/dns-query".to_owned(),
        };
        assert_eq!(https, expected);
    }

    /// Names need a protocol that checks who answers, and HTTPS needs a path.
    #[test]
    fn rejects_malformed_servers() {
        for text in [
            "",
            "dns.google",
            "udp://1.1.1.1",
            "1.1.1.1:0x35",
            "tls://",
            "tls://dns.google:0",
            "tls://dns.google/path",
            "https://dns.google",
            "https://dns.google/",
            "https://dns.google/a b",
            "https://dns.google/dns-query?dns=x",
            "https:///dns-query",
            "SYSTEM",
        ] {
            assert!(text.parse::<DnsServer>().is_err(), "{text}");
        }
    }

    /// Without settings, the system is asked and IPv4 goes first.
    #[test]
    fn has_defaults() {
        let plain: DnsSettings = toml::from_str("").unwrap();
        assert_eq!(plain, DnsSettings::default());
        assert_eq!(plain.servers, [DnsServer::System]);
        let settings: DnsSettings = toml::from_str(
            "servers = [\"tls://1.1.1.1\", \"9.9.9.9\"]\nprefer = \"ipv6\"\nhosts = { \"DB.internal\" = [\"10.0.0.5\", \"fd00::5\"] }\n",
        )
        .unwrap();
        assert_eq!(settings.prefer, IpVersion::Ipv6);
        let name: DomainName = "db.internal".parse().unwrap();
        assert_eq!(settings.hosts[&name].len(), 2);
        let toml = toml::to_string(&settings).unwrap();
        assert_eq!(toml::from_str::<DnsSettings>(&toml).unwrap(), settings);
        assert!(toml::from_str::<DnsSettings>("prefer = \"ipv5\"\n").is_err());
    }
}
