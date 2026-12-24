//! Where clients reach listeners, which the machine itself cannot tell.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use serde::de::value::MapAccessDeserializer;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{DomainName, PortRange};

/// Where clients reach a listener. Written as a host, which a port follows if it is another one
/// than in `listen`, such as `"proxy.example.com"` or `"203.0.113.7:8443"`, or as a table with what
/// clients call it as well, such as `{ address = "relay.example.com:20443", name = "Relay" }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicAddress {
    /// The host.
    pub host: PublicHost,
    /// The port, if it is another one than in `listen`.
    pub port: Option<u16>,
    /// More ports that lead there, for clients to change between.
    pub more_ports: Vec<PortRange>,
    /// What clients call it.
    pub name: Option<String>,
}

impl PublicAddress {
    /// Returns the address without the name, in the form it is read.
    fn address(&self) -> String {
        let mut text = self.host.in_url();
        if let Some(port) = self.port {
            text.push_str(&format!(":{port}"));
        }
        for more in &self.more_ports {
            text.push_str(&format!(",{more}"));
        }
        text
    }
}

impl FromStr for PublicAddress {
    type Err = InvalidPublicAddress;

    /// Parses a host, then a colon and a port, which commas and more ports may follow. IPv6
    /// addresses have brackets in front of a port.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidPublicAddress(text.to_owned());
        let (host, ports) = if let Ok(ip) = text.parse() {
            // An IPv6 address without brackets has colons of its own.
            (PublicHost::Ip(ip), None)
        } else if let Some(rest) = text.strip_prefix('[') {
            let (ip, rest) = rest.split_once(']').ok_or_else(invalid)?;
            let ip: Ipv6Addr = ip.parse().map_err(|_| invalid())?;
            let ports = match rest {
                "" => None,
                rest => Some(rest.strip_prefix(':').ok_or_else(invalid)?),
            };
            (PublicHost::Ip(ip.into()), ports)
        } else {
            let (host, ports) = match text.split_once(':') {
                Some((host, ports)) => (host, Some(ports)),
                None => (text, None),
            };
            (host.parse().map_err(|_| invalid())?, ports)
        };
        let ports = ports.map(|ports| ports.split(',').map(str::parse::<PortRange>).collect());
        let ports: Result<Vec<_>, _> = ports.transpose().map(Option::unwrap_or_default);
        let mut ports = ports.map_err(|_| invalid())?.into_iter();
        let port = match ports.next().map(PortRange::ports) {
            Some(first) if first.start() == first.end() => Some(*first.start()),
            Some(_) => return Err(invalid()),
            None => None,
        };
        Ok(Self {
            host,
            port,
            more_ports: ports.collect(),
            name: None,
        })
    }
}

/// The table form of an address.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddressTable {
    /// The host and the ports.
    address: String,
    /// What clients call it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

impl Serialize for PublicAddress {
    /// Writes the address alone if it has no name, the table otherwise.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let address = self.address();
        if self.name.is_none() {
            return address.serialize(serializer);
        }
        AddressTable {
            address,
            name: self.name.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PublicAddress {
    /// Reads either form.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(AddressVisitor)
    }
}

/// Reads an address from a string or a table.
struct AddressVisitor;

impl<'de> Visitor<'de> for AddressVisitor {
    type Value = PublicAddress;

    /// Describes both forms for error messages.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an address such as \"proxy.example.com\", or a table with address and name")
    }

    /// The address form.
    fn visit_str<E: de::Error>(self, text: &str) -> Result<PublicAddress, E> {
        text.parse().map_err(E::custom)
    }

    /// The table form.
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<PublicAddress, A::Error> {
        let table = AddressTable::deserialize(MapAccessDeserializer::new(map))?;
        let address: PublicAddress = table.address.parse().map_err(de::Error::custom)?;
        Ok(PublicAddress {
            name: table.name,
            ..address
        })
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PublicAddress {
    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "PublicAddress".into()
    }

    /// Either form.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Where clients reach a listener: a host, which a port follows if it is another one than in listen, such as \"proxy.example.com\" or \"203.0.113.7:8443\", or a table with what clients call it as well.",
            "anyOf": [
                { "type": "string" },
                {
                    "type": "object",
                    "properties": {
                        "address": {
                            "description": "The host and the port.",
                            "type": "string"
                        },
                        "name": {
                            "description": "What clients call it.",
                            "type": "string"
                        }
                    },
                    "required": ["address"],
                    "additionalProperties": false
                }
            ]
        })
    }
}

/// Error for text that is not a [`PublicAddress`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid address {0:?}, expected a host name or an IP address, with a port if it is another one than in listen, such as \"proxy.example.com\" or \"203.0.113.7:8443\""
)]
pub struct InvalidPublicAddress(String);

/// A host as clients know it: a name, or an IP address.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum PublicHost {
    /// An IP address.
    Ip(IpAddr),
    /// A host name.
    Name(DomainName),
}

impl PublicHost {
    /// Returns the host the way that URLs have it: IPv6 addresses are in brackets.
    pub fn in_url(&self) -> String {
        match self {
            Self::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
            host => host.to_string(),
        }
    }

    /// Whether it leads to the machine that asks for it.
    pub fn is_loopback(&self) -> bool {
        match self {
            Self::Ip(ip) => ip.to_canonical().is_loopback(),
            Self::Name(name) => name.as_str() == "localhost",
        }
    }
}

impl FromStr for PublicHost {
    type Err = InvalidPublicHost;

    /// Parses an IP address, IPv6 with brackets or without, or a host name.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bare = text.strip_prefix('[').and_then(|t| t.strip_suffix(']'));
        if let Some(ip) = bare.and_then(|ip| ip.parse::<Ipv6Addr>().ok()) {
            return Ok(Self::Ip(ip.into()));
        }
        if let Ok(ip) = text.parse() {
            return Ok(Self::Ip(ip));
        }
        let name = text.parse().map(Self::Name);
        name.map_err(|_| InvalidPublicHost(text.to_owned()))
    }
}

impl TryFrom<String> for PublicHost {
    type Error = InvalidPublicHost;

    /// Parses the host, see [`PublicHost::from_str`].
    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<PublicHost> for String {
    /// Returns the host, without brackets.
    fn from(host: PublicHost) -> Self {
        host.to_string()
    }
}

impl fmt::Display for PublicHost {
    /// Writes the host, without brackets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Name(name) => name.fmt(f),
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PublicHost {
    /// Inlined: a named definition would add nothing to a plain string.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "PublicHost".into()
    }

    /// A host name or an IP address.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({ "type": "string", "maxLength": 254 })
    }
}

/// Error for text that is not a [`PublicHost`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid host {0:?}, expected a host name such as \"proxy.example.com\" or an IP address, without a port"
)]
pub struct InvalidPublicHost(String);

#[cfg(test)]
mod tests {
    use super::*;

    /// Addresses in one TOML list.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct List {
        /// The addresses.
        public: Vec<PublicAddress>,
    }

    /// Hosts come with a port, with several, or without, and are written as they were read.
    #[test]
    fn reads_and_writes_addresses() {
        for (text, host, port, more) in [
            ("proxy.example.com", "proxy.example.com", None, 0),
            ("proxy.example.com:8443", "proxy.example.com", Some(8443), 0),
            ("203.0.113.7:443", "203.0.113.7", Some(443), 0),
            ("[2001:db8::1]:443", "2001:db8::1", Some(443), 0),
            ("[2001:db8::1]", "2001:db8::1", None, 0),
            (
                "hy.example.com:443,8443,20000-30000",
                "hy.example.com",
                Some(443),
                2,
            ),
        ] {
            let address: PublicAddress = text.parse().unwrap();
            assert_eq!(address.host.to_string(), host, "{text}");
            assert_eq!(address.port, port, "{text}");
            assert_eq!(address.more_ports.len(), more, "{text}");
            assert_eq!(address.address(), text);
        }
        let bare: PublicAddress = "2001:db8::1".parse().unwrap();
        assert_eq!(bare, "[2001:db8::1]".parse().unwrap());
        assert_eq!(
            "Proxy.Example.COM.".parse::<PublicAddress>().unwrap(),
            "proxy.example.com".parse().unwrap()
        );
        for text in [
            "",
            ":443",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "example.com:443-445",
            "example.com:443,",
            "example.com:443,9-1",
            "https://example.com",
            "example.com/sub",
            "[example.com]:443",
            "[2001:db8::1]443",
            "[2001:db8::1",
            "a b",
        ] {
            assert!(text.parse::<PublicAddress>().is_err(), "{text}");
        }
    }

    /// An address with a name is a table, and one without is a string.
    #[test]
    fn reads_and_writes_both_forms() {
        let text = "public = [\"example.com\", { address = \"relay.example.com:20443\", name = \"Relay 1\" }]\n";
        let list: List = toml::from_str(text).unwrap();
        assert_eq!(list.public[0].name, None);
        assert_eq!(list.public[1].name.as_deref(), Some("Relay 1"));
        assert_eq!(list.public[1].port, Some(20443));
        let written = toml::to_string(&list).unwrap();
        assert_eq!(toml::from_str::<List>(&written).unwrap(), list);
        assert!(written.contains("\"example.com\""), "{written}");
        for text in [
            "public = [{ name = \"Relay\" }]",
            "public = [{ address = \"a b\" }]",
            "public = [{ address = \"example.com\", port = 1 }]",
            "public = [443]",
        ] {
            assert!(toml::from_str::<List>(text).is_err(), "{text}");
        }
    }

    /// Hosts are names or addresses, and only IPv6 needs brackets in a URL.
    #[test]
    fn reads_hosts() {
        for (text, in_url, is_loopback) in [
            ("Example.com", "example.com", false),
            ("203.0.113.7", "203.0.113.7", false),
            ("2001:db8::1", "[2001:db8::1]", false),
            ("[2001:db8::1]", "[2001:db8::1]", false),
            ("127.0.0.1", "127.0.0.1", true),
            ("::1", "[::1]", true),
            ("localhost", "localhost", true),
        ] {
            let host: PublicHost = text.parse().unwrap();
            assert_eq!(host.in_url(), in_url, "{text}");
            assert_eq!(host.is_loopback(), is_loopback, "{text}");
        }
        for text in ["", "example.com:443", "http://example.com", "[a]", "a b"] {
            assert!(text.parse::<PublicHost>().is_err(), "{text}");
        }
    }
}
