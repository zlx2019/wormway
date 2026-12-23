//! The proxies that clients name their destinations to, with SOCKS5 or HTTP: who may use them,
//! and the rules for where their connections go.

use std::borrow::Borrow;
use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::str::FromStr;

use serde::de::value::MapAccessDeserializer;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::upstream::is_host_name;
use super::{Duration, IpNet, Name, TextRegex};

/// Settings of a listener that is a proxy, with protocol `socks5`, `http_proxy`, `mixed`,
/// `shadowsocks`, `trojan`, `vless` or `hysteria2`: who may use it, and how far it goes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProxySettings {
    /// Ask clients for the name and the password of a consumer. Without it, whoever can connect
    /// may use the proxy, so it takes loopback addresses or `access.allow` then: open proxies are
    /// found and abused within hours. With protocol `shadowsocks`, the key of the listener is what
    /// clients need instead; `trojan`, `vless` and `hysteria2` cannot do without. Default: `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<bool>,
    /// The consumers that may use the proxy. Default: every one with a password, which protocols
    /// `shadowsocks`, `trojan` and `vless` need as `password`, since its hash does not tell them
    /// enough. For `vless`, a `uuid` does as well, and for `hysteria2` the hash is enough where
    /// clients show `name:password`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<Name>,
    /// Let clients reach addresses that are not on the internet as well: those of this machine,
    /// of private networks such as 10.0.0.0/8, link-local ones and the like. Without it, clients
    /// cannot get to services that trust the machine or its network, such as the Admin API; it
    /// goes by the address that a name stands for. Rules can still keep some of them closed.
    /// Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_networks: Option<bool>,
    /// How long connecting to a destination may take, with looking up its name. Default: `"10s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout: Option<Duration>,
    /// How long both sides of a connection may be silent before it is closed. Default: `"10m"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout: Option<Duration>,
    /// Pass datagrams on as well. Clients that speak SOCKS5 get a UDP port of their own when they
    /// ask for it; what they send there is not encrypted, so with `tls` the default is `false`.
    /// With protocol `shadowsocks`, datagrams come in at the addresses of the listener, and with
    /// `trojan`, `vless` and `hysteria2` over the connections of the clients. Default: `true`
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    /// The ports that clients send their datagrams to with SOCKS5, such as `"40000-40999"`, one
    /// for each client at a time. Firewalls have to let them in. Default: any free port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_ports: Option<PortRange>,
    /// The IP address that clients are told to send their datagrams to with SOCKS5. Default: the one that they
    /// have connected to; if that is a private one behind address translation, clients are told
    /// to use the address that they know, which most do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_address: Option<IpAddr>,
}

impl ProxySettings {
    /// Default of `connect_timeout`.
    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    /// Default of `idle_timeout`.
    pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

    /// Whether clients have to sign in.
    pub fn auth(&self) -> bool {
        self.auth.unwrap_or(true)
    }

    /// Whether clients may reach addresses that are not on the internet.
    pub fn private_networks(&self) -> bool {
        self.private_networks.unwrap_or(false)
    }

    /// Returns how long connecting to a destination may take.
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
            .unwrap_or(Self::DEFAULT_CONNECT_TIMEOUT)
    }

    /// Returns how long both sides of a connection may be silent.
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout.unwrap_or(Self::DEFAULT_IDLE_TIMEOUT)
    }

    /// Whether every setting is left out.
    pub(super) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Where some of the connections of the proxies go. Of the rules that match a connection, the one
/// with the highest `priority` decides, and among equal ones the first by name. Connections that
/// no rule matches go straight to their destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Rules with a higher priority come first. Default: 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    /// The connections that the rule is for: those that meet every condition set. Without any
    /// condition, all of them.
    #[serde(default, skip_serializing_if = "RuleMatch::is_empty")]
    pub r#match: RuleMatch,
    /// Where they go: `"direct"`, straight to their destination, `"block"`, nowhere, or through
    /// the entry in `outbounds` with this name.
    pub outbound: Name,
}

impl Rule {
    /// The outbound that connects straight to destinations.
    pub const DIRECT: &str = "direct";
    /// The outbound that refuses connections.
    pub const BLOCK: &str = "block";

    /// Returns the priority in effect.
    pub fn priority(&self) -> i32 {
        self.priority.unwrap_or(0)
    }
}

/// The conditions of a [`Rule`]. Each one is met when one of its values is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    /// Names of destinations: `"example.com"` for it and every name below it,
    /// `{ exact = "example.com" }` for it alone, or `{ regex = "^ads?[0-9]*\\." }`. Destinations
    /// that clients give as an address have no name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<DomainPattern>,
    /// Networks of destinations, such as `"203.0.113.0/24"`. A name is looked up first, and
    /// matches with any of its addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<IpNet>,
    /// Ports of destinations, such as `25` or `"6881-6889"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortRange>,
    /// What is sent there: `"tcp"` for connections, `"udp"` for datagrams.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<Transport>,
    /// Listeners that the connections come in on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<Name>,
    /// Consumers that they are from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<Name>,
    /// Networks of the clients, such as `"10.0.0.0/8"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_ips: Vec<IpNet>,
}

impl RuleMatch {
    /// Whether there is no condition, so that the table can be left out.
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// What proxies pass on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// Connections.
    Tcp,
    /// Datagrams.
    Udp,
}

impl fmt::Display for Transport {
    /// Writes the name used in the configuration file.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// A condition on the name of a destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainPattern {
    /// This name and every one below it, written as a string.
    Domain(DomainName),
    /// This name only, written as `{ exact = "example.com" }`.
    Exact(DomainName),
    /// Names in which this regular expression finds a match, written as `{ regex = "..." }`. Names
    /// are in lowercase, without a dot at the end. It is not anchored: `^` and `$` tie it to the
    /// start and the end.
    Regex(TextRegex),
}

/// The table form of a condition on a name.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainTable {
    /// An exact name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exact: Option<DomainName>,
    /// A regular expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    regex: Option<TextRegex>,
}

impl Serialize for DomainPattern {
    /// Writes a domain as a string and the other kinds as a table.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let table = match self {
            Self::Domain(name) => return name.serialize(serializer),
            Self::Exact(name) => DomainTable {
                exact: Some(name.clone()),
                regex: None,
            },
            Self::Regex(regex) => DomainTable {
                exact: None,
                regex: Some(regex.clone()),
            },
        };
        table.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DomainPattern {
    /// Reads either form.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(DomainVisitor)
    }
}

/// Reads a condition on a name from a string or a table.
struct DomainVisitor;

impl<'de> Visitor<'de> for DomainVisitor {
    type Value = DomainPattern;

    /// Describes both forms for error messages.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a domain such as \"example.com\", or a table with exact or regex")
    }

    /// The form of a domain and everything below it.
    fn visit_str<E: de::Error>(self, text: &str) -> Result<DomainPattern, E> {
        text.parse().map(DomainPattern::Domain).map_err(E::custom)
    }

    /// The table form, with exactly one kind.
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<DomainPattern, A::Error> {
        match DomainTable::deserialize(MapAccessDeserializer::new(map))? {
            DomainTable {
                exact: Some(name),
                regex: None,
            } => Ok(DomainPattern::Exact(name)),
            DomainTable {
                exact: None,
                regex: Some(regex),
            } => Ok(DomainPattern::Regex(regex)),
            _ => Err(de::Error::custom(
                "expected exactly one of `exact` and `regex`",
            )),
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for DomainPattern {
    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "DomainPattern".into()
    }

    /// A domain, or a table with one kind.
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let name = generator.subschema_for::<DomainName>();
        schemars::json_schema!({
            "description": "A domain with every name below it such as \"example.com\", one name such as { exact = \"example.com\" }, or a regular expression such as { regex = \"^ads?[0-9]*\\.\" }.",
            "anyOf": [
                name,
                {
                    "type": "object",
                    "properties": { "exact": name },
                    "required": ["exact"],
                    "additionalProperties": false
                },
                {
                    "type": "object",
                    "properties": {
                        "regex": {
                            "description": "Names in which this regular expression finds a match; ^ and $ anchor it.",
                            "type": "string"
                        }
                    },
                    "required": ["regex"],
                    "additionalProperties": false
                }
            ]
        })
    }
}

/// The name of a host or a domain, such as `example.com`, in lowercase and without a dot at the
/// end. Names in other scripts are written the way DNS has them, such as `xn--fiqs8s`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DomainName(String);

impl DomainName {
    /// Returns the name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for DomainName {
    type Err = InvalidDomainName;

    /// Takes a name in any case, with or without the dot at the end.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let name = text.strip_suffix('.').unwrap_or(text);
        if is_host_name(name) {
            Ok(Self(name.to_ascii_lowercase()))
        } else {
            Err(InvalidDomainName(text.to_owned()))
        }
    }
}

impl TryFrom<String> for DomainName {
    type Error = InvalidDomainName;

    /// Parses the name, see [`DomainName::from_str`].
    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<DomainName> for String {
    /// Returns the name.
    fn from(name: DomainName) -> Self {
        name.0
    }
}

impl Borrow<str> for DomainName {
    /// Returns the name, so that maps can be asked for a `str`.
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DomainName {
    /// Writes the name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for DomainName {
    /// Inlined: a named definition would add nothing to a plain string pattern.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "DomainName".into()
    }

    /// Labels of letters, digits, `-` and `_`, separated by dots.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^[A-Za-z0-9_-]{1,63}(\\.[A-Za-z0-9_-]{1,63})*\\.?$",
            "maxLength": 254
        })
    }
}

/// Error for text that is not a [`DomainName`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid domain {0:?}, expected a name such as \"example.com\", which stands for the names below it too"
)]
pub struct InvalidDomainName(String);

/// A port, or a range of ports with both ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    /// The first port.
    first: u16,
    /// The last port, which is not before the first.
    last: u16,
}

impl PortRange {
    /// Whether `port` is in the range.
    pub fn contains(self, port: u16) -> bool {
        self.ports().contains(&port)
    }

    /// Returns the ports, with both ends.
    pub fn ports(self) -> RangeInclusive<u16> {
        self.first..=self.last
    }
}

impl FromStr for PortRange {
    type Err = InvalidPortRange;

    /// Parses a port, or two with `-` in between.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let port = |text: &str| match text.parse() {
            // `+5` would parse as well.
            Ok(port) if port > 0 && text.bytes().all(|b| b.is_ascii_digit()) => Some(port),
            _ => None,
        };
        let (first, last) = text.split_once('-').unwrap_or((text, text));
        match (port(first), port(last)) {
            (Some(first), Some(last)) if first <= last => Ok(Self { first, last }),
            _ => Err(InvalidPortRange(text.to_owned())),
        }
    }
}

impl fmt::Display for PortRange {
    /// Writes the port, or both ends of the range.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

impl Serialize for PortRange {
    /// Writes a port as a number and a range as a string.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.first == self.last {
            serializer.serialize_u16(self.first)
        } else {
            serializer.collect_str(self)
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    /// Reads either form.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(PortVisitor)
    }
}

/// Reads [`PortRange`] from a number or a string.
struct PortVisitor;

impl Visitor<'_> for PortVisitor {
    type Value = PortRange;

    /// Describes both forms for error messages.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a port such as 443, or a range such as \"6881-6889\"")
    }

    /// A port.
    fn visit_u64<E: de::Error>(self, port: u64) -> Result<PortRange, E> {
        match u16::try_from(port) {
            Ok(port) if port > 0 => Ok(PortRange {
                first: port,
                last: port,
            }),
            _ => Err(E::invalid_value(de::Unexpected::Unsigned(port), &self)),
        }
    }

    /// A port: TOML has signed integers only.
    fn visit_i64<E: de::Error>(self, port: i64) -> Result<PortRange, E> {
        let number = u64::try_from(port)
            .map_err(|_| E::invalid_value(de::Unexpected::Signed(port), &self))?;
        self.visit_u64(number)
    }

    /// A port or a range.
    fn visit_str<E: de::Error>(self, text: &str) -> Result<PortRange, E> {
        text.parse().map_err(E::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PortRange {
    /// Inlined: a named definition would add nothing to a port.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "PortRange".into()
    }

    /// A number, or a string with one or two ports.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                { "type": "integer", "minimum": 1, "maximum": 65535 },
                { "type": "string", "pattern": "^[0-9]{1,5}(-[0-9]{1,5})?$" }
            ]
        })
    }
}

/// Error for text that is not a [`PortRange`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid ports {0:?}, expected a port from 1 to 65535 such as \"443\", or a range such as \"6881-6889\""
)]
pub struct InvalidPortRange(String);

#[cfg(test)]
mod tests {
    use super::*;

    /// Rules take domains with everything below them, names, expressions, networks and ports,
    /// and are written back the way they were read.
    #[test]
    fn reads_and_writes_rules() {
        let text = r#"
            priority = 10
            outbound = "block"
            [match]
            domains = ["Example.COM.", { exact = "www.example.org" }, { regex = "^ads?[0-9]*\\." }]
            ips = ["203.0.113.0/24", "2001:db8::1"]
            ports = [25, "465", "6881-6889"]
            transports = ["tcp", "udp"]
            listeners = ["proxy"]
            consumers = ["alice"]
            client_ips = ["10.0.0.0/8"]
        "#;
        let rule: Rule = toml::from_str(text).unwrap();
        assert_eq!((rule.priority(), rule.outbound.as_str()), (10, Rule::BLOCK));
        let json = serde_json::to_string(&rule).unwrap();
        assert_eq!(
            json,
            r#"{"priority":10,"match":{"domains":["example.com",{"exact":"www.example.org"},{"regex":"^ads?[0-9]*\\."}],"ips":["203.0.113.0/24","2001:db8::1"],"ports":[25,465,"6881-6889"],"transports":["tcp","udp"],"listeners":["proxy"],"consumers":["alice"],"client_ips":["10.0.0.0/8"]},"outbound":"block"}"#
        );
        assert_eq!(serde_json::from_str::<Rule>(&json).unwrap(), rule);
        let toml = toml::to_string(&rule).unwrap();
        assert_eq!(toml::from_str::<Rule>(&toml).unwrap(), rule);

        let all: Rule = toml::from_str("outbound = \"direct\"\n").unwrap();
        assert_eq!(all.priority(), 0);
        assert_eq!(
            serde_json::to_string(&all).unwrap(),
            r#"{"outbound":"direct"}"#
        );
    }

    /// What is no name, port or network is rejected, with a hint for the ways that others write
    /// a domain.
    #[test]
    fn rejects_malformed_conditions() {
        for condition in [
            "domains = [\"*.example.com\"]",
            "domains = [\".example.com\"]",
            "domains = [\"example..com\"]",
            "domains = [\"\"]",
            "domains = [\"10.0.0.1\"]",
            "domains = [\"例子.com\"]",
            "domains = [{ exact = \"a.com\", regex = \"a\" }]",
            "domains = [{ regex = \"(\" }]",
            "domains = [{}]",
            "ports = [0]",
            "ports = [65536]",
            "ports = [-1]",
            "ports = [\"\"]",
            "ports = [\"90-80\"]",
            "ports = [\"80-\"]",
            "ports = [\"+80\"]",
            "ports = [\"http\"]",
            "transports = [\"icmp\"]",
            "ips = [\"example.com\"]",
            "names = [\"example.com\"]",
        ] {
            let text = format!("outbound = \"block\"\n[match]\n{condition}\n");
            assert!(toml::from_str::<Rule>(&text).is_err(), "{condition}");
        }
        let text = "outbound = \"block\"\nmatch = { domains = [\"*.example.com\"] }\n";
        let error = toml::from_str::<Rule>(text).unwrap_err();
        assert!(
            error.message().contains("stands for the names below it"),
            "{error}"
        );
    }

    /// Ranges hold both of their ends.
    #[test]
    fn finds_ports_in_ranges() {
        let range: PortRange = "80-90".parse().unwrap();
        assert!(range.contains(80) && range.contains(90));
        assert!(!range.contains(79) && !range.contains(91));
        let one: PortRange = "80".parse().unwrap();
        assert!(one.contains(80) && !one.contains(81));
    }

    /// Proxies ask for credentials and keep off private networks unless told otherwise.
    #[test]
    fn reads_and_writes_proxy_settings() {
        let plain = ProxySettings::default();
        assert!(plain.auth() && !plain.private_networks() && plain.is_default());
        assert_eq!(plain.connect_timeout(), Duration::from_secs(10));
        assert_eq!(plain.idle_timeout(), Duration::from_secs(600));
        let settings: ProxySettings = toml::from_str(
            "auth = false\nconsumers = [\"alice\"]\nprivate_networks = true\nconnect_timeout = \"5s\"\nidle_timeout = \"1h\"\nudp = true\nudp_ports = \"40000-40999\"\nudp_address = \"203.0.113.5\"\n",
        )
        .unwrap();
        assert!(!settings.auth() && settings.private_networks());
        let ports = settings.udp_ports.map(PortRange::ports);
        assert_eq!(ports, Some(40000..=40999));
        assert_eq!(settings.connect_timeout(), Duration::from_secs(5));
        let json = serde_json::to_string(&settings).unwrap();
        assert_eq!(
            json,
            r#"{"auth":false,"consumers":["alice"],"private_networks":true,"connect_timeout":"5s","idle_timeout":"1h","udp":true,"udp_ports":"40000-40999","udp_address":"203.0.113.5"}"#
        );
    }
}
