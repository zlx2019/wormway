//! Ways out for connections, besides straight to their destination.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::{Secret, TargetAddress, UpstreamTls};

/// A way out for connections, which rules and upstreams name: through another proxy, or from
/// certain addresses of this machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    /// How connections get out: `"socks5"` or `"http_proxy"` for another proxy that speaks it, or
    /// `"direct"` for straight to their destination, from the addresses in `bind`.
    pub protocol: OutboundProtocol,
    /// The other proxy, such as `"proxy.example.com:1080"`. It looks up the names of destinations
    /// itself, and decides who gets where. If it is a listener of this same Wormway, the rules
    /// have to keep what comes in there from going out this way again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub address: Option<TargetAddress>,
    /// The name to sign in to it with. Set together with `password`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The password for that, which the configuration refers to: `{ env = "NAME" }` or `{ file =
    /// "path" }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    /// Speak TLS with the proxy. `tls = {}` checks its certificate against the system's
    /// certificate authorities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<UpstreamTls>,
    /// Send datagrams through the proxy as well, for `"socks5"`; an outbound without them drops
    /// them. They are not encrypted, so with `tls` the default is `false`, otherwise `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    /// Send the credentials and the request along with the first message, for `"socks5"`, rather
    /// than wait for each answer: that saves two round trips on the way to a proxy that is far
    /// away. A few simple proxies cannot take it. Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipelining: Option<bool>,
    /// Addresses of this machine to connect from, used in turn. Default: the system chooses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bind: Vec<IpAddr>,
}

impl Outbound {
    /// Whether everything is sent at once.
    pub fn pipelining(&self) -> bool {
        self.pipelining.unwrap_or(false)
    }

    /// Whether datagrams go out this way.
    pub fn udp(&self) -> bool {
        match self.protocol {
            OutboundProtocol::Direct => true,
            OutboundProtocol::Socks5 => self.udp.unwrap_or(self.tls.is_none()),
            OutboundProtocol::HttpProxy => false,
        }
    }
}

/// How the connections of an [`Outbound`] get out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum OutboundProtocol {
    /// Straight to their destination.
    Direct,
    /// Through a SOCKS5 proxy.
    Socks5,
    /// Through an HTTP proxy, with `CONNECT`.
    HttpProxy,
}

impl fmt::Display for OutboundProtocol {
    /// Writes the name that the configuration has for the protocol.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Direct => "direct",
            Self::Socks5 => "socks5",
            Self::HttpProxy => "http_proxy",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Outbounds are read and written back the same way, and only those that can take datagrams
    /// do.
    #[test]
    fn reads_and_writes_outbounds() {
        let text = r#"
            protocol = "socks5"
            address = "Proxy.example.com:1080"
            username = "me"
            password = { env = "OFFICE_PASSWORD" }
            tls = { sni = "office" }
            udp = true
            pipelining = true
            bind = ["192.0.2.10"]
        "#;
        let outbound: Outbound = toml::from_str(text).unwrap();
        assert!(outbound.udp() && outbound.pipelining());
        let json = serde_json::to_string(&outbound).unwrap();
        assert_eq!(
            json,
            r#"{"protocol":"socks5","address":"proxy.example.com:1080","username":"me","password":{"env":"OFFICE_PASSWORD"},"tls":{"sni":"office"},"udp":true,"pipelining":true,"bind":["192.0.2.10"]}"#
        );
        assert_eq!(serde_json::from_str::<Outbound>(&json).unwrap(), outbound);
        for (text, datagrams) in [
            ("protocol = \"direct\"\n", true),
            ("protocol = \"socks5\"\naddress = \"[::1]:1080\"\n", true),
            ("protocol = \"socks5\"\ntls = {}\n", false),
            ("protocol = \"socks5\"\nudp = false\n", false),
            ("protocol = \"http_proxy\"\n", false),
        ] {
            let outbound: Outbound = toml::from_str(text).unwrap();
            assert_eq!(outbound.udp(), datagrams, "{text}");
        }
        assert!(toml::from_str::<Outbound>("protocol = \"http\"\n").is_err());
        assert_eq!(OutboundProtocol::HttpProxy.to_string(), "http_proxy");
    }
}
