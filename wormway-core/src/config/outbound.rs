//! Ways out for connections, besides straight to their destination.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::{
    Hysteria2Client, OutboundGroup, Secret, ShadowsocksMethod, TargetAddress, UpstreamTls,
    WebSocketClient,
};

/// A way out for connections, which rules and upstreams name: through another proxy, from certain
/// addresses of this machine, or through whichever of several others works best.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    /// How connections get out: `"socks5"`, `"http_proxy"`, `"shadowsocks"`, `"trojan"`, `"vless"`
    /// or `"hysteria2"` for another proxy that speaks it, `"tunnel"` for a machine that has
    /// connected to this one, `"direct"` for straight to their destination, from the addresses in
    /// `bind`, or `"group"` for one of the outbounds in `group`.
    pub protocol: OutboundProtocol,
    /// The outbounds to choose from, and how, for `"group"`, which has no other settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<OutboundGroup>,
    /// The other proxy, such as `"proxy.example.com:1080"`. It looks up the names of destinations
    /// itself, and decides who gets where. If it is a listener of this same Wormway, the rules
    /// have to keep what comes in there from going out this way again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub address: Option<TargetAddress>,
    /// The name to sign in to it with, for `"socks5"` and `"http_proxy"`. Set together with
    /// `password`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The password for that: `{ env = "NAME" }` or `{ file = "path" }` refer to it, and `"text"`
    /// is the password itself. The other protocols need it without a name: for `"vless"`, it is the
    /// UUID of the client, or a text that stands for one, and with the methods of `"shadowsocks"`
    /// that start with `2022`, it is the key of the server, a colon, and that of the client if each
    /// has its own. Some servers of `"hysteria2"` want a name, a colon and the password there. For
    /// `"tunnel"`, it is what the machine signs in with, next to the name of the outbound, and has
    /// 16 bytes or more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    /// How to encrypt, for `"shadowsocks"`. Default: `"2022-blake3-aes-128-gcm"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<ShadowsocksMethod>,
    /// How fast the way to the server is, and what hides it, for `"hysteria2"`.
    #[serde(default, skip_serializing_if = "Hysteria2Client::is_default")]
    pub hysteria2: Hysteria2Client,
    /// Speak TLS with the proxy. `tls = {}` checks its certificate against the system's
    /// certificate authorities, which `"trojan"`, `"vless"` and `"hysteria2"` do without this setting
    /// too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<UpstreamTls>,
    /// Reach the proxy over WebSocket, for `"trojan"` and `"vless"` behind a web server or a CDN,
    /// such as `{ path = "/chat" }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub websocket: Option<WebSocketClient>,
    /// Send datagrams through the proxy as well; an outbound without them drops them. HTTP proxies
    /// take none, and those of `"socks5"` are not encrypted, so with `tls` the default is `false`
    /// there, otherwise `true`.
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
            // Groups choose one of those that take them.
            OutboundProtocol::Direct | OutboundProtocol::Group => true,
            OutboundProtocol::Socks5 => self.udp.unwrap_or(self.tls.is_none()),
            OutboundProtocol::HttpProxy => false,
            OutboundProtocol::Shadowsocks
            | OutboundProtocol::Trojan
            | OutboundProtocol::Vless
            | OutboundProtocol::Hysteria2
            | OutboundProtocol::Tunnel => self.udp.unwrap_or(true),
        }
    }

    /// Returns how Shadowsocks encrypts.
    pub fn method(&self) -> ShadowsocksMethod {
        self.method.unwrap_or_default()
    }

    /// Returns the settings of the TLS with the other proxy, if it speaks that.
    pub fn tls(&self) -> Option<UpstreamTls> {
        let implied = matches!(
            self.protocol,
            OutboundProtocol::Trojan | OutboundProtocol::Vless | OutboundProtocol::Hysteria2
        );
        let implied = implied.then(UpstreamTls::default);
        self.tls.clone().or(implied)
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
    /// Through a Shadowsocks server.
    Shadowsocks,
    /// Through a Trojan server, over TLS.
    Trojan,
    /// Through a VLESS server, over TLS.
    Vless,
    /// Through a Hysteria 2 server, over QUIC: one connection carries everything.
    Hysteria2,
    /// Through a machine that has connected to a listener with protocol `tunnel` and signed in with
    /// the name of this outbound: it gets to destinations near it, as far as it allows that.
    Tunnel,
    /// Through one of several other outbounds.
    Group,
}

impl OutboundProtocol {
    /// Whether the other proxy may be behind a web server that is asked for it over WebSocket.
    pub fn over_websocket(self) -> bool {
        matches!(self, Self::Trojan | Self::Vless)
    }

    /// Whether the other side is known by a password without a name.
    pub fn needs_password(self) -> bool {
        matches!(
            self,
            Self::Shadowsocks | Self::Trojan | Self::Vless | Self::Hysteria2 | Self::Tunnel
        )
    }
}

impl fmt::Display for OutboundProtocol {
    /// Writes the name that the configuration has for the protocol.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Direct => "direct",
            Self::Socks5 => "socks5",
            Self::HttpProxy => "http_proxy",
            Self::Shadowsocks => "shadowsocks",
            Self::Trojan => "trojan",
            Self::Vless => "vless",
            Self::Hysteria2 => "hysteria2",
            Self::Tunnel => "tunnel",
            Self::Group => "group",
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
            ("protocol = \"shadowsocks\"\n", true),
            ("protocol = \"trojan\"\ntls = {}\n", true),
            ("protocol = \"vless\"\nudp = false\n", false),
            (
                "protocol = \"hysteria2\"\nhysteria2 = { send = \"5MiB\" }\n",
                true,
            ),
            (
                "protocol = \"group\"\ngroup = { members = [\"a\"] }\n",
                true,
            ),
            ("protocol = \"tunnel\"\n", true),
            ("protocol = \"tunnel\"\nudp = false\n", false),
        ] {
            let outbound: Outbound = toml::from_str(text).unwrap();
            assert_eq!(outbound.udp(), datagrams, "{text}");
        }
        for (protocol, tls) in [
            ("socks5", false),
            ("shadowsocks", false),
            ("trojan", true),
            ("hysteria2", true),
            ("tunnel", false),
            ("group", false),
        ] {
            let outbound = format!("protocol = \"{protocol}\"\n");
            let outbound: Outbound = toml::from_str(&outbound).unwrap();
            assert_eq!(outbound.tls().is_some(), tls, "{protocol}");
            assert_eq!(outbound.protocol.to_string(), protocol);
        }
        assert!(toml::from_str::<Outbound>("protocol = \"http\"\n").is_err());
        assert_eq!(OutboundProtocol::HttpProxy.to_string(), "http_proxy");
    }
}
