//! Listeners: the addresses that accept connections, and the protocol served on them.

use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::{
    AccessRules, Duration, ErrorPages, HeaderName, Hysteria2Settings, IpNet, Name, ProxySettings,
    PublicAddress, ShadowsocksSettings, Transport,
};

/// A set of addresses served with one protocol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Listener {
    /// Addresses to listen on, such as `["0.0.0.0:443"]`. IPv6 addresses take IPv6 connections
    /// only, as in Nginx: `["0.0.0.0:443", "[::]:443"]` serves both. Only those with protocol
    /// `trojan`, `vless` or `tunnel` can do without any, and without `tls` then: their clients come
    /// in over WebSocket, through the routes that name the listener in `proxy`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen: Vec<SocketAddr>,
    /// Protocol served on these addresses.
    pub protocol: Protocol,
    /// Where clients reach the listener, for the links and the subscriptions of the consumers, if
    /// that is somewhere else than in `listen`, as behind address translation, a relay or a CDN:
    /// `["proxy.example.com:8443"]`, or
    /// `["proxy.example.com", { address = "relay.example.com:20443", name = "Relay" }]` for
    /// several, of which clients get each. With `hysteria2`, more ports can follow, such as
    /// `"hy.example.com:443,20000-30000"`: clients change between them, for networks that slow down
    /// whoever stays on one, and a firewall has to pass all of them on to the listener. Only with
    /// protocol `http`, the proxies and `tunnel`. Default: the host that a subscription is asked
    /// for at, with the port in `listen`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public: Vec<PublicAddress>,
    /// Networks of the proxies in front of Wormway, such as `["10.0.0.0/8"]` for the load balancers
    /// of a cloud or the addresses of a CDN: what they tell about the client, in `http` headers
    /// or with the PROXY protocol, is believed. Every other address is taken for the client
    /// itself, whatever it tells. Default: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<IpNet>,
    /// The trusted proxies start every connection with a header of the PROXY protocol, version 1
    /// or 2, that tells the address of the client. A connection from one of them without the
    /// header is closed; those from other addresses go without. Needs `trusted_proxies`.
    /// Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<bool>,
    /// Which addresses may connect; the connections of the others are closed. It goes by the
    /// address that connects, or the one that the PROXY protocol tells. Behind proxies that tell
    /// the client in a header, use `access` of the routes instead.
    #[serde(default, skip_serializing_if = "AccessRules::is_empty")]
    pub access: AccessRules,
    /// The most connections open at once; more are closed right away. With protocol `udp`, the
    /// most flows, one for each address and port that sends; datagrams of more are dropped. With
    /// `shadowsocks`, the sessions of clients that send datagrams count as well. With `hysteria2`,
    /// a client has one connection for everything, and so does a machine with `tunnel`.
    /// Default: no limit, and 16384 with `udp`, where anyone can start flows from addresses that
    /// are not theirs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<NonZeroU32>,
    /// TLS termination. Without it the listener serves plain TCP. Not with protocol `tunnel`, which
    /// encrypts with a certificate that it makes itself: nobody goes by that one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<ListenerTls>,
    /// HTTP settings, for protocol `http`.
    #[serde(default, skip_serializing_if = "HttpSettings::is_default")]
    pub http: HttpSettings,
    /// Settings of the proxy, for protocols `socks5`, `http_proxy`, `mixed`, `shadowsocks`,
    /// `trojan`, `vless` and `hysteria2`.
    #[serde(default, skip_serializing_if = "ProxySettings::is_default")]
    pub proxy: ProxySettings,
    /// How clients encrypt, for protocol `shadowsocks`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowsocks: Option<ShadowsocksSettings>,
    /// How fast to send, and whether to look like QUIC, for protocol `hysteria2`.
    #[serde(default, skip_serializing_if = "Hysteria2Settings::is_default")]
    pub hysteria2: Hysteria2Settings,
    /// The listener with protocol `http` that serves whoever is no client of the proxy, for protocols
    /// `trojan`, `vless` and `hysteria2`: to everyone who does not know a password, the addresses are
    /// those of a web server. It serves these connections as its own, with its access rules and
    /// limits, whether it has TLS or not. Default: they are closed, and what comes in over HTTP/3
    /// with `hysteria2` gets 404.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<Name>,
}

impl Listener {
    /// Default of `max_connections` with protocol `udp`.
    pub const DEFAULT_MAX_FLOWS: NonZeroU32 = NonZeroU32::new(16384).expect("not zero");

    /// Whether the trusted proxies start their connections with a PROXY protocol header.
    pub fn proxy_protocol(&self) -> bool {
        self.proxy_protocol.unwrap_or(false)
    }

    /// Returns the most connections or flows open at once, if there is a limit.
    pub fn max_connections(&self) -> Option<NonZeroU32> {
        let implied = (self.protocol == Protocol::Udp).then_some(Self::DEFAULT_MAX_FLOWS);
        self.max_connections.or(implied)
    }

    /// Whether the listener is a proxy that passes datagrams on as well.
    pub fn proxies_datagrams(&self) -> bool {
        let implied = match self.protocol {
            // They are not encrypted.
            Protocol::Socks5 | Protocol::Mixed => self.tls.is_none(),
            Protocol::Shadowsocks | Protocol::Trojan | Protocol::Vless | Protocol::Hysteria2 => {
                true
            }
            _ => return false,
        };
        self.proxy.udp.unwrap_or(implied)
    }

    /// Returns what comes in at the addresses of the listener.
    pub fn transports(&self) -> &'static [Transport] {
        match self.protocol {
            Protocol::Udp | Protocol::Hysteria2 => &[Transport::Udp],
            Protocol::Shadowsocks if self.proxies_datagrams() => &[Transport::Tcp, Transport::Udp],
            Protocol::Tunnel => &[Transport::Tcp, Transport::Udp],
            _ => &[Transport::Tcp],
        }
    }
}

/// Protocol served by a listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// HTTP/1.1 and HTTP/2, served by the gateway.
    Http,
    /// TCP connections, passed on to an upstream as they are; with `tls`, what they carry is
    /// decrypted first. Routes name the listener in `listeners`.
    Tcp,
    /// TLS connections, passed on to an upstream without decrypting them. Routes name the
    /// listener in `listeners`, and can go by the host name that clients ask for.
    Tls,
    /// UDP datagrams, passed on to an upstream, and its answers back. What comes from one
    /// address and port belongs together, as a flow that ends once both sides are silent.
    /// Routes name the listener in `listeners`.
    Udp,
    /// A SOCKS5 proxy: clients name their destinations, and the rules say how to get there.
    Socks5,
    /// An HTTP proxy, for the destinations of `CONNECT` and for plain HTTP requests. With `tls`,
    /// clients speak HTTPS to the proxy itself, over HTTP/2 or HTTP/1.1.
    HttpProxy,
    /// Both of them at the same addresses: the first byte tells which one a client speaks.
    Mixed,
    /// A Shadowsocks server: connections and datagrams, encrypted with keys that both sides
    /// know. Clients name their destinations as with the other proxies. Needs `shadowsocks`.
    Shadowsocks,
    /// A Trojan server: clients show their password over TLS and name their destination, for
    /// connections and datagrams. Needs `tls`. Whoever shows none gets to the listener in
    /// `fallback`. Clients can come over WebSocket as well, through a route that names the
    /// listener in `proxy`.
    Trojan,
    /// A VLESS server: as `trojan`, but clients show the UUID of a consumer. The shapes of traffic
    /// known as flows, such as `xtls-rprx-vision`, are not there, nor is sharing one connection
    /// for several (mux), other than for datagrams.
    Vless,
    /// A Hysteria 2 server: over QUIC, which carries all connections and datagrams of a client in
    /// one, and gets through at the speed that the client asks for where others slow down because
    /// too much is lost on the way. Clients show the name and the password of a consumer as
    /// `name:password`, or the password alone. Needs `tls`, and firewalls have to let UDP in.
    /// Whoever shows neither gets to the listener in `fallback`, over HTTP/3.
    Hysteria2,
    /// Where machines connect that others cannot connect to, with a tunnel each: over QUIC, for
    /// which firewalls have to let UDP in, or over TLS. They sign in with the name and the password
    /// of an outbound with protocol `tunnel`, which leads to destinations near them from then on.
    Tunnel,
}

impl Protocol {
    /// Whether connections, or flows of datagrams, are passed on to an upstream without looking
    /// into what they carry.
    pub fn passes_on(self) -> bool {
        match self {
            Self::Http
            | Self::Socks5
            | Self::HttpProxy
            | Self::Mixed
            | Self::Shadowsocks
            | Self::Trojan
            | Self::Vless
            | Self::Hysteria2
            | Self::Tunnel => false,
            Self::Tcp | Self::Tls | Self::Udp => true,
        }
    }

    /// Whether clients name their destinations themselves.
    pub fn is_proxy(self) -> bool {
        match self {
            Self::Http | Self::Tcp | Self::Tls | Self::Udp | Self::Tunnel => false,
            Self::Socks5
            | Self::HttpProxy
            | Self::Mixed
            | Self::Shadowsocks
            | Self::Trojan
            | Self::Vless
            | Self::Hysteria2 => true,
        }
    }

    /// Whether clients show who they are inside of TLS, so that everyone else can be taken for a
    /// visitor of a web server.
    pub fn is_disguised(self) -> bool {
        matches!(self, Self::Trojan | Self::Vless | Self::Hysteria2)
    }

    /// Whether clients can come in over WebSocket, which routes hand over.
    pub fn over_websocket(self) -> bool {
        matches!(self, Self::Trojan | Self::Vless | Self::Tunnel)
    }

    /// Whether what comes in over UDP is QUIC.
    pub fn is_quic(self) -> bool {
        matches!(self, Self::Hysteria2 | Self::Tunnel)
    }
}

impl fmt::Display for Protocol {
    /// Writes the name used in the configuration file, such as `http`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Udp => "udp",
            Self::Socks5 => "socks5",
            Self::HttpProxy => "http_proxy",
            Self::Mixed => "mixed",
            Self::Shadowsocks => "shadowsocks",
            Self::Trojan => "trojan",
            Self::Vless => "vless",
            Self::Hysteria2 => "hysteria2",
            Self::Tunnel => "tunnel",
        })
    }
}

/// TLS settings of a listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ListenerTls {
    /// Names of the certificates the listener can present. The host name the client sends (SNI)
    /// picks the certificate whose names cover it; when several do, the one listed first.
    pub certificates: Vec<Name>,
    /// What to do when the client sends a host name that no certificate covers, or none at all.
    /// Default: `"default"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_sni: Option<UnknownSni>,
    /// Ask clients for a certificate too (mutual TLS), such as `{ ca = "certs/clients.pem" }`.
    /// Without it, clients are not asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_auth: Option<ClientAuth>,
    /// Application protocols to agree on with clients (ALPN), such as `["h2"]` for a gRPC server
    /// behind the listener, in order of preference. Only with protocol `tcp`: HTTP listeners
    /// agree on HTTP/2 or HTTP/1.1. Default: none, whatever the client offers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
}

/// The certificates that a listener asks of clients. Every connection takes a full handshake
/// then, so that a client whose authority was removed does not come back on an old session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ClientAuth {
    /// PEM file with the certificate authorities that client certificates must come from,
    /// relative to the configuration file. It is read again on every change and on SIGHUP.
    pub ca: PathBuf,
    /// Let clients without a certificate in as well; those with one that does not pass are
    /// still refused. Routes can ask for one with `auth = { certificate = true }`. Default:
    /// `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional: Option<bool>,
}

impl ClientAuth {
    /// Whether clients without a certificate are let in.
    pub fn optional(&self) -> bool {
        self.optional.unwrap_or(false)
    }
}

impl ListenerTls {
    /// Returns the handling of unknown host names in effect.
    pub fn unknown_sni(&self) -> UnknownSni {
        self.unknown_sni.unwrap_or_default()
    }
}

/// Handling of a TLS handshake for a host name that no certificate of the listener covers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum UnknownSni {
    /// Present the first certificate of the listener, as Nginx presents the certificate of its
    /// default server.
    #[default]
    Default,
    /// Fail the handshake, so that the certificates are not shown to clients that do not know a
    /// host name they cover, such as scanners connecting by IP address.
    Reject,
}

/// HTTP settings of a listener. Settings left out follow the defaults of the running Wormway.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HttpSettings {
    /// How long a kept-alive HTTP/1.1 connection, or an idle HTTP/2 connection, may wait for its
    /// next request before it is closed, rounded up to whole seconds. `"0s"` turns HTTP/1.1
    /// keep-alive off and closes idle HTTP/2 connections after one second. Default: `"75s"`, as
    /// in Nginx.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_timeout: Option<Duration>,
    /// Requests that one HTTP/1.1 connection may carry: the response to the last one closes the
    /// connection, which frees what the connection holds. HTTP/2 connections have no such
    /// limit. Default: 1000, as in Nginx.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_requests: Option<NonZeroU32>,
    /// How long a client may pause while it sends the body of a request over HTTP/1.1, before
    /// the request gets 408. Default: `"60s"`, as in Nginx.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_timeout: Option<Duration>,
    /// How long a client may take in nothing more of a response before its connection is
    /// closed. Default: `"60s"`, as in Nginx.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_timeout: Option<Duration>,
    /// Accept HTTP/2 without TLS from clients that start with it (prior knowledge), next to
    /// HTTP/1.1. Only for listeners without TLS: those agree on HTTP/2 during the handshake
    /// (ALPN). Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2c: Option<bool>,
    /// The header in which the trusted proxies tell the address of the client, such as
    /// `CF-Connecting-IP`. In a list of addresses, as `X-Forwarded-For` holds, the client is the
    /// last one that is not a trusted proxy. Default: `X-Forwarded-For`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip_header: Option<HeaderName>,
    /// Files to send with the errors that Wormway answers with, such as
    /// `{ 404 = "errors/404.html", 5xx = "errors/50x.html" }`, relative to the configuration
    /// file; those of the route come first. Without one, a plain page for browsers, JSON or a
    /// line of text for others.
    #[serde(default, skip_serializing_if = "ErrorPages::is_empty")]
    pub error_pages: ErrorPages,
}

impl HttpSettings {
    /// Default of `keepalive_timeout`.
    pub const DEFAULT_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(75);
    /// Default of `keepalive_requests`.
    pub const DEFAULT_KEEPALIVE_REQUESTS: NonZeroU32 = NonZeroU32::new(1000).expect("not zero");
    /// Default of `body_timeout`.
    pub const DEFAULT_BODY_TIMEOUT: Duration = Duration::from_secs(60);
    /// Default of `send_timeout`.
    pub const DEFAULT_SEND_TIMEOUT: Duration = Duration::from_secs(60);
    /// Default of `client_ip_header`.
    pub const DEFAULT_CLIENT_IP_HEADER: &str = "X-Forwarded-For";

    /// Returns the keep-alive timeout in effect.
    pub fn keepalive_timeout(&self) -> Duration {
        self.keepalive_timeout
            .unwrap_or(Self::DEFAULT_KEEPALIVE_TIMEOUT)
    }

    /// Returns the number of requests per HTTP/1.1 connection in effect.
    pub fn keepalive_requests(&self) -> NonZeroU32 {
        self.keepalive_requests
            .unwrap_or(Self::DEFAULT_KEEPALIVE_REQUESTS)
    }

    /// Returns how long a client may pause while it sends a request body.
    pub fn body_timeout(&self) -> Duration {
        self.body_timeout.unwrap_or(Self::DEFAULT_BODY_TIMEOUT)
    }

    /// Returns how long a client may take in nothing more of a response.
    pub fn send_timeout(&self) -> Duration {
        self.send_timeout.unwrap_or(Self::DEFAULT_SEND_TIMEOUT)
    }

    /// Whether HTTP/2 without TLS is accepted.
    pub fn h2c(&self) -> bool {
        self.h2c.unwrap_or(false)
    }

    /// Returns the name of the header that tells the address of the client.
    pub fn client_ip_header(&self) -> &str {
        self.client_ip_header
            .as_ref()
            .map_or(Self::DEFAULT_CLIENT_IP_HEADER, HeaderName::as_str)
    }

    /// Whether every setting is left out.
    pub(super) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}
