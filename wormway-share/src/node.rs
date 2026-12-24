//! One way for one consumer into a listener, with everything that an app has to know, whatever it
//! reads that from.

use std::collections::HashSet;
use std::sync::Arc;

use wormway_core::config::{
    Fingerprint, Name, PortRange, Protocol, PublicHost, ShadowsocksMethod, Uuid,
};

/// A way into a listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Node {
    /// What apps call it.
    pub(crate) name: String,
    /// The listener.
    pub(crate) listener: Name,
    /// The protocol of the listener.
    pub(crate) protocol: Protocol,
    /// The host to connect to.
    pub(crate) host: PublicHost,
    /// The port.
    pub(crate) port: u16,
    /// More ports that lead there, to change between.
    pub(crate) more_ports: Vec<PortRange>,
    /// Whether datagrams get through as well.
    pub(crate) udp: bool,
    /// What to expect of the server, if it speaks TLS.
    pub(crate) tls: Option<Tls>,
    /// What to ask the web server for that is in front of it, if there is one.
    pub(crate) websocket: Option<WebSocket>,
    /// What to speak, and what to show.
    pub(crate) speaks: Speaks,
}

/// What an app asks a web server for that leads to a proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WebSocket {
    /// The host that the web server goes by.
    pub(crate) host: PublicHost,
    /// The path.
    pub(crate) path: String,
}

impl WebSocket {
    /// How many bytes apps may send along with the request, in the header of that name: as many as
    /// what apps say first mostly has.
    pub(crate) const EARLY_DATA: u16 = 2048;
    /// The header that they are in.
    pub(crate) const EARLY_DATA_HEADER: &str = "Sec-WebSocket-Protocol";
}

/// What an app speaks with a listener, and what it shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Speaks {
    /// SOCKS5.
    Socks5(Option<Login>),
    /// HTTP, as a proxy.
    Http(Option<Login>),
    /// Shadowsocks.
    Shadowsocks {
        /// How it encrypts.
        method: ShadowsocksMethod,
        /// The password, which holds the keys with the methods of 2022.
        password: String,
    },
    /// Trojan.
    Trojan {
        /// The password.
        password: Arc<str>,
    },
    /// VLESS.
    Vless {
        /// The UUID.
        uuid: Uuid,
    },
    /// Hysteria 2.
    Hysteria2 {
        /// The password.
        password: Arc<str>,
        /// The password of Salamander, if that hides everything.
        salamander: Option<Arc<str>>,
    },
}

/// A name with its password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Login {
    /// The name of the consumer.
    pub(crate) user: Name,
    /// Its password.
    pub(crate) password: Arc<str>,
}

/// What an app expects of a server that speaks TLS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tls {
    /// The host name to ask for, which the certificate has, if that is known.
    pub(crate) name: Option<String>,
    /// The certificate, where nobody else vouches for it.
    pub(crate) pin: Option<Pin>,
}

/// What a certificate is known by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pin {
    /// The SHA-256 of the certificate.
    pub(crate) certificate: Fingerprint,
    /// The SHA-256 of its public key.
    pub(crate) public_key: [u8; 32],
}

impl Pin {
    /// Returns the SHA-256 of the certificate as hex digits.
    pub(crate) fn hex(&self) -> String {
        let bytes = self.certificate.bytes().iter();
        bytes.map(|byte| format!("{byte:02x}")).collect()
    }
}

impl Node {
    /// Whether everything that goes there is encrypted, whatever settings say.
    pub(crate) fn encrypts(&self) -> bool {
        match self.speaks {
            Speaks::Shadowsocks { .. } | Speaks::Hysteria2 { .. } => true,
            Speaks::Trojan { .. } | Speaks::Vless { .. } => self.tls.is_some(),
            Speaks::Socks5(_) | Speaks::Http(_) => false,
        }
    }

    /// Returns every port, if there are several, with commas in between.
    pub(crate) fn ports(&self) -> Option<String> {
        if self.more_ports.is_empty() {
            return None;
        }
        let more = self.more_ports.iter().map(PortRange::to_string);
        let ports: Vec<_> = std::iter::once(self.port.to_string()).chain(more).collect();
        Some(ports.join(","))
    }
}

/// Gives each of `nodes` a name that no other one has, nor anything that is `taken`: apps know them
/// by nothing else.
pub(crate) fn tell_apart(nodes: &mut [Node], taken: &[&str]) {
    let mut names: HashSet<String> = taken.iter().map(|name| (*name).to_owned()).collect();
    for node in nodes {
        let mut name = node.name.clone();
        let mut number = 1;
        while !names.insert(name.clone()) {
            number += 1;
            name = format!("{} {number}", node.name);
        }
        node.name = name;
    }
}

/// Ways in for tests.
#[cfg(test)]
pub(crate) mod samples {
    use super::*;

    /// A way in called `name` to `address`, over TLS with this name if there is one.
    fn node(name: &str, address: &str, tls: Option<(&str, bool)>, speaks: Speaks) -> Node {
        let address: wormway_core::config::PublicAddress = address.parse().unwrap();
        let pin = Pin {
            certificate: Fingerprint::from([0xAB; 32]),
            public_key: [0xCD; 32],
        };
        Node {
            name: name.to_owned(),
            listener: "door".parse().unwrap(),
            protocol: Protocol::Mixed,
            host: address.host,
            port: address.port.unwrap(),
            more_ports: address.more_ports,
            udp: true,
            tls: tls.map(|(name, pinned)| Tls {
                name: Some(name.to_owned()),
                pin: pinned.then_some(pin),
            }),
            websocket: None,
            speaks,
        }
    }

    /// The way through a web server that `node` is, which is asked for `path` at this host.
    fn behind(node: Node, path: &str) -> Node {
        let websocket = WebSocket {
            host: "www.example.com".parse().unwrap(),
            path: path.to_owned(),
        };
        Node {
            websocket: Some(websocket),
            ..node
        }
    }

    /// One of every kind.
    pub(crate) fn every_kind() -> Vec<Node> {
        let password: Arc<str> = "correct horse".into();
        let login = || {
            Some(Login {
                user: "alice".parse().unwrap(),
                password: "correct horse".into(),
            })
        };
        let proxy = "proxy.example.com";
        vec![
            node(
                "ss 2022",
                "proxy.example.com:8388",
                None,
                Speaks::Shadowsocks {
                    method: ShadowsocksMethod::Blake3Aes128Gcm,
                    password: "AAECAwQFBgcICQoLDA0ODw==:Dw4NDAsKCQgHBgUEAwIBAA==".to_owned(),
                },
            ),
            node(
                "ss old",
                "203.0.113.7:8388",
                None,
                Speaks::Shadowsocks {
                    method: ShadowsocksMethod::Aes256Gcm,
                    password: "correct horse".to_owned(),
                },
            ),
            node(
                "东京 1",
                "proxy.example.com:443",
                Some((proxy, false)),
                Speaks::Trojan {
                    password: "correct horse/?#".into(),
                },
            ),
            node(
                "vless",
                "[2001:db8::1]:8443",
                Some(("www.example.com", true)),
                Speaks::Vless {
                    uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".parse().unwrap(),
                },
            ),
            node(
                "hy",
                "hy.example.com:443,20000-30000",
                Some(("hy.example.com", true)),
                Speaks::Hysteria2 {
                    password: password.clone(),
                    salamander: Some("hide&seek".into()),
                },
            ),
            node(
                "socks",
                "proxy.example.com:1080",
                None,
                Speaks::Socks5(login()),
            ),
            node(
                "socks in TLS",
                "proxy.example.com:1081",
                Some((proxy, false)),
                Speaks::Socks5(login()),
            ),
            node(
                "web proxy",
                "proxy.example.com:8080",
                Some((proxy, false)),
                Speaks::Http(login()),
            ),
            node("open", "proxy.example.com:3128", None, Speaks::Http(None)),
            behind(
                node(
                    "cdn",
                    "104.16.0.1:443",
                    Some(("www.example.com", false)),
                    Speaks::Trojan { password },
                ),
                "/chat",
            ),
            behind(
                node(
                    "tunnel",
                    "www.example.com:80",
                    None,
                    Speaks::Vless {
                        uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".parse().unwrap(),
                    },
                ),
                "/%E8%81%8A/",
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names that are there already get a number.
    #[test]
    fn tells_names_apart() {
        let mut nodes = samples::every_kind();
        nodes.truncate(5);
        for (node, name) in nodes.iter_mut().zip(["a", "a", "a 2", "Auto", "a"]) {
            node.name = name.to_owned();
        }
        tell_apart(&mut nodes, &["Auto"]);
        let names: Vec<_> = nodes.iter().map(|node| node.name.as_str()).collect();
        assert_eq!(names, ["a", "a 2", "a 2 2", "Auto 2", "a 3"]);
    }
}
