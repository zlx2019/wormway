//! Links with all that an app needs to use a listener, which people pass on, scan and paste.
//!
//! There is no standard for all of them. Those of Shadowsocks are as in SIP002, and those of
//! Hysteria 2 as its authors describe them. For the others, these are the forms that Xray, v2rayN
//! and mihomo read.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use crate::node::{Login, Node, Speaks, Tls, WebSocket};

/// Returns the link to `node`, if there is a way to write one.
pub(crate) fn link(node: &Node) -> Option<String> {
    let (scheme, shown) = match &node.speaks {
        // Nothing says that SOCKS5 is inside of TLS.
        Speaks::Socks5(_) if node.tls.is_some() => return None,
        Speaks::Socks5(login) => ("socks5", login.as_ref().map(credentials)),
        Speaks::Http(login) if node.tls.is_some() => ("https", login.as_ref().map(credentials)),
        Speaks::Http(login) => ("http", login.as_ref().map(credentials)),
        Speaks::Shadowsocks { method, password } => {
            // The keys of 2022 must not be in Base64 again, and the others are read by more apps
            // if they are.
            let shown = if method.is_2022() {
                format!("{method}:{}", escape(password))
            } else {
                URL_SAFE_NO_PAD.encode(format!("{method}:{password}"))
            };
            ("ss", Some(shown))
        }
        Speaks::Trojan { password } => ("trojan", Some(escape(password))),
        Speaks::Vless { uuid } => ("vless", Some(uuid.to_string())),
        Speaks::Hysteria2 { password, .. } => ("hysteria2", Some(escape(password))),
    };
    let mut link = format!("{scheme}://");
    if let Some(shown) = shown {
        link.push_str(&shown);
        link.push('@');
    }
    link.push_str(&format!("{}:{}", node.host.in_url(), node.port));
    if matches!(node.speaks, Speaks::Hysteria2 { .. }) {
        link.push('/');
    }
    for (i, (key, value)) in query(node).into_iter().enumerate() {
        link.push(if i == 0 { '?' } else { '&' });
        link.push_str(&format!("{key}={}", escape(&value)));
    }
    link.push_str(&format!("#{}", escape(&node.name)));
    Some(link)
}

/// Returns what the link to `node` says after the address.
fn query(node: &Node) -> Vec<(&'static str, String)> {
    let mut query = Vec::new();
    let mut add = |key, value: Option<String>| query.extend(value.map(|value| (key, value)));
    let security = if node.tls.is_some() { "tls" } else { "none" };
    let name = node.tls.as_ref().and_then(|tls: &Tls| tls.name.clone());
    let pin = node.tls.as_ref().and_then(|tls| tls.pin);
    let pin = pin.map(|pin| pin.hex());
    match &node.speaks {
        Speaks::Trojan { .. } | Speaks::Vless { .. } => {
            if matches!(node.speaks, Speaks::Vless { .. }) {
                add("encryption", Some("none".to_owned()));
            }
            add("security", Some(security.to_owned()));
            add("sni", name);
            add("pcs", pin);
            if let Some(WebSocket { host, path }) = &node.websocket {
                add("type", Some("ws".to_owned()));
                add("host", Some(host.in_url()));
                // Apps take the bytes that may come early out of the path again.
                let early_data = WebSocket::EARLY_DATA;
                add("path", Some(format!("{path}?ed={early_data}")));
            } else {
                add("type", Some("tcp".to_owned()));
            }
        }
        Speaks::Hysteria2 { salamander, .. } => {
            add("sni", name);
            if let Some(password) = salamander {
                add("obfs", Some("salamander".to_owned()));
                add("obfs-password", Some(password.to_string()));
            }
            add("pinSHA256", pin);
            // The authors have the ports in the address, which most parsers of URLs refuse. Apps
            // that do not know this stay on the first port.
            add("mport", node.ports());
        }
        Speaks::Socks5(_) | Speaks::Http(_) | Speaks::Shadowsocks { .. } => {}
    }
    query
}

/// Returns the links to `nodes`, one in a line, the way that apps want them.
pub(crate) fn list(nodes: &[Node]) -> String {
    let links = nodes.iter().filter_map(link);
    let lines = links.map(|link| match link.strip_prefix("socks5://") {
        // The name that apps have for it.
        Some(rest) => format!("socks://{rest}\n"),
        None => format!("{link}\n"),
    });
    lines.collect()
}

/// Returns the same in Base64, which the first apps with subscriptions asked for.
pub(crate) fn encoded_list(nodes: &[Node]) -> String {
    STANDARD.encode(list(nodes))
}

/// Writes the name and the password of `login` for a URL.
fn credentials(login: &Login) -> String {
    format!(
        "{}:{}",
        escape(login.user.as_str()),
        escape(&login.password)
    )
}

/// Writes `text` so that it can stand anywhere in a URL: every byte that has a meaning there, or
/// might get one, as `%XX`.
pub(crate) fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            escaped.push(char::from(byte));
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::samples;

    /// Links have the forms that apps read, with everything that means something in a URL
    /// escaped.
    #[test]
    fn writes_links() {
        let links: Vec<_> = samples::every_kind().iter().map(link).collect();
        let expected = [
            Some(
                "ss://2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw%3D%3D%3ADw4NDAsKCQgHBgUEAwIBAA%3D%3D@proxy.example.com:8388#ss%202022",
            ),
            Some("ss://YWVzLTI1Ni1nY206Y29ycmVjdCBob3JzZQ@203.0.113.7:8388#ss%20old"),
            Some(
                "trojan://correct%20horse%2F%3F%23@proxy.example.com:443?security=tls&sni=proxy.example.com&type=tcp#%E4%B8%9C%E4%BA%AC%201",
            ),
            Some(
                "vless://b831381d-6324-4d53-ad4f-8cda48b30811@[2001:db8::1]:8443?encryption=none&security=tls&sni=www.example.com&pcs=abababababababababababababababababababababababababababababababab&type=tcp#vless",
            ),
            Some(
                "hysteria2://correct%20horse@hy.example.com:443/?sni=hy.example.com&obfs=salamander&obfs-password=hide%26seek&pinSHA256=abababababababababababababababababababababababababababababababab&mport=443%2C20000-30000#hy",
            ),
            Some("socks5://alice:correct%20horse@proxy.example.com:1080#socks"),
            None,
            Some("https://alice:correct%20horse@proxy.example.com:8080#web%20proxy"),
            Some("http://proxy.example.com:3128#open"),
            Some(
                "trojan://correct%20horse@104.16.0.1:443?security=tls&sni=www.example.com&type=ws&host=www.example.com&path=%2Fchat%3Fed%3D2048#cdn",
            ),
            Some(
                "vless://b831381d-6324-4d53-ad4f-8cda48b30811@www.example.com:80?encryption=none&security=none&type=ws&host=www.example.com&path=%2F%25E8%2581%258A%2F%3Fed%3D2048#tunnel",
            ),
        ];
        for (link, expected) in links.iter().zip(expected) {
            assert_eq!(link.as_deref(), expected);
        }
        assert_eq!(links.len(), expected.len());
    }

    /// Lists have a link in each line, with the name that apps have for SOCKS5, and leave out what
    /// there is no link for.
    #[test]
    fn lists_links() {
        let nodes = samples::every_kind();
        let list = list(&nodes);
        assert_eq!(list.lines().count(), nodes.len() - 1);
        assert!(list.contains("\nsocks://alice:"));
        assert!(!list.contains("socks5://"));
        assert_eq!(
            STANDARD.decode(encoded_list(&nodes)).unwrap(),
            list.as_bytes()
        );
    }
}
