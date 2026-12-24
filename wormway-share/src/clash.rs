//! Configurations for the apps that are made of mihomo, the core that goes on where Clash has
//! ended: YAML, of which JSON is a part.

use serde_json::{Map, Value, json};

use crate::node::{Login, Node, Speaks, WebSocket};
use crate::{AUTO, CHOICE, PROBE_URL};

/// Where everything goes that is on the network of the client.
const PRIVATE: [&str; 11] = [
    "DOMAIN-SUFFIX,local",
    "IP-CIDR,0.0.0.0/8",
    "IP-CIDR,10.0.0.0/8",
    "IP-CIDR,100.64.0.0/10",
    "IP-CIDR,127.0.0.0/8",
    "IP-CIDR,169.254.0.0/16",
    "IP-CIDR,172.16.0.0/12",
    "IP-CIDR,192.168.0.0/16",
    "IP-CIDR,224.0.0.0/4",
    "IP-CIDR6,fc00::/7",
    "IP-CIDR6,fe80::/10",
];
/// The names that mean something to mihomo.
pub(crate) const TAKEN: [&str; 7] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    CHOICE,
    AUTO,
];

/// Returns what is wrong with `template`, settings that proxies are added to, if something is.
pub(crate) fn template_problem(template: &str) -> Option<&'static str> {
    let has_proxies = template.lines().any(|line| {
        let key = line.trim_end().strip_prefix("proxies");
        key.is_some_and(|rest| rest.trim_start().starts_with(':'))
    });
    has_proxies.then_some("has proxies of its own: leave them out, groups take all of those that are added with \"include-all: true\"")
}

/// Returns the configuration with `nodes`: `template` with the proxies added, or a plain one.
pub(crate) fn profile(nodes: &[Node], template: Option<&str>) -> String {
    let proxies: String = nodes
        .iter()
        .map(|node| format!("  - {}\n", proxy(node)))
        .collect();
    let proxies = if proxies.is_empty() {
        "proxies: []\n".to_owned()
    } else {
        format!("proxies:\n{proxies}")
    };
    match template {
        Some(template) => format!("{}\n{proxies}", template.trim_end()),
        None => format!("mixed-port: 7890\nmode: rule\n{proxies}{}", plain(nodes)),
    }
}

/// Returns the groups and the rules of the plain configuration with `nodes`: one group for the user
/// to choose in, and another that finds the quickest.
fn plain(nodes: &[Node]) -> String {
    let names: Vec<_> = nodes.iter().map(|node| node.name.as_str()).collect();
    let mut text = "proxy-groups:\n".to_owned();
    let mut add = |group: &Value| text.push_str(&format!("  - {group}\n"));
    if names.is_empty() {
        // A group has to have something in it.
        add(&json!({ "name": CHOICE, "type": "select", "proxies": ["DIRECT"] }));
    } else {
        let choice: Vec<_> = [AUTO].iter().chain(&names).collect();
        add(&json!({ "name": CHOICE, "type": "select", "proxies": choice }));
        add(&json!({
            "name": AUTO, "type": "url-test", "proxies": names,
            "url": PROBE_URL, "interval": 300, "tolerance": 50,
        }));
    }
    text.push_str("rules:\n");
    for rule in PRIVATE {
        let resolves = if rule.starts_with("IP") {
            ",no-resolve"
        } else {
            ""
        };
        text.push_str(&format!("  - {rule},DIRECT{resolves}\n"));
    }
    text.push_str(&format!("  - MATCH,{CHOICE}\n"));
    text
}

/// Returns the settings of the proxy that `node` is.
fn proxy(node: &Node) -> Value {
    let mut proxy = Map::new();
    let mut set = |key: &str, value: Value| proxy.insert(key.to_owned(), value);
    set("name", json!(node.name));
    set("server", json!(node.host.to_string()));
    set("port", json!(node.port));
    let mut sni = "sni";
    let mut udp = Some(node.udp);
    match &node.speaks {
        Speaks::Socks5(login) => {
            set("type", json!("socks5"));
            sign_in(login.as_ref(), &mut set);
        }
        Speaks::Http(login) => {
            set("type", json!("http"));
            sign_in(login.as_ref(), &mut set);
            udp = None;
        }
        Speaks::Shadowsocks { method, password } => {
            set("type", json!("ss"));
            set("cipher", json!(method.as_str()));
            set("password", json!(password));
        }
        Speaks::Trojan { password } => {
            set("type", json!("trojan"));
            set("password", json!(&**password));
        }
        Speaks::Vless { uuid } => {
            set("type", json!("vless"));
            set("uuid", json!(uuid.to_string()));
            set("packet-encoding", json!("xudp"));
            sni = "servername";
        }
        Speaks::Hysteria2 {
            password,
            salamander,
        } => {
            set("type", json!("hysteria2"));
            set("password", json!(&**password));
            if let Some(password) = salamander {
                set("obfs", json!("salamander"));
                set("obfs-password", json!(&**password));
            }
            if let Some(ports) = node.ports() {
                set("ports", json!(ports));
            }
            udp = None;
        }
    }
    if let Some(udp) = udp {
        set("udp", json!(udp));
    }
    if let Some(tls) = &node.tls {
        // The others cannot do without it.
        if matches!(
            node.speaks,
            Speaks::Socks5(_) | Speaks::Http(_) | Speaks::Vless { .. }
        ) {
            set("tls", json!(true));
        }
        if let Some(name) = &tls.name {
            set(sni, json!(name));
        }
        if let Some(pin) = tls.pin {
            set("fingerprint", json!(pin.hex()));
        }
        if matches!(node.speaks, Speaks::Trojan { .. } | Speaks::Vless { .. }) {
            // Looks like a browser, as the server looks like a web server.
            set("client-fingerprint", json!("chrome"));
        }
    }
    if let Some(WebSocket { host, path }) = &node.websocket {
        set("network", json!("ws"));
        let settings = json!({
            "path": path,
            "headers": { "Host": host.in_url() },
            "max-early-data": WebSocket::EARLY_DATA,
            "early-data-header-name": WebSocket::EARLY_DATA_HEADER,
        });
        set("ws-opts", settings);
    }
    Value::Object(proxy)
}

/// Has the proxy that `set` makes show `login`, if there is one.
fn sign_in(login: Option<&Login>, set: &mut impl FnMut(&str, Value) -> Option<Value>) {
    if let Some(login) = login {
        set("username", json!(login.user.as_str()));
        set("password", json!(&*login.password));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::samples;

    /// The entries of the list called `key` in `profile`, which are written as JSON.
    fn entries(profile: &str, key: &str) -> Vec<Value> {
        let lines = profile
            .lines()
            .skip_while(|line| *line != format!("{key}:"));
        let lines = lines.skip(1).map_while(|line| line.strip_prefix("  - "));
        lines
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Every kind of proxy has the settings that mihomo has for it, and a certificate that nobody
    /// vouches for is known by its fingerprint. Datagrams get through one listener and not through
    /// another.
    #[test]
    fn writes_every_kind() {
        let mut nodes = samples::every_kind();
        nodes[1].udp = false;
        let proxies = entries(&profile(&nodes, None), "proxies");
        let pin = "ab".repeat(32);
        let expected = [
            json!({ "name": "ss 2022", "type": "ss", "server": "proxy.example.com", "port": 8388, "udp": true,
                    "cipher": "2022-blake3-aes-128-gcm", "password": "AAECAwQFBgcICQoLDA0ODw==:Dw4NDAsKCQgHBgUEAwIBAA==" }),
            json!({ "name": "ss old", "type": "ss", "server": "203.0.113.7", "port": 8388, "udp": false,
                    "cipher": "aes-256-gcm", "password": "correct horse" }),
            json!({ "name": "东京 1", "type": "trojan", "server": "proxy.example.com", "port": 443, "udp": true,
                    "password": "correct horse/?#", "sni": "proxy.example.com", "client-fingerprint": "chrome" }),
            json!({ "name": "vless", "type": "vless", "server": "2001:db8::1", "port": 8443, "udp": true, "tls": true,
                    "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "packet-encoding": "xudp",
                    "servername": "www.example.com", "client-fingerprint": "chrome", "fingerprint": pin }),
            json!({ "name": "hy", "type": "hysteria2", "server": "hy.example.com", "port": 443,
                    "ports": "443,20000-30000", "password": "correct horse", "obfs": "salamander",
                    "obfs-password": "hide&seek", "sni": "hy.example.com", "fingerprint": pin }),
            json!({ "name": "socks", "type": "socks5", "server": "proxy.example.com", "port": 1080, "udp": true,
                    "username": "alice", "password": "correct horse" }),
            json!({ "name": "socks in TLS", "type": "socks5", "server": "proxy.example.com", "port": 1081, "udp": true,
                    "username": "alice", "password": "correct horse", "tls": true, "sni": "proxy.example.com" }),
            json!({ "name": "web proxy", "type": "http", "server": "proxy.example.com", "port": 8080,
                    "username": "alice", "password": "correct horse", "tls": true, "sni": "proxy.example.com" }),
            json!({ "name": "open", "type": "http", "server": "proxy.example.com", "port": 3128 }),
            json!({ "name": "cdn", "type": "trojan", "server": "104.16.0.1", "port": 443, "udp": true,
                    "password": "correct horse", "sni": "www.example.com", "client-fingerprint": "chrome",
                    "network": "ws",
                    "ws-opts": { "path": "/chat", "headers": { "Host": "www.example.com" },
                                 "max-early-data": 2048, "early-data-header-name": "Sec-WebSocket-Protocol" } }),
            json!({ "name": "tunnel", "type": "vless", "server": "www.example.com", "port": 80, "udp": true,
                    "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "packet-encoding": "xudp", "network": "ws",
                    "ws-opts": { "path": "/%E8%81%8A/", "headers": { "Host": "www.example.com" },
                                 "max-early-data": 2048, "early-data-header-name": "Sec-WebSocket-Protocol" } }),
        ];
        assert_eq!(proxies, expected);
    }

    /// The plain configuration sends everything through the proxy that the user picks, or the
    /// quickest, but for private networks; without a proxy it goes straight.
    #[test]
    fn writes_the_plain_configuration() {
        let nodes = samples::every_kind();
        let text = profile(&nodes, None);
        let groups = entries(&text, "proxy-groups");
        let names: Vec<_> = nodes.iter().map(|node| json!(node.name)).collect();
        assert_eq!(groups[1]["proxies"], json!(names));
        assert_eq!(groups[0]["proxies"][0], groups[1]["name"]);
        assert_eq!(groups[0]["proxies"].as_array().unwrap()[1..], names);
        assert!(text.contains("\n  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"));
        assert!(text.ends_with("\n  - MATCH,Proxy\n"));
        let none = profile(&[], None);
        assert!(none.contains("\nproxies: []\n"));
        assert_eq!(
            entries(&none, "proxy-groups")[0]["proxies"],
            json!(["DIRECT"])
        );
    }

    /// A template keeps everything that it has, and gets the proxies, which it must not have.
    #[test]
    fn fills_templates() {
        let template = "mode: rule\nproxy-groups:\n  - { name: All, type: select, include-all: true }\nrules:\n  - MATCH,All";
        assert_eq!(template_problem(template), None);
        let text = profile(&samples::every_kind(), Some(template));
        assert!(text.starts_with(&format!("{template}\nproxies:\n  - {{")));
        assert_eq!(entries(&text, "proxies").len(), 11);
        for own in ["proxies: []", "a: 1\nproxies :\n  - {}\n"] {
            assert!(template_problem(own).is_some(), "{own}");
        }
        let others = "proxies-of: 1\n# proxies: here\nx:\n  proxies: [a]\n";
        assert_eq!(template_problem(others), None);
    }
}
