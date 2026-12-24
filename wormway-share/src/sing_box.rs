//! Configurations for the apps that are made of sing-box, version 1.12 or later: before that, the
//! settings for DNS were others.

use serde_json::{Map, Value, json};

use crate::node::{Login, Node, Speaks, Tls, WebSocket};
use crate::{AUTO, CHOICE, PROBE_URL};

/// The outbound that goes straight to destinations.
const DIRECT: &str = "direct";
/// What groups of a template name in place of the proxies.
const EVERY: &str = "*";
/// The names that the configuration has already.
pub(crate) const TAKEN: [&str; 4] = [DIRECT, EVERY, CHOICE, AUTO];

/// Reads `text`, settings that outbounds are added to, or tells what is wrong with it.
pub(crate) fn read_template(text: &str) -> Result<Value, String> {
    let template: Value =
        serde_json::from_str(text).map_err(|error| format!("is no JSON: {error}"))?;
    let Some(settings) = template.as_object() else {
        return Err("must be an object with the settings of sing-box".to_owned());
    };
    let outbounds = settings.get("outbounds").and_then(Value::as_array);
    let outbounds = outbounds.ok_or("must have outbounds, which the proxies are added to")?;
    if !outbounds.iter().any(takes_every) {
        return Err(format!(
            "must have a group with \"{EVERY}\" in its outbounds, which stands for the proxies"
        ));
    }
    Ok(template)
}

/// Whether `outbound` is a group that takes every proxy.
fn takes_every(outbound: &Value) -> bool {
    let members = outbound.get("outbounds").and_then(Value::as_array);
    members.is_some_and(|members| members.iter().any(|member| member == EVERY))
}

/// Returns the configuration with `nodes`: `template` with the outbounds added, or a plain one.
/// Those that sing-box cannot use are left out.
pub(crate) fn profile(nodes: &[Node], template: Option<&Value>) -> String {
    let mut profile = template.cloned().unwrap_or_else(plain);
    let added: Vec<_> = nodes.iter().filter_map(outbound).collect();
    let names: Vec<_> = added
        .iter()
        .map(|outbound| outbound["tag"].clone())
        .collect();
    if let Some(Value::Array(outbounds)) = profile.get_mut("outbounds") {
        for outbound in outbounds
            .iter_mut()
            .filter(|outbound| takes_every(outbound))
        {
            if let Some(Value::Array(members)) = outbound.get_mut("outbounds") {
                let taken = std::mem::take(members).into_iter();
                members.extend(taken.flat_map(|member| match member {
                    member if member != EVERY => vec![member],
                    // A group has to have something in it.
                    _ if names.is_empty() => vec![json!(DIRECT)],
                    _ => names.clone(),
                }));
            }
        }
        outbounds.extend(added);
    }
    format!("{profile:#}\n")
}

/// Returns the plain configuration: everything goes through the proxy that the user picks, or the
/// quickest, but for what is on the network of the client, and names are looked up on the other
/// side.
fn plain() -> Value {
    json!({
        "log": { "level": "warn" },
        "dns": {
            "servers": [
                { "type": "https", "tag": "remote", "server": "1.1.1.1", "detour": CHOICE },
                { "type": "local", "tag": "local" },
            ],
            "final": "remote",
        },
        "inbounds": [{
            "type": "tun",
            "tag": "tun",
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "auto_route": true,
            "strict_route": true,
        }],
        "outbounds": [
            { "type": "selector", "tag": CHOICE, "outbounds": [AUTO, EVERY] },
            { "type": "urltest", "tag": AUTO, "outbounds": [EVERY], "url": PROBE_URL },
            { "type": "direct", "tag": DIRECT },
        ],
        "route": {
            "rules": [
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" },
                { "ip_is_private": true, "outbound": DIRECT },
            ],
            "final": CHOICE,
            "default_domain_resolver": "local",
            "auto_detect_interface": true,
        },
        "experimental": { "cache_file": { "enabled": true } },
    })
}

/// Returns the outbound that `node` is, if sing-box can use it.
fn outbound(node: &Node) -> Option<Value> {
    let mut outbound = Map::new();
    let mut set = |key: &str, value: Value| outbound.insert(key.to_owned(), value);
    set("tag", json!(node.name));
    set("server", json!(node.host.to_string()));
    set("server_port", json!(node.port));
    let mut parrots = false;
    match &node.speaks {
        Speaks::Socks5(_) if node.tls.is_some() => return None,
        Speaks::Socks5(login) => {
            set("type", json!("socks"));
            sign_in(login.as_ref(), &mut set);
        }
        Speaks::Http(login) => {
            set("type", json!("http"));
            sign_in(login.as_ref(), &mut set);
        }
        Speaks::Shadowsocks { method, password } => {
            set("type", json!("shadowsocks"));
            set("method", json!(method.as_str()));
            set("password", json!(password));
        }
        Speaks::Trojan { password } => {
            set("type", json!("trojan"));
            set("password", json!(&**password));
            parrots = true;
        }
        Speaks::Vless { uuid } => {
            set("type", json!("vless"));
            set("uuid", json!(uuid.to_string()));
            set("packet_encoding", json!("xudp"));
            parrots = true;
        }
        Speaks::Hysteria2 {
            password,
            salamander,
        } => {
            set("type", json!("hysteria2"));
            set("password", json!(&**password));
            if let Some(password) = salamander {
                set(
                    "obfs",
                    json!({ "type": "salamander", "password": &**password }),
                );
            }
            if !node.more_ports.is_empty() {
                let more = node.more_ports.iter().map(|ports| ports.ports());
                let more = more.map(|ports| format!("{}:{}", ports.start(), ports.end()));
                let first = format!("{0}:{0}", node.port);
                let ports: Vec<_> = std::iter::once(first).chain(more).collect();
                set("server_ports", json!(ports));
            }
        }
    }
    // Both is what it does without this, and HTTP has no datagrams anyway.
    if !node.udp && !matches!(node.speaks, Speaks::Http(_)) {
        set("network", json!("tcp"));
    }
    if let Some(expected) = &node.tls {
        set("tls", tls(expected, parrots));
    }
    if let Some(WebSocket { host, path }) = &node.websocket {
        let transport = json!({
            "type": "ws",
            "path": path,
            "headers": { "Host": host.in_url() },
            "max_early_data": WebSocket::EARLY_DATA,
            "early_data_header_name": WebSocket::EARLY_DATA_HEADER,
        });
        set("transport", transport);
    }
    Some(Value::Object(outbound))
}

/// Has the outbound that `set` makes show `login`, if there is one.
fn sign_in(login: Option<&Login>, set: &mut impl FnMut(&str, Value) -> Option<Value>) {
    if let Some(login) = login {
        set("username", json!(login.user.as_str()));
        set("password", json!(&*login.password));
    }
}

/// Returns the settings of TLS for a server of which `expected` is known. The client looks like a
/// browser if it `parrots` one.
fn tls(expected: &Tls, parrots: bool) -> Value {
    let mut tls = json!({ "enabled": true });
    if let Some(name) = &expected.name {
        tls["server_name"] = json!(name);
    }
    if let Some(pin) = expected.pin {
        use base64::Engine;
        let key = base64::engine::general_purpose::STANDARD.encode(pin.public_key);
        tls["certificate_public_key_sha256"] = json!([key]);
    }
    if parrots {
        tls["utls"] = json!({ "enabled": true, "fingerprint": "chrome" });
    }
    tls
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::samples;

    /// The outbounds of `profile`.
    fn outbounds(profile: &str) -> Vec<Value> {
        let profile: Value = serde_json::from_str(profile).unwrap();
        profile["outbounds"].as_array().unwrap().clone()
    }

    /// Every kind of proxy has the settings that sing-box has for it, and what it cannot use is
    /// left out.
    #[test]
    fn writes_every_kind() {
        let mut nodes = samples::every_kind();
        nodes[2].udp = false;
        let added = outbounds(&profile(&nodes, None)).split_off(3);
        let key = "zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0=";
        let utls = json!({ "enabled": true, "fingerprint": "chrome" });
        let expected = [
            json!({ "tag": "ss 2022", "type": "shadowsocks", "server": "proxy.example.com", "server_port": 8388,
                    "method": "2022-blake3-aes-128-gcm", "password": "AAECAwQFBgcICQoLDA0ODw==:Dw4NDAsKCQgHBgUEAwIBAA==" }),
            json!({ "tag": "ss old", "type": "shadowsocks", "server": "203.0.113.7", "server_port": 8388,
                    "method": "aes-256-gcm", "password": "correct horse" }),
            json!({ "tag": "东京 1", "type": "trojan", "server": "proxy.example.com", "server_port": 443,
                    "password": "correct horse/?#", "network": "tcp",
                    "tls": { "enabled": true, "server_name": "proxy.example.com", "utls": utls } }),
            json!({ "tag": "vless", "type": "vless", "server": "2001:db8::1", "server_port": 8443,
                    "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "packet_encoding": "xudp",
                    "tls": { "enabled": true, "server_name": "www.example.com", "utls": utls,
                             "certificate_public_key_sha256": [key] } }),
            json!({ "tag": "hy", "type": "hysteria2", "server": "hy.example.com", "server_port": 443,
                    "server_ports": ["443:443", "20000:30000"], "password": "correct horse",
                    "obfs": { "type": "salamander", "password": "hide&seek" },
                    "tls": { "enabled": true, "server_name": "hy.example.com", "certificate_public_key_sha256": [key] } }),
            json!({ "tag": "socks", "type": "socks", "server": "proxy.example.com", "server_port": 1080,
                    "username": "alice", "password": "correct horse" }),
            json!({ "tag": "web proxy", "type": "http", "server": "proxy.example.com", "server_port": 8080,
                    "username": "alice", "password": "correct horse",
                    "tls": { "enabled": true, "server_name": "proxy.example.com" } }),
            json!({ "tag": "open", "type": "http", "server": "proxy.example.com", "server_port": 3128 }),
            json!({ "tag": "cdn", "type": "trojan", "server": "104.16.0.1", "server_port": 443,
                    "password": "correct horse",
                    "tls": { "enabled": true, "server_name": "www.example.com", "utls": utls },
                    "transport": { "type": "ws", "path": "/chat", "headers": { "Host": "www.example.com" },
                                   "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" } }),
            json!({ "tag": "tunnel", "type": "vless", "server": "www.example.com", "server_port": 80,
                    "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "packet_encoding": "xudp",
                    "transport": { "type": "ws", "path": "/%E8%81%8A/", "headers": { "Host": "www.example.com" },
                                   "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" } }),
        ];
        assert_eq!(added, expected);
    }

    /// Groups take the proxies in place of the star, also those of a template, which keeps
    /// everything else, and go straight if there is none.
    #[test]
    fn fills_groups() {
        let nodes = samples::every_kind();
        let plain = outbounds(&profile(&nodes, None));
        let names: Vec<_> = plain[3..]
            .iter()
            .map(|outbound| outbound["tag"].clone())
            .collect();
        assert_eq!(names.len(), 10);
        assert_eq!(plain[1]["outbounds"], json!(names));
        assert_eq!(plain[0]["outbounds"][0], json!(AUTO));
        assert_eq!(plain[0]["outbounds"].as_array().unwrap()[1..], names);

        let text = r#"{ "log": {}, "outbounds": [
            { "type": "selector", "tag": "mine", "outbounds": ["direct", "*", "direct"] },
            { "type": "selector", "tag": "other", "outbounds": ["direct"] },
            { "type": "direct", "tag": "direct" }
        ] }"#;
        let template = read_template(text).unwrap();
        let filled = profile(&nodes[..2], Some(&template));
        let filled: Value = serde_json::from_str(&filled).unwrap();
        assert_eq!(filled["log"], json!({}));
        let filled = &filled["outbounds"];
        assert_eq!(
            filled[0]["outbounds"],
            json!(["direct", "ss 2022", "ss old", "direct"])
        );
        assert_eq!(filled[1]["outbounds"], json!(["direct"]));
        assert_eq!(filled[4]["tag"], json!("ss old"));
        let none = outbounds(&profile(&[], None));
        assert_eq!(none[0]["outbounds"], json!([AUTO, DIRECT]));
        assert_eq!(none[1]["outbounds"], json!([DIRECT]));

        for wrong in ["", "[]", "{}", r#"{ "outbounds": [{ "type": "direct" }] }"#] {
            assert!(read_template(wrong).is_err(), "{wrong}");
        }
    }
}
