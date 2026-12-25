//! Rules of the outbounds, and of what names them.

use std::collections::HashSet;

use super::super::{
    Config, Duration, Issue, Name, Outbound, OutboundGroup, OutboundProtocol, Rule, TargetAddress,
    WebSocketClient,
};
use super::tunnels::check_password;
use super::{check_bind, check_client_tls, is_authority, is_request_path};

/// The longest name and the longest password that SOCKS5 can carry.
const MAX_CREDENTIAL: usize = 255;
/// The most bytes that can go with a request for WebSocket. More would make a header that web
/// servers turn down.
const MAX_EARLY_DATA: u64 = 4096;
/// The headers that make a request one for WebSocket, all but those that start with
/// `Sec-WebSocket-`.
const UPGRADE_HEADERS: [&str; 5] = [
    "Connection",
    "Content-Length",
    "Host",
    "Transfer-Encoding",
    "Upgrade",
];

/// Each outbound has the settings of its protocol, and a name that is not taken.
pub(super) fn check_outbounds(config: &Config, issues: &mut Vec<Issue>) {
    for (name, outbound) in &config.outbounds {
        if [Rule::DIRECT, Rule::BLOCK].contains(&name.as_str()) {
            let problem = "the name is taken: every configuration has this outbound";
            issues.push(Issue::new(format!("outbounds.{name}"), problem));
        }
        check_outbound(name, outbound, issues);
        match (&outbound.group, outbound.protocol) {
            (Some(group), OutboundProtocol::Group) => check_group(config, name, group, issues),
            (None, OutboundProtocol::Group) => {
                let at = format!("outbounds.{name}.group");
                issues.push(Issue::new(at, "needed to know the members"));
            }
            _ => {}
        }
    }
}

/// Outbound `name` has the settings of its protocol, all that it needs, and no others.
fn check_outbound(name: &Name, outbound: &Outbound, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("outbounds.{name}.{field}");
    check_bind(&format!("outbounds.{name}"), &outbound.bind, issues);
    for (field, set) in [
        ("group", outbound.group.is_some()),
        ("bind", !outbound.bind.is_empty()),
        ("address", outbound.address.is_some()),
        ("username", outbound.username.is_some()),
        ("password", outbound.password.is_some()),
        ("method", outbound.method.is_some()),
        ("hysteria2", !outbound.hysteria2.is_default()),
        ("tls", outbound.tls.is_some()),
        ("websocket", outbound.websocket.is_some()),
        ("udp", outbound.udp.is_some()),
        ("pipelining", outbound.pipelining.is_some()),
    ] {
        if set && let Some(problem) = unused(outbound.protocol, field) {
            issues.push(Issue::new(at(field), problem));
        }
    }
    match (outbound.protocol, &outbound.password) {
        (OutboundProtocol::Direct | OutboundProtocol::Group, _) => return,
        (OutboundProtocol::Tunnel, Some(password)) => {
            return check_password(at("password"), password, issues);
        }
        (OutboundProtocol::Tunnel, None) => {
            let problem = "needed: machines sign in with it";
            return issues.push(Issue::new(at("password"), problem));
        }
        _ => {}
    }
    match &outbound.address {
        None => issues.push(Issue::new(at("address"), "needed to reach the proxy")),
        Some(TargetAddress::Unix(_)) => {
            let problem = "must be a host name or an IP address with a port";
            issues.push(Issue::new(at("address"), problem));
        }
        Some(_) => {}
    }
    check_credentials(name, outbound, issues);
    if let Some(tls) = &outbound.tls {
        check_client_tls(&at("tls"), tls, issues);
    }
    if let Some(websocket) = &outbound.websocket {
        check_websocket(&at("websocket"), websocket, issues);
    }
    let speeds = &outbound.hysteria2;
    for (field, speed) in [("send", speeds.send), ("receive", speeds.receive)] {
        if speed.is_some_and(|speed| speed.bytes() == 0) {
            let at = at(&format!("hysteria2.{field}"));
            issues.push(Issue::new(at, "must be more than 0"));
        }
    }
}

/// The settings at `at` for asking for a server over WebSocket make a sound request.
pub(super) fn check_websocket(at: &str, websocket: &WebSocketClient, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("{at}.{field}");
    if !is_request_path(websocket.path()) {
        let problem =
            "must start with \"/\" and hold only visible ASCII characters other than \"#\"";
        issues.push(Issue::new(at("path"), problem));
    }
    let host = websocket.host.as_deref();
    if host.is_some_and(|host| !is_authority(host)) {
        let problem = "must be a host name or an IP address, with a port if need be";
        issues.push(Issue::new(at("host"), problem));
    }
    for header in websocket.headers.keys() {
        let known = header.as_str().to_ascii_lowercase();
        let is_ours = UPGRADE_HEADERS
            .iter()
            .any(|ours| ours.eq_ignore_ascii_case(&known));
        if is_ours || known.starts_with("sec-websocket-") {
            let problem = "is set by Wormway: it makes the request one for WebSocket";
            issues.push(Issue::new(at(&format!("headers.{header}")), problem));
        }
    }
    if websocket.early_data() > MAX_EARLY_DATA {
        let problem = "must be at most 4KiB: web servers turn longer headers down";
        issues.push(Issue::new(at("early_data"), problem));
    }
}

/// Returns why outbounds with `protocol` do not have the setting `field`, if they do not.
fn unused(protocol: OutboundProtocol, field: &str) -> Option<&'static str> {
    use OutboundProtocol::{Direct, Group, HttpProxy, Hysteria2, Shadowsocks, Socks5, Tunnel};
    Some(match (field, protocol) {
        ("group", protocol) if protocol != Group => "only for protocol \"group\"",
        ("group", _) => return None,
        (_, Group) => "not with protocol \"group\": the members have settings of their own",
        ("password" | "udp", Tunnel) => return None,
        (_, Tunnel) => {
            "not with protocol \"tunnel\": machines connect to this one, which has listeners for that"
        }
        ("bind", _) => return None,
        (_, Direct) => "only for other proxies, not with protocol \"direct\"",
        ("username", protocol) if protocol.needs_password() => {
            "only for protocols \"socks5\" and \"http_proxy\": the password is enough here"
        }
        ("method", protocol) if protocol != Shadowsocks => "only for protocol \"shadowsocks\"",
        ("hysteria2", protocol) if protocol != Hysteria2 => "only for protocol \"hysteria2\"",
        ("tls", Shadowsocks) => "not with protocol \"shadowsocks\", which encrypts by itself",
        ("websocket", protocol) if !protocol.over_websocket() => {
            "only for protocols \"trojan\" and \"vless\""
        }
        ("udp", HttpProxy) => "not with protocol \"http_proxy\": HTTP proxies take no datagrams",
        ("pipelining", protocol) if protocol != Socks5 => {
            "only for protocol \"socks5\": the others get everything at once anyway"
        }
        _ => return None,
    })
}

/// The members of the `group` called `name` exist, and none of them leads back to it.
fn check_group(config: &Config, name: &Name, group: &OutboundGroup, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("outbounds.{name}.group.{field}");
    if group.members.is_empty() {
        issues.push(Issue::new(at("members"), "needs at least one"));
    }
    let mut seen = HashSet::new();
    for (index, member) in group.members.iter().enumerate() {
        let problem = if !seen.insert(member) {
            "is there twice".to_owned()
        } else if member.as_str() == Rule::DIRECT {
            continue;
        } else if member.as_str() == Rule::BLOCK {
            "leads nowhere: a group without a member that works does not either".to_owned()
        } else if !config.outbounds.contains_key(member) {
            format!("unknown outbound \"{member}\"")
        } else if within(config, member).contains(name) {
            "leads back to this group".to_owned()
        } else {
            continue;
        };
        issues.push(Issue::new(at(&format!("members[{index}]")), problem));
    }
    for (field, time, least) in [
        ("interval", group.interval, Duration::from_secs(1)),
        ("timeout", group.timeout, Duration::from_secs(1)),
    ] {
        if time.is_some_and(|time| time < least) {
            issues.push(Issue::new(at(field), format!("must be at least {least}")));
        }
    }
}

/// Returns the outbound called `name`, and all that it leads to if it is a group, whatever they
/// are.
fn within<'a>(config: &'a Config, name: &'a Name) -> HashSet<&'a Name> {
    let (mut found, mut left) = (HashSet::new(), vec![name]);
    while let Some(name) = left.pop() {
        if found.insert(name)
            && let Some(outbound) = config.outbounds.get(name)
            && let Some(group) = &outbound.group
        {
            left.extend(&group.members);
        }
    }
    found
}

/// Whether datagrams get out through the outbound called `name`, for groups through one of the
/// members.
pub(super) fn takes_datagrams(config: &Config, name: &Name) -> bool {
    within(config, name).into_iter().any(|name| {
        let outbound = config.outbounds.get(name);
        name.as_str() == Rule::DIRECT
            || outbound.is_some_and(|outbound| {
                outbound.protocol != OutboundProtocol::Group && outbound.udp()
            })
    })
}

/// Outbound `name` can sign in to the other proxy, if that asks for it.
fn check_credentials(name: &Name, outbound: &Outbound, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("outbounds.{name}.{field}");
    if outbound.protocol.needs_password() {
        if outbound.password.is_none() {
            let problem = "needed: the proxy knows its clients by nothing else";
            issues.push(Issue::new(at("password"), problem));
        }
        return;
    }
    if outbound.username.is_some() != outbound.password.is_some() {
        let problem = "set username and password together";
        issues.push(Issue::new(format!("outbounds.{name}"), problem));
    }
    let problem = match (&outbound.username, outbound.protocol) {
        (Some(username), OutboundProtocol::HttpProxy) if username.contains(':') => {
            "must not contain \":\", which ends it in HTTP"
        }
        (Some(username), _) if !(1..=MAX_CREDENTIAL).contains(&username.len()) => {
            "must have 1 to 255 bytes"
        }
        _ => return,
    };
    issues.push(Issue::new(at("username"), problem));
}

/// The setting at `at` names an outbound that there is, or that every configuration has, and that
/// takes datagrams if it `needs_datagrams`.
pub(super) fn check_reference(
    config: &Config,
    at: String,
    name: &Name,
    needs_datagrams: bool,
    issues: &mut Vec<Issue>,
) {
    if [Rule::DIRECT, Rule::BLOCK].contains(&name.as_str()) {
        return;
    }
    match config.outbounds.get(name) {
        None => issues.push(Issue::new(at, format!("unknown outbound \"{name}\""))),
        Some(_) if needs_datagrams && !takes_datagrams(config, name) => {
            let problem = format!("outbound \"{name}\" takes no datagrams");
            issues.push(Issue::new(at, problem));
        }
        Some(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::Config;

    /// Returns the paths of the problems with `text`, after `version = 1`.
    fn problems(text: &str) -> Vec<String> {
        let config: Config = toml::from_str(&format!("version = 1\n{text}")).unwrap();
        let issues = config.validate().err().unwrap_or_default();
        issues.into_iter().map(|issue| issue.path).collect()
    }

    /// Outbounds of every protocol, and what may name them.
    #[test]
    fn takes_sound_outbounds() {
        let text = r#"
            [outbounds.second]
            protocol = "direct"
            bind = ["192.0.2.10", "2001:db8::10"]
            [outbounds.office]
            protocol = "socks5"
            address = "10.8.0.1:1080"
            [outbounds.far]
            protocol = "http_proxy"
            address = "proxy.example.com:443"
            username = "me"
            password = { file = "far.password" }
            tls = { ca = "far.pem" }
            [outbounds.ss]
            protocol = "shadowsocks"
            address = "ss.example.com:8388"
            password = "correct horse"
            method = "aes-128-gcm"
            udp = false
            [outbounds.trojan]
            protocol = "trojan"
            address = "trojan.example.com:443"
            password = { env = "TROJAN" }
            [outbounds.vless]
            protocol = "vless"
            address = "192.0.2.1:443"
            password = "0b31381d-6324-4d53-ad4f-8cda48b30811"
            tls = { sni = "site.test", pins = ["sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"] }
            websocket = {}
            [outbounds.cdn]
            protocol = "trojan"
            address = "104.16.0.1:443"
            password = "correct horse"
            tls = { sni = "www.example.com" }
            websocket = { path = "/chat?id=1", host = "www.example.com:8443", headers = { User-Agent = "Test/1.0", X-Pass = "a b" }, early_data = "4KiB" }
            [outbounds.hysteria]
            protocol = "hysteria2"
            address = "hysteria.example.com:443"
            password = "alice:correct horse"
            hysteria2 = { salamander = { env = "NOISE" }, send = "5MiB", receive = "20MiB" }
            [outbounds.any]
            protocol = "group"
            group = { members = ["far", "best", "direct"], pick = "first" }
            [outbounds.best]
            protocol = "group"
            group = { members = ["office", "ss"], interval = "1m", timeout = "1s" }
            [rules.a]
            match = { transports = ["udp"] }
            outbound = "office"
            [rules.b]
            outbound = "far"
            [rules.c]
            priority = -1
            outbound = "second"
            [rules.d]
            match = { transports = ["udp"] }
            outbound = "any"
            [upstreams.app]
            targets = ["10.8.0.7:80"]
            outbound = "office"
            [upstreams.any]
            targets = ["dns.inside:53"]
            outbound = "any"
            [upstreams.straight]
            targets = ["10.0.0.1:53"]
            outbound = "direct"
            [listeners.dns]
            listen = ["127.0.0.1:53"]
            protocol = "udp"
            [routes.dns]
            listeners = ["dns"]
            split = [{ upstream = "app", weight = 1 }, { upstream = "any", weight = 1 }, { upstream = "straight", weight = 1 }]
        "#;
        assert_eq!(problems(text), Vec::<String>::new());
    }

    /// Settings that are missing, or that mean nothing for the protocol, are refused, and so are
    /// names of outbounds that there are not.
    #[test]
    fn refuses_unsound_outbounds() {
        let text = r#"
            [listeners.dns]
            listen = ["127.0.0.1:53"]
            protocol = "udp"
            [routes.dns]
            listeners = ["dns"]
            upstream = "dns"
            [outbounds.a]
            protocol = "direct"
            address = "10.8.0.1:1080"
            udp = false
            pipelining = false
            bind = ["0.0.0.0"]
            [outbounds.b]
            protocol = "socks5"
            username = "me"
            [outbounds.block]
            protocol = "socks5"
            address = "unix:/run/proxy.sock"
            tls = { cert = "a.pem" }
            [outbounds.c]
            protocol = "http_proxy"
            address = "10.8.0.1:8080"
            username = "me:too"
            password = { env = "C" }
            udp = true
            pipelining = true
            [outbounds.d]
            protocol = "trojan"
            address = "10.8.0.1:443"
            username = "me"
            method = "aes-128-gcm"
            tls = { ca = "ca.pem", pins = ["sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"] }
            [outbounds.e]
            protocol = "shadowsocks"
            address = "10.8.0.1:8388"
            password = "correct horse"
            tls = {}
            pipelining = true
            [outbounds.f]
            protocol = "hysteria2"
            address = "10.8.0.1:443"
            password = "correct horse"
            pipelining = true
            hysteria2 = { send = "0B", receive = "0B" }
            websocket = {}
            [outbounds.g]
            protocol = "trojan"
            address = "10.8.0.1:443"
            password = "correct horse"
            hysteria2 = { salamander = "noise" }
            websocket = { path = "chat", host = "a/b", headers = { host = "a", Sec-Websocket-Key = "b", Upgrade = "c", X-Fine = "d" }, early_data = "4097B" }
            [outbounds.h]
            protocol = "group"
            address = "10.8.0.1:443"
            bind = ["192.0.2.10"]
            [outbounds.i]
            protocol = "group"
            group = { members = ["i", "c", "j", "none", "block", "c"], interval = "0s", timeout = "1ms" }
            [outbounds.j]
            protocol = "group"
            group = { members = ["i"] }
            [outbounds.k]
            protocol = "group"
            group = { members = [] }
            [outbounds.l]
            protocol = "direct"
            group = { members = ["c"] }
            [outbounds.m]
            protocol = "group"
            group = { members = ["c"] }
            [rules.q]
            match = { transports = ["udp"] }
            outbound = "m"
            [rules.r]
            match = { transports = ["udp"] }
            outbound = "c"
            [rules.s]
            outbound = "none"
            [upstreams.app]
            targets = ["unix:/run/app.sock"]
            bind = ["192.0.2.10"]
            outbound = "b"
            [upstreams.blocked]
            targets = ["10.0.0.1:80"]
            outbound = "block"
            [upstreams.dns]
            targets = ["10.0.0.1:53"]
            outbound = "c"
        "#;
        let expected = [
            "routes.dns.upstream",
            "upstreams.app.outbound",
            "upstreams.app.bind",
            "upstreams.blocked.outbound",
            "outbounds.a.bind[0]",
            "outbounds.a.address",
            "outbounds.a.udp",
            "outbounds.a.pipelining",
            "outbounds.b.address",
            "outbounds.b",
            "outbounds.block",
            "outbounds.block.address",
            "outbounds.block.tls",
            "outbounds.c.udp",
            "outbounds.c.pipelining",
            "outbounds.c.username",
            "outbounds.d.username",
            "outbounds.d.method",
            "outbounds.d.password",
            "outbounds.d.tls.pins",
            "outbounds.e.tls",
            "outbounds.e.pipelining",
            "outbounds.f.websocket",
            "outbounds.f.pipelining",
            "outbounds.f.hysteria2.send",
            "outbounds.f.hysteria2.receive",
            "outbounds.g.hysteria2",
            "outbounds.g.websocket.path",
            "outbounds.g.websocket.host",
            "outbounds.g.websocket.headers.Sec-Websocket-Key",
            "outbounds.g.websocket.headers.Upgrade",
            "outbounds.g.websocket.headers.host",
            "outbounds.g.websocket.early_data",
            "outbounds.h.bind",
            "outbounds.h.address",
            "outbounds.h.group",
            "outbounds.i.group.members[0]",
            "outbounds.i.group.members[2]",
            "outbounds.i.group.members[3]",
            "outbounds.i.group.members[4]",
            "outbounds.i.group.members[5]",
            "outbounds.i.group.interval",
            "outbounds.i.group.timeout",
            "outbounds.j.group.members[0]",
            "outbounds.k.group.members",
            "outbounds.l.group",
            "rules.q.outbound",
            "rules.r.outbound",
            "rules.s.outbound",
        ];
        assert_eq!(problems(text), expected);
    }
}
