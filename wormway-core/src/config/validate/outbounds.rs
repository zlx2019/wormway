//! Rules of the outbounds, and of what names them.

use super::super::{Config, Issue, Name, Outbound, OutboundProtocol, Rule, TargetAddress};
use super::{check_bind, check_client_tls};

/// The longest name and the longest password that SOCKS5 can carry.
const MAX_CREDENTIAL: usize = 255;

/// Each outbound has the settings of its protocol, and a name that is not taken.
pub(super) fn check_outbounds(config: &Config, issues: &mut Vec<Issue>) {
    for (name, outbound) in &config.outbounds {
        if [Rule::DIRECT, Rule::BLOCK].contains(&name.as_str()) {
            let problem = "the name is taken: every configuration has this outbound";
            issues.push(Issue::new(format!("outbounds.{name}"), problem));
        }
        check_outbound(name, outbound, issues);
    }
}

/// Outbound `name` has the settings of its protocol, all that it needs, and no others.
fn check_outbound(name: &Name, outbound: &Outbound, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("outbounds.{name}.{field}");
    check_bind(&format!("outbounds.{name}"), &outbound.bind, issues);
    if outbound.protocol == OutboundProtocol::Direct {
        for (field, set) in [
            ("address", outbound.address.is_some()),
            ("username", outbound.username.is_some()),
            ("password", outbound.password.is_some()),
            ("tls", outbound.tls.is_some()),
            ("udp", outbound.udp.is_some()),
            ("pipelining", outbound.pipelining.is_some()),
        ] {
            if set {
                let problem = "only for other proxies, not with protocol \"direct\"";
                issues.push(Issue::new(at(field), problem));
            }
        }
        return;
    }
    match &outbound.address {
        None => issues.push(Issue::new(at("address"), "needed to reach the proxy")),
        Some(TargetAddress::Unix(_)) => {
            let problem = "must be a host name or an IP address with a port";
            issues.push(Issue::new(at("address"), problem));
        }
        Some(_) => {}
    }
    if outbound.protocol == OutboundProtocol::HttpProxy {
        for (field, set, problem) in [
            (
                "udp",
                outbound.udp.is_some(),
                "only for protocol \"socks5\": HTTP proxies take no datagrams",
            ),
            (
                "pipelining",
                outbound.pipelining.is_some(),
                "only for protocol \"socks5\": HTTP proxies get everything at once anyway",
            ),
        ] {
            if set {
                issues.push(Issue::new(at(field), problem));
            }
        }
    }
    if outbound.username.is_some() != outbound.password.is_some() {
        let problem = "set username and password together";
        issues.push(Issue::new(format!("outbounds.{name}"), problem));
    }
    if let Some(username) = &outbound.username {
        let problem = match outbound.protocol {
            OutboundProtocol::HttpProxy if username.contains(':') => {
                Some("must not contain \":\", which ends it in HTTP")
            }
            _ if !(1..=MAX_CREDENTIAL).contains(&username.len()) => {
                Some("must have 1 to 255 bytes")
            }
            _ => None,
        };
        if let Some(problem) = problem {
            issues.push(Issue::new(at("username"), problem));
        }
    }
    if let Some(tls) = &outbound.tls {
        check_client_tls(&at("tls"), tls, issues);
    }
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
        Some(outbound) if needs_datagrams && !outbound.udp() => {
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
            [rules.a]
            match = { transports = ["udp"] }
            outbound = "office"
            [rules.b]
            outbound = "far"
            [rules.c]
            priority = -1
            outbound = "second"
            [upstreams.app]
            targets = ["10.8.0.7:80"]
            outbound = "office"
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
            outbound = "b"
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
            "rules.r.outbound",
            "rules.s.outbound",
        ];
        assert_eq!(problems(text), expected);
    }
}
