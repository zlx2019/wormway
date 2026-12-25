//! Rules of the tunnels, and of the listeners where they come in.

use super::super::{
    Config, Issue, Listener, Name, Protocol, Rule, Secret, TargetAddress, Tunnel, TunnelTransport,
};
use super::check_client_tls;
use super::outbounds::{check_reference, check_websocket};

/// Listener `name` has no settings that mean nothing for tunnels, if they come in there.
pub(super) fn check_listener(name: &Name, listener: &Listener, issues: &mut Vec<Issue>) {
    if listener.protocol != Protocol::Tunnel {
        return;
    }
    if !listener.http.is_default() {
        let at = format!("listeners.{name}.http");
        issues.push(Issue::new(at, "only for protocol \"http\""));
    }
    if listener.tls.is_some() {
        let problem = "not with protocol \"tunnel\", which encrypts by itself: both sides go by the password, whatever the certificate is";
        issues.push(Issue::new(format!("listeners.{name}.tls"), problem));
    }
}

/// Each tunnel leads to another machine, lets it get somewhere, and has a name of its own.
pub(super) fn check_tunnels(config: &Config, issues: &mut Vec<Issue>) {
    for (name, tunnel) in &config.tunnels {
        if config.listeners.contains_key(name) {
            let problem = "a listener has the same name: the log could not tell them apart";
            issues.push(Issue::new(format!("tunnels.{name}"), problem));
        }
        check_tunnel(config, name, tunnel, issues);
    }
}

/// Tunnel `name` has sound settings that fit together.
fn check_tunnel(config: &Config, name: &Name, tunnel: &Tunnel, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("tunnels.{name}.{field}");
    if matches!(tunnel.address, TargetAddress::Unix(_)) {
        let problem = "must be a host name or an IP address with a port";
        issues.push(Issue::new(at("address"), problem));
    }
    check_password(at("password"), &tunnel.password, issues);
    if tunnel.allow.is_empty() {
        let problem = "needs at least one destination: the other side gets to no others";
        issues.push(Issue::new(at("allow"), problem));
    }
    let needs_tcp = if tunnel.websocket.is_some() {
        Some("websocket")
    } else {
        tunnel.goes_through().map(|_| "outbound")
    };
    if let Some(field) = needs_tcp
        && tunnel.transport == Some(TunnelTransport::Quic)
    {
        let problem = format!("must not be \"quic\" with {field}, which takes connections only");
        issues.push(Issue::new(at("transport"), problem));
    }
    if let Some(websocket) = &tunnel.websocket {
        check_websocket(&at("websocket"), websocket, issues);
    }
    match &tunnel.tls {
        Some(_) if tunnel.websocket.is_none() => {
            let problem = "only with websocket, for the web server there: otherwise both sides go by the password";
            issues.push(Issue::new(at("tls"), problem));
        }
        Some(tls) => check_client_tls(&at("tls"), tls, issues),
        None => {}
    }
    match &tunnel.outbound {
        Some(outbound) if outbound.as_str() == Rule::BLOCK => {
            issues.push(Issue::new(at("outbound"), "\"block\" leads nowhere"));
        }
        Some(outbound) => check_reference(config, at("outbound"), outbound, false, issues),
        None => {}
    }
}

/// The password at `at`, which both sides of a tunnel show that they know, is one that is not
/// found by trying. If it is somewhere else, it is looked at once it is read.
pub(super) fn check_password(at: String, password: &Secret, issues: &mut Vec<Issue>) {
    if let Secret::Text(text) = password
        && text.len() < Tunnel::LEAST_PASSWORD
    {
        issues.push(Issue::new(at, Tunnel::SHORT_PASSWORD));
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

    /// Both sides of tunnels, in every way that there is to connect.
    #[test]
    fn takes_sound_tunnels() {
        let text = r#"
            [listeners.tunnel]
            listen = ["0.0.0.0:7443", "[::]:7443"]
            protocol = "tunnel"
            public = ["example.com:7443"]
            trusted_proxies = ["10.0.0.0/8"]
            proxy_protocol = true
            max_connections = 100
            access = { deny = ["192.0.2.0/24"] }
            [listeners.agents]
            protocol = "tunnel"
            [listeners.site]
            listen = ["127.0.0.1:80"]
            protocol = "http"
            [routes.agents]
            match = { paths = ["/agents"] }
            proxy = "agents"
            [outbounds.home]
            protocol = "tunnel"
            password = "0123456789abcdef"
            [outbounds.streams]
            protocol = "tunnel"
            password = { env = "STREAMS" }
            udp = false
            [outbounds.either]
            protocol = "group"
            group = { members = ["home", "streams"] }
            [upstreams.nas]
            targets = ["192.168.1.10:5000", "nas.lan:80"]
            outbound = "home"
            [rules.home]
            match = { ips = ["192.168.1.0/24"], transports = ["udp"] }
            outbound = "either"
            [tunnels.vps]
            address = "example.com:7443"
            name = "home"
            password = { file = "home.password" }
            allow = ["192.168.1.10:5000", "nas.lan"]
            [tunnels.quic]
            address = "[2001:db8::1]:7443"
            name = "home"
            password = "0123456789abcdef"
            allow = ["0.0.0.0/0", "::/0"]
            transport = "quic"
            outbound = "direct"
            udp = false
            [tunnels.web]
            address = "example.com:443"
            name = "home"
            password = "0123456789abcdef"
            allow = ["127.0.0.1:3000-3999"]
            transport = "tcp"
            websocket = { path = "/agents" }
            tls = { sni = "www.example.com" }
            outbound = "either"
        "#;
        assert_eq!(problems(text), Vec::<String>::new());
    }

    /// Settings that mean nothing, that are missing or that contradict each other are refused.
    #[test]
    fn refuses_unsound_tunnels() {
        let text = r#"
            [listeners.a]
            listen = ["127.0.0.1:7443"]
            protocol = "tunnel"
            tls = { certificates = ["site"] }
            http = { h2c = true }
            proxy = { udp = false }
            fallback = "web"
            hysteria2 = { max_send = "1MiB" }
            shadowsocks = {}
            [listeners.b]
            protocol = "tunnel"
            tls = { certificates = ["site"] }
            proxy_protocol = false
            [listeners.taken]
            listen = ["0.0.0.0:7443"]
            protocol = "udp"
            [listeners.web]
            listen = ["0.0.0.0:7443"]
            protocol = "http"
            [certificates.site]
            cert = "a.pem"
            key = "a.key"
            [routes.on]
            listeners = ["a"]
            respond = { status = 204 }
            [routes.udp]
            listeners = ["taken"]
            upstream = "app"
            [upstreams.app]
            targets = ["10.0.0.1:53"]
            [rules.a]
            match = { listeners = ["a"] }
            outbound = "none"
            [rules.b]
            match = { transports = ["udp"] }
            outbound = "only-tcp"
            [outbounds.bare]
            protocol = "tunnel"
            [outbounds.odd]
            protocol = "tunnel"
            password = "0123456789abcde"
            address = "example.com:7443"
            bind = ["192.0.2.10"]
            username = "me"
            method = "aes-128-gcm"
            hysteria2 = { send = "1MiB" }
            tls = {}
            websocket = {}
            pipelining = true
            group = { members = ["bare"] }
            [outbounds.only-tcp]
            protocol = "tunnel"
            password = "0123456789abcdef"
            udp = false
            [tunnels.a]
            address = "unix:/run/tunnel.sock"
            name = "home"
            password = "0123456789abcde"
            allow = []
            tls = {}
            outbound = "none"
            [tunnels.b]
            address = "example.com:443"
            name = "home"
            password = "0123456789abcdef"
            allow = ["nas.lan"]
            transport = "quic"
            websocket = { path = "agents", early_data = "1MiB" }
            tls = { cert = "a.pem" }
            outbound = "block"
            [tunnels.c]
            address = "example.com:443"
            name = "home"
            password = "0123456789abcdef"
            allow = ["nas.lan"]
            transport = "quic"
            outbound = "only-tcp"
        "#;
        let expected = [
            "listeners.a.shadowsocks",
            "listeners.a.hysteria2",
            "listeners.a.fallback",
            "listeners.a.proxy",
            "listeners.a.http",
            "listeners.a.tls",
            "listeners.a.http.h2c",
            "listeners.b.proxy_protocol",
            "listeners.b.tls",
            "listeners.taken.listen[0]",
            "listeners.web.listen[0]",
            "routes.on.listeners[0]",
            "outbounds.bare.password",
            "outbounds.odd.group",
            "outbounds.odd.bind",
            "outbounds.odd.address",
            "outbounds.odd.username",
            "outbounds.odd.method",
            "outbounds.odd.hysteria2",
            "outbounds.odd.tls",
            "outbounds.odd.websocket",
            "outbounds.odd.pipelining",
            "outbounds.odd.password",
            "tunnels.a",
            "tunnels.a.address",
            "tunnels.a.password",
            "tunnels.a.allow",
            "tunnels.a.tls",
            "tunnels.a.outbound",
            "tunnels.b",
            "tunnels.b.transport",
            "tunnels.b.websocket.path",
            "tunnels.b.websocket.early_data",
            "tunnels.b.tls",
            "tunnels.b.outbound",
            "tunnels.c.transport",
            "rules.a.outbound",
            "rules.a.match.listeners[0]",
            "rules.b.outbound",
        ];
        assert_eq!(problems(text), expected);
    }
}
