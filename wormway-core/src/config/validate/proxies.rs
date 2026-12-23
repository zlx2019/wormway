//! Rules of the listeners that are proxies, and of the rules for where their connections go.

use super::super::{Config, Issue, Listener, Name, Protocol, Rule};
use super::check_timeouts;

/// Listener `name` has settings of a proxy only if it is one, which has none for HTTP, lets in
/// consumers that can sign in, and is not open to everyone.
pub(super) fn check_listener(
    config: &Config,
    name: &Name,
    listener: &Listener,
    issues: &mut Vec<Issue>,
) {
    let at = |field: &str| format!("listeners.{name}.{field}");
    let proxy = &listener.proxy;
    if !listener.protocol.is_proxy() {
        if !proxy.is_default() {
            let problem = "only for protocols \"socks5\", \"http_proxy\" and \"mixed\"";
            issues.push(Issue::new(at("proxy"), problem));
        }
        return;
    }
    if !listener.http.is_default() {
        issues.push(Issue::new(at("http"), "only for protocol \"http\""));
    }
    check_timeouts(
        &at("proxy"),
        [
            ("connect_timeout", proxy.connect_timeout),
            ("idle_timeout", proxy.idle_timeout),
        ],
        issues,
    );
    let datagrams = [
        ("udp", proxy.udp.is_some()),
        ("udp_ports", proxy.udp_ports.is_some()),
        ("udp_address", proxy.udp_address.is_some()),
    ];
    for (field, set) in datagrams {
        let problem = if listener.protocol == Protocol::HttpProxy {
            "only for protocols \"socks5\" and \"mixed\": HTTP has no datagrams"
        } else if field != "udp" && !proxy.udp(listener.tls.is_some()) {
            "needs udp, which is off"
        } else {
            continue;
        };
        if set {
            issues.push(Issue::new(at(&format!("proxy.{field}")), problem));
        }
    }
    if proxy.auth() {
        for (i, consumer) in proxy.consumers.iter().enumerate() {
            let problem = match config.consumers.get(consumer) {
                None => format!("unknown consumer \"{consumer}\""),
                Some(known) if known.password_hash.is_none() => {
                    format!("consumer \"{consumer}\" has no password, which the proxy asks for")
                }
                Some(_) => continue,
            };
            issues.push(Issue::new(at(&format!("proxy.consumers[{i}]")), problem));
        }
        return;
    }
    if !proxy.consumers.is_empty() {
        let problem = "needs auth: without it, clients do not say who they are";
        issues.push(Issue::new(at("proxy.consumers"), problem));
    }
    let reachable = listener.listen.iter().any(|addr| !addr.ip().is_loopback());
    if reachable && listener.access.allow.is_empty() {
        let problem = "false would open the proxy to everyone: listen on loopback addresses only, or name the networks that may use it in access.allow";
        issues.push(Issue::new(at("proxy.auth"), problem));
    }
}

/// Each rule sends connections somewhere, by listeners and consumers that there are.
pub(super) fn check_rules(config: &Config, issues: &mut Vec<Issue>) {
    for (name, rule) in &config.rules {
        let at = |field: &str| format!("rules.{name}.{field}");
        if ![Rule::DIRECT, Rule::BLOCK].contains(&rule.outbound.as_str()) {
            let problem = format!(
                "unknown outbound \"{}\", expected \"direct\" or \"block\"",
                rule.outbound
            );
            issues.push(Issue::new(at("outbound"), problem));
        }
        for (i, listener) in rule.r#match.listeners.iter().enumerate() {
            let problem = match config.listeners.get(listener) {
                None => format!("unknown listener \"{listener}\""),
                Some(known) if !known.protocol.is_proxy() => {
                    format!("listener \"{listener}\" is no proxy: rules are for proxies")
                }
                Some(_) => continue,
            };
            issues.push(Issue::new(at(&format!("match.listeners[{i}]")), problem));
        }
        for (i, consumer) in rule.r#match.consumers.iter().enumerate() {
            if !config.consumers.contains_key(consumer) {
                let problem = format!("unknown consumer \"{consumer}\"");
                issues.push(Issue::new(at(&format!("match.consumers[{i}]")), problem));
            }
        }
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

    /// A consumer with a password and one without.
    const CONSUMERS: &str = r#"
        [consumers.alice]
        password_hash = "$2y$05$atrG/e30xORMbAv1bZIkc.h3rExQKJ.8OeGA.FH5MZmlRoe1gClGC"
        [consumers.keys-only]
    "#;

    /// Proxies let consumers with a password in, may use TLS, and stand open only where few can
    /// connect.
    #[test]
    fn takes_sound_proxies() {
        let text = format!(
            r#"{CONSUMERS}
            [certificates.site]
            cert = "a.pem"
            key = "a.key"
            [listeners.all]
            listen = ["0.0.0.0:1080", "[::]:1080"]
            protocol = "mixed"
            trusted_proxies = ["10.0.0.0/8"]
            proxy_protocol = true
            max_connections = 1000
            proxy = {{ udp_ports = "40000-40999", udp_address = "203.0.113.5" }}
            [listeners.few]
            listen = ["0.0.0.0:8443"]
            protocol = "http_proxy"
            tls = {{ certificates = ["site"] }}
            proxy = {{ consumers = ["alice"], private_networks = true, idle_timeout = "1h" }}
            [listeners.local]
            listen = ["127.0.0.1:1081", "[::1]:1081"]
            protocol = "socks5"
            proxy = {{ auth = false }}
            [listeners.secure]
            listen = ["0.0.0.0:1443"]
            protocol = "socks5"
            tls = {{ certificates = ["site"] }}
            proxy = {{ udp = true, udp_ports = 40000 }}
            [listeners.office]
            listen = ["0.0.0.0:1082"]
            protocol = "socks5"
            access = {{ allow = ["192.168.0.0/16"] }}
            proxy = {{ auth = false }}
            [rules.mail]
            match = {{ ports = [25], listeners = ["all"], consumers = ["keys-only"] }}
            outbound = "block"
            "#
        );
        assert_eq!(problems(&text), Vec::<String>::new());
    }

    /// Settings that open a proxy to everyone, or that mean nothing, are refused; so are rules
    /// that lead nowhere and routes on proxies.
    #[test]
    fn refuses_unsound_proxies() {
        let text = format!(
            r#"{CONSUMERS}
            [listeners.a-open]
            listen = ["127.0.0.1:1080", "0.0.0.0:1081"]
            protocol = "socks5"
            access = {{ deny = ["192.0.2.0/24"] }}
            proxy = {{ auth = false, consumers = ["alice"] }}
            [listeners.b-odd]
            listen = ["127.0.0.1:1082"]
            protocol = "mixed"
            http = {{ h2c = true }}
            proxy = {{ consumers = ["alice", "keys-only", "bob"], connect_timeout = "0s" }}
            [listeners.c-web]
            listen = ["127.0.0.1:1083"]
            protocol = "http"
            proxy = {{ private_networks = true }}
            [listeners.d-http]
            listen = ["127.0.0.1:1084"]
            protocol = "http_proxy"
            proxy = {{ udp = false }}
            [listeners.e-off]
            listen = ["127.0.0.1:1085"]
            protocol = "socks5"
            proxy = {{ udp = false, udp_ports = "1-2", udp_address = "::1" }}
            [routes.r]
            listeners = ["b-odd"]
            respond = {{ status = 204 }}
            [rules.r]
            match = {{ listeners = ["b-odd", "c-web", "none"], consumers = ["alice", "bob"] }}
            outbound = "office"
            "#
        );
        let expected = [
            "listeners.a-open.proxy.consumers",
            "listeners.a-open.proxy.auth",
            "listeners.b-odd.http",
            "listeners.b-odd.proxy.connect_timeout",
            "listeners.b-odd.proxy.consumers[1]",
            "listeners.b-odd.proxy.consumers[2]",
            "listeners.c-web.proxy",
            "listeners.d-http.proxy.udp",
            "listeners.e-off.proxy.udp_ports",
            "listeners.e-off.proxy.udp_address",
            "routes.r.listeners[0]",
            "rules.r.outbound",
            "rules.r.match.listeners[1]",
            "rules.r.match.listeners[2]",
            "rules.r.match.consumers[1]",
        ];
        assert_eq!(problems(&text), expected);
    }
}
