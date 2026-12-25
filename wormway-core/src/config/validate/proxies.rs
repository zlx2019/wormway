//! Rules of the listeners that are proxies, of the routes that lead to them, and of the rules for
//! where their connections go.

use super::super::{Config, Issue, Listener, Name, Protocol, Route, Transport};
use super::check_timeouts;
use super::outbounds::check_reference;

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
    if listener.shadowsocks.is_some() && listener.protocol != Protocol::Shadowsocks {
        let problem = "only for protocol \"shadowsocks\"";
        issues.push(Issue::new(at("shadowsocks"), problem));
    }
    check_hysteria2(name, listener, issues);
    check_fallback(config, name, listener, issues);
    if !listener.protocol.is_proxy() {
        if !proxy.is_default() {
            let problem = "only for listeners that are proxies, such as with protocol \"mixed\"";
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
    check_datagrams(name, listener, issues);
    let encrypts = listener.protocol == Protocol::Shadowsocks;
    if encrypts {
        check_shadowsocks(name, listener, issues);
    }
    let disguised = listener.protocol.is_disguised();
    // Clients of these say no name, or say something that comes from the password.
    let needs_password = encrypts || disguised && listener.protocol != Protocol::Hysteria2;
    if disguised && listener.tls.is_none() && !listener.listen.is_empty() {
        let problem = format!(
            "missing: protocol \"{}\" does not encrypt by itself",
            listener.protocol
        );
        issues.push(Issue::new(at("tls"), problem));
    }
    if proxy.auth() {
        for (i, consumer) in proxy.consumers.iter().enumerate() {
            let problem = match config.consumers.get(consumer) {
                None => format!("unknown consumer \"{consumer}\""),
                Some(known) if listener.protocol == Protocol::Vless && known.uuid.is_some() => {
                    continue;
                }
                Some(known) if !known.has_password() => {
                    format!("consumer \"{consumer}\" has no password, which the proxy asks for")
                }
                Some(known) if needs_password && known.password.is_none() => {
                    format!(
                        "consumer \"{consumer}\" has only the hash of its password, and protocol \"{}\" needs the password itself",
                        listener.protocol
                    )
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
    if disguised {
        let problem = format!(
            "not false with protocol \"{}\", where what they show is all that tells clients from others",
            listener.protocol
        );
        issues.push(Issue::new(at("proxy.auth"), problem));
        return;
    }
    let reachable = listener.listen.iter().any(|addr| !addr.ip().is_loopback());
    if reachable && listener.access.allow.is_empty() && !encrypts {
        let problem = "false would open the proxy to everyone: listen on loopback addresses only, or name the networks that may use it in access.allow";
        issues.push(Issue::new(at("proxy.auth"), problem));
    }
}

/// Listener `name` has no address, which is sound if its clients can come in through a route, and
/// it has no settings then for connections of its own. Whether such a route is there yet does not
/// matter: the two can only be made one after the other in the dashboard.
pub(super) fn check_without_address(name: &Name, listener: &Listener, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("listeners.{name}.{field}");
    if !listener.protocol.over_websocket() {
        issues.push(Issue::new(at("listen"), "must list at least one address"));
        return;
    }
    // Tunnels have no such setting in any case, which is reported elsewhere.
    let has_tls = listener.tls.is_some() && listener.protocol != Protocol::Tunnel;
    for (field, set) in [
        ("tls", has_tls),
        ("fallback", listener.fallback.is_some()),
        ("trusted_proxies", !listener.trusted_proxies.is_empty()),
        ("proxy_protocol", listener.proxy_protocol.is_some()),
    ] {
        if set {
            let problem = "only with listen: without an address, clients come in through the routes that name the listener in proxy, where the settings of other listeners count";
            issues.push(Issue::new(at(field), problem));
        }
    }
}

/// Route `name` leads to a listener that can take connections over WebSocket, and limits nothing
/// that is decided there.
pub(super) fn check_route(config: &Config, name: &Name, route: &Route, issues: &mut Vec<Issue>) {
    let Some(proxy) = &route.proxy else {
        return;
    };
    let at = |field: &str| format!("routes.{name}.{field}");
    let problem = match config.listeners.get(proxy) {
        None => Some(format!("unknown listener \"{proxy}\"")),
        Some(known) if !known.protocol.over_websocket() => Some(format!(
            "listener \"{proxy}\" has protocol \"{}\", not \"trojan\", \"vless\" or \"tunnel\"",
            known.protocol
        )),
        Some(_) => None,
    };
    issues.extend(problem.map(|problem| Issue::new(at("proxy"), problem)));
    for (field, set) in [
        ("bandwidth_limit", route.bandwidth_limit.is_some()),
        ("concurrency_limit", route.concurrency_limit.is_some()),
    ] {
        if set {
            let problem = "not with proxy: the listener has max_connections, and consumers have limits of their own";
            issues.push(Issue::new(at(field), problem));
        }
    }
}

/// Only listeners that look like a web server to strangers have a fallback, which is one.
fn check_fallback(config: &Config, name: &Name, listener: &Listener, issues: &mut Vec<Issue>) {
    let Some(fallback) = &listener.fallback else {
        return;
    };
    let problem = match config.listeners.get(fallback) {
        _ if !listener.protocol.is_disguised() => {
            "only for protocols \"trojan\", \"vless\" and \"hysteria2\"".to_owned()
        }
        _ if listener.hysteria2.salamander.is_some() => {
            "nobody gets there: hysteria2.salamander hides the listener from everyone else"
                .to_owned()
        }
        None => format!("unknown listener \"{fallback}\""),
        Some(known) if known.protocol != Protocol::Http => {
            format!(
                "listener \"{fallback}\" has protocol \"{}\", not \"http\"",
                known.protocol
            )
        }
        Some(_) => return,
    };
    issues.push(Issue::new(format!("listeners.{name}.fallback"), problem));
}

/// The settings for datagrams of listener `name` mean something with its protocol.
fn check_datagrams(name: &Name, listener: &Listener, issues: &mut Vec<Issue>) {
    let proxy = &listener.proxy;
    for (field, set) in [
        ("udp", proxy.udp.is_some()),
        ("udp_ports", proxy.udp_ports.is_some()),
        ("udp_address", proxy.udp_address.is_some()),
    ] {
        let problem = match listener.protocol {
            Protocol::HttpProxy => "not with protocol \"http_proxy\": HTTP has no datagrams",
            _ if field == "udp" => continue,
            Protocol::Shadowsocks | Protocol::Trojan | Protocol::Vless | Protocol::Hysteria2 => {
                "only for SOCKS5: with this protocol, datagrams come in at the addresses of the listener"
            }
            _ if !listener.proxies_datagrams() => "needs udp, which is off",
            _ => continue,
        };
        if set {
            let at = format!("listeners.{name}.proxy.{field}");
            issues.push(Issue::new(at, problem));
        }
    }
}

/// Only listeners that speak Hysteria 2 have settings for that, which leave something of a speed,
/// and there is no proxy in front of them that could tell who a client is.
fn check_hysteria2(name: &Name, listener: &Listener, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("listeners.{name}.{field}");
    let settings = &listener.hysteria2;
    if listener.protocol != Protocol::Hysteria2 {
        if !settings.is_default() {
            let problem = "only for protocol \"hysteria2\"";
            issues.push(Issue::new(at("hysteria2"), problem));
        }
        return;
    }
    for (field, set) in [
        ("trusted_proxies", !listener.trusted_proxies.is_empty()),
        ("proxy_protocol", listener.proxy_protocol.is_some()),
    ] {
        if set {
            let problem = "not with protocol \"hysteria2\", where proxies cannot tell the address of a client";
            issues.push(Issue::new(at(field), problem));
        }
    }
    for (field, speed) in [
        ("max_send", settings.max_send),
        ("max_receive", settings.max_receive),
    ] {
        if speed.is_some_and(|speed| speed.bytes() == 0) {
            let at = at(&format!("hysteria2.{field}"));
            issues.push(Issue::new(at, "must be more than 0"));
        }
    }
}

/// Listener `name`, which speaks Shadowsocks, has a key if its method takes one, and no TLS.
fn check_shadowsocks(name: &Name, listener: &Listener, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("listeners.{name}.{field}");
    if listener.tls.is_some() {
        let problem = "not with protocol \"shadowsocks\", which encrypts by itself";
        issues.push(Issue::new(at("tls"), problem));
    }
    let Some(settings) = &listener.shadowsocks else {
        let problem = "missing, with the method and the key: { method = \"2022-blake3-aes-128-gcm\", key = \"...\" }";
        issues.push(Issue::new(at("shadowsocks"), problem));
        return;
    };
    let method = settings.method();
    let problem = match (&settings.key, listener.proxy.auth()) {
        (None, _) if method.is_2022() => format!(
            "missing: method \"{method}\" needs {} random bytes in Base64, as openssl rand -base64 {0} prints",
            method.key_len()
        ),
        (None, false) => {
            "missing: without proxy.auth, it is what lets clients use the proxy".to_owned()
        }
        (Some(_), true) if !method.is_2022() => format!(
            "not with method \"{method}\", where each consumer has a password: only the methods that start with 2022 have a key of the listener besides"
        ),
        _ => return,
    };
    issues.push(Issue::new(at("shadowsocks.key"), problem));
}

/// Each rule sends connections somewhere, by listeners and consumers that there are.
pub(super) fn check_rules(config: &Config, issues: &mut Vec<Issue>) {
    for (name, rule) in &config.rules {
        let at = |field: &str| format!("rules.{name}.{field}");
        let transports = &rule.r#match.transports;
        let datagrams = !transports.is_empty() && !transports.contains(&Transport::Tcp);
        check_reference(config, at("outbound"), &rule.outbound, datagrams, issues);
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

    /// A consumer with the hash of a password, one without any, one with the password itself, and one
    /// with a UUID only.
    const CONSUMERS: &str = r#"
        [consumers.alice]
        password_hash = "$2y$05$atrG/e30xORMbAv1bZIkc.h3rExQKJ.8OeGA.FH5MZmlRoe1gClGC"
        [consumers.keys-only]
        [consumers.carol]
        password = "correct horse"
        [consumers.dave]
        uuid = "0b31381d-6324-4d53-ad4f-8cda48b30811"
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
            [listeners.ss]
            listen = ["0.0.0.0:8388", "[::]:8388"]
            protocol = "shadowsocks"
            shadowsocks = {{ key = "AAAAAAAAAAAAAAAAAAAAAA==" }}
            proxy = {{ consumers = ["carol"] }}
            [listeners.ss-old]
            listen = ["0.0.0.0:8389"]
            protocol = "shadowsocks"
            shadowsocks = {{ method = "aes-256-gcm" }}
            [listeners.ss-shared]
            listen = ["0.0.0.0:8390"]
            protocol = "shadowsocks"
            shadowsocks = {{ method = "chacha20-ietf-poly1305", key = "any text" }}
            proxy = {{ auth = false, udp = false }}
            [listeners.trojan]
            listen = ["0.0.0.0:443"]
            protocol = "trojan"
            tls = {{ certificates = ["site"] }}
            fallback = "web"
            proxy = {{ consumers = ["carol"], udp = false }}
            [listeners.vless]
            listen = ["0.0.0.0:444"]
            protocol = "vless"
            tls = {{ certificates = ["site"] }}
            fallback = "web"
            proxy = {{ consumers = ["carol", "dave"] }}
            [listeners.hysteria]
            listen = ["0.0.0.0:443", "[::]:443"]
            protocol = "hysteria2"
            tls = {{ certificates = ["site"] }}
            fallback = "web"
            hysteria2 = {{ max_send = "25MiB", max_receive = "1B", ignore_client_bandwidth = true }}
            proxy = {{ consumers = ["alice", "carol"], udp = false }}
            [listeners.hysteria-hidden]
            listen = ["0.0.0.0:444"]
            protocol = "hysteria2"
            tls = {{ certificates = ["site"] }}
            hysteria2 = {{ salamander = {{ env = "SALAMANDER" }} }}
            [listeners.web]
            listen = ["127.0.0.1:80"]
            protocol = "http"
            [listeners.chat]
            protocol = "vless"
            public = ["www.example.com"]
            max_connections = 100
            access = {{ deny = ["192.0.2.0/24"] }}
            proxy = {{ consumers = ["dave"] }}
            [routes.chat]
            match = {{ paths = ["/chat"] }}
            proxy = "chat"
            rate_limit = {{ requests = 10, per = "1s" }}
            [routes.trojan]
            match = {{ paths = ["/other"] }}
            proxy = "trojan"
            [rules.mail]
            match = {{ ports = [25], listeners = ["all", "ss", "chat"], consumers = ["keys-only"] }}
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
            [listeners.f-key]
            listen = ["127.0.0.1:1086"]
            protocol = "shadowsocks"
            tls = {{ certificates = [] }}
            proxy = {{ udp_ports = "1-2", udp_address = "::1" }}
            [listeners.g-old]
            listen = ["127.0.0.1:1087"]
            protocol = "shadowsocks"
            shadowsocks = {{ method = "aes-128-gcm", key = "unused" }}
            proxy = {{ consumers = ["alice", "carol"] }}
            [listeners.h-shared]
            listen = ["127.0.0.1:1088"]
            protocol = "shadowsocks"
            shadowsocks = {{ method = "aes-128-gcm" }}
            proxy = {{ auth = false }}
            [listeners.i-new]
            listen = ["127.0.0.1:1089"]
            protocol = "shadowsocks"
            shadowsocks = {{}}
            [listeners.j-mixed]
            listen = ["127.0.0.1:1090"]
            protocol = "mixed"
            shadowsocks = {{ key = "unused" }}
            [listeners.k-bare]
            listen = ["127.0.0.1:1091"]
            protocol = "trojan"
            fallback = "l-more"
            proxy = {{ auth = false, udp_ports = "1-2" }}
            [listeners.l-more]
            listen = ["127.0.0.1:1092"]
            protocol = "trojan"
            tls = {{ certificates = ["site"] }}
            fallback = "none"
            proxy = {{ consumers = ["alice"] }}
            [listeners.l-vless]
            listen = ["127.0.0.1:1094"]
            protocol = "vless"
            proxy = {{ consumers = ["alice", "dave", "keys-only"], udp_address = "::1" }}
            [listeners.m-mixed]
            listen = ["127.0.0.1:1093"]
            protocol = "mixed"
            fallback = "c-web"
            [listeners.n-bare]
            listen = ["127.0.0.1:1095"]
            protocol = "hysteria2"
            trusted_proxies = ["10.0.0.0/8"]
            proxy_protocol = false
            hysteria2 = {{ max_send = "0B", max_receive = "0B" }}
            proxy = {{ auth = false, udp_ports = "1-2" }}
            [listeners.o-hidden]
            listen = ["127.0.0.1:1096"]
            protocol = "hysteria2"
            tls = {{ certificates = ["site"] }}
            fallback = "c-web"
            hysteria2 = {{ salamander = "noise" }}
            proxy = {{ consumers = ["alice", "dave", "keys-only"] }}
            [listeners.p-mixed]
            listen = ["127.0.0.1:1097"]
            protocol = "mixed"
            hysteria2 = {{ ignore_client_bandwidth = false }}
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
            "listeners.f-key.proxy.udp_ports",
            "listeners.f-key.proxy.udp_address",
            "listeners.f-key.tls",
            "listeners.f-key.shadowsocks",
            "listeners.f-key.tls.certificates",
            "listeners.g-old.shadowsocks.key",
            "listeners.g-old.proxy.consumers[0]",
            "listeners.h-shared.shadowsocks.key",
            "listeners.i-new.shadowsocks.key",
            "listeners.j-mixed.shadowsocks",
            "listeners.k-bare.fallback",
            "listeners.k-bare.proxy.udp_ports",
            "listeners.k-bare.tls",
            "listeners.k-bare.proxy.auth",
            "listeners.l-more.fallback",
            "listeners.l-more.proxy.consumers[0]",
            "listeners.l-more.tls.certificates[0]",
            "listeners.l-vless.proxy.udp_address",
            "listeners.l-vless.tls",
            "listeners.l-vless.proxy.consumers[0]",
            "listeners.l-vless.proxy.consumers[2]",
            "listeners.m-mixed.fallback",
            "listeners.n-bare.trusted_proxies",
            "listeners.n-bare.proxy_protocol",
            "listeners.n-bare.hysteria2.max_send",
            "listeners.n-bare.hysteria2.max_receive",
            "listeners.n-bare.proxy.udp_ports",
            "listeners.n-bare.tls",
            "listeners.n-bare.proxy.auth",
            "listeners.o-hidden.fallback",
            "listeners.o-hidden.proxy.consumers[1]",
            "listeners.o-hidden.proxy.consumers[2]",
            "listeners.o-hidden.tls.certificates[0]",
            "listeners.p-mixed.hysteria2",
            "routes.r.listeners[0]",
            "rules.r.outbound",
            "rules.r.match.listeners[1]",
            "rules.r.match.listeners[2]",
            "rules.r.match.consumers[1]",
        ];
        assert_eq!(problems(&text), expected);
    }

    /// Proxies whose clients can come in through a route do without an address, and take nothing
    /// then that is about connections of their own. Routes lead only to such proxies.
    #[test]
    fn checks_the_ways_to_proxies() {
        let text = format!(
            r#"{CONSUMERS}
            [certificates.site]
            cert = "a.pem"
            key = "a.key"
            [listeners.alone]
            protocol = "trojan"
            tls = {{ certificates = ["site"] }}
            [listeners.busy]
            listen = []
            protocol = "vless"
            tls = {{ certificates = ["site"] }}
            fallback = "web"
            trusted_proxies = ["10.0.0.0/8"]
            proxy_protocol = false
            [listeners.hysteria]
            listen = ["0.0.0.0:443"]
            protocol = "hysteria2"
            tls = {{ certificates = ["site"] }}
            [listeners.nowhere]
            protocol = "mixed"
            [listeners.waits]
            protocol = "trojan"
            [listeners.web]
            listen = ["127.0.0.1:80"]
            protocol = "http"
            [routes.a]
            proxy = "none"
            [routes.b]
            proxy = "web"
            [routes.c]
            proxy = "hysteria"
            [routes.d]
            proxy = "busy"
            rewrite = {{ path = "/" }}
            concurrency_limit = 5
            bandwidth_limit = {{ rate = "1MiB" }}
            [routes.e]
            proxy = "nowhere"
            "#
        );
        let expected = [
            "listeners.alone.tls",
            "listeners.busy.tls",
            "listeners.busy.fallback",
            "listeners.busy.trusted_proxies",
            "listeners.busy.proxy_protocol",
            "listeners.nowhere.listen",
            "routes.a.proxy",
            "routes.b.proxy",
            "routes.c.proxy",
            "routes.d.bandwidth_limit",
            "routes.d.concurrency_limit",
            "routes.d.rewrite",
            "routes.e.proxy",
        ];
        assert_eq!(problems(&text), expected);
    }

    /// Shadowsocks takes its addresses for TCP and for UDP, unless it passes no datagrams on;
    /// Hysteria 2 takes them for UDP only.
    #[test]
    fn finds_conflicts_of_both_transports() {
        let with = |protocol: &str, proxy: &str| {
            format!(
                r#"
                [listeners.other]
                listen = ["127.0.0.1:8388"]
                protocol = "{protocol}"
                [listeners.ss]
                listen = ["0.0.0.0:8388"]
                protocol = "shadowsocks"
                shadowsocks = {{ key = "AAAAAAAAAAAAAAAAAAAAAA==" }}
                proxy = {{ {proxy} }}
                "#
            )
        };
        for (protocol, proxy, conflicts) in [
            ("socks5", "", true),
            ("udp", "", true),
            ("socks5", "udp = false", true),
            ("udp", "udp = false", false),
            ("hysteria2", "", true),
            ("hysteria2", "udp = false", false),
        ] {
            let mut found = problems(&with(protocol, proxy));
            // Hysteria 2 needs more than that.
            found.retain(|path| path != "listeners.other.tls");
            let expected: &[&str] = if conflicts {
                &["listeners.ss.listen[0]"]
            } else {
                &[]
            };
            assert_eq!(found, expected, "{protocol} {proxy}");
        }
    }
}
