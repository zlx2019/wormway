//! Rules of the listeners that pass connections on without looking into what they carry, and of
//! the routes on them: only settings that mean something without HTTP.

use super::super::{
    Config, HashKey, Issue, LimitKey, Listener, Name, Protocol, ProxyProtocol, Route, Target,
    TargetAddress, Upstream,
};
use super::outbounds::takes_datagrams;

/// The longest name of an application protocol, whose length TLS writes in a byte.
const MAX_ALPN_LEN: usize = 255;

/// What the listeners of a route have in common.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// They serve HTTP, or the route is on every HTTP listener.
    Http,
    /// They pass connections on.
    PassedOn,
    /// Some do the one, some the other.
    Mixed,
}

/// Returns what the listeners of `route` do. Those that do not exist are reported elsewhere.
fn kind(config: &Config, route: &Route) -> Kind {
    let passes_on = |listener: &Listener| listener.protocol.passes_on();
    let mut listeners = route
        .listeners
        .iter()
        .filter_map(|name| config.listeners.get(name))
        .map(passes_on);
    let Some(first) = listeners.next() else {
        return Kind::Http;
    };
    match (first, listeners.all(|other| other == first)) {
        (_, false) => Kind::Mixed,
        (true, true) => Kind::PassedOn,
        (false, true) => Kind::Http,
    }
}

/// Only HTTP listeners have HTTP settings, TLS that is passed on is not ended as well, and only
/// connections that are passed on once decrypted need to be told their application protocols.
pub(super) fn check_listener(name: &Name, listener: &Listener, issues: &mut Vec<Issue>) {
    for (i, protocol) in listener.tls.iter().flat_map(|tls| &tls.alpn).enumerate() {
        let problem = if listener.protocol != Protocol::Tcp {
            "only with protocol \"tcp\""
        } else if protocol.is_empty() || protocol.len() > MAX_ALPN_LEN {
            "must have 1 to 255 bytes"
        } else {
            continue;
        };
        let at = format!("listeners.{name}.tls.alpn[{i}]");
        issues.push(Issue::new(at, problem));
    }
    if !listener.protocol.passes_on() {
        return;
    }
    if !listener.http.is_default() {
        issues.push(Issue::new(
            format!("listeners.{name}.http"),
            "only for protocol \"http\"",
        ));
    }
    if listener.protocol == Protocol::Tls && listener.tls.is_some() {
        issues.push(Issue::new(
            format!("listeners.{name}.tls"),
            "not with protocol \"tls\", which passes TLS on as it is: protocol \"tcp\" ends it here",
        ));
    }
    if listener.protocol == Protocol::Udp {
        for (field, set) in [
            ("tls", listener.tls.is_some()),
            ("trusted_proxies", !listener.trusted_proxies.is_empty()),
            ("proxy_protocol", listener.proxy_protocol.is_some()),
        ] {
            if set {
                let problem = "not with protocol \"udp\", which has no connections";
                issues.push(Issue::new(format!("listeners.{name}.{field}"), problem));
            }
        }
    }
}

/// Route `name` uses only settings that mean something on its listeners.
pub(super) fn check_route(config: &Config, name: &Name, route: &Route, issues: &mut Vec<Issue>) {
    let at = |field: &str| format!("routes.{name}.{field}");
    match kind(config, route) {
        Kind::Mixed => issues.push(Issue::new(
            at("listeners"),
            "listeners with protocol \"http\" and others cannot share a route",
        )),
        Kind::Http => {
            for (field, set) in [
                ("proxy_protocol", route.proxy_protocol.is_some()),
                ("timeouts.idle", route.timeouts.idle.is_some()),
            ] {
                if set {
                    let problem = "only for routes on listeners with protocol \"tcp\", \"tls\" or \"udp\", named in listeners";
                    issues.push(Issue::new(at(field), problem));
                }
            }
        }
        Kind::PassedOn => {
            for (field, set) in http_settings(route) {
                if set {
                    let problem = "only for routes on listeners with protocol \"http\"";
                    issues.push(Issue::new(at(field), problem));
                }
            }
            check_keys(&at, route, issues);
            check_hosts(config, &at, route, issues);
        }
    }
    if route.takes_datagrams(config) {
        check_datagrams(config, &at, route, issues);
    } else if route.responses.is_some() {
        let problem = "only for routes on listeners with protocol \"udp\", named in listeners";
        issues.push(Issue::new(at("responses"), problem));
    }
}

/// Datagrams are told the client in the one version that has them, and go to upstreams that
/// take them.
fn check_datagrams(
    config: &Config,
    at: &dyn Fn(&str) -> String,
    route: &Route,
    issues: &mut Vec<Issue>,
) {
    if route.proxy_protocol == Some(ProxyProtocol::V1) {
        let problem =
            "must be \"v2\" on listeners with protocol \"udp\": \"v1\" is for connections";
        issues.push(Issue::new(at("proxy_protocol"), problem));
    }
    let single = route
        .upstream
        .iter()
        .map(|name| ("upstream".to_owned(), name));
    let split = route.split.iter().enumerate();
    let split = split.map(|(i, part)| (format!("split[{i}].upstream"), &part.upstream));
    for (field, name) in single.chain(split) {
        // Upstreams that do not exist are reported elsewhere.
        let Some(upstream) = config.upstreams.get(name) else {
            continue;
        };
        if let Some(how) = needs_connections(config, upstream) {
            let problem = format!(
                "upstream \"{name}\" is reached over {how}, which does not take the datagrams of listeners with protocol \"udp\""
            );
            issues.push(Issue::new(at(&field), problem));
        }
    }
}

/// Returns how the targets of `upstream` are reached if that takes connections only.
fn needs_connections(config: &Config, upstream: &Upstream) -> Option<String> {
    if upstream.tls.is_some() {
        return Some("TLS".to_owned());
    }
    // Those that do not exist, and "block", are reported elsewhere.
    let outbound = upstream.outbound.as_ref();
    let outbound = outbound.filter(|name| config.outbounds.contains_key(*name));
    if let Some(name) = outbound.filter(|name| !takes_datagrams(config, name)) {
        return Some(format!("outbound \"{name}\""));
    }
    let is_unix = |target: &Target| matches!(target.address, TargetAddress::Unix(_));
    let has_unix = upstream.targets.iter().any(is_unix);
    has_unix.then(|| "a Unix socket".to_owned())
}

/// Returns the settings of a route that need HTTP, and whether `route` has them.
fn http_settings(route: &Route) -> [(&'static str, bool); 18] {
    let conditions = &route.r#match;
    [
        ("match.paths", !conditions.paths.is_empty()),
        ("match.methods", !conditions.methods.is_empty()),
        ("match.headers", !conditions.headers.is_empty()),
        ("match.query", !conditions.query.is_empty()),
        ("redirect", route.redirect.is_some()),
        ("respond", route.respond.is_some()),
        ("files", route.files.is_some()),
        ("subscription", route.subscription.is_some()),
        ("proxy", route.proxy.is_some()),
        ("rewrite", route.rewrite.is_some()),
        ("request_headers", !route.request_headers.is_empty()),
        ("response_headers", !route.response_headers.is_empty()),
        ("compress", route.compress.is_some()),
        ("error_pages", !route.error_pages.is_empty()),
        ("intercept_errors", route.intercept_errors.is_some()),
        ("max_body_size", route.max_body_size.is_some()),
        ("auth", route.auth.is_some()),
        (
            "timeouts",
            route.timeouts.read.is_some() || route.timeouts.write.is_some(),
        ),
    ]
}

/// The limits and the split count by the client or not at all: there is nothing else to go by.
fn check_keys(at: &dyn Fn(&str) -> String, route: &Route, issues: &mut Vec<Issue>) {
    let known = |key: &LimitKey| matches!(key, LimitKey::ClientIp | LimitKey::Route);
    let limits = [
        (
            "rate_limit.key",
            route.rate_limit.as_ref().map(|limit| limit.key()),
        ),
        (
            "concurrency_limit.key",
            route
                .concurrency_limit
                .as_ref()
                .map(|limit| limit.key.clone()),
        ),
    ];
    for (field, key) in limits {
        if key.is_some_and(|key| !known(&key)) {
            let problem = "connections that are passed on count by \"client_ip\" or \"route\"";
            issues.push(Issue::new(at(field), problem));
        }
    }
    if route
        .split_key
        .as_ref()
        .is_some_and(|key| *key != HashKey::ClientIp)
    {
        let problem = "connections that are passed on can only be told apart by \"client_ip\"";
        issues.push(Issue::new(at("split_key"), problem));
    }
}

/// A route goes by host names only on listeners that learn them, from TLS.
fn check_hosts(
    config: &Config,
    at: &dyn Fn(&str) -> String,
    route: &Route,
    issues: &mut Vec<Issue>,
) {
    if route.r#match.hosts.is_empty() {
        return;
    }
    for name in &route.listeners {
        let Some(listener) = config.listeners.get(name) else {
            continue;
        };
        let learns = match listener.protocol {
            Protocol::Tls => true,
            Protocol::Udp => false,
            Protocol::Http | Protocol::Tcp => listener.tls.is_some(),
            // Reported elsewhere: proxies take no routes.
            _ => true,
        };
        if !learns {
            let problem = format!(
                "listener \"{name}\" learns no host names: that takes protocol \"tls\", or \"tcp\" with tls"
            );
            issues.push(Issue::new(at("match.hosts"), problem));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, errors};

    /// The paths of the problems of the configuration `text`.
    fn problems(text: &str) -> Vec<String> {
        let config: Config = toml::from_str(&format!("version = 1\n{text}")).unwrap();
        errors(&config)
            .into_iter()
            .map(|issue| issue.path)
            .collect()
    }

    /// Listeners of every kind and an upstream.
    const BASE: &str = r#"
        [listeners.web]
        listen = ["127.0.0.1:80"]
        protocol = "http"
        [listeners.db]
        listen = ["127.0.0.1:5432"]
        protocol = "tcp"
        [listeners.sni]
        listen = ["127.0.0.1:443"]
        protocol = "tls"
        [listeners.ended]
        listen = ["127.0.0.1:8443"]
        protocol = "tcp"
        tls = { certificates = ["site"] }
        [certificates.site]
        cert = "a.crt"
        key = "a.key"
        [upstreams.app]
        targets = ["127.0.0.1:9000"]
    "#;

    /// Routes on listeners that pass connections on can go by clients and by the host names of
    /// TLS, limit, split and tell the upstream about the client.
    #[test]
    fn takes_settings_without_http() {
        let routes = r#"
            [routes.db]
            listeners = ["db"]
            match = { client_ips = ["10.0.0.0/8"] }
            upstream = "app"
            proxy_protocol = "v2"
            timeouts = { idle = "1h" }
            rate_limit = { requests = 10, per = "1s" }
            concurrency_limit = { requests = 5, key = "client_ip" }
            bandwidth_limit = { rate = "1MiB" }
            access = { deny = ["10.0.0.1"] }
            [routes.host]
            listeners = ["sni", "ended"]
            match = { hosts = ["a.example.com", "*.b.example.com"] }
            split = [{ upstream = "app", weight = 1 }]
            split_key = "client_ip"
        "#;
        assert_eq!(problems(&format!("{BASE}{routes}")), Vec::<String>::new());
    }

    /// Settings that need HTTP are refused there, those for passed connections on HTTP routes,
    /// and a route is on one kind of listener.
    #[test]
    fn refuses_settings_of_the_other_kind() {
        let routes = r#"
            [routes.answers]
            listeners = ["db"]
            respond = { status = 200 }
            [routes.both]
            listeners = ["web", "db"]
            upstream = "app"
            [routes.chat]
            listeners = ["db"]
            proxy = "chat"
            [listeners.chat]
            protocol = "trojan"
            [routes.db]
            listeners = ["db"]
            match = { hosts = ["a.example.com"], paths = ["/"], methods = ["GET"], headers = { A = true }, query = { b = true } }
            upstream = "app"
            rewrite = { add_prefix = "/a" }
            request_headers = { remove = ["A"] }
            response_headers = { remove = ["A"] }
            compress = false
            intercept_errors = false
            error_pages = { 404 = "a.html" }
            max_body_size = "1B"
            auth = { basic = true }
            timeouts = { read = "1s" }
            rate_limit = { requests = 1, per = "1s", key = { header = "A" } }
            concurrency_limit = { requests = 1, key = "consumer" }
            [routes.split]
            listeners = ["sni"]
            split = [{ upstream = "app", weight = 1 }]
            split_key = "uri"
            [routes.web]
            upstream = "app"
            proxy_protocol = "v1"
            timeouts = { idle = "1s" }
        "#;
        let expected = [
            "routes.answers.respond",
            "routes.both.listeners",
            "routes.chat.proxy",
            "routes.db.match.paths",
            "routes.db.match.methods",
            "routes.db.match.headers",
            "routes.db.match.query",
            "routes.db.rewrite",
            "routes.db.request_headers",
            "routes.db.response_headers",
            "routes.db.compress",
            "routes.db.error_pages",
            "routes.db.intercept_errors",
            "routes.db.max_body_size",
            "routes.db.auth",
            "routes.db.timeouts",
            "routes.db.rate_limit.key",
            "routes.db.concurrency_limit.key",
            "routes.db.match.hosts",
            "routes.split.split_key",
            "routes.web.proxy_protocol",
            "routes.web.timeouts.idle",
        ];
        assert_eq!(problems(&format!("{BASE}{routes}")), expected);
    }

    /// TCP and UDP have ports of their own, and a route can be on listeners of both, such as for
    /// DNS; datagrams go to addresses only, without TLS, and are told the client in version 2.
    #[test]
    fn checks_datagrams() {
        let dns = r#"
            [listeners.dns]
            listen = ["127.0.0.1:53"]
            protocol = "udp"
            max_connections = 1000
            access = { deny = ["10.0.0.1"] }
            [listeners.dns-tcp]
            listen = ["127.0.0.1:53"]
            protocol = "tcp"
            [routes.dns]
            listeners = ["dns", "dns-tcp"]
            upstream = "app"
            responses = 1
            proxy_protocol = "v2"
        "#;
        assert_eq!(problems(&format!("{BASE}{dns}")), Vec::<String>::new());
        let broken = r#"
            [listeners.dns]
            listen = ["127.0.0.1:53", "0.0.0.0:53"]
            protocol = "udp"
            tls = { certificates = ["site"] }
            trusted_proxies = ["10.0.0.0/8"]
            proxy_protocol = false
            [routes.dns]
            listeners = ["dns"]
            match = { hosts = ["a.example.com"] }
            split = [{ upstream = "secure", weight = 1 }, { upstream = "unix", weight = 1 }]
            proxy_protocol = "v1"
            [routes.tcp]
            listeners = ["db"]
            upstream = "unix"
            responses = 1
            [routes.web]
            upstream = "unix"
            responses = 1
            [upstreams.secure]
            targets = ["127.0.0.1:1"]
            tls = {}
            [upstreams.unix]
            targets = ["unix:/a.sock"]
        "#;
        let expected = [
            "listeners.dns.tls",
            "listeners.dns.trusted_proxies",
            "listeners.dns.proxy_protocol",
            "listeners.dns.listen[1]",
            "routes.dns.match.hosts",
            "routes.dns.proxy_protocol",
            "routes.dns.split[0].upstream",
            "routes.dns.split[1].upstream",
            "routes.tcp.responses",
            "routes.web.responses",
        ];
        assert_eq!(problems(&format!("{BASE}{broken}")), expected);
    }

    /// Listeners that pass connections on have no HTTP settings, TLS is either passed on or
    /// ended, and application protocols are for connections that are passed on decrypted.
    #[test]
    fn checks_listeners() {
        let listeners = r#"
            [listeners.odd]
            listen = ["127.0.0.1:1"]
            protocol = "tcp"
            http = { h2c = true }
            [listeners.twice]
            listen = ["127.0.0.1:2"]
            protocol = "tls"
            tls = { certificates = ["site"] }
            [listeners.grpc]
            listen = ["127.0.0.1:3"]
            protocol = "tcp"
            tls = { certificates = ["site"], alpn = ["h2", ""] }
            [listeners.https]
            listen = ["127.0.0.1:4"]
            protocol = "http"
            tls = { certificates = ["site"], alpn = ["h2"] }
        "#;
        assert_eq!(
            problems(&format!("{BASE}{listeners}")),
            [
                "listeners.grpc.tls.alpn[1]",
                "listeners.https.tls.alpn[0]",
                "listeners.odd.http",
                "listeners.twice.tls",
            ]
        );
    }
}
