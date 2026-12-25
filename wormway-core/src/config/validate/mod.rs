//! Rules that span fields. Each check appends to a list, so one run reports every problem.

mod outbounds;
mod passed_on;
mod proxies;
mod shares;
mod tunnels;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::http::{is_header_value, is_token};
use super::upstream::is_host_name;
use super::{
    AccessLogFormat, AcmeChallenge, ApiKeyHash, Balance, Config, ConfigSource, Duration, Files,
    HashKey, HeaderName, HeaderRules, HealthCheckKind, Issue, LimitKey, Name, PathPattern,
    Placeholder, Protocol, Redirect, Rewrite, Route, Rule, Secret, Target, TargetAddress, Template,
    TextRegex, Transport, Upstream, UpstreamProtocol, UpstreamTls, ValueCondition,
};
use crate::routing::{is_hidden, normalize_path};

/// Headers that frame a message or belong to one connection: routes may not change them.
const MANAGED_HEADERS: [&str; 8] = [
    "connection",
    "content-length",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Why routes may not change those headers.
const MANAGED_PROBLEM: &str =
    "cannot be changed: it frames the message or belongs to the connection";

/// Returns every rule violation in `config`.
pub(super) fn errors(config: &Config) -> Vec<Issue> {
    let mut issues = Vec::new();
    check_access_log(config, &mut issues);
    check_listeners(config, &mut issues);
    check_address_conflicts(config, &mut issues);
    check_routes(config, &mut issues);
    check_upstreams(config, &mut issues);
    outbounds::check_outbounds(config, &mut issues);
    tunnels::check_tunnels(config, &mut issues);
    check_acme(config, &mut issues);
    check_certificates(config, &mut issues);
    check_consumers(config, &mut issues);
    check_jwt(config, &mut issues);
    proxies::check_rules(config, &mut issues);
    issues
}

/// Headers are listed only for lines that take them: those of JSON.
fn check_access_log(config: &Config, issues: &mut Vec<Issue>) {
    let Some(access) = &config.log.access else {
        return;
    };
    if access.format == AccessLogFormat::Json {
        return;
    }
    for (field, headers, example) in [
        ("request_headers", &access.request_headers, "{header.NAME}"),
        (
            "response_headers",
            &access.response_headers,
            "{response_header.NAME}",
        ),
    ] {
        if !headers.is_empty() {
            issues.push(Issue::new(
                format!("log.access.{field}"),
                format!("only for format \"json\"; a line of its own names them as {example}"),
            ));
        }
    }
}

/// Returns settings that are accepted but have no effect.
pub(super) fn warnings(config: &Config) -> Vec<Issue> {
    if config.config.source != ConfigSource::Db {
        return Vec::new();
    }
    let tables = [
        ("listeners", config.listeners.is_empty()),
        ("routes", config.routes.is_empty()),
        ("upstreams", config.upstreams.is_empty()),
        ("outbounds", config.outbounds.is_empty()),
        ("certificates", config.certificates.is_empty()),
        ("consumers", config.consumers.is_empty()),
        ("jwt", config.jwt.is_empty()),
        ("rules", config.rules.is_empty()),
        ("tunnels", config.tunnels.is_empty()),
    ];
    tables
        .into_iter()
        .filter(|(_, empty)| !empty)
        .map(|(path, _)| {
            Issue::new(
                path,
                "ignored because config.source is \"db\": dynamic settings come from the database",
            )
        })
        .collect()
}

/// The ACME directory is one of Let's Encrypt or an HTTPS URL, and the email an address.
fn check_acme(config: &Config, issues: &mut Vec<Issue>) {
    let acme = &config.acme;
    let known = ["letsencrypt", "letsencrypt-staging"].contains(&acme.directory.as_str());
    if !known && !acme.directory.starts_with("https://") {
        issues.push(Issue::new(
            "acme.directory",
            "must be \"letsencrypt\", \"letsencrypt-staging\" or an https:// URL",
        ));
    }
    if let Some(email) = &acme.email
        && (!email.contains('@') || email.contains(char::is_whitespace))
    {
        issues.push(Issue::new("acme.email", "must be an email address"));
    }
}

/// Each certificate comes from files or through ACME, and its ACME settings fit together:
/// host names that a certificate authority accepts, each once, wildcards and a DNS provider
/// only with `dns-01`, which needs one.
fn check_certificates(config: &Config, issues: &mut Vec<Issue>) {
    for (name, certificate) in &config.certificates {
        let at = |field: &str| format!("certificates.{name}{field}");
        match (&certificate.acme, &certificate.cert, &certificate.key) {
            (Some(_), None, None) | (None, Some(_), Some(_)) => {}
            (Some(_), _, _) => issues.push(Issue::new(at(""), "set either cert and key, or acme")),
            (None, _, _) => issues.push(Issue::new(at(""), "set cert and key, or acme")),
        }
        let Some(acme) = &certificate.acme else {
            continue;
        };
        if acme.domains.is_empty() {
            issues.push(Issue::new(
                at(".acme.domains"),
                "must list at least one host name",
            ));
        }
        let mut seen = HashSet::new();
        for (index, domain) in acme.domains.iter().enumerate() {
            let at = at(&format!(".acme.domains[{index}]"));
            let host = domain.wildcard_suffix().unwrap_or(domain.as_str());
            if !is_host_name(host) || !host.contains('.') {
                issues.push(Issue::new(
                    &at,
                    "must be a host name with a dot, such as example.com, not an IP address",
                ));
            }
            if domain.wildcard_suffix().is_some() && acme.challenge != AcmeChallenge::Dns01 {
                issues.push(Issue::new(
                    &at,
                    "wildcard names need challenge = \"dns-01\"",
                ));
            }
            if !seen.insert(domain.as_str()) {
                issues.push(Issue::new(&at, "listed twice"));
            }
        }
        match (acme.challenge, &acme.dns) {
            (AcmeChallenge::Dns01, None) => issues.push(Issue::new(
                at(".acme.dns"),
                "needed by challenge = \"dns-01\"",
            )),
            (AcmeChallenge::Http01, Some(_)) => issues.push(Issue::new(
                at(".acme.dns"),
                "only for challenge = \"dns-01\"",
            )),
            _ => {}
        }
    }
}

/// Each password, each UUID and each API key belongs to one consumer, listed once, and limits
/// leave something.
fn check_consumers(config: &Config, issues: &mut Vec<Issue>) {
    let mut owners: HashMap<&ApiKeyHash, &Name> = HashMap::new();
    let (mut passwords, mut uuids) = (HashMap::new(), HashMap::new());
    for (name, consumer) in &config.consumers {
        if consumer.password.is_some() && consumer.password_hash.is_some() {
            let problem = "set either password or password_hash";
            issues.push(Issue::new(format!("consumers.{name}.password"), problem));
        }
        // Those that are somewhere else are compared once they are read.
        if let Some(Secret::Text(text)) = &consumer.password {
            let at = format!("consumers.{name}.password");
            if text.is_empty() {
                issues.push(Issue::new(at, "must not be empty"));
            } else if let Some(owner) = passwords.insert(text, name) {
                issues.push(Issue::new(at, format!("also that of consumer \"{owner}\"")));
            }
        }
        if let Some(uuid) = &consumer.uuid
            && let Some(owner) = uuids.insert(uuid, name)
        {
            let problem = format!("also that of consumer \"{owner}\"");
            issues.push(Issue::new(format!("consumers.{name}.uuid"), problem));
        }
        for (field, size) in [
            ("limits.bandwidth", consumer.limits.bandwidth),
            ("quota.traffic", consumer.quota.map(|quota| quota.traffic)),
        ] {
            if size.is_some_and(|size| size.bytes() == 0) {
                let problem = "must be more than 0: enabled = false turns a consumer off";
                issues.push(Issue::new(format!("consumers.{name}.{field}"), problem));
            }
        }
        for (i, key) in consumer.api_keys.iter().enumerate() {
            let at = format!("consumers.{name}.api_keys[{i}]");
            match owners.get(key) {
                Some(&owner) if owner == name => issues.push(Issue::new(at, "listed twice")),
                Some(owner) => issues.push(Issue::new(
                    at,
                    format!("also a key of consumer \"{owner}\""),
                )),
                None => {
                    owners.insert(key, name);
                }
            }
        }
    }
}

/// The key of each JWT setting fits its algorithm: a shared secret for the HS algorithms, a
/// public key for the others; and the consumer comes from a named claim.
fn check_jwt(config: &Config, issues: &mut Vec<Issue>) {
    for (name, jwt) in &config.jwt {
        let at = |field: &str| format!("jwt.{name}.{field}");
        let (hmac, key_pairs) = ("the HS algorithms", "the RS, PS, ES and EdDSA algorithms");
        if jwt.algorithm.is_hmac() {
            if jwt.secret.is_none() {
                issues.push(Issue::new(at("secret"), format!("needed by {hmac}")));
            }
            if jwt.public_key.is_some() {
                issues.push(Issue::new(
                    at("public_key"),
                    format!("only for {key_pairs}"),
                ));
            }
        } else {
            if jwt.public_key.is_none() {
                issues.push(Issue::new(
                    at("public_key"),
                    format!("needed by {key_pairs}"),
                ));
            }
            if jwt.secret.is_some() {
                issues.push(Issue::new(at("secret"), format!("only for {hmac}")));
            }
        }
        if jwt.consumer_claim().is_empty() {
            issues.push(Issue::new(at("consumer_claim"), "must not be empty"));
        }
    }
}

/// Each listener has an address, unless its clients can come in through routes, says whom it trusts
/// if it reads client addresses from proxies, and its TLS settings name existing certificates.
fn check_listeners(config: &Config, issues: &mut Vec<Issue>) {
    for (name, listener) in &config.listeners {
        if listener.listen.is_empty() {
            proxies::check_without_address(name, listener, issues);
        }
        check_timeouts(
            &format!("listeners.{name}.http"),
            [
                ("body_timeout", listener.http.body_timeout),
                ("send_timeout", listener.http.send_timeout),
            ],
            issues,
        );
        if listener.trusted_proxies.is_empty() {
            // Otherwise anyone who can connect could claim any address.
            let needs = "needs trusted_proxies, the networks of the proxies to believe";
            if listener.proxy_protocol() {
                let at = format!("listeners.{name}.proxy_protocol");
                issues.push(Issue::new(at, needs));
            }
            if listener.http.client_ip_header.is_some() {
                let at = format!("listeners.{name}.http.client_ip_header");
                issues.push(Issue::new(at, needs));
            }
        }
        passed_on::check_listener(name, listener, issues);
        proxies::check_listener(config, name, listener, issues);
        shares::check_listener(name, listener, issues);
        tunnels::check_listener(name, listener, issues);
        let Some(tls) = &listener.tls else { continue };
        if listener.http.h2c() {
            issues.push(Issue::new(
                format!("listeners.{name}.http.h2c"),
                "only for listeners without TLS, which agree on HTTP/2 during the handshake",
            ));
        }
        if let Some(client_auth) = &tls.client_auth
            && client_auth.ca.as_os_str().is_empty()
        {
            issues.push(Issue::new(
                format!("listeners.{name}.tls.client_auth.ca"),
                "must not be empty",
            ));
        }
        if tls.certificates.is_empty() {
            issues.push(Issue::new(
                format!("listeners.{name}.tls.certificates"),
                "must list at least one certificate",
            ));
        }
        for (i, certificate) in tls.certificates.iter().enumerate() {
            if !config.certificates.contains_key(certificate) {
                issues.push(Issue::new(
                    format!("listeners.{name}.tls.certificates[{i}]"),
                    format!("unknown certificate \"{certificate}\""),
                ));
            }
        }
    }
}

/// No two sockets of the process, listeners and the Admin API included, claim the same address.
/// TCP and UDP have ports of their own.
fn check_address_conflicts(config: &Config, issues: &mut Vec<Issue>) {
    // Addresses checked so far, with the path of the setting that claims each one and what it
    // is for.
    let admin = config.admin.listen;
    let mut claimed = vec![("admin.listen".to_owned(), admin, &[Transport::Tcp][..])];
    for (name, listener) in &config.listeners {
        let transports = listener.transports();
        for (i, addr) in listener.listen.iter().enumerate() {
            let path = format!("listeners.{name}.listen[{i}]");
            let other = claimed.iter().find(|(_, taken, by)| {
                by.iter().any(|transport| transports.contains(transport)) && overlaps(taken, addr)
            });
            if let Some((other, taken, _)) = other {
                issues.push(Issue::new(
                    &path,
                    format!("{addr} overlaps {other} ({taken})"),
                ));
            }
            claimed.push((path, *addr, transports));
        }
    }
}

/// Each route names existing listeners, can match, does exactly one thing, and changes only what
/// it may.
fn check_routes(config: &Config, issues: &mut Vec<Issue>) {
    for (name, route) in &config.routes {
        for (i, listener) in route.listeners.iter().enumerate() {
            let problem = match config.listeners.get(listener) {
                None => format!("unknown listener \"{listener}\""),
                Some(known) if known.protocol.is_proxy() => {
                    format!(
                        "listener \"{listener}\" is a proxy, which goes by rules, not by routes"
                    )
                }
                Some(known) if known.protocol == Protocol::Tunnel => {
                    format!("listener \"{listener}\" is for tunnels, which take no routes")
                }
                Some(_) => continue,
            };
            issues.push(Issue::new(format!("routes.{name}.listeners[{i}]"), problem));
        }
        for (i, pattern) in route.r#match.paths.iter().enumerate() {
            let problem = match pattern {
                PathPattern::Prefix(path) => path_problem(path, false),
                PathPattern::Exact(path) => path_problem(path, true),
                PathPattern::Regex(_) => None,
            };
            if let Some(problem) = problem {
                issues.push(Issue::new(
                    format!("routes.{name}.match.paths[{i}]"),
                    problem,
                ));
            }
        }
        for (header, condition) in &route.r#match.headers {
            if let ValueCondition::Equals(value) = condition
                && !is_header_value(value)
            {
                issues.push(Issue::new(
                    format!("routes.{name}.match.headers.{header}"),
                    "never matches: header values hold visible ASCII characters, spaces and tabs",
                ));
            }
        }
        passed_on::check_route(config, name, route, issues);
        check_action(config, name, route, issues);
        check_modifiers(name, route, issues);
        check_limits(name, route, issues);
        check_auth(config, name, route, issues);
    }
}

/// The authentication of the route takes credentials in at least one way, names existing JWT
/// settings and an existing authentication service, asks for certificates that its listeners
/// ask for, and lets through consumers that can authenticate: without others, only those of
/// the configuration can.
fn check_auth(config: &Config, name: &Name, route: &Route, issues: &mut Vec<Issue>) {
    let Some(auth) = &route.auth else {
        return;
    };
    let at = format!("routes.{name}.auth");
    if !auth.basic() && auth.api_key_header().is_none() && !auth.has_outside_consumers() {
        issues.push(Issue::new(
            &at,
            "set at least one of basic, api_key, jwt, certificate and forward",
        ));
    }
    if let Some(jwt) = &auth.jwt
        && !config.jwt.contains_key(jwt)
    {
        issues.push(Issue::new(
            format!("{at}.jwt"),
            format!("unknown jwt \"{jwt}\""),
        ));
    }
    if auth.certificate() {
        for (listener, settings) in &config.listeners {
            let asks = settings
                .tls
                .as_ref()
                .is_some_and(|tls| tls.client_auth.is_some());
            if route.is_on(listener, settings) && !asks {
                issues.push(Issue::new(
                    format!("{at}.certificate"),
                    format!("listener \"{listener}\" does not ask for certificates: set its tls.client_auth, or leave it out of listeners"),
                ));
            }
        }
    }
    if let Some(forward) = &auth.forward {
        let at = format!("{at}.forward");
        if !config.upstreams.contains_key(&forward.upstream) {
            issues.push(Issue::new(
                format!("{at}.upstream"),
                format!("unknown upstream \"{}\"", forward.upstream),
            ));
        }
        if !is_request_path(&forward.path) {
            issues.push(Issue::new(
                format!("{at}.path"),
                "must start with \"/\" and hold only visible ASCII characters other than \"#\"",
            ));
        }
        if !auth.consumers.is_empty() && forward.consumer_header.is_none() {
            issues.push(Issue::new(
                format!("{at}.consumer_header"),
                "needed by consumers: without it, the service tells no consumer that may pass",
            ));
        }
        for (i, header) in forward.copy_headers.iter().enumerate() {
            if is_managed(header) {
                issues.push(Issue::new(
                    format!("{at}.copy_headers[{i}]"),
                    MANAGED_PROBLEM,
                ));
            }
        }
    }
    if !auth.has_outside_consumers() {
        for (i, consumer) in auth.consumers.iter().enumerate() {
            if !config.consumers.contains_key(consumer.as_str()) {
                issues.push(Issue::new(
                    format!("{at}.consumers[{i}]"),
                    format!("unknown consumer \"{consumer}\""),
                ));
            }
        }
    }
}

/// Whether header `name` frames a message or belongs to one connection.
fn is_managed(name: &HeaderName) -> bool {
    MANAGED_HEADERS
        .iter()
        .any(|managed| name.as_str().eq_ignore_ascii_case(managed))
}

/// The limits of the route let some requests through, and the body size limit comes with an
/// upstream, which reads the body.
fn check_limits(name: &Name, route: &Route, issues: &mut Vec<Issue>) {
    if let Some(limit) = &route.rate_limit {
        let at = format!("routes.{name}.rate_limit");
        if limit.requests == 0 {
            issues.push(Issue::new(format!("{at}.requests"), "must be at least 1"));
        }
        if limit.per.get().is_zero() {
            issues.push(Issue::new(format!("{at}.per"), "must be longer than 0s"));
        }
        if limit.burst == Some(0) {
            issues.push(Issue::new(format!("{at}.burst"), "must be at least 1"));
        }
        check_limit_key(&at, &limit.key(), route, issues);
    }
    if let Some(limit) = &route.concurrency_limit {
        let at = format!("routes.{name}.concurrency_limit");
        if limit.requests == 0 {
            issues.push(Issue::new(&at, "must be at least 1"));
        }
        check_limit_key(&at, &limit.key, route, issues);
    }
    if let Some(limit) = &route.bandwidth_limit
        && limit.rate.bytes() == 0
    {
        let at = format!("routes.{name}.bandwidth_limit.rate");
        issues.push(Issue::new(at, "must be at least 1B"));
    }
    if let Some(size) = route.max_body_size {
        let at = format!("routes.{name}.max_body_size");
        if !route.forwards() {
            issues.push(Issue::new(&at, "only for routes with an upstream"));
        }
        if size.bytes() == 0 {
            issues.push(Issue::new(&at, "must be at least 1B"));
        }
    }
}

/// The key of the limit at `at` is there to count by.
fn check_limit_key(at: &str, key: &LimitKey, route: &Route, issues: &mut Vec<Issue>) {
    if *key == LimitKey::Consumer && route.auth.is_none() {
        issues.push(Issue::new(
            format!("{at}.key"),
            "\"consumer\" needs auth on the route",
        ));
    }
}

/// The route does exactly one thing, and that thing is sound.
fn check_action(config: &Config, name: &Name, route: &Route, issues: &mut Vec<Issue>) {
    let actions = [
        route.upstream.is_some(),
        !route.split.is_empty(),
        route.redirect.is_some(),
        route.respond.is_some(),
        route.files.is_some(),
        route.subscription.is_some(),
        route.proxy.is_some(),
    ];
    match actions.into_iter().filter(|set| *set).count() {
        0 => issues.push(Issue::new(
            format!("routes.{name}"),
            "set one of upstream, split, redirect, respond, files, subscription and proxy",
        )),
        1 => {}
        _ => issues.push(Issue::new(
            format!("routes.{name}"),
            "set only one of upstream, split, redirect, respond, files, subscription and proxy",
        )),
    }
    if let Some(upstream) = &route.upstream
        && !config.upstreams.contains_key(upstream)
    {
        issues.push(Issue::new(
            format!("routes.{name}.upstream"),
            format!("unknown upstream \"{upstream}\""),
        ));
    }
    for (i, part) in route.split.iter().enumerate() {
        if !config.upstreams.contains_key(&part.upstream) {
            issues.push(Issue::new(
                format!("routes.{name}.split[{i}].upstream"),
                format!("unknown upstream \"{}\"", part.upstream),
            ));
        }
    }
    if !route.split.is_empty() && route.split.iter().all(|part| part.weight == 0) {
        issues.push(Issue::new(
            format!("routes.{name}.split"),
            "must have an upstream with a weight above 0",
        ));
    }
    if let Some(key) = &route.split_key {
        let at = format!("routes.{name}.split_key");
        if route.split.is_empty() {
            issues.push(Issue::new(&at, "only for routes with split"));
        }
        check_hash_key(&at, key, issues);
    }
    if let Some(redirect) = &route.redirect {
        let at = format!("routes.{name}.redirect.to");
        check_template(&at, redirect.target(), route, None, issues);
        if !Redirect::STATUSES.contains(&redirect.status()) {
            issues.push(Issue::new(
                format!("routes.{name}.redirect.status"),
                "must be 301, 302, 303, 307 or 308",
            ));
        }
    }
    if let Some(respond) = &route.respond {
        if !(200..=599).contains(&respond.status) {
            issues.push(Issue::new(
                format!("routes.{name}.respond.status"),
                "must be between 200 and 599",
            ));
        } else if matches!(respond.status, 204 | 304) && !respond.body.is_empty() {
            issues.push(Issue::new(
                format!("routes.{name}.respond.body"),
                "must be empty for status 204 and 304",
            ));
        }
        let at = format!("routes.{name}.respond.body");
        check_template(&at, parse_template(&respond.body), route, None, issues);
    }
    if let Some(files) = &route.files {
        check_files(name, files, issues);
    }
    shares::check_subscription(config, name, route, issues);
    proxies::check_route(config, name, route, issues);
}

/// The files of a route come from a directory, with index files that are plain file names, and
/// with at most one of a fallback and a page for 404, each the path of a file.
fn check_files(name: &Name, files: &Files, issues: &mut Vec<Issue>) {
    let at = format!("routes.{name}.files");
    if files.root.as_os_str().is_empty() {
        issues.push(Issue::new(format!("{at}.root"), "must not be empty"));
    }
    for (i, index) in files.index.iter().flatten().enumerate() {
        if index.is_empty() || index.contains('/') || index.starts_with('.') {
            issues.push(Issue::new(
                format!("{at}.index[{i}]"),
                "must be a file name, without \"/\", that does not start with \".\"",
            ));
        }
    }
    for (i, extension) in files.extensions.iter().enumerate() {
        if extension.is_empty() || extension.contains(['/', '\0']) || extension.starts_with('.') {
            issues.push(Issue::new(
                format!("{at}.extensions[{i}]"),
                "must be the end of a file name after its \".\", such as \"html\"",
            ));
        }
    }
    for (field, path) in [
        ("fallback", &files.fallback),
        ("not_found", &files.not_found),
    ] {
        if let Some(problem) = path.as_deref().and_then(file_path_problem) {
            issues.push(Issue::new(format!("{at}.{field}"), problem));
        }
    }
    if files.fallback.is_some() && files.not_found.is_some() {
        issues.push(Issue::new(at, "set only one of fallback and not_found"));
    }
}

/// Returns why `path` cannot name a file under the root of a route, if it cannot.
fn file_path_problem(path: &str) -> Option<&'static str> {
    if !path.starts_with('/') || path.ends_with('/') {
        return Some("must start with \"/\" and name a file, so not end with \"/\"");
    }
    if *normalize_path(path.as_bytes()) != *path.as_bytes() {
        return Some("must be written without %XX, \".\" or \"..\" segments and repeated slashes");
    }
    if is_hidden(path.as_bytes()) {
        return Some("must not have a segment that starts with \".\": those files are never sent");
    }
    None
}

/// Parses `text`, which may hold placeholders, or tells what is wrong with it.
fn parse_template(text: &str) -> Result<Template, String> {
    text.parse().map_err(|error| format!("{error}"))
}

/// The template of the setting at `at` is sound, and the groups it names are there: numbers in
/// `own`, the regular expression next to it, if it has one, and otherwise, like names, in a
/// regular expression among the paths of `route`.
fn check_template(
    at: &str,
    template: Result<Template, String>,
    route: &Route,
    own: Option<&TextRegex>,
    issues: &mut Vec<Issue>,
) {
    let template = match template {
        Ok(template) => template,
        Err(problem) => {
            issues.push(Issue::new(at, problem));
            return;
        }
    };
    for placeholder in template.placeholders() {
        let known: &dyn Fn(&TextRegex) -> bool = match placeholder {
            Placeholder::Group(group) => &|regex| regex.has_group(*group),
            Placeholder::PathGroup(name) => &|regex| regex.has_group_named(name),
            _ => continue,
        };
        let problem = match (placeholder, own) {
            (Placeholder::Group(_), Some(regex)) => {
                (!known(regex)).then(|| format!("{placeholder} is not a group of regex"))
            }
            _ => (!route.r#match.path_regexes().any(known)).then(|| {
                format!("{placeholder} is not a group of a regular expression in match.paths")
            }),
        };
        if let Some(problem) = problem {
            issues.push(Issue::new(at, problem));
        }
    }
}

/// The rewrite and the header rules of the route are sound, the rewrite comes with an upstream
/// or files, and the changes to upstream requests come with an upstream.
fn check_modifiers(name: &Name, route: &Route, issues: &mut Vec<Issue>) {
    let only_upstream = "only for routes with an upstream";
    if let Some(rewrite) = &route.rewrite {
        let at = format!("routes.{name}.rewrite");
        if !route.forwards() && route.files.is_none() {
            issues.push(Issue::new(&at, "only for routes with an upstream or files"));
        }
        check_new_path(&at, rewrite, route, issues);
        // The prefix to strip is compared with the normalized path, as a path condition is.
        if let Some(prefix) = &rewrite.strip_prefix
            && let Some(problem) = path_problem(prefix, false)
        {
            issues.push(Issue::new(format!("{at}.strip_prefix"), problem));
        }
        if let Some(prefix) = &rewrite.add_prefix
            && !prefix.starts_with('/')
        {
            issues.push(Issue::new(
                format!("{at}.add_prefix"),
                "must start with \"/\"",
            ));
        }
    }
    let request_headers = format!("routes.{name}.request_headers");
    if !route.forwards() && !route.request_headers.is_empty() {
        issues.push(Issue::new(&request_headers, only_upstream));
    }
    check_header_rules(&request_headers, &route.request_headers, route, issues);
    check_header_rules(
        &format!("routes.{name}.response_headers"),
        &route.response_headers,
        route,
        issues,
    );
    if !route.forwards() && route.intercept_errors.is_some() {
        let at = format!("routes.{name}.intercept_errors");
        issues.push(Issue::new(at, only_upstream));
    }
    let timeouts = format!("routes.{name}.timeouts");
    if !route.forwards() && !route.timeouts.is_default() {
        issues.push(Issue::new(&timeouts, only_upstream));
    }
    check_timeouts(
        &timeouts,
        [
            ("read", route.timeouts.read),
            ("write", route.timeouts.write),
            ("idle", route.timeouts.idle),
        ],
        issues,
    );
}

/// `rewrite`, the setting of `route` at `at`, changes the prefix of the path or sets a new path,
/// not both, and the new path is sound.
fn check_new_path(at: &str, rewrite: &Rewrite, route: &Route, issues: &mut Vec<Issue>) {
    let prefixes = rewrite.strip_prefix.is_some() || rewrite.add_prefix.is_some();
    match rewrite.template() {
        None if !prefixes => {
            let problem = "set strip_prefix, add_prefix or both, or path";
            issues.push(Issue::new(at, problem));
        }
        Some(_) if prefixes => {
            let problem = "set either path, or strip_prefix and add_prefix";
            issues.push(Issue::new(at, problem));
        }
        _ => {}
    }
    if let Some(template) = rewrite.template() {
        check_template(&format!("{at}.path"), template, route, None, issues);
    }
}

/// Each time limit that is set is longer than zero.
fn check_timeouts<const N: usize>(
    at: &str,
    timeouts: [(&str, Option<Duration>); N],
    issues: &mut Vec<Issue>,
) {
    for (field, timeout) in timeouts {
        if timeout.is_some_and(|timeout| timeout.get().is_zero()) {
            issues.push(Issue::new(
                format!("{at}.{field}"),
                "must be longer than 0s",
            ));
        }
    }
}

/// The rules leave alone the headers that frame the message or belong to the connection, and
/// the placeholders in their values are sound.
fn check_header_rules(at: &str, rules: &HeaderRules, route: &Route, issues: &mut Vec<Issue>) {
    let problem = MANAGED_PROBLEM;
    for (i, name) in rules.remove.iter().enumerate() {
        if is_managed(name) {
            issues.push(Issue::new(format!("{at}.remove[{i}]"), problem));
        }
    }
    for (name, replace) in &rules.replace {
        let at = format!("{at}.replace.{name}");
        if is_managed(name) {
            issues.push(Issue::new(&at, problem));
        }
        let with = parse_template(replace.with.as_str());
        check_template(
            &format!("{at}.with"),
            with,
            route,
            Some(&replace.regex),
            issues,
        );
    }
    for (field, values) in [("set", &rules.set), ("add", &rules.add)] {
        for (name, value) in values {
            let at = format!("{at}.{field}.{name}");
            if is_managed(name) {
                issues.push(Issue::new(&at, problem));
            }
            check_template(&at, parse_template(value.as_str()), route, None, issues);
        }
    }
}

/// Returns why a prefix, or an exact path if `exact`, can never match, if it cannot: request
/// paths start with "/" and are compared after normalization, so they must be in normal form.
fn path_problem(path: &str, exact: bool) -> Option<String> {
    if !path.starts_with('/') {
        return Some("must start with \"/\"".to_owned());
    }
    // A prefix may end in the middle of a segment, such as "/." for "/.well-known/": a letter
    // after it keeps that part from reading as a "." or ".." segment.
    let written = if exact {
        path.to_owned()
    } else {
        format!("{path}x")
    };
    let normal = normalize_path(written.as_bytes());
    if *normal == *written.as_bytes() {
        return None;
    }
    let normal = String::from_utf8_lossy(&normal);
    let suggestion = if exact {
        &normal
    } else {
        normal.strip_suffix('x').unwrap_or(&normal)
    };
    Some(format!(
        "never matches: request paths are compared after decoding %XX, removing \".\" and \"..\" \
         segments and merging slashes, so write \"{suggestion}\""
    ))
}

/// Each upstream has targets, each listed once and with a weight in range, and sound balancing,
/// time limits and retries.
fn check_upstreams(config: &Config, issues: &mut Vec<Issue>) {
    for (name, upstream) in &config.upstreams {
        if upstream.targets.is_empty() {
            issues.push(Issue::new(
                format!("upstreams.{name}.targets"),
                "must list at least one target",
            ));
        }
        let mut seen = HashSet::new();
        for (i, target) in upstream.targets.iter().enumerate() {
            if !seen.insert(&target.address) {
                issues.push(Issue::new(
                    format!("upstreams.{name}.targets[{i}]"),
                    format!("{} is listed twice", target.address),
                ));
            }
            if !(1..=Target::MAX_WEIGHT).contains(&target.weight) {
                issues.push(Issue::new(
                    format!("upstreams.{name}.targets[{i}].weight"),
                    format!("must be between 1 and {}", Target::MAX_WEIGHT),
                ));
            }
            if target.concurrency_limit == Some(0) {
                issues.push(Issue::new(
                    format!("upstreams.{name}.targets[{i}].concurrency_limit"),
                    "must be at least 1",
                ));
            }
        }
        if !upstream.targets.is_empty() && upstream.targets.iter().all(|target| target.backup) {
            issues.push(Issue::new(
                format!("upstreams.{name}.targets"),
                "must have a target that is not a backup",
            ));
        }
        for (i, status) in upstream.retry_on_status.iter().enumerate() {
            if !(400..=599).contains(status) {
                issues.push(Issue::new(
                    format!("upstreams.{name}.retry_on_status[{i}]"),
                    "must be between 400 and 599",
                ));
            }
        }
        check_bind(&format!("upstreams.{name}"), &upstream.bind, issues);
        check_upstream_outbound(config, name, upstream, issues);
        check_balancing(name, upstream, issues);
        let timeouts = &upstream.timeouts;
        check_timeouts(
            &format!("upstreams.{name}.timeouts"),
            [
                ("connect", timeouts.connect),
                ("read", timeouts.read),
                ("write", timeouts.write),
                ("idle", timeouts.idle),
            ],
            issues,
        );
        if upstream.retries() > Upstream::MAX_RETRIES {
            issues.push(Issue::new(
                format!("upstreams.{name}.retries"),
                format!("must be at most {}", Upstream::MAX_RETRIES),
            ));
        }
        check_upstream_tls(name, upstream, issues);
        check_health(name, upstream, issues);
    }
}

/// The addresses `bind` in the settings at `at` can be some of this machine.
fn check_bind(at: &str, bind: &[IpAddr], issues: &mut Vec<Issue>) {
    for (i, address) in bind.iter().enumerate() {
        if address.is_unspecified() || address.is_multicast() {
            issues.push(Issue::new(
                format!("{at}.bind[{i}]"),
                "must be an address of this machine",
            ));
        }
    }
}

/// The outbound of upstream `name` is one that leads to its targets, and has a say in where
/// connections come from alone.
fn check_upstream_outbound(
    config: &Config,
    name: &Name,
    upstream: &Upstream,
    issues: &mut Vec<Issue>,
) {
    let Some(outbound) = &upstream.outbound else {
        return;
    };
    let at = |field: &str| format!("upstreams.{name}.{field}");
    let is_unix = |target: &Target| matches!(target.address, TargetAddress::Unix(_));
    if outbound.as_str() == Rule::BLOCK {
        issues.push(Issue::new(at("outbound"), "\"block\" leads nowhere"));
    } else if upstream.targets.iter().any(is_unix) {
        let problem = "does not lead to targets on Unix sockets";
        issues.push(Issue::new(at("outbound"), problem));
    } else {
        outbounds::check_reference(config, at("outbound"), outbound, false, issues);
    }
    if !upstream.bind.is_empty() {
        let problem = "not with outbound, which has a bind of its own";
        issues.push(Issue::new(at("bind"), problem));
    }
}

/// The health checks have sound settings, and those of `"http"` come only with it.
fn check_health(name: &Name, upstream: &Upstream, issues: &mut Vec<Issue>) {
    if let Some(check) = &upstream.health_check {
        let at = format!("upstreams.{name}.health_check");
        if check.kind != HealthCheckKind::Http {
            let http_only = [
                ("path", check.path.is_some()),
                ("host", check.host.is_some()),
                ("status", check.status.is_some()),
            ];
            for (field, _) in http_only.into_iter().filter(|(_, set)| *set) {
                issues.push(Issue::new(
                    format!("{at}.{field}"),
                    "only for kind = \"http\"",
                ));
            }
        }
        let unix = |target: &Target| matches!(target.address, TargetAddress::Unix(_));
        if check.port.is_some() && upstream.targets.iter().any(unix) {
            issues.push(Issue::new(
                format!("{at}.port"),
                "not with targets that are Unix sockets, which have no ports",
            ));
        }
        if let Some(path) = &check.path
            && !is_request_path(path)
        {
            issues.push(Issue::new(
                format!("{at}.path"),
                "must start with \"/\" and hold only visible ASCII characters other than \"#\"",
            ));
        }
        if let Some(host) = &check.host
            && !is_authority(host)
        {
            issues.push(Issue::new(
                format!("{at}.host"),
                "must be a host name or an IP address, with an optional port",
            ));
        }
        if let Some(statuses) = &check.status {
            if statuses.is_empty() {
                issues.push(Issue::new(
                    format!("{at}.status"),
                    "must list at least one status",
                ));
            }
            for (i, status) in statuses.iter().enumerate() {
                if !(100..=599).contains(status) {
                    issues.push(Issue::new(
                        format!("{at}.status[{i}]"),
                        "must be between 100 and 599",
                    ));
                }
            }
        }
        check_timeouts(
            &at,
            [("interval", check.interval), ("timeout", check.timeout)],
            issues,
        );
        for (field, count) in [("healthy", check.healthy), ("unhealthy", check.unhealthy)] {
            if count == Some(0) {
                issues.push(Issue::new(format!("{at}.{field}"), "must be at least 1"));
            }
        }
    }
    if let Some(passive) = &upstream.passive {
        let at = format!("upstreams.{name}.passive");
        if passive.max_fails == Some(0) {
            issues.push(Issue::new(format!("{at}.max_fails"), "must be at least 1"));
        }
        check_timeouts(&at, [("fail_timeout", passive.fail_timeout)], issues);
    }
}

/// Whether `path` can be sent as the target of a request: it starts with "/" and holds visible
/// ASCII characters other than "#", which would start a fragment.
fn is_request_path(path: &str) -> bool {
    path.starts_with('/') && path.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
}

/// Whether `authority` fits a `Host` header: a host name or an IP address, IPv6 in brackets,
/// with an optional port.
fn is_authority(authority: &str) -> bool {
    let host = match authority.rsplit_once(':') {
        // The colons of a bracketed IPv6 address without a port are not a port.
        Some((host, port)) if !port.contains(']') => {
            if port.parse::<u16>().is_err() {
                return false;
            }
            host
        }
        _ => authority,
    };
    if let Some(ip) = host.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')) {
        return ip.parse::<Ipv6Addr>().is_ok();
    }
    is_host_name(host) || host.parse::<Ipv4Addr>().is_ok()
}

/// The protocol fits the TLS setting, and the TLS settings are complete and used.
fn check_upstream_tls(name: &Name, upstream: &Upstream, issues: &mut Vec<Issue>) {
    let protocol = match (upstream.protocol(), &upstream.tls) {
        (UpstreamProtocol::H2, None) => Some("h2 needs tls; h2c is HTTP/2 without TLS"),
        (UpstreamProtocol::H2c, Some(_)) => Some("h2c is HTTP/2 without TLS; use h2 with tls"),
        _ => None,
    };
    if let Some(problem) = protocol {
        issues.push(Issue::new(format!("upstreams.{name}.protocol"), problem));
    }
    let Some(tls) = &upstream.tls else {
        return;
    };
    let at = format!("upstreams.{name}.tls");
    let unnamed = |target: &Target| matches!(target.address, TargetAddress::Unix(_));
    if tls.sni.is_none() && upstream.targets.iter().any(unnamed) {
        issues.push(Issue::new(
            format!("{at}.sni"),
            "needed by targets on Unix sockets, which have no name to check",
        ));
    }
    check_client_tls(&at, tls, issues);
}

/// The settings `tls` at `at`, for connections to servers, are complete and used.
fn check_client_tls(at: &str, tls: &UpstreamTls, issues: &mut Vec<Issue>) {
    if let Some(sni) = &tls.sni
        && !is_host_name(sni)
        && sni.parse::<IpAddr>().is_err()
    {
        issues.push(Issue::new(
            format!("{at}.sni"),
            "must be a host name or an IP address",
        ));
    }
    if tls.ca.is_some() && !tls.verify() {
        issues.push(Issue::new(
            format!("{at}.ca"),
            "unused while verify is false",
        ));
    }
    if !tls.pins.is_empty() && (tls.ca.is_some() || !tls.verify()) {
        let problem = if tls.verify() {
            "not together with ca: the certificates with these fingerprints are trusted whoever issued them"
        } else {
            "unused while verify is false"
        };
        issues.push(Issue::new(format!("{at}.pins"), problem));
    }
    if tls.cert.is_some() != tls.key.is_some() {
        issues.push(Issue::new(at, "set cert and key together"));
    }
}

/// The hash key comes with `consistent_hash`, and a cookie key names a cookie.
fn check_balancing(name: &Name, upstream: &Upstream, issues: &mut Vec<Issue>) {
    let Some(key) = &upstream.hash_key else {
        return;
    };
    let at = format!("upstreams.{name}.hash_key");
    if upstream.balance() != Balance::ConsistentHash {
        issues.push(Issue::new(&at, "only for balance = \"consistent_hash\""));
    }
    check_hash_key(&at, key, issues);
}

/// A cookie key, the setting at `at`, names a cookie.
fn check_hash_key(at: &str, key: &HashKey, issues: &mut Vec<Issue>) {
    if let HashKey::Cookie(cookie) = key
        && !is_token(cookie)
    {
        issues.push(Issue::new(
            format!("{at}.cookie"),
            "must be a cookie name: letters, digits and !#$%&'*+-.^_`|~",
        ));
    }
}

/// Whether two addresses can not be bound at the same time: the same port, and the same IP or a
/// wildcard IP of the same family. Port 0 picks a free port, so it never overlaps.
fn overlaps(a: &SocketAddr, b: &SocketAddr) -> bool {
    a.port() == b.port()
        && a.port() != 0
        && a.is_ipv4() == b.is_ipv4()
        && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parses TOML without the validation step.
    fn parse(text: &str) -> Config {
        toml::from_str(text).unwrap()
    }

    /// Paths of the issues, for compact assertions.
    fn paths(issues: &[Issue]) -> Vec<&str> {
        issues.iter().map(|issue| issue.path.as_str()).collect()
    }

    /// All problems come back from a single run, in a stable order.
    #[test]
    fn reports_every_problem() {
        let config = parse(
            r#"
            version = 1
            [listeners.a]
            listen = []
            protocol = "http"
            tls = { certificates = [] }
            [listeners.b]
            listen = ["127.0.0.1:9872"]
            protocol = "http"
            tls = { certificates = ["missing", "present"] }
            [certificates.present]
            cert = "a.crt"
            key = "a.key"
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "listeners.a.listen",
                "listeners.a.tls.certificates",
                "listeners.b.tls.certificates[0]",
                "listeners.b.listen[0]",
            ]
        );
        assert_eq!(issues[2].message, "unknown certificate \"missing\"");
        assert_eq!(
            issues[3].message,
            "127.0.0.1:9872 overlaps admin.listen (127.0.0.1:9872)"
        );
    }

    /// Settings that read client addresses from proxies need to know which proxies to trust.
    #[test]
    fn needs_trusted_proxies() {
        let config = parse(
            r#"
            version = 1
            [listeners.a]
            listen = ["127.0.0.1:81"]
            protocol = "http"
            proxy_protocol = true
            http = { client_ip_header = "CF-Connecting-IP" }
            [listeners.b]
            listen = ["127.0.0.1:82"]
            protocol = "http"
            trusted_proxies = ["10.0.0.0/8"]
            proxy_protocol = true
            http = { client_ip_header = "CF-Connecting-IP" }
            [listeners.c]
            listen = ["127.0.0.1:83"]
            protocol = "http"
            proxy_protocol = false
            "#,
        );
        assert_eq!(
            paths(&errors(&config)),
            [
                "listeners.a.proxy_protocol",
                "listeners.a.http.client_ip_header",
            ]
        );
    }

    /// Wildcards overlap specific addresses of the same family only, and port 0 never overlaps.
    #[test]
    fn detects_overlapping_addresses() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert!(overlaps(&addr("0.0.0.0:80"), &addr("127.0.0.1:80")));
        assert!(overlaps(&addr("[::1]:80"), &addr("[::]:80")));
        assert!(overlaps(&addr("10.0.0.1:80"), &addr("10.0.0.1:80")));
        assert!(!overlaps(&addr("10.0.0.1:80"), &addr("10.0.0.2:80")));
        assert!(!overlaps(&addr("0.0.0.0:80"), &addr("[::]:80")));
        assert!(!overlaps(&addr("0.0.0.0:80"), &addr("0.0.0.0:81")));
        assert!(!overlaps(&addr("0.0.0.0:0"), &addr("0.0.0.0:0")));
    }

    /// Duplicates inside one listener are caught too.
    #[test]
    fn detects_duplicates_within_a_listener() {
        let config = parse(
            r#"
            version = 1
            [listeners.web]
            listen = ["0.0.0.0:8080", "0.0.0.0:8080"]
            protocol = "http"
            "#,
        );
        assert_eq!(paths(&errors(&config)), ["listeners.web.listen[1]"]);
    }

    /// Routes must point at existing listeners and upstreams, and upstreams need sound targets.
    #[test]
    fn checks_routes_and_upstreams() {
        let config = parse(
            r#"
            version = 1
            [listeners.web]
            listen = ["127.0.0.1:8080"]
            protocol = "http"
            [routes.api]
            listeners = ["web", "missing"]
            match = { paths = ["/api/", "api/"] }
            upstream = "nowhere"
            [routes.site]
            upstream = "empty"
            [upstreams.empty]
            targets = []
            [upstreams.app]
            targets = ["10.0.0.1:80", { address = "10.0.0.1:80", weight = 2 }, { address = "10.0.0.2:80", weight = 0 }, { address = "10.0.0.3:80", weight = 257 }]
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "routes.api.listeners[1]",
                "routes.api.match.paths[1]",
                "routes.api.upstream",
                "upstreams.app.targets[1]",
                "upstreams.app.targets[2].weight",
                "upstreams.app.targets[3].weight",
                "upstreams.empty.targets",
            ]
        );
        assert_eq!(issues[0].message, "unknown listener \"missing\"");
        assert_eq!(issues[2].message, "unknown upstream \"nowhere\"");
        assert_eq!(issues[3].message, "10.0.0.1:80 is listed twice");
        assert_eq!(issues[4].message, "must be between 1 and 256");
    }

    /// Backups stand in for other targets, limits let some requests through, retried statuses
    /// are errors, source addresses belong to a machine, and Unix sockets need a name for TLS.
    #[test]
    fn checks_target_settings() {
        let config = parse(
            r#"
            version = 1
            [upstreams.fine]
            targets = ["unix:/run/a.sock", { address = "10.0.0.1:80", backup = true, concurrency_limit = 1 }]
            retry_on_status = [404, 502]
            bind = ["10.0.0.9"]
            [upstreams.odd]
            targets = [{ address = "10.0.0.1:80", concurrency_limit = 0 }]
            retry_on_status = [200, 600]
            bind = ["0.0.0.0", "224.0.0.1"]
            [upstreams.reserve]
            targets = [{ address = "10.0.0.1:80", backup = true }]
            [upstreams.tls]
            targets = ["unix:/run/a.sock"]
            tls = {}
            "#,
        );
        assert_eq!(
            paths(&errors(&config)),
            [
                "upstreams.odd.targets[0].concurrency_limit",
                "upstreams.odd.retry_on_status[0]",
                "upstreams.odd.retry_on_status[1]",
                "upstreams.odd.bind[0]",
                "upstreams.odd.bind[1]",
                "upstreams.reserve.targets",
                "upstreams.tls.tls.sni",
            ]
        );
    }

    /// Prefixes and exact paths must be in the form that request paths take after
    /// normalization; regular expressions are not checked.
    #[test]
    fn rejects_paths_that_never_match() {
        let config = parse(
            r#"
            version = 1
            [routes.site]
            match = { paths = ["/", "/a/.", "/.well-known/", "/a/..b", "//a", "/a/./b", "/a%2Fb", { exact = "/a/" }, { exact = "/a/." }, { exact = "api" }, { regex = "//" }] }
            upstream = "app"
            [upstreams.app]
            targets = ["127.0.0.1:9000"]
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "routes.site.match.paths[4]",
                "routes.site.match.paths[5]",
                "routes.site.match.paths[6]",
                "routes.site.match.paths[8]",
                "routes.site.match.paths[9]",
            ]
        );
        assert!(
            issues[0].message.ends_with("so write \"/a\""),
            "{}",
            issues[0]
        );
        assert!(
            issues[1].message.ends_with("so write \"/a/b\""),
            "{}",
            issues[1]
        );
        assert!(
            issues[2].message.ends_with("so write \"/a/b\""),
            "{}",
            issues[2]
        );
        assert!(
            issues[3].message.ends_with("so write \"/a/\""),
            "{}",
            issues[3]
        );
        assert_eq!(issues[4].message, "must start with \"/\"");
    }

    /// A route does exactly one thing, and redirects and fixed responses need sound settings.
    #[test]
    fn checks_route_actions() {
        let config = parse(
            r#"
            version = 1
            [routes.both]
            upstream = "app"
            respond = { status = 200 }
            [routes.canary]
            split = [{ upstream = "app", weight = 0 }, { upstream = "next", weight = 0 }]
            split_key = { cookie = "a b" }
            [routes.early]
            respond = { status = 101 }
            [routes.empty]
            respond = { status = 204, body = "x" }
            [routes.fine]
            redirect = { to = "https://{host}:8443{uri}", status = 308 }
            [routes.keyed]
            upstream = "app"
            split_key = "uri"
            [routes.lost]
            upstream = "missing"
            [routes.moved]
            redirect = { to = "https://{hots}{uri}", status = 300 }
            [routes.none]
            [routes.spaced]
            redirect = { to = "/a b" }
            [upstreams.app]
            targets = ["127.0.0.1:9000"]
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "routes.both",
                "routes.canary.split[1].upstream",
                "routes.canary.split",
                "routes.canary.split_key.cookie",
                "routes.early.respond.status",
                "routes.empty.respond.body",
                "routes.keyed.split_key",
                "routes.lost.upstream",
                "routes.moved.redirect.to",
                "routes.moved.redirect.status",
                "routes.none",
                "routes.spaced.redirect.to",
            ]
        );
        assert_eq!(
            issues[0].message,
            "set only one of upstream, split, redirect, respond, files, subscription and proxy"
        );
        assert!(
            issues[8]
                .message
                .starts_with("has an unknown placeholder {hots}, expected "),
            "{}",
            issues[8]
        );
        assert_eq!(
            issues[10].message,
            "set one of upstream, split, redirect, respond, files, subscription and proxy"
        );
    }

    /// Placeholders exist, and the groups they name are in a regular expression of the paths of
    /// the route, or in the one that a replacement goes with; a new path comes without changes
    /// to the prefix.
    #[test]
    fn checks_placeholders() {
        let config = parse(
            r#"
            version = 1
            [routes.fine]
            match = { paths = ["/a", { regex = "^/(?<kind>[a-z]+)/([0-9]+)$" }], query = { page = true } }
            upstream = "app"
            rewrite = { path = "/{path.kind}.php?id={2}" }
            request_headers = { set = { "X-Client" = "{client_ip}", "X-Json" = '{"a":1}' } }
            response_headers = { replace = { Location = { regex = "^http://(app|web)/", with = "https://{host}/{1}/" } } }
            [routes.groups]
            match = { paths = [{ regex = "^/x(.*)" }] }
            redirect = { to = "/{2}{path.kind}" }
            response_headers = { replace = { Location = { regex = "a", with = "{1}" } } }
            [routes.none]
            match = { headers = { "X-A" = "é" } }
            respond = { status = 200, body = "{1} {hots} {{hots}" }
            [routes.both]
            upstream = "app"
            rewrite = { path = "new", strip_prefix = "/a" }
            request_headers = { add = { "X-B" = "{who}" }, replace = { Connection = { regex = "a", with = "b" } } }
            [upstreams.app]
            targets = ["127.0.0.1:9000"]
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "routes.both.rewrite",
                "routes.both.rewrite.path",
                "routes.both.request_headers.replace.Connection",
                "routes.both.request_headers.add.X-B",
                "routes.groups.redirect.to",
                "routes.groups.redirect.to",
                "routes.groups.response_headers.replace.Location.with",
                "routes.none.match.headers.X-A",
                "routes.none.respond.body",
            ],
            "{issues:?}"
        );
        assert_eq!(
            issues[4].message,
            "{2} is not a group of a regular expression in match.paths"
        );
        assert_eq!(issues[6].message, "{1} is not a group of regex");
    }

    /// Files come from a directory, index files are plain file names, and a fallback or a page
    /// for 404, not both, is the normal path of a file that is not hidden.
    #[test]
    fn checks_route_files() {
        let config = parse(
            r#"
            version = 1
            [routes.both]
            files = { root = "dist", fallback = "/index.html", not_found = "/404.html" }
            [routes.empty]
            files = { root = "", index = ["", "a/b.html", ".index.html", "index.html"], extensions = ["html", ".html", ""] }
            [routes.fine]
            files = { root = "/srv/site", index = [], fallback = "/app/index.html", precompressed = true }
            rewrite = { strip_prefix = "/app" }
            [routes.paths]
            files = { root = "dist", fallback = "index.html" }
            [routes.pages]
            files = { root = "dist", not_found = "/errors/" }
            [routes.odd]
            files = { root = "dist", fallback = "/a/../index.html" }
            [routes.hidden]
            files = { root = "dist", not_found = "/.errors/404.html" }
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "routes.both.files",
                "routes.empty.files.root",
                "routes.empty.files.index[0]",
                "routes.empty.files.index[1]",
                "routes.empty.files.index[2]",
                "routes.empty.files.extensions[1]",
                "routes.empty.files.extensions[2]",
                "routes.hidden.files.not_found",
                "routes.odd.files.fallback",
                "routes.pages.files.not_found",
                "routes.paths.files.fallback",
            ]
        );
        assert_eq!(issues[0].message, "set only one of fallback and not_found");
        assert_eq!(
            issues[2].message,
            "must be a file name, without \"/\", that does not start with \".\""
        );
        assert_eq!(
            issues[7].message,
            "must not have a segment that starts with \".\": those files are never sent"
        );
        assert_eq!(
            issues[8].message,
            "must be written without %XX, \".\" or \"..\" segments and repeated slashes"
        );
        assert_eq!(
            issues[9].message,
            "must start with \"/\" and name a file, so not end with \"/\""
        );
    }

    /// Rewrites and request headers need an upstream, and header rules leave alone the headers
    /// that frame the message or belong to the connection.
    #[test]
    fn checks_route_modifiers() {
        let config = parse(
            r#"
            version = 1
            [routes.api]
            upstream = "app"
            rewrite = { strip_prefix = "/v1//", add_prefix = "api" }
            request_headers = { remove = ["X-Debug", "Connection"], set = { "Content-Length" = "1", "X-Env" = "prod" } }
            response_headers = { add = { "Transfer-Encoding" = "chunked", "X-Ok" = "1" } }
            [routes.moved]
            redirect = { to = "/" }
            rewrite = {}
            request_headers = { set = { "X-Env" = "prod" } }
            response_headers = { set = { "Cache-Control" = "no-store" } }
            intercept_errors = true
            [upstreams.app]
            targets = ["127.0.0.1:9000"]
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "routes.api.rewrite.strip_prefix",
                "routes.api.rewrite.add_prefix",
                "routes.api.request_headers.remove[1]",
                "routes.api.request_headers.set.Content-Length",
                "routes.api.response_headers.add.Transfer-Encoding",
                "routes.moved.rewrite",
                "routes.moved.rewrite",
                "routes.moved.request_headers",
                "routes.moved.intercept_errors",
            ]
        );
        assert_eq!(
            issues[2].message,
            "cannot be changed: it frames the message or belongs to the connection"
        );
        assert_eq!(
            issues[5].message,
            "only for routes with an upstream or files"
        );
        assert_eq!(
            issues[6].message,
            "set strip_prefix, add_prefix or both, or path"
        );
    }

    /// The hash key needs consistent hashing, time limits are longer than zero, retries are
    /// bounded, and only routes with an upstream have time limits.
    #[test]
    fn checks_upstream_settings() {
        let config = parse(
            r#"
            version = 1
            [routes.api]
            upstream = "app"
            timeouts = { read = "0s", write = "5m" }
            [routes.down]
            respond = { status = 503 }
            timeouts = { read = "5m" }
            [upstreams.app]
            targets = ["10.0.0.1:80", "api.internal:80", "API.internal:80"]
            hash_key = { cookie = "a b" }
            timeouts = { connect = "0ms", idle = "1s" }
            retries = 11
            [upstreams.sticky]
            targets = ["10.0.0.1:80"]
            balance = "consistent_hash"
            hash_key = { header = "X-User" }
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "routes.api.timeouts.read",
                "routes.down.timeouts",
                "upstreams.app.targets[2]",
                "upstreams.app.hash_key",
                "upstreams.app.hash_key.cookie",
                "upstreams.app.timeouts.connect",
                "upstreams.app.retries",
            ]
        );
        assert_eq!(issues[0].message, "must be longer than 0s");
        assert_eq!(issues[2].message, "api.internal:80 is listed twice");
        assert_eq!(issues[3].message, "only for balance = \"consistent_hash\"");
        assert_eq!(issues[6].message, "must be at most 10");
    }

    /// HTTP/2 over TLS needs TLS and h2c goes without; TLS settings are complete and used.
    #[test]
    fn checks_upstream_protocols_and_tls() {
        let config = parse(
            r#"
            version = 1
            [upstreams.plain]
            targets = ["10.0.0.1:80"]
            protocol = "h2"
            [upstreams.mixed]
            targets = ["10.0.0.1:443"]
            protocol = "h2c"
            tls = { sni = "bad name", verify = false, ca = "ca.pem", cert = "wormway.crt" }
            [upstreams.fine]
            targets = ["10.0.0.1:443"]
            protocol = "h2"
            tls = { sni = "10.0.0.1", ca = "ca.pem", cert = "wormway.crt", key = "wormway.key" }
            [upstreams.open]
            targets = ["10.0.0.1:443"]
            tls = { verify = false, pins = ["sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"] }
            [upstreams.pinned]
            targets = ["10.0.0.1:443"]
            tls = { pins = ["sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"] }
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "upstreams.mixed.protocol",
                "upstreams.mixed.tls.sni",
                "upstreams.mixed.tls.ca",
                "upstreams.mixed.tls",
                "upstreams.open.tls.pins",
                "upstreams.plain.protocol",
            ]
        );
        assert_eq!(issues[3].message, "set cert and key together");
        assert_eq!(issues[4].message, "unused while verify is false");
        assert_eq!(issues[5].message, "h2 needs tls; h2c is HTTP/2 without TLS");
    }

    /// Health checks have sound settings, the request settings only with "http", and passive
    /// checks count at least one failure for some time.
    #[test]
    fn checks_health_checks() {
        let config = parse(
            r#"
            version = 1
            [upstreams.tcp]
            targets = ["10.0.0.1:80"]
            health_check = { kind = "tcp", path = "/", status = [200], interval = "0s", healthy = 0 }
            passive = { max_fails = 0, fail_timeout = "0s" }
            [upstreams.http]
            targets = ["10.0.0.1:80"]
            health_check = { kind = "http", path = "health", host = "::1", status = [200, 99, 600] }
            [upstreams.empty]
            targets = ["10.0.0.1:80"]
            health_check = { kind = "http", path = "/a#b", host = "api:", status = [] }
            [upstreams.fine]
            targets = ["10.0.0.1:80"]
            health_check = { kind = "http", port = 9000, path = "/healthz?full=1", host = "[::1]:8080", status = [204], unhealthy = 1 }
            passive = {}
            [upstreams.socket]
            targets = ["10.0.0.1:80", "unix:/run/app.sock"]
            health_check = { kind = "tcp", port = 9000 }
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "upstreams.empty.health_check.path",
                "upstreams.empty.health_check.host",
                "upstreams.empty.health_check.status",
                "upstreams.http.health_check.path",
                "upstreams.http.health_check.host",
                "upstreams.http.health_check.status[1]",
                "upstreams.http.health_check.status[2]",
                "upstreams.socket.health_check.port",
                "upstreams.tcp.health_check.path",
                "upstreams.tcp.health_check.status",
                "upstreams.tcp.health_check.interval",
                "upstreams.tcp.health_check.healthy",
                "upstreams.tcp.passive.max_fails",
                "upstreams.tcp.passive.fail_timeout",
            ]
        );
        assert_eq!(issues[2].message, "must list at least one status");
        assert_eq!(issues[5].message, "must be between 100 and 599");
        assert_eq!(issues[8].message, "only for kind = \"http\"");
        assert_eq!(issues[11].message, "must be at least 1");
    }

    /// Host headers take host names and IP addresses, IPv6 in brackets, with optional ports.
    #[test]
    fn recognizes_host_headers() {
        for host in [
            "api.internal",
            "api.internal:8080",
            "10.0.0.1",
            "10.0.0.1:80",
            "[::1]",
            "[::1]:8080",
        ] {
            assert!(is_authority(host), "{host}");
        }
        for host in [
            "",
            "::1",
            "api internal",
            "api:http",
            "http://api",
            "[api]",
            "10.0.0.1:70000",
        ] {
            assert!(!is_authority(host), "{host}");
        }
    }

    /// h2c is for listeners without TLS only.
    #[test]
    fn keeps_h2c_off_tls_listeners() {
        let config = parse(
            r#"
            version = 1
            [listeners.web]
            listen = ["127.0.0.1:8080"]
            protocol = "http"
            http = { h2c = true }
            [listeners.secure]
            listen = ["127.0.0.1:8443"]
            protocol = "http"
            tls = { certificates = ["site"], unknown_sni = "reject" }
            http = { h2c = true }
            [certificates.site]
            cert = "site.crt"
            key = "site.key"
            "#,
        );
        assert_eq!(paths(&errors(&config)), ["listeners.secure.http.h2c"]);
    }

    /// Dynamic tables in the file are flagged in db mode and used silently in file mode.
    #[test]
    fn warns_about_ignored_dynamic_settings() {
        let text = r#"
            version = 1
            [listeners.web]
            listen = ["0.0.0.0:8080"]
            protocol = "http"
            [routes.all]
            upstream = "app"
            [upstreams.app]
            targets = ["127.0.0.1:9000"]
            [consumers.alice]
            [jwt.main]
            algorithm = "HS256"
            secret = { env = "JWT_SECRET" }
            "#;
        assert_eq!(
            paths(&warnings(&parse(text))),
            ["listeners", "routes", "upstreams", "consumers", "jwt"]
        );

        let file_mode = format!("{text}\n[config]\nsource = \"file\"\n");
        assert!(warnings(&parse(&file_mode)).is_empty());
    }

    /// Limits must let some requests through, and a body size limit needs an upstream.
    #[test]
    fn checks_limits() {
        let config = parse(
            r#"
            version = 1
            [routes.api]
            upstream = "app"
            rate_limit = { requests = 100, per = "1s", key = { header = "X-Tenant" } }
            concurrency_limit = 10
            max_body_size = "10MiB"
            [routes.closed]
            upstream = "app"
            rate_limit = { requests = 0, per = "0s", burst = 0 }
            concurrency_limit = 0
            bandwidth_limit = { rate = "0B" }
            max_body_size = "0B"
            [routes.fixed]
            respond = { status = 204 }
            rate_limit = { requests = 1, per = "1m", key = "route" }
            concurrency_limit = 1
            max_body_size = "1KiB"
            [routes.signed-in]
            upstream = "app"
            rate_limit = { requests = 1, per = "1m", burst = 5, key = "consumer" }
            concurrency_limit = { requests = 1, key = "consumer" }
            bandwidth_limit = { rate = "1KiB" }
            auth = { basic = true }
            [routes.anonymous]
            upstream = "app"
            rate_limit = { requests = 1, per = "1m", key = "consumer" }
            concurrency_limit = { requests = 1, key = "consumer" }
            [upstreams.app]
            targets = ["127.0.0.1:9000"]
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "routes.anonymous.rate_limit.key",
                "routes.anonymous.concurrency_limit.key",
                "routes.closed.rate_limit.requests",
                "routes.closed.rate_limit.per",
                "routes.closed.rate_limit.burst",
                "routes.closed.concurrency_limit",
                "routes.closed.bandwidth_limit.rate",
                "routes.closed.max_body_size",
                "routes.fixed.max_body_size",
            ]
        );
        assert_eq!(issues[0].message, "\"consumer\" needs auth on the route");
        assert_eq!(issues[7].message, "must be at least 1B");
        assert_eq!(issues[8].message, "only for routes with an upstream");
    }

    /// The SHA-256 of `test`, of `test2` and of `test3`.
    const KEYS: [&str; 3] = [
        "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "sha256:60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752",
        "sha256:fd61a03af4f77d870fc21e05e7e80678095c92d808cfb3b5c279ee04c74aca13",
    ];

    /// An API key belongs to one consumer, listed once, and limits leave something; JWT settings
    /// have the key their algorithm needs, and a claim for the consumer.
    #[test]
    fn checks_consumers_and_jwt_settings() {
        let [test, test2, test3] = KEYS;
        let config = parse(&format!(
            r#"
            version = 1
            [consumers.alice]
            api_keys = ["{test}", "{test2}", "{test}"]
            [consumers.bob]
            api_keys = ["{test3}", "{test2}"]
            limits = {{ connections = 1, bandwidth = "0KiB" }}
            quota = {{ traffic = "0B" }}
            [jwt.hmac]
            algorithm = "HS256"
            secret = {{ env = "JWT_SECRET" }}
            [jwt.rsa]
            algorithm = "RS256"
            public_key = "jwt.pub"
            consumer_claim = "client_id"
            [jwt.hmac-with-key]
            algorithm = "HS384"
            public_key = "jwt.pub"
            [jwt.rsa-with-secret]
            algorithm = "PS256"
            secret = {{ file = "secret" }}
            consumer_claim = ""
            "#
        ));
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "consumers.alice.api_keys[2]",
                "consumers.bob.limits.bandwidth",
                "consumers.bob.quota.traffic",
                "consumers.bob.api_keys[1]",
                "jwt.hmac-with-key.secret",
                "jwt.hmac-with-key.public_key",
                "jwt.rsa-with-secret.public_key",
                "jwt.rsa-with-secret.secret",
                "jwt.rsa-with-secret.consumer_claim",
            ]
        );
        let messages: Vec<&str> = issues.iter().map(|issue| issue.message.as_str()).collect();
        assert_eq!(
            messages,
            [
                "listed twice",
                "must be more than 0: enabled = false turns a consumer off",
                "must be more than 0: enabled = false turns a consumer off",
                "also a key of consumer \"alice\"",
                "needed by the HS algorithms",
                "only for the RS, PS, ES and EdDSA algorithms",
                "needed by the RS, PS, ES and EdDSA algorithms",
                "only for the HS algorithms",
                "must not be empty",
            ]
        );
    }

    /// A consumer has one password, in one form, and no two have the same one or the same UUID.
    #[test]
    fn tells_consumers_apart() {
        let uuid = "0b31381d-6324-4d53-ad4f-8cda48b30811";
        let config = parse(&format!(
            r#"
            version = 1
            [consumers.alice]
            password = "one"
            uuid = "{uuid}"
            [consumers.bob]
            password = "two"
            [consumers.carol]
            password = "one"
            uuid = "{}"
            [consumers.dave]
            password = ""
            [consumers.erin]
            password = {{ env = "ERIN" }}
            [consumers.frank]
            password = {{ env = "ERIN" }}
            password_hash = "$2y$05$atrG/e30xORMbAv1bZIkc.h3rExQKJ.8OeGA.FH5MZmlRoe1gClGC"
            "#,
            uuid.to_uppercase()
        ));
        let issues = errors(&config);
        let told: Vec<String> = issues.iter().map(ToString::to_string).collect();
        assert_eq!(
            told,
            [
                "consumers.carol.password: also that of consumer \"alice\"",
                "consumers.carol.uuid: also that of consumer \"alice\"",
                "consumers.dave.password: must not be empty",
                "consumers.frank.password: set either password or password_hash",
            ]
        );
    }

    /// Authentication takes credentials in some way, from JWT settings that exist, and lets
    /// through consumers that exist unless JWTs can name others.
    #[test]
    fn checks_route_auth() {
        let config = parse(
            r#"
            version = 1
            [routes.basic]
            respond = { status = 204 }
            auth = { basic = true, consumers = ["alice"] }
            [routes.jwt]
            upstream = "app"
            auth = { jwt = "main", api_key = { header = "X-Token" }, consumers = ["auth0|42"] }
            [routes.nothing]
            upstream = "app"
            auth = { basic = false, api_key = false, consumers = ["alice", "bob"] }
            [routes.missing]
            upstream = "app"
            auth = { jwt = "other", consumers = ["bob"] }
            [upstreams.app]
            targets = ["127.0.0.1:9000"]
            [consumers.alice]
            [jwt.main]
            algorithm = "HS256"
            secret = { env = "JWT_SECRET" }
            "#,
        );
        let issues = errors(&config);
        assert_eq!(
            paths(&issues),
            [
                "routes.missing.auth.jwt",
                "routes.nothing.auth",
                "routes.nothing.auth.consumers[1]",
            ]
        );
        assert_eq!(issues[0].message, "unknown jwt \"other\"");
        assert_eq!(
            issues[1].message,
            "set at least one of basic, api_key, jwt, certificate and forward"
        );
        assert_eq!(issues[2].message, "unknown consumer \"bob\"");
    }

    /// Client certificates count only where every listener of the route asks for them, and an
    /// authentication service is an upstream asked for a path; consumers may come from both.
    #[test]
    fn checks_outside_authentication() {
        let config = parse(
            r#"
            version = 1
            [listeners.web]
            listen = ["127.0.0.1:80"]
            protocol = "http"
            [listeners.mutual]
            listen = ["127.0.0.1:443"]
            protocol = "http"
            tls = { certificates = ["site"], client_auth = { ca = "clients.pem" } }
            [listeners.nowhere]
            listen = ["127.0.0.1:444"]
            protocol = "http"
            tls = { certificates = ["site"], client_auth = { ca = "" } }
            [certificates.site]
            cert = "a.crt"
            key = "a.key"
            [routes.everywhere]
            respond = { status = 204 }
            auth = { certificate = true }
            [routes.fine]
            listeners = ["mutual"]
            respond = { status = 204 }
            auth = { certificate = true, consumers = ["anyone"] }
            [routes.sso]
            respond = { status = 204 }
            auth = { forward = { upstream = "login", path = "/auth", copy_headers = ["Remote-User"], consumer_header = "Remote-User" }, consumers = ["anyone"] }
            [routes.odd]
            respond = { status = 204 }
            auth = { forward = { upstream = "none", path = "auth", copy_headers = ["Connection"] } }
            [routes.unnamed]
            respond = { status = 204 }
            auth = { forward = { upstream = "login", path = "/auth" }, consumers = ["alice"] }
            [upstreams.login]
            targets = ["127.0.0.1:9091"]
            "#,
        );
        assert_eq!(
            paths(&errors(&config)),
            [
                "listeners.nowhere.tls.client_auth.ca",
                "routes.everywhere.auth.certificate",
                "routes.odd.auth.forward.upstream",
                "routes.odd.auth.forward.path",
                "routes.odd.auth.forward.copy_headers[0]",
                "routes.unnamed.auth.forward.consumer_header",
            ]
        );
    }

    /// Clients get some time to send and to take in data, and headers are listed only for JSON
    /// lines of the access log.
    #[test]
    fn checks_client_timeouts_and_access_logs() {
        let text = r#"
            version = 1
            [log.access]
            format = "{status}"
            request_headers = ["X-Tenant"]
            response_headers = ["Age"]
            [listeners.web]
            listen = ["127.0.0.1:80"]
            protocol = "http"
            http = { body_timeout = "0s", send_timeout = "0s" }
            "#;
        assert_eq!(
            paths(&errors(&parse(text))),
            [
                "log.access.request_headers",
                "log.access.response_headers",
                "listeners.web.http.body_timeout",
                "listeners.web.http.send_timeout",
            ]
        );
        let fine = text.replace("{status}", "json").replace("\"0s\"", "\"5s\"");
        assert!(errors(&parse(&fine)).is_empty());
    }
}
