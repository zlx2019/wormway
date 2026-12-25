//! Rules of what consumers are told to get in with: the public addresses of listeners, and
//! subscriptions.

use super::super::{Config, Issue, Listener, Name, PathPattern, Protocol, Route};

/// The most characters of a name that apps show.
const MAX_LABEL: usize = 100;

/// Listener `name` has public addresses only if there are links to it, with ports to change between
/// only for clients that do so.
pub(super) fn check_listener(name: &Name, listener: &Listener, issues: &mut Vec<Issue>) {
    let at = format!("listeners.{name}.public");
    let has_links = listener.protocol.is_proxy()
        || [Protocol::Http, Protocol::Tunnel].contains(&listener.protocol);
    if !has_links && !listener.public.is_empty() {
        let problem =
            "only with protocols \"http\" and \"tunnel\" and those of proxies, such as \"trojan\"";
        issues.push(Issue::new(at, problem));
        return;
    }
    for (i, address) in listener.public.iter().enumerate() {
        if !address.more_ports.is_empty() && listener.protocol != Protocol::Hysteria2 {
            let problem =
                "must have one port: only clients of \"hysteria2\" change between several";
            issues.push(Issue::new(format!("{at}[{i}]"), problem));
        }
        if let Some(problem) = address.name.as_deref().and_then(label_problem) {
            issues.push(Issue::new(format!("{at}[{i}].name"), problem));
        }
    }
}

/// The subscription of route `name` tells of proxies that exist, and the path of the route leaves
/// room for the tokens of the consumers.
pub(super) fn check_subscription(
    config: &Config,
    name: &Name,
    route: &Route,
    issues: &mut Vec<Issue>,
) {
    let Some(subscription) = &route.subscription else {
        return;
    };
    for (i, path) in route.r#match.paths.iter().enumerate() {
        if !matches!(path, PathPattern::Prefix(_)) {
            let at = format!("routes.{name}.match.paths[{i}]");
            let problem =
                "must be a prefix such as \"/sub/\": the token of a consumer comes after it";
            issues.push(Issue::new(at, problem));
        }
    }
    let at = |field: &str| format!("routes.{name}.subscription.{field}");
    for (i, listener) in subscription.listeners.iter().enumerate() {
        let problem = match config.listeners.get(listener) {
            None => format!("unknown listener \"{listener}\""),
            Some(known) if !known.protocol.is_proxy() => format!(
                "listener \"{listener}\" is no proxy, but has protocol \"{}\"",
                known.protocol
            ),
            Some(_) if subscription.listeners[..i].contains(listener) => {
                "listed more than once".to_owned()
            }
            Some(_) => continue,
        };
        issues.push(Issue::new(at(&format!("listeners[{i}]")), problem));
    }
    if let Some(problem) = subscription.title.as_deref().and_then(label_problem) {
        issues.push(Issue::new(at("title"), problem));
    }
    let interval = subscription.update_interval;
    if interval.is_some_and(|interval| interval.get().is_zero()) {
        issues.push(Issue::new(at("update_interval"), "must be longer than 0s"));
    }
    for (field, path) in [
        ("clash", &subscription.clash),
        ("sing_box", &subscription.sing_box),
    ] {
        if path
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            issues.push(Issue::new(at(field), "must not be empty"));
        }
    }
}

/// Returns why apps cannot show `label` as a name, if they cannot.
fn label_problem(label: &str) -> Option<&'static str> {
    if label.trim().is_empty() {
        return Some("must not be empty");
    }
    if label.chars().any(char::is_control) || label.chars().count() > MAX_LABEL {
        return Some("must be a line of at most 100 characters");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Listeners of several protocols, and a consumer.
    const PROXIES: &str = r#"
        version = 1
        [consumers.alice]
        password = "correct horse"
        [certificates.site]
        cert = "site.pem"
        key = "site.key"
        [listeners.web]
        listen = ["127.0.0.1:8080"]
        protocol = "http"
        [listeners.raw]
        listen = ["127.0.0.1:2222"]
        protocol = "tcp"
        [listeners.trojan]
        listen = ["0.0.0.0:443"]
        protocol = "trojan"
        tls = { certificates = ["site"] }
        [listeners.hy]
        listen = ["0.0.0.0:443"]
        protocol = "hysteria2"
        tls = { certificates = ["site"] }
        [upstreams.ssh]
        targets = ["10.0.0.1:22"]
        [routes.raw]
        listeners = ["raw"]
        upstream = "ssh"
    "#;

    /// The paths of the problems in the configuration with `text` after the listeners.
    fn problems(text: &str) -> Vec<String> {
        let config: Config = toml::from_str(&format!("{PROXIES}\n{text}")).unwrap();
        let issues = super::super::errors(&config);
        issues.into_iter().map(|issue| issue.path).collect()
    }

    /// Public addresses are for listeners that there are links to, and only clients of Hysteria 2
    /// change between ports.
    #[test]
    fn checks_public_addresses() {
        assert_eq!(problems(""), Vec::<String>::new());
        let with = |listener: &str, public: &str| {
            let text = PROXIES.replace(
                &format!("[listeners.{listener}]"),
                &format!("[listeners.{listener}]\npublic = {public}"),
            );
            let config: Config = toml::from_str(&text).unwrap();
            let issues = super::super::errors(&config);
            issues.into_iter().map(|i| i.path).collect::<Vec<_>>()
        };
        let several = r#"["example.com:443,20000-30000"]"#;
        assert_eq!(with("hy", several), Vec::<String>::new());
        assert_eq!(with("trojan", several), ["listeners.trojan.public[0]"]);
        for listener in ["web", "trojan", "hy"] {
            let named = r#"["example.com", { address = "example.org:8443", name = "东京 1" }]"#;
            assert_eq!(with(listener, named), Vec::<String>::new(), "{listener}");
        }
        assert_eq!(with("raw", r#"["example.com"]"#), ["listeners.raw.public"]);
        for name in ["", "  ", "two\\nlines", &"x".repeat(101)] {
            let public = format!(r#"[{{ address = "example.com", name = "{name}" }}]"#);
            assert_eq!(
                with("trojan", &public),
                ["listeners.trojan.public[0].name"],
                "{name}"
            );
        }
    }

    /// Subscriptions tell of proxies, under a path that leaves room for the token.
    #[test]
    fn checks_subscriptions() {
        for sound in [
            "[routes.sub]\nsubscription = {}",
            "[routes.sub]\nmatch = { paths = [\"/sub/\"] }\nsubscription = { title = \"我的代理\", listeners = [\"hy\", \"trojan\"], host = \"example.com\", update_interval = \"12h\", clash = \"clash.yaml\" }",
        ] {
            assert_eq!(problems(sound), Vec::<String>::new(), "{sound}");
        }
        for (text, path) in [
            (
                "match = { paths = [{ exact = \"/sub\" }] }\nsubscription = {}",
                "routes.sub.match.paths[0]",
            ),
            (
                "match = { paths = [\"/a/\", { regex = \"^/sub/\" }] }\nsubscription = {}",
                "routes.sub.match.paths[1]",
            ),
            (
                "subscription = { listeners = [\"nope\"] }",
                "routes.sub.subscription.listeners[0]",
            ),
            (
                "subscription = { listeners = [\"hy\", \"web\"] }",
                "routes.sub.subscription.listeners[1]",
            ),
            (
                "subscription = { listeners = [\"hy\", \"hy\"] }",
                "routes.sub.subscription.listeners[1]",
            ),
            (
                "subscription = { title = \" \" }",
                "routes.sub.subscription.title",
            ),
            (
                "subscription = { update_interval = \"0s\" }",
                "routes.sub.subscription.update_interval",
            ),
            (
                "subscription = { clash = \"\" }",
                "routes.sub.subscription.clash",
            ),
            (
                "subscription = { sing_box = \"\" }",
                "routes.sub.subscription.sing_box",
            ),
            (
                "subscription = {}\nrespond = { status = 200 }",
                "routes.sub",
            ),
            (
                "listeners = [\"raw\"]\nsubscription = {}",
                "routes.sub.subscription",
            ),
            (
                "subscription = {}\nrewrite = { add_prefix = \"/x\" }",
                "routes.sub.rewrite",
            ),
        ] {
            assert_eq!(problems(&format!("[routes.sub]\n{text}")), [path], "{text}");
        }
    }
}
