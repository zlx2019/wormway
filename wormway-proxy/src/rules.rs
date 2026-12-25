//! The rules for where connections go, compiled from each configuration.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use wormway_core::config::{
    Config, DomainPattern, Issue, Name, PortRange, RuleMatch, TextRegex, Transport,
};
use wormway_core::net::IpSet;
use wormway_outbound::{Addresses, Destination, Host, Outbound, Outbounds};
use wormway_runtime::{BoxFuture, Engine, Staged};

/// The rules of a configuration in the order in which they decide, and what else of it decides
/// where connections may go.
pub(crate) struct Rules {
    /// The rules.
    rules: Vec<CompiledRule>,
    /// Where connections go that no rule matches.
    direct: Arc<Outbound>,
    /// The ports that Wormway itself listens on, for TCP and for UDP.
    own_ports: [HashSet<u16>; 2],
}

/// A rule, ready to be compared with connections. Conditions that are `None` hold for all of them.
struct CompiledRule {
    /// Its name.
    name: Name,
    /// Where it sends connections.
    outbound: Arc<Outbound>,
    /// The names of destinations.
    domains: Option<Domains>,
    /// The networks of destinations.
    ips: Option<IpSet>,
    /// The ports of destinations.
    ports: Option<Box<[PortRange]>>,
    /// What is sent there.
    transport: Option<Transport>,
    /// The listeners.
    listeners: Option<HashSet<Name>>,
    /// The consumers.
    consumers: Option<HashSet<Name>>,
    /// The networks of clients.
    client_ips: Option<IpSet>,
}

/// What the rules go by.
pub(crate) struct Asked<'a> {
    /// The listener that the connection came in on.
    pub(crate) listener: &'a Name,
    /// The consumer that it is from, if clients have to say.
    pub(crate) consumer: Option<&'a Name>,
    /// The address of the client.
    pub(crate) client: IpAddr,
    /// Where it wants to go.
    pub(crate) destination: &'a Destination,
    /// What it wants to send there.
    pub(crate) transport: Transport,
}

impl Rules {
    /// Compiles the rules of `config`, whose outbounds are among `outbounds`.
    pub(crate) fn new(config: &Config, outbounds: &Outbounds) -> Result<Self, Vec<Issue>> {
        let mut rules = Vec::new();
        let mut issues = Vec::new();
        for (name, rule) in &config.rules {
            let Some(outbound) = outbounds.find(rule.outbound.as_str()) else {
                // Validation rules it out.
                let problem = format!("unknown outbound \"{}\"", rule.outbound);
                issues.push(Issue::new(format!("rules.{name}.outbound"), problem));
                continue;
            };
            let compiled = CompiledRule::new(name, &rule.r#match, outbound);
            rules.push((rule.priority(), compiled));
        }
        if !issues.is_empty() {
            return Err(issues);
        }
        // Stable, so that rules of the same priority stay in the order of their names.
        rules.sort_by_key(|(priority, _)| std::cmp::Reverse(*priority));
        let own_ports = |transport| {
            let listeners = config.listeners.values();
            listeners
                .filter(|listener| listener.transports().contains(&transport))
                .flat_map(|listener| &listener.listen)
                .map(|address| address.port())
                .collect()
        };
        Ok(Self {
            rules: rules.into_iter().map(|(_, rule)| rule).collect(),
            direct: outbounds.direct(),
            own_ports: [own_ports(Transport::Tcp), own_ports(Transport::Udp)],
        })
    }

    /// None, so that everything goes through `direct`.
    pub(crate) fn none(direct: Arc<Outbound>) -> Self {
        Self {
            rules: Vec::new(),
            direct,
            own_ports: Default::default(),
        }
    }

    /// Returns the ports that Wormway itself listens on for `transport`.
    pub(crate) fn own_ports(&self, transport: Transport) -> &HashSet<u16> {
        let [tcp, udp] = &self.own_ports;
        match transport {
            Transport::Tcp => tcp,
            Transport::Udp => udp,
        }
    }

    /// Returns where the connection that `asked` describes goes, with the name of the rule that
    /// says so, if one does. Rules with networks have `addresses` look the destination up; names
    /// that have none are in no network.
    pub(crate) async fn decide(
        &self,
        asked: &Asked<'_>,
        addresses: &Addresses<'_>,
    ) -> (&Arc<Outbound>, Option<&Name>) {
        for rule in self.rules.iter().filter(|rule| rule.matches(asked)) {
            if let Some(networks) = &rule.ips {
                let found = addresses.get().await.as_deref().unwrap_or_default();
                if !found.iter().any(|ip| networks.contains(*ip)) {
                    continue;
                }
            }
            return (&rule.outbound, Some(&rule.name));
        }
        (&self.direct, None)
    }
}

impl CompiledRule {
    /// Compiles the conditions `matches` of the rule called `name`, which sends to `outbound`.
    fn new(name: &Name, matches: &RuleMatch, outbound: Arc<Outbound>) -> Self {
        let names = |names: &[Name]| {
            let names = names.iter().cloned().collect::<HashSet<_>>();
            Some(names).filter(|names| !names.is_empty())
        };
        let networks = |networks| Some(IpSet::new(networks)).filter(|set| !set.is_empty());
        Self {
            name: name.clone(),
            outbound,
            domains: (!matches.domains.is_empty()).then(|| Domains::new(&matches.domains)),
            ips: networks(&matches.ips),
            ports: (!matches.ports.is_empty()).then(|| matches.ports.as_slice().into()),
            transport: match matches.transports.as_slice() {
                [first, rest @ ..] if rest.iter().all(|other| other == first) => Some(*first),
                // Both of them are as good as none.
                _ => None,
            },
            listeners: names(&matches.listeners),
            consumers: names(&matches.consumers),
            client_ips: networks(&matches.client_ips),
        }
    }

    /// Whether every condition but the one on the networks of destinations holds.
    fn matches(&self, asked: &Asked<'_>) -> bool {
        let Destination { host, port } = asked.destination;
        let ports = self.ports.as_deref();
        ports.is_none_or(|ports| ports.iter().any(|range| range.contains(*port)))
            && self
                .transport
                .is_none_or(|transport| transport == asked.transport)
            && self
                .listeners
                .as_ref()
                .is_none_or(|names| names.contains(asked.listener))
            && self.consumers.as_ref().is_none_or(|names| {
                asked
                    .consumer
                    .is_some_and(|consumer| names.contains(consumer))
            })
            && self
                .client_ips
                .as_ref()
                .is_none_or(|networks| networks.contains(asked.client))
            && self.domains.as_ref().is_none_or(|domains| match host {
                Host::Name(name) => domains.contain(name.as_str()),
                Host::Ip(_) => false,
            })
    }
}

/// The names of the destinations of a rule. However many there are, comparing takes as many
/// lookups as a name has labels, and then the regular expressions.
struct Domains {
    /// Names that stand for every name below them as well.
    domains: HashSet<Box<str>>,
    /// Names that stand for themselves.
    exact: HashSet<Box<str>>,
    /// Regular expressions.
    regexes: Box<[TextRegex]>,
}

impl Domains {
    /// Sorts `patterns` by kind.
    fn new(patterns: &[DomainPattern]) -> Self {
        let (mut domains, mut exact) = (HashSet::new(), HashSet::new());
        let mut regexes = Vec::new();
        for pattern in patterns {
            match pattern {
                DomainPattern::Domain(name) => {
                    domains.insert(name.as_str().into());
                }
                DomainPattern::Exact(name) => {
                    exact.insert(name.as_str().into());
                }
                DomainPattern::Regex(regex) => regexes.push(regex.clone()),
            }
        }
        Self {
            domains,
            exact,
            regexes: regexes.into(),
        }
    }

    /// Whether `name` is one of these names, in lowercase and without a dot at the end.
    fn contain(&self, name: &str) -> bool {
        let below = || {
            let dots = name.match_indices('.').map(|(at, _)| &name[at + 1..]);
            std::iter::once(name)
                .chain(dots)
                .any(|parent| self.domains.contains(parent))
        };
        self.exact.contains(name)
            || (!self.domains.is_empty() && below())
            || self
                .regexes
                .iter()
                .any(|regex| regex.is_match(name.as_bytes()))
    }
}

/// The engine of the rules: compiles those of each configuration, and publishes them when the
/// change commits.
pub(crate) struct Ruling {
    /// Where the rules in effect are published.
    pub(crate) target: Arc<ArcSwapOption<Rules>>,
    /// The outbounds that rules name.
    pub(crate) outbounds: Outbounds,
}

impl Engine for Ruling {
    /// Compiles the rules of `config`.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            let next: Box<dyn Staged> = Box::new(Next {
                target: self.target.clone(),
                rules: Arc::new(Rules::new(config, &self.outbounds)?),
            });
            Ok(next)
        })
    }
}

/// Compiled rules waiting to be published.
struct Next {
    /// Where to publish them.
    target: Arc<ArcSwapOption<Rules>>,
    /// The rules.
    rules: Arc<Rules>,
}

impl Staged for Next {
    /// Publishes the rules, for the connections from now on.
    fn commit(self: Box<Self>) {
        self.target.store(Some(self.rules));
    }
}

#[cfg(test)]
mod tests {
    use wormway_core::config::{DnsSettings, Rule};
    use wormway_dns::Resolver;
    use wormway_tls::Certificates;

    use super::*;

    /// Compiles the rules of `text`.
    fn rules(text: &str) -> Rules {
        let listeners = "[listeners.home]\nlisten = [\"127.0.0.1:1080\"]\nprotocol = \"socks5\"\n\
            [listeners.away]\nlisten = [\"127.0.0.1:1081\", \"[::1]:1082\"]\nprotocol = \"mixed\"\n\
            [listeners.dns]\nlisten = [\"127.0.0.1:53\"]\nprotocol = \"udp\"\n\
            [consumers.alice]\n[consumers.bob]\n";
        let text = format!("version = 1\n{listeners}{text}");
        let resolver = Resolver::new(DnsSettings::default());
        let outbounds = Outbounds::new(resolver, Certificates::new("."));
        let rules = Rules::new(&Config::from_toml(&text).unwrap(), &outbounds);
        rules.ok().unwrap()
    }

    /// Returns the rule that decides on a connection of `consumer` from `client` on `listener` to
    /// `host` at `port`, and where it goes.
    async fn decide(
        rules: &Rules,
        (listener, consumer, client): (&str, Option<&str>, &str),
        host: &str,
        port: u16,
    ) -> (String, String) {
        let settings: DnsSettings = DnsSettings {
            hosts: [
                ("inside.test", vec!["10.0.0.1", "192.0.2.1"]),
                ("outside.test", vec!["198.51.100.1"]),
                ("nowhere.test", vec![]),
            ]
            .into_iter()
            .map(|(name, ips)| {
                let ips = ips.iter().map(|ip| ip.parse().unwrap()).collect();
                (name.parse().unwrap(), ips)
            })
            .collect(),
            ..DnsSettings::default()
        };
        let resolver = Resolver::new(settings);
        let destination = Destination::new(Host::parse(host).unwrap(), port).unwrap();
        let consumer: Option<Name> = consumer.map(|name| name.parse().unwrap());
        let asked = Asked {
            listener: &listener.parse().unwrap(),
            consumer: consumer.as_ref(),
            client: client.parse().unwrap(),
            destination: &destination,
            transport: Transport::Tcp,
        };
        let addresses = Addresses::new(&resolver, &destination.host);
        let (outbound, rule) = rules.decide(&asked, &addresses).await;
        let rule = rule.map_or_else(|| "-".to_owned(), Name::to_string);
        (rule, outbound.name().to_string())
    }

    /// Every condition of a rule has to hold, each with one of its values.
    #[tokio::test]
    async fn compares_every_condition() {
        let rules = rules(
            r#"
            [rules.all]
            outbound = "block"
            [rules.all.match]
            domains = ["test", { exact = "example.com" }, { regex = "^ads?\\." }]
            ips = ["10.0.0.0/8", "2001:db8::/32"]
            ports = [443, "8000-8100"]
            listeners = ["home"]
            consumers = ["alice"]
            client_ips = ["203.0.113.0/24"]
            "#,
        );
        let who = ("home", Some("alice"), "203.0.113.9");
        let blocked = ("all".to_owned(), "block".to_owned());
        let direct = ("-".to_owned(), "direct".to_owned());
        for port in [443, 8000, 8100] {
            assert_eq!(decide(&rules, who, "inside.test", port).await, blocked);
        }
        for (who, host, port) in [
            (who, "inside.test", 80),
            (who, "outside.test", 443),
            (who, "nowhere.test", 443),
            // Without a name, whatever the address.
            (who, "10.0.0.1", 443),
            (("away", Some("alice"), "203.0.113.9"), "inside.test", 443),
            (("home", Some("bob"), "203.0.113.9"), "inside.test", 443),
            (("home", None, "203.0.113.9"), "inside.test", 443),
            (("home", Some("alice"), "203.0.114.1"), "inside.test", 443),
        ] {
            assert_eq!(
                decide(&rules, who, host, port).await,
                direct,
                "{host}:{port}"
            );
        }
    }

    /// Domains stand for the names below them, label by label; exact names and expressions do
    /// not.
    #[test]
    fn finds_names() {
        let patterns = |patterns: &str| {
            let rule: Rule = serde_json::from_str(&format!(
                r#"{{"outbound":"block","match":{{"domains":{patterns}}}}}"#
            ))
            .unwrap();
            Domains::new(&rule.r#match.domains)
        };
        let domains =
            patterns(r#"["example.com", {"exact":"one.org"}, {"regex":"^ads?[0-9]*\\."}]"#);
        for name in [
            "example.com",
            "www.example.com",
            "a.b.c.example.com",
            "one.org",
            "ad.net",
            "ads24.shop.net",
        ] {
            assert!(domains.contain(name), "{name}");
        }
        for name in [
            "com",
            "notexample.com",
            "example.com.cn",
            "www.one.org",
            "bads.net",
        ] {
            assert!(!domains.contain(name), "{name}");
        }
    }

    /// Among the rules that match, the highest priority decides, then the first name; without
    /// any, connections go straight on.
    #[tokio::test]
    async fn decides_by_priority_then_name() {
        let rules = rules(
            r#"
            [rules.a]
            match = { ports = [80] }
            outbound = "direct"
            [rules.b]
            match = { ports = [80] }
            outbound = "block"
            [rules.c]
            priority = 5
            match = { domains = ["high.test"] }
            outbound = "block"
            [rules.d]
            priority = -5
            match = { ports = ["1-1023"] }
            outbound = "block"
            "#,
        );
        let who = ("home", None, "127.0.0.1");
        let of = async |host: &str, port: u16| {
            let (rule, outbound) = decide(&rules, who, host, port).await;
            format!("{rule} {outbound}")
        };
        assert_eq!(of("low.test", 80).await, "a direct");
        assert_eq!(of("high.test", 80).await, "c block");
        assert_eq!(of("low.test", 443).await, "d block");
        assert_eq!(of("low.test", 8443).await, "- direct");
        let own = |transport| rules.own_ports(transport).clone();
        assert_eq!(own(Transport::Tcp), HashSet::from([1080, 1081, 1082]));
        assert_eq!(own(Transport::Udp), HashSet::from([53]));
    }

    /// Rules may be for connections or for datagrams only.
    #[test]
    fn tells_connections_from_datagrams() {
        let of = |transports: &str| {
            let rule = format!("[rules.a]\nmatch = {{ {transports} }}\noutbound = \"block\"\n");
            let rules = rules(&rule);
            [Transport::Tcp, Transport::Udp].map(|transport| {
                rules.rules[0].matches(&Asked {
                    listener: &"home".parse().unwrap(),
                    consumer: None,
                    client: IpAddr::from([127, 0, 0, 1]),
                    destination: &Destination::new(Host::parse("a.test").unwrap(), 1).unwrap(),
                    transport,
                })
            })
        };
        assert_eq!(of("transports = [\"tcp\"]"), [true, false]);
        assert_eq!(of("transports = [\"udp\", \"udp\"]"), [false, true]);
        assert_eq!(of("transports = [\"udp\", \"tcp\"]"), [true, true]);
        assert_eq!(of(""), [true, true]);
    }
}
