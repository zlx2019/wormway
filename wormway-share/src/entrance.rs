//! Where the subscriptions are for those outside, so that the dashboard can show their addresses.

use wormway_core::config::{Config, Listener, Name, PathPattern, PublicAddress, PublicHost, Route};
use wormway_tls::Certificates;

use crate::door::Presented;
use crate::links::escape;

/// A route with a subscription, on the listener that is the best way to it.
pub(crate) struct Entrance {
    /// The route.
    pub(crate) route: Name,
    /// The hosts that it answers for, but for wildcards. Without any, it answers for all.
    hosts: Vec<PublicHost>,
    /// Whether it answers for some hosts only.
    is_picky: bool,
    /// The path in front of the token, with a slash at the end.
    path: String,
    /// What its settings say that leads to the proxies.
    leads_to: Option<PublicHost>,
    /// Where clients reach the listener, if its settings tell.
    public: Option<PublicAddress>,
    /// The port that it listens on.
    port: u16,
    /// The certificates that it can present, if it speaks TLS.
    certificates: Option<Vec<Presented>>,
}

impl Entrance {
    /// Takes `route` called `name` from `config`, if it has a subscription and a listener.
    pub(crate) fn new(config: &Config, name: &Name, route: &Route) -> Option<Self> {
        let subscription = route.subscription.as_ref()?;
        let listeners = config.listeners.iter();
        let listeners = listeners.filter(|(name, listener)| route.is_on(name, listener));
        // Passwords go through it: better over TLS.
        let best = |listener: &Listener| {
            let is_local = listener.listen.iter().all(|at| at.ip().is_loopback());
            (
                listener.tls.is_some(),
                !listener.public.is_empty(),
                !is_local,
            )
        };
        let (_, listener) = listeners.max_by_key(|(_, listener)| best(listener))?;
        let conditions = &route.r#match;
        let hosts = conditions.hosts.iter();
        let path = conditions.paths.first().map(|path| match path {
            PathPattern::Prefix(path) | PathPattern::Exact(path) => path.as_str(),
            PathPattern::Regex(_) => "/",
        });
        let segments = path.unwrap_or_default().split('/');
        let segments = segments.filter(|segment| !segment.is_empty());
        let path: String = segments
            .map(|segment| format!("{}/", escape(segment)))
            .collect();
        Some(Self {
            route: name.clone(),
            hosts: hosts
                .filter_map(|host| host.to_string().parse().ok())
                .collect(),
            is_picky: !conditions.hosts.is_empty(),
            path: format!("/{path}"),
            leads_to: subscription.host.clone(),
            public: listener.public.first().cloned(),
            port: listener.listen.first()?.port(),
            certificates: Presented::of(config, listener),
        })
    }

    /// Returns the host that its settings say leads here, or to the proxies.
    pub(crate) fn host(&self, certificates: &Certificates) -> Option<PublicHost> {
        let public = self.public.as_ref().map(|public| &public.host);
        let named = self.leads_to.as_ref().or(self.hosts.first()).or(public);
        let certified = || {
            let mut presented = self.certificates.iter().flatten();
            let host = presented.find_map(|one| one.host(certificates))?;
            host.parse().ok()
        };
        named.cloned().or_else(certified)
    }

    /// Returns the address of the subscription for whoever has `token`, at `host` unless its
    /// settings tell another one; nothing if nobody knows any.
    pub(crate) fn url(&self, host: Option<&PublicHost>, token: &str) -> Option<String> {
        let public = self.public.as_ref();
        let suits = |host: &&PublicHost| !self.is_picky || self.hosts.contains(host);
        let host = public
            .map(|public| &public.host)
            .filter(suits)
            .or(self.hosts.first())
            .or(host.filter(suits))?;
        let port = public.and_then(|public| public.port).unwrap_or(self.port);
        // Something in front of it may end TLS.
        let (scheme, usual) = if self.certificates.is_some() || port == 443 {
            ("https", 443)
        } else {
            ("http", 80)
        };
        let port = if port == usual {
            String::new()
        } else {
            format!(":{port}")
        };
        let (host, path) = (host.in_url(), &self.path);
        Some(format!("{scheme}://{host}{port}{path}{token}"))
    }
}
