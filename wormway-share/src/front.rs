//! Routes of the gateway as those outside see them: at which addresses, for which hosts, and with
//! which certificates.

use wormway_core::config::{Config, Listener, PathPattern, PublicAddress, PublicHost, Route};
use wormway_tls::Certificates;

use crate::door::Presented;
use crate::links::escape;

/// The usual port of HTTPS.
const HTTPS: u16 = 443;

/// A route, on the listener that is the best way to it.
pub(crate) struct Front {
    /// The hosts that it answers for, but for wildcards. Without any, it answers for all.
    pub(crate) hosts: Vec<PublicHost>,
    /// Whether it answers for some hosts only.
    is_picky: bool,
    /// The path that leads there, the way that URLs have it, unless only a regular expression
    /// tells.
    pub(crate) path: Option<String>,
    /// Where clients reach the listener, if its settings tell.
    pub(crate) public: Vec<PublicAddress>,
    /// The port that it listens on.
    pub(crate) port: u16,
    /// Whether only this machine gets to its addresses.
    pub(crate) is_local: bool,
    /// The certificates that it can present, if it speaks TLS.
    pub(crate) certificates: Option<Vec<Presented>>,
}

impl Front {
    /// Takes `route` from `config`, if it has a listener.
    pub(crate) fn new(config: &Config, route: &Route) -> Option<Self> {
        let listeners = config.listeners.iter();
        let listeners = listeners.filter(|(name, listener)| route.is_on(name, listener));
        // Passwords go through it: better over TLS.
        let is_local = |listener: &Listener| listener.listen.iter().all(|at| at.ip().is_loopback());
        let best = |listener: &Listener| {
            (
                listener.tls.is_some(),
                !listener.public.is_empty(),
                !is_local(listener),
            )
        };
        let (_, listener) = listeners.max_by_key(|(_, listener)| best(listener))?;
        let conditions = &route.r#match;
        let hosts = conditions.hosts.iter();
        let mut paths = conditions.paths.iter().filter_map(|path| match path {
            PathPattern::Prefix(path) | PathPattern::Exact(path) => Some(path.as_str()),
            PathPattern::Regex(_) => None,
        });
        let any = conditions.paths.is_empty().then_some("/");
        let path = paths.next().or(any);
        Some(Self {
            hosts: hosts
                .filter_map(|host| host.to_string().parse().ok())
                .collect(),
            is_picky: !conditions.hosts.is_empty(),
            path: path.map(|path| {
                let segments: Vec<_> = path.split('/').map(escape).collect();
                segments.join("/")
            }),
            public: listener.public.clone(),
            port: listener.listen.first()?.port(),
            is_local: is_local(listener),
            certificates: Presented::of(config, listener),
        })
    }

    /// Whether requests for `host` get there.
    pub(crate) fn suits(&self, host: &PublicHost) -> bool {
        !self.is_picky || self.hosts.contains(host)
    }

    /// Whether clients that connect to `port` speak TLS: something in front of the listener may end
    /// it.
    pub(crate) fn is_encrypted(&self, port: u16) -> bool {
        self.certificates.is_some() || port == HTTPS
    }

    /// Returns the host that its settings or the names of its `certificates` say leads there.
    pub(crate) fn host(&self, certificates: &Certificates) -> Option<PublicHost> {
        let public = self.public.first().map(|public| &public.host);
        let certified = || Presented::host_of(self.certificates.as_deref()?, certificates);
        self.hosts.first().or(public).cloned().or_else(certified)
    }
}
