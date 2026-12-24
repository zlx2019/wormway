//! Where the subscriptions are for those outside, so that the dashboard can show their addresses.

use wormway_core::config::{Config, Name, PublicHost, Route};
use wormway_tls::Certificates;

use crate::front::Front;

/// A route with a subscription.
pub(crate) struct Entrance {
    /// The route.
    pub(crate) route: Name,
    /// Where that is.
    front: Front,
    /// What its settings say that leads to the proxies.
    leads_to: Option<PublicHost>,
}

impl Entrance {
    /// Takes `route` called `name` from `config`, if it has a subscription and a listener.
    pub(crate) fn new(config: &Config, name: &Name, route: &Route) -> Option<Self> {
        let subscription = route.subscription.as_ref()?;
        Some(Self {
            route: name.clone(),
            front: Front::new(config, route)?,
            leads_to: subscription.host.clone(),
        })
    }

    /// Returns the host that its settings say leads here, or to the proxies.
    pub(crate) fn host(&self, certificates: &Certificates) -> Option<PublicHost> {
        let named = self.leads_to.clone();
        named.or_else(|| self.front.host(certificates))
    }

    /// Returns the address of the subscription for whoever has `token`, at `host` unless its
    /// settings tell another one; nothing if nobody knows any.
    pub(crate) fn url(&self, host: Option<&PublicHost>, token: &str) -> Option<String> {
        let front = &self.front;
        let public = front.public.first();
        let suits = |host: &&PublicHost| front.suits(host);
        let host = public
            .map(|public| &public.host)
            .filter(suits)
            .or(front.hosts.first())
            .or(host.filter(suits))?;
        let port = public.and_then(|public| public.port).unwrap_or(front.port);
        let (scheme, usual) = if front.is_encrypted(port) {
            ("https", 443)
        } else {
            ("http", 80)
        };
        let port = if port == usual {
            String::new()
        } else {
            format!(":{port}")
        };
        // The token comes behind the last slash.
        let path = front.path.as_deref().unwrap_or_default();
        let (host, path) = (host.in_url(), path.trim_end_matches('/'));
        Some(format!("{scheme}://{host}{port}{path}/{token}"))
    }
}
