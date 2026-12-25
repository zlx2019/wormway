//! The proxies of Wormway: clients name where they want to go, with SOCKS5, HTTP, Shadowsocks,
//! Trojan, VLESS or Hysteria 2, and the rules of the configuration say how they get there.
//!
//! [`Proxy`] serves the listeners with protocol `socks5`, `http_proxy`, `mixed`, `shadowsocks`,
//! `trojan`, `vless` and `hysteria2`. A client signs in as a consumer unless the listener has no
//! `auth`, and asks for a connection to a destination, sends datagrams, or a plain HTTP request for
//! a server. The first of the rules that match decides which outbound that goes through: straight to
//! the destination, to another proxy, or nowhere. What goes straight out does not get to
//! destinations that are not on the internet unless the listener has `private_networks`, whatever
//! names stand for them.
//!
//! What clients ask for counts towards the limits of their consumer, and each connection and each
//! request gets a line in the access log.
//!
//! It also keeps the tunnels of the configuration up, for machines that nobody can connect to: what
//! comes in over them is served much like what clients ask for.

mod agent;
mod association;
mod datagrams;
mod disguise;
mod guard;
mod http;
mod hysteria2;
mod passage;
mod refusal;
mod rules;
mod service;
mod shadowsocks;
mod socks5;
mod telemetry;
mod tunnel;

use std::sync::Arc;

use arc_swap::{ArcSwap, ArcSwapOption};
use wormway_accounts::Accounts;
use wormway_core::config::Protocol;
use wormway_dns::Resolver;
use wormway_outbound::{Dialers, Outbounds};
use wormway_protocols::shadowsocks::Replays;
use wormway_runtime::{AccessLog, Connections, Handover, Services};
use wormway_tls::Certificates;

use crate::agent::Agents;
use crate::disguise::{Registry, Users};
use crate::guard::Guard;
use crate::hysteria2::Hidden;
use crate::rules::Ruling;
use crate::service::{ProxyListeners, Shared};
use crate::shadowsocks::KeyRing;

/// The proxies. [`Proxy::register`] adds them to the services of the runtime.
pub struct Proxy {
    /// What their listeners share.
    shared: Shared,
    /// The outbounds that rules name.
    outbounds: Outbounds,
}

impl Proxy {
    /// Proxies for the consumers with `accounts`, with the certificates of `certificates` for
    /// listeners with TLS. What goes straight out has its name looked up by `resolver`; the rest
    /// goes through `outbounds`, whose engine has to be there before that of the proxies.
    pub fn new(
        accounts: Accounts,
        certificates: Certificates,
        resolver: Resolver,
        outbounds: Outbounds,
    ) -> Self {
        Self {
            shared: Shared {
                accounts,
                certificates,
                resolver,
                trails: outbounds.trails().clone(),
                rules: Arc::new(ArcSwapOption::empty()),
                shadowsocks: Arc::new(ArcSwap::default()),
                replays: Replays::default(),
                users: Arc::new(ArcSwap::from_pointee(Users::default())),
                handover: Handover::default(),
                salamanders: Arc::new(ArcSwap::default()),
                guard: Guard::default(),
                connections: Connections::default(),
                access_log: None,
            },
            outbounds,
        }
    }

    /// Writes a line to `access_log` for everything that clients ask for.
    #[must_use]
    pub fn with_access_log(mut self, access_log: AccessLog) -> Self {
        self.shared.access_log = Some(access_log);
        self
    }

    /// Registers the protocols of the proxies, what keeps tunnels up, and the engines of both.
    pub fn register(mut self, services: &mut Services) {
        telemetry::describe();
        let (direct, dialers) = (
            self.outbounds.direct(),
            Dialers::new(self.outbounds.clone()),
        );
        dialers.register(services);
        self.shared.connections = services.connections().clone();
        self.shared.handover = services.handover().clone();
        services.add_engine(Ruling {
            target: self.shared.rules.clone(),
            outbounds: self.outbounds,
        });
        services.add_engine(KeyRing {
            target: self.shared.shadowsocks.clone(),
            accounts: self.shared.accounts.clone(),
            base: self.shared.certificates.base().to_owned(),
        });
        services.add_engine(Registry {
            target: self.shared.users.clone(),
            accounts: self.shared.accounts.clone(),
        });
        services.add_engine(Hidden {
            target: self.shared.salamanders.clone(),
            base: self.shared.certificates.base().to_owned(),
        });
        let shared = Arc::new(self.shared);
        services.set_tunnels(Agents {
            shared: shared.clone(),
            direct,
            dialers,
        });
        let listeners = ProxyListeners(shared);
        for protocol in [
            Protocol::Socks5,
            Protocol::HttpProxy,
            Protocol::Mixed,
            Protocol::Shadowsocks,
            Protocol::Trojan,
            Protocol::Vless,
            Protocol::Hysteria2,
        ] {
            services.register(protocol, listeners.clone());
        }
    }
}
