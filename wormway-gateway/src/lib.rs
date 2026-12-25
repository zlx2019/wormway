//! The gateway of Wormway: serves the listeners with protocol `http` through Pingora and routes
//! their requests to upstreams, and passes the connections of those with protocol `tcp` or `tls`,
//! and the datagrams of those with protocol `udp`, on to upstreams by the same kind of routes.
//!
//! [`Gateway::register`] adds four parts to the [`Services`] of the runtime: the service factories
//! of these protocols, of which that of `http` gives every listener its own Pingora proxy, an
//! engine that compiles the routes and upstreams of each configuration into a snapshot shared by
//! all listeners, the report of the health of the upstreams, and the report of the traffic of the
//! last minute, by route and by upstream. Every request takes the snapshot in effect when it starts
//! and keeps it until it ends; a connection that is passed on keeps its route and its upstream.
//! Upstreams may be reached through the [`Outbounds`]. Listeners with TLS present the certificates
//! of [`Certificates`], and HTTP listeners agree on HTTP/2 or HTTP/1.1 during the handshake; routes
//! with authentication let the consumers of [`Accounts`] in, and routes with a subscription have
//! [`Shares`] tell them how to use the proxies. Clients who ask for WebSocket can be let into one
//! of those: the listener that a route names goes on with their connection. With an [`AccessLog`],
//! every request and every connection that is passed on gets a line in it. They and their attempts
//! at targets are counted in the metrics of the process-wide recorder of the `metrics` crate.
//! Pingora types do not appear in the public API.

mod accepted;
mod auth;
mod changes;
mod client;
mod compress;
mod errors;
mod fetch;
mod files;
mod forward_auth;
mod handed;
mod headers;
mod health;
mod kept;
mod l4;
mod limit;
mod listener;
mod probe;
mod proxy;
mod request;
mod route;
mod snapshot;
mod stats;
mod subscription;
mod telemetry;
mod template;
mod upstream;
mod upstream_tls;
mod websocket;

use std::num::NonZeroUsize;
use std::sync::Arc;

use arc_swap::ArcSwap;
use pingora::server::configuration::ServerConf;
use wormway_accounts::Accounts;
use wormway_core::config::Protocol;
use wormway_outbound::Outbounds;
use wormway_runtime::{AccessLog, Services};
use wormway_share::Shares;
use wormway_tls::Certificates;

use crate::l4::{Recorders, TcpListeners, UdpListeners};
use crate::listener::HttpListeners;
use crate::snapshot::{GatewaySnapshot, Report, Routing};

/// The gateway.
pub struct Gateway {
    /// Pingora settings of every proxy.
    conf: ServerConf,
    /// Certificates of the listeners with TLS.
    certificates: Certificates,
    /// The accounts of the consumers.
    accounts: Accounts,
    /// What tells them how to use the proxies.
    shares: Shares,
    /// The outbounds that upstreams name.
    outbounds: Outbounds,
    /// Where the line of each request and connection goes, if the access log is on.
    access_log: Option<AccessLog>,
}

impl Gateway {
    /// Creates a gateway for a data plane with `threads` worker threads, whose listeners with
    /// TLS present `certificates` and whose routes with authentication let the consumers of
    /// `accounts` in, while those with a subscription tell what `shares` knows. Upstreams are
    /// reached through `outbounds`. The engines of all of them have to be there before that of the
    /// gateway. The number of threads sizes the pools of idle upstream connections.
    pub fn new(
        threads: usize,
        certificates: Certificates,
        accounts: Accounts,
        shares: Shares,
        outbounds: Outbounds,
    ) -> Self {
        let conf = ServerConf {
            threads: threads.max(1),
            ..ServerConf::default()
        };
        Self {
            conf,
            certificates,
            accounts,
            shares,
            outbounds,
            access_log: None,
        }
    }

    /// Writes a line for every request, and for every connection that is passed on, to
    /// `access_log`.
    pub fn with_access_log(mut self, access_log: AccessLog) -> Self {
        self.access_log = Some(access_log);
        self
    }

    /// Keeps up to `size` idle connections to upstreams per worker thread, in the pool of each
    /// listener, instead of 128. Pingora reuses connections even with a pool of 0, hence at
    /// least 1.
    pub fn with_upstream_keepalive_pool_size(mut self, size: NonZeroUsize) -> Self {
        self.conf.upstream_keepalive_pool_size = size.get();
        self
    }

    /// Registers the gateway with `services`: the service factories of its protocols, the engine of
    /// its routes and upstreams, and the reports of the health of the upstreams and of the traffic.
    /// The engines of the certificates, of the accounts, of the shares and of the outbounds are
    /// registered on their own, see [`Certificates::register`], [`Accounts::register`],
    /// [`Shares::register`] and [`Outbounds::register`].
    pub fn register(self, services: &mut Services) {
        let handover = services.handover().clone();
        let first = GatewaySnapshot::new(self.accounts.clone(), self.shares, handover);
        // What is in effect, shared by the listeners and the engine.
        let snapshot = Arc::new(ArcSwap::from_pointee(first));
        let routing = Routing::new(snapshot.clone(), self.certificates.clone(), self.outbounds);
        let report = Report(snapshot.clone());
        let traffic = stats::Report(snapshot.clone());
        telemetry::describe();
        let recorders = Recorders {
            accounts: self.accounts.clone(),
            connections: services.connections().clone(),
            access_log: self.access_log.clone(),
        };
        let tcp = TcpListeners::new(
            snapshot.clone(),
            self.certificates.clone(),
            recorders.clone(),
        );
        services.register(Protocol::Tcp, tcp.clone());
        services.register(Protocol::Tls, tcp);
        let udp = UdpListeners::new(snapshot.clone(), recorders);
        services.register(Protocol::Udp, udp);
        let http = HttpListeners::new(
            snapshot,
            Arc::new(self.conf),
            self.certificates,
            self.accounts,
            self.access_log,
        );
        services.register(Protocol::Http, http);
        services.add_engine(routing);
        services.set_health_report(report);
        services.set_stats_report(traffic);
    }
}
