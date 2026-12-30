//! How protocols plug in: a factory builds one service per listener, and the service serves the
//! connections that listener accepts. Engines build the state that the services share.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::watch;
use wormway_core::config::{Listener, Name, Protocol};

use crate::connections::Connections;
use crate::consumers::AccountsReport;
use crate::datagram::{DatagramClient, StartedFlow};
use crate::engine::Engine;
use crate::groups::GroupsReport;
use crate::handover::{Handover, Unwrapped};
use crate::health::HealthReport;
use crate::quic::{Newcomer, QuicSettings};
use crate::shares::SharesReport;
use crate::stats::StatsReport;
use crate::tls::{AcmeReport, TlsReport};
use crate::tunnels::{AgentsReport, TunnelFactory};

/// A boxed future, as returned by [`Service`] and [`Engine`] methods.
pub type BoxFuture<'a, T = ()> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Error type of [`ServiceFactory::create`].
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Turns `true` when the service starts draining: finish the work in progress, then close the
/// connection. It is the same type as Pingora's `ShutdownWatch`.
pub type Shutdown = watch::Receiver<bool>;

/// An accepted connection.
#[derive(Debug)]
pub struct Connection {
    /// The TCP stream.
    pub stream: TcpStream,
    /// Address of the client: the one that connected, or the one that the PROXY protocol header
    /// of a trusted proxy told.
    pub peer: SocketAddr,
    /// Address of the trusted proxy that connected, if it told another address for the client.
    pub proxy: Option<SocketAddr>,
}

/// Serves the connections of one listener, the flows of datagrams of a UDP listener, or both, or
/// clients over QUIC.
///
/// Every listener has its own service. When the settings of a listener change, new connections
/// and flows go to a new service, and the old one keeps its own until they end or the shutdown
/// timeout closes them.
pub trait Service: Send + Sync + 'static {
    /// Serves one connection until it ends. Services of UDP listeners get none.
    fn serve(self: Arc<Self>, conn: Connection, shutdown: Shutdown) -> BoxFuture<'static> {
        drop((conn, shutdown));
        Box::pin(async {})
    }

    /// Serves one connection that another listener has accepted, which has taken off what was
    /// around it, until it ends. Services that nobody passes connections to get none.
    fn serve_unwrapped(self: Arc<Self>, conn: Unwrapped, shutdown: Shutdown) -> BoxFuture<'static> {
        drop((conn, shutdown));
        Box::pin(async {})
    }

    /// Returns the session that `datagram` belongs to, for services whose clients name one. What
    /// belongs to a session goes to its flow, wherever it comes from. Otherwise, whatever one
    /// client sends to one address does. It is called for every datagram, by the loop that
    /// receives them, and may change the datagram, which goes on as it leaves it.
    fn session_of(&self, datagram: &mut [u8]) -> Option<u64> {
        let _ = datagram;
        None
    }

    /// Starts a flow for `client`, which has sent `first` to a UDP listener, and has the flow
    /// take that, or returns `None` to drop it. The loop that calls it receives for every client
    /// of the socket, so it must not wait for anything. Services of other listeners get none.
    fn start_flow(
        self: Arc<Self>,
        client: DatagramClient,
        first: &mut [u8],
        shutdown: Shutdown,
    ) -> Option<StartedFlow> {
        let _ = (client, first, shutdown);
        None
    }

    /// Returns what the sockets of a listener for QUIC need to know, whenever they have to take
    /// clients for this service from then on. Those of other listeners ask for nothing.
    fn quic(&self) -> Option<QuicSettings> {
        None
    }

    /// Serves a client that wants to connect over QUIC, until it is gone. Services of other
    /// listeners get none.
    fn serve_quic(self: Arc<Self>, client: Newcomer, shutdown: Shutdown) -> BoxFuture<'static> {
        drop((client, shutdown));
        Box::pin(async {})
    }

    /// Called once when the service starts draining, after `shutdown` turned `true`. Close idle
    /// connections here, such as HTTP keep-alive connections waiting for their next request. The
    /// change that the service makes way for is only over when this returns, so it must not wait for
    /// anything.
    fn drain(&self) {}
}

/// Builds the services of one protocol.
pub trait ServiceFactory: Send + Sync + 'static {
    /// Builds the service of listener `name`.
    fn create(&self, name: &Name, listener: &Listener) -> Result<Arc<dyn Service>, BoxError>;
}

/// Service factories by protocol, that of tunnels, the engines that build their shared state, and
/// the reports of the health of the upstreams, of the groups of outbounds, of the machines that
/// have signed in for some, of the certificates, of ACME, of the consumers, of what they need to
/// get in and of the traffic. A listener whose protocol has no factory is rejected.
#[derive(Default)]
pub struct Services {
    /// The factory of each available protocol.
    factories: HashMap<Protocol, Arc<dyn ServiceFactory>>,
    /// Builds what keeps tunnels up, if that is available.
    tunnels: Option<Arc<dyn TunnelFactory>>,
    /// Engines in the order they were added, which is the order they prepare and commit in.
    engines: Vec<Arc<dyn Engine>>,
    /// Reports the health of the upstreams, if a service has upstreams.
    health: Option<Arc<dyn HealthReport>>,
    /// Reports the groups of outbounds and looks at them on request, if there are outbounds.
    groups: Option<Arc<dyn GroupsReport>>,
    /// Reports the machines that have signed in for outbounds, if there are outbounds.
    agents: Option<Arc<dyn AgentsReport>>,
    /// Reports the certificates in effect, if a service has certificates.
    tls: Option<Arc<dyn TlsReport>>,
    /// Reports the certificates that ACME manages and renews them on request, if ACME runs.
    acme: Option<Arc<dyn AcmeReport>>,
    /// Reports the consumers and resets their quotas on request, if they have accounts.
    accounts: Option<Arc<dyn AccountsReport>>,
    /// Tells what consumers need to get in, if there are links to the listeners.
    shares: Option<Arc<dyn SharesReport>>,
    /// Reports the traffic of the last minute, if a service counts it.
    stats: Option<Arc<dyn StatsReport>>,
    /// The connections that services pass on.
    connections: Connections,
    /// Has listeners serve what others have accepted.
    handover: Handover,
}

impl Services {
    /// Creates an empty set, which rejects every listener.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the factory of `protocol`, replacing any previous one.
    pub fn register(&mut self, protocol: Protocol, factory: impl ServiceFactory) {
        self.factories.insert(protocol, Arc::new(factory));
    }

    /// Sets the factory of tunnels, replacing any previous one.
    pub fn set_tunnels(&mut self, factory: impl TunnelFactory) {
        self.tunnels = Some(Arc::new(factory));
    }

    /// Adds an engine. Engines prepare and commit in the order they were added.
    pub fn add_engine(&mut self, engine: impl Engine) {
        self.engines.push(Arc::new(engine));
    }

    /// Sets the report of the health of the upstreams, replacing any previous one.
    pub fn set_health_report(&mut self, report: impl HealthReport) {
        self.health = Some(Arc::new(report));
    }

    /// Sets the report of the groups of outbounds, replacing any previous one.
    pub fn set_groups_report(&mut self, report: impl GroupsReport) {
        self.groups = Some(Arc::new(report));
    }

    /// Sets the report of the machines that have signed in for outbounds, replacing any previous
    /// one.
    pub fn set_agents_report(&mut self, report: impl AgentsReport) {
        self.agents = Some(Arc::new(report));
    }

    /// Sets the report of the certificates in effect, replacing any previous one.
    pub fn set_tls_report(&mut self, report: impl TlsReport) {
        self.tls = Some(Arc::new(report));
    }

    /// Sets the report of the certificates that ACME manages, replacing any previous one.
    pub fn set_acme_report(&mut self, report: impl AcmeReport) {
        self.acme = Some(Arc::new(report));
    }

    /// Sets the report of the consumers, replacing any previous one.
    pub fn set_accounts_report(&mut self, report: impl AccountsReport) {
        self.accounts = Some(Arc::new(report));
    }

    /// Sets what tells consumers how to get in, replacing any previous one.
    pub fn set_shares_report(&mut self, report: impl SharesReport) {
        self.shares = Some(Arc::new(report));
    }

    /// Sets the report of the traffic of the last minute, replacing any previous one.
    pub fn set_stats_report(&mut self, report: impl StatsReport) {
        self.stats = Some(Arc::new(report));
    }

    /// Returns the list of open connections, which services add those to that they pass on.
    pub fn connections(&self) -> &Connections {
        &self.connections
    }

    /// Returns what services have other listeners serve a connection with.
    pub fn handover(&self) -> &Handover {
        &self.handover
    }

    /// Returns the factory of `protocol`.
    pub(crate) fn get(&self, protocol: Protocol) -> Option<&Arc<dyn ServiceFactory>> {
        self.factories.get(&protocol)
    }

    /// Returns the factory of tunnels, if any.
    pub(crate) fn tunnels(&self) -> Option<&Arc<dyn TunnelFactory>> {
        self.tunnels.as_ref()
    }

    /// Returns the report of the health of the upstreams, if any.
    pub(crate) fn health_report(&self) -> Option<&Arc<dyn HealthReport>> {
        self.health.as_ref()
    }

    /// Returns the report of the groups of outbounds, if any.
    pub(crate) fn groups_report(&self) -> Option<&Arc<dyn GroupsReport>> {
        self.groups.as_ref()
    }

    /// Returns the report of the machines that have signed in for outbounds, if any.
    pub(crate) fn agents_report(&self) -> Option<&Arc<dyn AgentsReport>> {
        self.agents.as_ref()
    }

    /// Returns the report of the certificates in effect, if any.
    pub(crate) fn tls_report(&self) -> Option<&Arc<dyn TlsReport>> {
        self.tls.as_ref()
    }

    /// Returns the report of the certificates that ACME manages, if any.
    pub(crate) fn acme_report(&self) -> Option<&Arc<dyn AcmeReport>> {
        self.acme.as_ref()
    }

    /// Returns the report of the consumers, if any.
    pub(crate) fn accounts_report(&self) -> Option<&Arc<dyn AccountsReport>> {
        self.accounts.as_ref()
    }

    /// Returns what tells consumers how to get in, if any.
    pub(crate) fn shares_report(&self) -> Option<&Arc<dyn SharesReport>> {
        self.shares.as_ref()
    }

    /// Returns the report of the traffic of the last minute, if any.
    pub(crate) fn stats_report(&self) -> Option<&Arc<dyn StatsReport>> {
        self.stats.as_ref()
    }

    /// Returns the engines in the order they were added.
    pub(crate) fn engines(&self) -> &[Arc<dyn Engine>] {
        &self.engines
    }
}
