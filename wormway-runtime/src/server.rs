//! The server: runs the listeners of a configuration, switches to new configurations and shuts
//! down.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::runtime::Handle;
use tokio::sync::{Mutex, MutexGuard};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use wormway_core::config::{Config, ConfigError, Listener, Name, Protocol, PublicHost, Tunnel};

use crate::connections::Connections;
use crate::consumers::ConsumerReport;
use crate::engine::Staged;
use crate::groups::GroupReport;
use crate::health::UpstreamReport;
use crate::host::Host;
use crate::runner::Runner;
use crate::service::{BoxError, ServiceFactory, Services};
use crate::shares::{InviteReport, ShareReport};
use crate::snapshot::Snapshot;
use crate::socket::{self, Bound, Kind, Socket, SocketOptions};
use crate::stats::TrafficReport;
use crate::telemetry;
use crate::tls::{AcmeCertificateReport, CertificateReport};
use crate::tunnels::{CrewReport, TunnelFactory, TunnelReport};

/// Runs the listeners of a configuration and switches to new configurations without dropping
/// connections.
pub struct Server {
    /// Runtime that accepts and serves the connections.
    handle: Handle,
    /// Service factories by protocol, and the engines.
    services: Services,
    /// How long connections may take to finish when their service drains.
    shutdown_timeout: Duration,
    /// How the listening sockets are opened.
    socket_options: SocketOptions,
    /// The running listeners and tunnels. Held from `prepare` to `commit`, so changes do not
    /// overlap.
    state: Mutex<State>,
    /// The configuration in effect.
    snapshot: ArcSwap<Snapshot>,
    /// Drains of services that are no longer used.
    draining: TaskTracker,
    /// Sockets for QUIC that take nobody new, until their last connection is gone.
    closing: TaskTracker,
    /// Cancelled once nothing is served any longer, which is when nobody has to wait for those
    /// connections.
    over: CancellationToken,
}

/// The running listeners and tunnels.
#[derive(Default)]
struct State {
    /// Services by listener name, with the settings they were built from.
    hosts: BTreeMap<Name, (Listener, Arc<Host>)>,
    /// The tunnels in the same way.
    tunnels: BTreeMap<Name, (Tunnel, Arc<Runner>)>,
    /// Sockets of all listeners, in listener order.
    sockets: Vec<Socket>,
    /// Set by `shutdown`; later changes are refused.
    closed: bool,
}

/// The changes of one switch, prepared without touching anything that runs.
struct Plan {
    /// Services of the new configuration: reused ones for unchanged listeners, new ones for the
    /// others.
    hosts: BTreeMap<Name, (Listener, Arc<Host>)>,
    /// The sockets of every address in the new configuration, with its listener.
    sockets: Vec<(Name, Planned)>,
    /// The tunnels of the new configuration, those that have not changed among them.
    tunnels: BTreeMap<Name, (Tunnel, Arc<Runner>)>,
}

/// Where the sockets of one kind at one address come from.
enum Planned {
    /// The running socket at this index of `State::sockets` keeps accepting.
    Kept(usize),
    /// A new socket.
    New(Bound),
}

impl Server {
    /// Starts serving `config` with connections handled on the runtime of `handle`.
    pub async fn start(
        handle: Handle,
        services: Services,
        config: Config,
    ) -> Result<Self, ApplyError> {
        telemetry::describe();
        let workers = handle.metrics().num_workers();
        let server = Self {
            handle,
            services,
            shutdown_timeout: config.server.shutdown_timeout.get(),
            socket_options: SocketOptions::new(&config.server, workers),
            state: Mutex::default(),
            // Replaced by the first apply below before anyone can see it.
            snapshot: ArcSwap::from_pointee(Snapshot {
                version: 0,
                config: config.clone(),
            }),
            draining: TaskTracker::new(),
            closing: TaskTracker::new(),
            over: CancellationToken::new(),
        };
        server.apply(config).await?;
        Ok(server)
    }

    /// Checks that `config` could be applied: its validation rules hold and every protocol it
    /// uses is available. Engines are not prepared and addresses are not bound, so both can
    /// still fail later; [`Server::dry_run`] checks them too.
    pub fn validate(&self, config: &Config) -> Result<(), ApplyError> {
        config.validate().map_err(ConfigError::Invalid)?;
        for (name, listener) in &config.listeners {
            self.factory(name, listener.protocol)?;
        }
        for name in config.tunnels.keys() {
            self.tunnel_factory(name)?;
        }
        Ok(())
    }

    /// Prepares the switch to `config`: validates it, prepares every engine, builds the services
    /// of new and changed listeners and binds the new addresses. Nothing running changes before
    /// [`Prepared::commit`], and dropping the result discards it. Other changes wait until
    /// then.
    pub async fn prepare(&self, config: Config) -> Result<Prepared<'_>, ApplyError> {
        let prepared = self.try_prepare(config).await;
        if prepared.is_err() {
            telemetry::config_applied(false);
        }
        prepared
    }

    /// Prepares the switch to `config` like [`Server::prepare`] and discards it, so that
    /// everything a change could run into comes up: broken rules, problems of the engines such
    /// as unreadable files, and addresses that cannot be bound. Nothing running changes, and it
    /// does not count as a change in the metrics. Other changes wait until it is done.
    pub async fn dry_run(&self, config: Config) -> Result<(), ApplyError> {
        self.try_prepare(config).await.map(drop)
    }

    /// Switches to `config` and returns its snapshot: [`Server::prepare`], then
    /// [`Prepared::commit`].
    ///
    /// Unchanged listeners keep running untouched. Changed and removed listeners drain: their
    /// old services are told so before this returns, and their open connections stay with them
    /// until they end or the shutdown timeout closes them. Addresses that stay keep their
    /// socket, so no connection is refused during the switch. The same goes for tunnels. On error
    /// nothing changes.
    ///
    /// Static settings keep the values given to [`Server::start`].
    pub async fn apply(&self, config: Config) -> Result<Arc<Snapshot>, ApplyError> {
        Ok(self.prepare(config).await?.commit())
    }

    /// Applies the configuration in effect again, so that engines read their sources again,
    /// such as certificate files. Listeners whose settings did not change keep running
    /// untouched. A change that another caller commits meanwhile is kept, not undone.
    pub async fn reapply(&self) -> Result<Arc<Snapshot>, ApplyError> {
        let state = self.state.lock().await;
        // Read under the lock, so that it is the newest configuration.
        let config = self.snapshot.load().config.clone();
        let prepared = self.prepare_locked(state, config).await;
        if prepared.is_err() {
            telemetry::config_applied(false);
        }
        Ok(prepared?.commit())
    }

    /// Returns the configuration in effect.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.load_full()
    }

    /// Returns the bound addresses of every listener.
    pub async fn listeners(&self) -> BTreeMap<Name, Vec<SocketAddr>> {
        let state = self.state.lock().await;
        let mut listeners: BTreeMap<Name, Vec<SocketAddr>> = state
            .hosts
            .keys()
            .map(|name| (name.clone(), Vec::new()))
            .collect();
        for socket in &state.sockets {
            // One that takes both TCP and UDP has two sockets.
            if let Some(addrs) = listeners.get_mut(&socket.owner)
                && !addrs.contains(&socket.local)
            {
                addrs.push(socket.local);
            }
        }
        listeners
    }

    /// Returns the upstreams in effect with the health of their targets; none without a health
    /// report.
    pub fn upstreams(&self) -> Vec<UpstreamReport> {
        self.services
            .health_report()
            .map(|report| report.upstreams())
            .unwrap_or_default()
    }

    /// Returns the groups of outbounds and how their members are doing; none without outbounds.
    pub fn groups(&self) -> Vec<GroupReport> {
        self.services
            .groups_report()
            .map(|report| report.groups())
            .unwrap_or_default()
    }

    /// Has every member of the group of outbounds called `name` looked at, and returns what has come
    /// of it, or `None` if there is no such group.
    pub async fn look_at_group(&self, name: &Name) -> Option<GroupReport> {
        self.services.groups_report()?.look(name).await
    }

    /// Returns the outbounds that machines sign in for, with those that are there; none without
    /// outbounds.
    pub fn agents(&self) -> Vec<CrewReport> {
        self.services
            .agents_report()
            .map(|report| report.agents())
            .unwrap_or_default()
    }

    /// Returns the tunnels that this machine makes, and how they are doing.
    pub async fn tunnels(&self) -> Vec<TunnelReport> {
        let state = self.state.lock().await;
        let runners = state.tunnels.values();
        runners.map(|(_, runner)| runner.report()).collect()
    }

    /// Returns the certificates in effect; none without a certificate report.
    pub fn certificates(&self) -> Vec<CertificateReport> {
        self.services
            .tls_report()
            .map(|report| report.certificates())
            .unwrap_or_default()
    }

    /// Returns how ACME is doing with each certificate it manages; none without ACME.
    pub fn acme_certificates(&self) -> Vec<AcmeCertificateReport> {
        self.services
            .acme_report()
            .map(|report| report.certificates())
            .unwrap_or_default()
    }

    /// Asks ACME to order certificate `name` again as soon as possible. Returns `false` without
    /// ACME, or if the configuration in effect does not get `name` through it.
    pub fn renew_certificate(&self, name: &Name) -> bool {
        self.services
            .acme_report()
            .is_some_and(|report| report.renew(name))
    }

    /// Returns the connections that the services pass on.
    pub fn connections(&self) -> &Connections {
        self.services.connections()
    }

    /// Returns how the consumers are doing; none without a report of theirs.
    pub fn consumers(&self) -> Vec<ConsumerReport> {
        self.services
            .accounts_report()
            .map(|report| report.consumers())
            .unwrap_or_default()
    }

    /// Has what was used until now saved, if it is saved at all.
    pub async fn save_usage(&self) {
        if let Some(report) = self.services.accounts_report() {
            report.save_usage().await;
        }
    }

    /// Has what consumer `name` has used in its period no longer count towards its quota. Returns
    /// `false` if there is no such consumer.
    pub async fn reset_quota(&self, name: &Name) -> Result<bool, BoxError> {
        match self.services.accounts_report() {
            Some(report) => report.reset_quota(name).await,
            None => Ok(false),
        }
    }

    /// Returns what consumer `name` needs to get in, or `None` if there is no such consumer.
    /// `host` leads to the listeners whose settings do not tell where clients reach them.
    pub fn share(&self, name: &Name, host: Option<&PublicHost>) -> Option<ShareReport> {
        self.services.shares_report()?.share(name, host)
    }

    /// Returns what a machine needs to sign in for `outbound`, see
    /// [`SharesReport::invite`](crate::SharesReport::invite); `None` as well if nothing tells.
    pub fn invite(&self, outbound: &Name, host: Option<&PublicHost>) -> Option<InviteReport> {
        self.services.shares_report()?.invite(outbound, host)
    }

    /// Returns the traffic of the last minute, if a service counts it.
    pub fn traffic(&self) -> Option<TrafficReport> {
        self.services.stats_report().map(|report| report.traffic())
    }

    /// Stops accepting on every listener and drains every service. Connections still open when
    /// the shutdown timeout ends are closed. Later changes are refused.
    pub async fn shutdown(&self) {
        {
            let mut state = self.state.lock().await;
            state.closed = true;
            self.services.handover().publish(std::iter::empty());
            for socket in state.sockets.drain(..) {
                self.close(socket);
            }
            for (_, host) in std::mem::take(&mut state.hosts).into_values() {
                self.retire(host);
            }
            for (_, runner) in std::mem::take(&mut state.tunnels).into_values() {
                self.end(runner);
            }
        }
        self.draining.close();
        self.draining.wait().await;
        self.over.cancel();
        self.closing.close();
        self.closing.wait().await;
    }

    /// Validates `config` and plans the switch to it while holding the state.
    async fn try_prepare(&self, config: Config) -> Result<Prepared<'_>, ApplyError> {
        self.validate(&config)?;
        let state = self.state.lock().await;
        self.prepare_locked(state, config).await
    }

    /// Prepares the engines and plans the switch to `config` with the state already held.
    async fn prepare_locked<'a>(
        &'a self,
        state: MutexGuard<'a, State>,
        config: Config,
    ) -> Result<Prepared<'a>, ApplyError> {
        if state.closed {
            return Err(ApplyError::ShuttingDown);
        }
        let staged = self.prepare_engines(&config).await?;
        let plan = self.plan(&state, &config)?;
        Ok(Prepared {
            server: self,
            state,
            staged,
            plan,
            config,
        })
    }

    /// Prepares every engine for `config`, in order. The problems of all of them are reported
    /// together.
    async fn prepare_engines(&self, config: &Config) -> Result<Vec<Box<dyn Staged>>, ApplyError> {
        let mut staged = Vec::with_capacity(self.services.engines().len());
        let mut issues = Vec::new();
        for engine in self.services.engines() {
            match engine.prepare(config).await {
                Ok(state) => staged.push(state),
                Err(problems) => issues.extend(problems),
            }
        }
        if issues.is_empty() {
            Ok(staged)
        } else {
            Err(ConfigError::Invalid(issues).into())
        }
    }

    /// Builds the services and binds the sockets that `config` needs. What runs is not touched, so
    /// an error leaves everything as it was.
    fn plan(&self, state: &State, config: &Config) -> Result<Plan, ApplyError> {
        let mut tunnels = BTreeMap::new();
        for (name, tunnel) in &config.tunnels {
            let runner = match state.tunnels.get(name) {
                Some((running, runner)) if running == tunnel => runner.clone(),
                _ => Arc::new(self.new_runner(name, tunnel)?),
            };
            tunnels.insert(name.clone(), (tunnel.clone(), runner));
        }

        let mut hosts = BTreeMap::new();
        for (name, listener) in &config.listeners {
            let host = match state.hosts.get(name) {
                Some((running, host)) if running == listener => host.clone(),
                _ => Arc::new(self.new_host(name, listener)?),
            };
            hosts.insert(name.clone(), (listener.clone(), host));
        }

        let mut kept = vec![false; state.sockets.len()];
        let mut sockets = Vec::new();
        for (name, (listener, host)) in &hosts {
            for &addr in &listener.listen {
                let mut missing = Vec::new();
                for kind in Kind::of(listener) {
                    // A fixed port keeps its socket whichever listener takes it over. Port 0
                    // binds any free port, so its socket is kept only for the same, unchanged
                    // service.
                    let reusable = |&(i, socket): &(usize, &Socket)| {
                        !kept[i]
                            && socket.configured == addr
                            && socket.kind == kind
                            && (addr.port() != 0 || socket.leads_to(host))
                    };
                    match state.sockets.iter().enumerate().find(reusable) {
                        Some((i, _)) => {
                            kept[i] = true;
                            sockets.push((name.clone(), Planned::Kept(i)));
                        }
                        None => missing.push(kind),
                    }
                }
                let bound = socket::bind(addr, &missing, self.socket_options, &self.handle);
                let bound = bound.map_err(|source| ApplyError::Bind {
                    listener: name.clone(),
                    addr,
                    source,
                })?;
                let bound = bound.into_iter().map(Planned::New);
                sockets.extend(bound.map(|planned| (name.clone(), planned)));
            }
        }
        Ok(Plan {
            hosts,
            sockets,
            tunnels,
        })
    }

    /// Returns the service factory for `protocol`, which listener `name` uses.
    fn factory(
        &self,
        name: &Name,
        protocol: Protocol,
    ) -> Result<&Arc<dyn ServiceFactory>, ApplyError> {
        self.services
            .get(protocol)
            .ok_or_else(|| ApplyError::Unsupported {
                listener: name.clone(),
                protocol,
            })
    }

    /// Returns the factory of tunnels, one of which is called `name`.
    fn tunnel_factory(&self, name: &Name) -> Result<&Arc<dyn TunnelFactory>, ApplyError> {
        let factory = self.services.tunnels();
        factory.ok_or_else(|| ApplyError::NoTunnels {
            tunnel: name.clone(),
        })
    }

    /// Builds the service of `tunnel`, which is called `name`.
    fn new_runner(&self, name: &Name, tunnel: &Tunnel) -> Result<Runner, ApplyError> {
        let service = self.tunnel_factory(name)?.create(name, tunnel);
        let service = service.map_err(|source| ApplyError::Tunnel {
            tunnel: name.clone(),
            source,
        })?;
        Ok(Runner::new(name.clone(), service))
    }

    /// Builds the service of `listener` with the factory of its protocol.
    fn new_host(&self, name: &Name, listener: &Listener) -> Result<Host, ApplyError> {
        let service = self
            .factory(name, listener.protocol)?
            .create(name, listener)
            .map_err(|source| ApplyError::Service {
                listener: name.clone(),
                source,
            })?;
        Ok(Host::new(name.clone(), listener, service))
    }

    /// Switches the running listeners over to `plan`. Everything that can fail happened in
    /// [`Server::plan`].
    fn commit(&self, state: &mut State, plan: Plan) {
        // New listeners may name others as soon as they accept something.
        let hosts = plan.hosts.iter().map(|(name, (_, host))| (name, host));
        self.services.handover().publish(hosts);
        let mut current: Vec<Option<Socket>> = state.sockets.drain(..).map(Some).collect();
        let mut sockets = Vec::with_capacity(plan.sockets.len());
        for (owner, planned) in plan.sockets {
            let host = plan.hosts[&owner].1.clone();
            match planned {
                Planned::Kept(i) => {
                    if let Some(mut socket) = current[i].take() {
                        socket.lead_to(owner, host);
                        sockets.push(socket);
                    }
                }
                Planned::New(bound) => sockets.push(bound.start(owner, host, &self.handle)),
            }
        }
        // Sockets that no listener kept.
        for socket in current.into_iter().flatten() {
            self.close(socket);
        }
        // Services that no listener uses any more.
        let old = std::mem::replace(&mut state.hosts, plan.hosts);
        for (_, host) in old.into_values() {
            if !state
                .hosts
                .values()
                .any(|(_, kept)| Arc::ptr_eq(kept, &host))
            {
                self.retire(host);
            }
        }
        state.sockets = sockets;
        // The new ones are there before the old ones leave.
        let old = std::mem::replace(&mut state.tunnels, plan.tunnels);
        let is_in = |runner: &Arc<Runner>, tunnels: &BTreeMap<_, (_, Arc<Runner>)>| {
            tunnels
                .values()
                .any(|(_, other)| Arc::ptr_eq(other, runner))
        };
        for (_, runner) in state.tunnels.values() {
            if !is_in(runner, &old) {
                runner.start(&self.handle);
            }
        }
        for (_, runner) in old.into_values() {
            if !is_in(&runner, &state.tunnels) {
                self.end(runner);
            }
        }
    }

    /// Closes `socket`, and waits in the background until the connections over it have ended, if it
    /// is what they go over.
    fn close(&self, socket: Socket) {
        if let Some(idle) = socket.close(self.shutdown_timeout, self.over.clone()) {
            self.closing.spawn_on(idle, &self.handle);
        }
    }

    /// Tells the tunnel of `runner` to drain right away, and waits for that in the background.
    fn end(&self, runner: Arc<Runner>) {
        runner.begin_drain();
        let timeout = self.shutdown_timeout;
        self.draining.spawn_on(
            async move { runner.finish_drain(timeout).await },
            &self.handle,
        );
    }

    /// Tells `host` to drain right away, so that it knows once the caller returns, and waits for
    /// its connections in the background.
    fn retire(&self, host: Arc<Host>) {
        host.begin_drain();
        let timeout = self.shutdown_timeout;
        self.draining.spawn_on(
            async move { host.finish_drain(timeout).await },
            &self.handle,
        );
    }
}

impl Drop for Server {
    /// Stops accepting if [`Server::shutdown`] was not called, and has the tunnels end. Open
    /// connections keep running until they end or their runtime shuts down.
    fn drop(&mut self) {
        let state = self.state.get_mut();
        for socket in state.sockets.drain(..) {
            drop(socket.close(Duration::ZERO, self.over.clone()));
        }
        for (_, runner) in state.tunnels.values() {
            runner.begin_drain();
        }
    }
}

// The Admin API shares the server with the signal handling, across threads.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Server>();
};

/// A configuration ready to switch to, from [`Server::prepare`]. Nothing running has changed
/// yet: dropping it discards the new services and sockets.
pub struct Prepared<'a> {
    /// The server to switch.
    server: &'a Server,
    /// Keeps other changes out until this one is committed or dropped.
    state: MutexGuard<'a, State>,
    /// State of every engine, in the order of the engines.
    staged: Vec<Box<dyn Staged>>,
    /// What to change.
    plan: Plan,
    /// The configuration to switch to.
    config: Config,
}

impl Prepared<'_> {
    /// Switches to the configuration and returns its snapshot. It cannot fail.
    ///
    /// Engines commit first, so that new listeners find their state when they start accepting.
    pub fn commit(self) -> Arc<Snapshot> {
        let Self {
            server,
            mut state,
            staged,
            plan,
            config,
        } = self;
        for engine in staged {
            engine.commit();
        }
        let snapshot = Arc::new(Snapshot {
            version: server.snapshot.load().version + 1,
            config,
        });
        server.snapshot.store(snapshot.clone());
        server.commit(&mut state, plan);
        telemetry::config_applied(true);
        snapshot
    }
}

/// Why a configuration could not be applied. The configuration in effect stays.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// The configuration breaks validation rules.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// No service factory is registered for the protocol of a listener.
    #[error("listener {listener}: protocol {protocol} is not available in this build")]
    Unsupported {
        /// The listener.
        listener: Name,
        /// Its protocol.
        protocol: Protocol,
    },
    /// The service factory of a listener failed.
    #[error("listener {listener}: cannot create the service")]
    Service {
        /// The listener.
        listener: Name,
        /// Why the factory failed.
        #[source]
        source: BoxError,
    },
    /// There is nothing that could keep a tunnel up.
    #[error("tunnel {tunnel}: tunnels are not available in this build")]
    NoTunnels {
        /// The tunnel.
        tunnel: Name,
    },
    /// The service of a tunnel could not be built.
    #[error("tunnel {tunnel}: cannot create the service")]
    Tunnel {
        /// The tunnel.
        tunnel: Name,
        /// Why that failed.
        #[source]
        source: BoxError,
    },
    /// An address could not be bound.
    #[error("listener {listener}: cannot listen on {addr}")]
    Bind {
        /// The listener.
        listener: Name,
        /// The address.
        addr: SocketAddr,
        /// Why binding failed.
        #[source]
        source: io::Error,
    },
    /// The server is shutting down and takes no more changes.
    #[error("the server is shutting down")]
    ShuttingDown,
}
