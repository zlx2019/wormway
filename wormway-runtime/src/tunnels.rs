//! Tunnels, at both ends. Machines that nobody can connect to connect to this one instead: the
//! outbounds report which of them have signed in. If this is such a machine, a service of its own
//! keeps each tunnel up that it makes, and reports how that is going. The Admin API shows both.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use wormway_core::config::{Name, Tunnel};

use crate::service::{BoxError, BoxFuture, Shutdown};

/// Reports the machines that have signed in for outbounds.
pub trait AgentsReport: Send + Sync + 'static {
    /// Returns every outbound in effect that machines can sign in for, in name order, with those
    /// that have.
    fn agents(&self) -> Vec<CrewReport>;
}

/// An outbound that leads to what other machines can reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrewReport {
    /// Name of the outbound.
    pub outbound: Name,
    /// The machines that have signed in for it, in the order in which they came.
    pub agents: Vec<AgentReport>,
}

/// A machine that has signed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentReport {
    /// What sets it apart from others that have signed in for the same outbound. It stays the same
    /// when it connects again.
    pub id: String,
    /// Its name, if it has told that.
    pub host: Option<String>,
    /// The version of its program.
    pub version: String,
    /// Where it lets others get to, as its configuration has it.
    pub offers: Vec<String>,
    /// Whether it passes datagrams on.
    pub takes_datagrams: bool,
    /// The address that it has connected from.
    pub address: SocketAddr,
    /// What its connection goes over.
    pub carriage: Carriage,
    /// Since when it is there.
    pub since: SystemTime,
    /// Whether it still is.
    pub state: AgentState,
    /// How long it takes to get there and back, as far as that is known.
    pub latency: Option<Duration>,
    /// How many connections and ways for datagrams go through it.
    pub streams: usize,
    /// How many bytes have come from it.
    pub received: u64,
    /// How many bytes have gone there.
    pub sent: u64,
}

/// Whether a machine is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentState {
    /// It is.
    There,
    /// It has not answered for a moment, so nothing new goes there.
    Silent,
    /// It is about to leave, once what goes through it is over.
    Leaving,
}

/// Keeps a tunnel up that this machine makes, and serves what comes in over it.
///
/// Every tunnel has its own service. When the settings of a tunnel change, there is a new one, and
/// the old one goes on until what goes through it is over, or until the shutdown timeout ends that.
pub trait TunnelService: Send + Sync + 'static {
    /// Runs until `shutdown` tells that the tunnel is no longer needed, and what goes through it is
    /// over.
    fn run(self: Arc<Self>, shutdown: Shutdown) -> BoxFuture<'static>;

    /// Returns how the tunnel is doing.
    fn state(&self) -> TunnelState;
}

/// Builds the services of tunnels.
pub trait TunnelFactory: Send + Sync + 'static {
    /// Builds the service of `tunnel`, which is called `name`.
    fn create(&self, name: &Name, tunnel: &Tunnel) -> Result<Arc<dyn TunnelService>, BoxError>;
}

/// A tunnel that this machine makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelReport {
    /// Its name.
    pub name: Name,
    /// How it is doing.
    pub state: TunnelState,
}

/// How a tunnel is doing that this machine makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelState {
    /// It has not been up so far, and nothing has gone wrong either.
    Starting,
    /// It is up.
    Up(UplinkReport),
    /// It is not.
    Down {
        /// Since when.
        since: SystemTime,
        /// What went wrong the last time that this machine has tried to connect.
        problem: String,
    },
}

/// The connection of a tunnel that is up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UplinkReport {
    /// The address that it goes to: that of the other Wormway, or of what is in front of it.
    pub address: SocketAddr,
    /// What it goes over.
    pub carriage: Carriage,
    /// Since when it is there.
    pub since: SystemTime,
    /// How long it takes to get there and back, as far as that is known.
    pub latency: Option<Duration>,
    /// How many connections and ways for datagrams go through it.
    pub streams: usize,
    /// How many bytes have come from the other side.
    pub received: u64,
    /// How many bytes have gone there.
    pub sent: u64,
}

/// What the connection of a tunnel goes over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carriage {
    /// QUIC.
    Quic,
    /// TLS.
    Tls,
    /// WebSocket, through a web server.
    WebSocket,
}

impl fmt::Display for Carriage {
    /// Writes the name that the logs and the Admin API have for it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Quic => "quic",
            Self::Tls => "tls",
            Self::WebSocket => "websocket",
        })
    }
}
