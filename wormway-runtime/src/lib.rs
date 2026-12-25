//! The Wormway runtime: owns the listeners, hands each accepted connection to the service of its
//! protocol, switches to new configurations without dropping connections, and drains them on
//! shutdown. Listeners behind proxies learn the addresses of clients through the PROXY protocol,
//! and access rules decide which addresses may connect, whatever the protocol.
//!
//! Protocols plug in through [`ServiceFactory`], and state shared by their services, such as a
//! routing table, through [`Engine`]; [`Server`] runs the listeners of a configuration and applies
//! new ones. A [`HealthReport`] tells how the targets of the upstreams are doing, a [`TlsReport`]
//! which certificates are in effect, an [`AcmeReport`] how ACME is getting its certificates, an
//! [`AccountsReport`] what the consumers have used, a [`SharesReport`] what they need to get in,
//! and a [`StatsReport`] how much traffic there was in the last minute. Services that pass
//! connections on as they are do so with [`relay()`], and add them to the [`Connections`] that are
//! open; all of them write what they did to the [`AccessLog`]. On UDP listeners, what belongs
//! together is a [`Flow`] of datagrams, and on those for QUIC, a client that wants to connect is a
//! [`Newcomer`]. A connection that turns out to be for another listener goes there through a
//! [`Handover`]. Tunnels to other machines run like listeners, each with a [`TunnelService`].

mod access_log;
mod connections;
mod consumers;
mod datagram;
mod engine;
mod groups;
mod handover;
mod health;
mod host;
mod inbox;
mod proxy_protocol;
mod quic;
mod relay;
mod runner;
mod server;
mod service;
mod shares;
mod snapshot;
mod socket;
mod stats;
mod stream;
mod telemetry;
mod tls;
mod tunnels;

pub use access_log::{AccessLog, Endpoint, Record};
pub use connections::{
    CLOSED, ConnectionFilter, ConnectionReport, Connections, Listing, OpenConnection, Way,
};
pub use consumers::{AccountsReport, ConsumerReport, ConsumerState};
pub use datagram::{
    DatagramClient, Flow, StartedFlow, bind_datagrams, connect_datagrams, datagram_error,
    open_datagrams, send_datagram, send_datagram_to,
};
pub use engine::{Engine, Staged};
pub use groups::{GroupReport, GroupsReport, MemberReport, MemberState};
pub use handover::{Handover, Inside, TlsFacts, Unwrapped};
pub use health::{HealthReport, TargetReport, TargetState, UpstreamReport};
pub use inbox::{Batch, Inbox, Reader};
pub use proxy_protocol::{datagram_header, proxy_header};
pub use quic::{Newcomer, QuicSettings};
pub use relay::{Counted, Direction, End, Meter, Pass, relay};
pub use server::{ApplyError, Prepared, Server};
pub use service::{BoxError, BoxFuture, Connection, Service, ServiceFactory, Services, Shutdown};
pub use shares::{
    InviteLink, InviteReport, LinkReport, QrCode, ShareReport, SharesReport, SubscriptionReport,
};
pub use snapshot::Snapshot;
pub use stats::{PeriodReport, SeriesReport, StatsReport, TrafficReport};
pub use stream::{Duplex, Stream, keep_alive, limit_unsent};
pub use tls::{AcmeCertificateReport, AcmeReport, CertificateReport, TlsReport};
pub use tunnels::{
    AgentReport, AgentState, AgentsReport, Carriage, CrewReport, TunnelFactory, TunnelReport,
    TunnelService, TunnelState, UplinkReport,
};
