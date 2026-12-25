//! Listening sockets and the loops that take what comes in.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use socket2::{Domain, Protocol, Type};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use wormway_core::config::{Listener, Name, ServerSettings, Transport};

use crate::datagram::{DatagramSocket, Flows, receive_loop};
use crate::host::Host;
use crate::quic::Entrance;
use crate::service::Connection;
use crate::stream::keep_alive;

/// How often a free port is looked for that both TCP and UDP have.
const PORT_TRIES: usize = 16;

/// How the listening sockets are opened, from the static settings.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SocketOptions {
    /// Connections that the system holds for a socket until they are accepted.
    backlog: i32,
    /// Sockets per address: one per worker thread with `SO_REUSEPORT`, otherwise one.
    copies: usize,
}

impl SocketOptions {
    /// Takes the backlog and `reuseport` from `settings`, for a runtime with `workers` threads.
    /// `SO_REUSEPORT` spreads connections over the sockets only on Linux, so other systems get
    /// one socket per address.
    pub(crate) fn new(settings: &ServerSettings, workers: usize) -> Self {
        let copies = match (settings.reuseport, cfg!(target_os = "linux")) {
            (true, true) => {
                info!(
                    sockets = workers,
                    "reuseport: one socket per worker thread and address"
                );
                workers.max(1)
            }
            (true, false) => {
                warn!("reuseport works on Linux only, so every address gets one socket");
                1
            }
            (false, _) => 1,
        };
        Self {
            backlog: i32::try_from(settings.backlog.get()).unwrap_or(i32::MAX),
            copies,
        }
    }
}

/// What the sockets of an address take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Connections over TCP.
    Tcp,
    /// Datagrams over UDP.
    Datagrams,
    /// Connections over QUIC, which goes over UDP.
    Quic,
}

impl Kind {
    /// Returns the kinds of sockets that each address of `listener` needs.
    pub(crate) fn of(listener: &Listener) -> impl Iterator<Item = Self> {
        let is_quic = listener.protocol.is_quic();
        listener
            .transports()
            .iter()
            .map(move |transport| match transport {
                Transport::Tcp => Self::Tcp,
                Transport::Udp if is_quic => Self::Quic,
                Transport::Udp => Self::Datagrams,
            })
    }
}

impl fmt::Display for Kind {
    /// Writes what the logs call it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Datagrams => "udp",
            Self::Quic => "quic",
        })
    }
}

/// Bound sockets of one address that do not take anything yet.
pub(crate) struct Bound {
    /// Address from the configuration.
    configured: SocketAddr,
    /// Address actually bound, which differs for port 0.
    local: SocketAddr,
    /// The sockets, registered with the data-plane runtime.
    opened: Opened,
}

/// The sockets of one address.
enum Opened {
    /// For TCP connections.
    Tcp(Vec<TcpListener>),
    /// For UDP datagrams.
    Datagrams(Vec<DatagramSocket>),
    /// For QUIC. There is only one: with several, a client that moves to another address would get
    /// to one that does not know its connection.
    Quic(Box<wormway_quic::Socket>),
}

/// Binds `addr` for each of `kinds` as `options` say, and registers the sockets with the runtime of
/// `handle`. Port 0 stands for a port that is free for all of them.
pub(crate) fn bind(
    addr: SocketAddr,
    kinds: &[Kind],
    options: SocketOptions,
    handle: &Handle,
) -> io::Result<Vec<Bound>> {
    // Register with the data-plane runtime, not with the runtime applying the configuration.
    let _runtime = handle.enter();
    let looks = addr.port() == 0 && kinds.len() > 1;
    let mut tries = if looks { PORT_TRIES } else { 1 };
    loop {
        tries -= 1;
        match bind_all(addr, kinds, options) {
            Err(error) if tries > 0 && error.kind() == io::ErrorKind::AddrInUse => {}
            bound => return bound,
        }
    }
}

/// Binds `addr` for each of `kinds`, see [`bind`]: the others at the port that the first one got.
fn bind_all(addr: SocketAddr, kinds: &[Kind], options: SocketOptions) -> io::Result<Vec<Bound>> {
    let mut bound: Vec<Bound> = Vec::with_capacity(kinds.len());
    for &kind in kinds {
        let at = bound.first().map_or(addr, |first| first.local);
        let one = bind_one(at, kind, options);
        bound.push(Bound {
            configured: addr,
            ..one.map_err(|error| explain(error, kind))?
        });
    }
    Ok(bound)
}

/// Says more about an `error` of binding an address for a `kind` of socket: which other program has
/// it is easy to find out, but not that this one still does.
fn explain(error: io::Error, kind: Kind) -> io::Error {
    if kind == Kind::Tcp || error.kind() != io::ErrorKind::AddrInUse {
        return error;
    }
    let problem = "address already in use, by another program, or by the clients of a UDP listener that was changed or removed: they keep it until they are done, or until the shutdown timeout ends";
    io::Error::new(error.kind(), problem)
}

/// Binds `addr` for `kind` as `options` say, and registers the sockets with the current runtime.
fn bind_one(addr: SocketAddr, kind: Kind, options: SocketOptions) -> io::Result<Bound> {
    let (local, opened) = match kind {
        Kind::Tcp => {
            let open = |addr| open(addr, options);
            let sockets = copies(
                addr,
                options.copies,
                open,
                std::net::TcpListener::local_addr,
            )?;
            let local = sockets[0].local_addr()?;
            let sockets = sockets.into_iter().map(TcpListener::from_std);
            (local, Opened::Tcp(sockets.collect::<io::Result<_>>()?))
        }
        Kind::Datagrams => {
            let open = |addr| DatagramSocket::open(addr, options.copies > 1);
            let sockets = copies(addr, options.copies, open, std::net::UdpSocket::local_addr)?;
            let local = sockets[0].local_addr()?;
            let sockets = sockets.into_iter().map(DatagramSocket::from_std);
            (
                local,
                Opened::Datagrams(sockets.collect::<io::Result<_>>()?),
            )
        }
        Kind::Quic => {
            let socket = DatagramSocket::open(addr, false)?;
            let socket = Box::new(wormway_quic::Socket::new(socket)?);
            (socket.local(), Opened::Quic(socket))
        }
    };
    Ok(Bound {
        configured: addr,
        local,
        opened,
    })
}

/// Opens `count` sockets on `addr`, at least one: the others on the port that the first one got,
/// for port 0.
fn copies<S>(
    addr: SocketAddr,
    count: usize,
    open: impl Fn(SocketAddr) -> io::Result<S>,
    local: impl Fn(&S) -> io::Result<SocketAddr>,
) -> io::Result<Vec<S>> {
    let first = open(addr)?;
    let bound = local(&first)?;
    let mut sockets = vec![first];
    for _ in 1..count {
        sockets.push(open(bound)?);
    }
    Ok(sockets)
}

/// Opens a non-blocking socket listening on `addr`. IPv6 sockets take IPv6 connections only, so
/// that the same port can listen on IPv4 too, and copies share the address through
/// `SO_REUSEPORT`. The system looks after the connections that it accepts.
fn open(addr: SocketAddr, options: SocketOptions) -> io::Result<std::net::TcpListener> {
    let socket =
        socket2::Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    // As the standard library does on Unix: a restart can listen again right away, while
    // connections of the last run still wait out their close.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    #[cfg(target_os = "linux")]
    if options.copies > 1 {
        socket.set_reuse_port(true)?;
    }
    // The connections have it from here, at no cost. They work without it.
    let _ = keep_alive(&socket);
    socket.bind(&addr.into())?;
    socket.listen(options.backlog)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

impl Bound {
    /// Starts a loop per socket on `handle`. What comes in goes to `host` until the target
    /// changes.
    pub(crate) fn start(self, owner: Name, host: Arc<Host>, handle: &Handle) -> Socket {
        let target = Arc::new(ArcSwap::new(host.clone()));
        let stop = CancellationToken::new();
        let mut entrance = None;
        let kind = match self.opened {
            Opened::Tcp(listeners) => {
                for listener in listeners {
                    handle.spawn(accept_loop(listener, target.clone(), stop.clone()));
                }
                Kind::Tcp
            }
            Opened::Datagrams(sockets) => {
                let flows = Arc::new(Flows::default());
                for socket in sockets {
                    let (flows, target) = (flows.clone(), target.clone());
                    handle.spawn(receive_loop(socket, flows, target, stop.clone()));
                }
                Kind::Datagrams
            }
            Opened::Quic(socket) => {
                let _runtime = handle.enter();
                match Entrance::open(*socket) {
                    Ok(opened) => {
                        opened.serve(&host);
                        handle.spawn(opened.accept(target.clone(), stop.clone()));
                        entrance = Some(opened);
                    }
                    // All that it needs is there already.
                    Err(error) => tracing::error!(listener = %owner, %error, "cannot listen"),
                }
                Kind::Quic
            }
        };
        info!(listener = %owner, addr = %self.local, %kind, "listening");
        Socket {
            owner,
            configured: self.configured,
            kind,
            local: self.local,
            target,
            entrance,
            stop,
        }
    }
}

/// The listening sockets of one address, where what comes in goes to the current host of its
/// listener.
pub(crate) struct Socket {
    /// Listener the socket belongs to.
    pub(crate) owner: Name,
    /// Address from the configuration; port 0 asks for any free port.
    pub(crate) configured: SocketAddr,
    /// What the sockets take.
    pub(crate) kind: Kind,
    /// Address actually bound.
    pub(crate) local: SocketAddr,
    /// Host that new connections go to.
    target: Arc<ArcSwap<Host>>,
    /// The way in for those over QUIC.
    entrance: Option<Entrance>,
    /// Stops the loops, which close the sockets.
    stop: CancellationToken,
}

impl Socket {
    /// Whether new connections go to `host`.
    pub(crate) fn leads_to(&self, host: &Arc<Host>) -> bool {
        Arc::ptr_eq(&self.target.load(), host)
    }

    /// Has new connections go to `host` from now on, the one of listener `owner`. What the service
    /// needs of a socket for QUIC may have changed also if it is the same one as before.
    pub(crate) fn lead_to(&mut self, owner: Name, host: Arc<Host>) {
        self.owner = owner;
        if let Some(entrance) = &self.entrance {
            entrance.serve(&host);
        }
        self.target.store(host);
    }

    /// Stops accepting and closes the sockets. Open connections are not affected; the flows of a
    /// UDP socket get nothing more from their clients, and it closes with the last of them. One for
    /// QUIC closes with the last of its connections, which this returns something to wait for with,
    /// if there are any after `timeout` or once `over` is cancelled, no longer than it takes to tell
    /// their clients.
    pub(crate) fn close(
        self,
        timeout: Duration,
        over: CancellationToken,
    ) -> Option<impl Future<Output = ()> + Send + use<>> {
        info!(listener = %self.owner, addr = %self.local, kind = %self.kind, "stopped listening");
        self.stop.cancel();
        self.entrance
            .map(|entrance| entrance.wait_idle(timeout, over))
    }
}

/// Accepts connections until `stop` is cancelled, then drops the socket.
async fn accept_loop(listener: TcpListener, target: Arc<ArcSwap<Host>>, stop: CancellationToken) {
    loop {
        let accepted = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok((stream, peer)) => {
                // Proxied traffic is latency sensitive, so do not hold back small writes.
                if let Err(error) = stream.set_nodelay(true) {
                    warn!(%error, %peer, "cannot disable Nagle's algorithm");
                }
                // Elsewhere, they have only a part of it from the socket that listens.
                #[cfg(not(target_os = "linux"))]
                let _ = keep_alive(&stream);
                target.load().spawn(Connection {
                    stream,
                    peer,
                    proxy: None,
                });
            }
            Err(error) => pause_after(error).await,
        }
    }
}

/// Handles a failed accept or receive. Errors of a single connection are skipped. Others, such as
/// running out of file descriptors, pause briefly instead of retrying in a busy loop.
pub(crate) async fn pause_after(error: io::Error) {
    use io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset, Interrupted};
    if matches!(
        error.kind(),
        ConnectionAborted | ConnectionRefused | ConnectionReset | Interrupted
    ) {
        return;
    }
    warn!(%error, "cannot take what comes in, pausing for 100 ms");
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    /// IPv6 sockets take IPv6 connections only, and every socket can listen again right after
    /// a restart.
    #[test]
    fn opens_ipv6_sockets_for_ipv6_only() {
        let options = SocketOptions {
            backlog: 16,
            copies: 1,
        };
        let v6 = socket2::Socket::from(open("[::1]:0".parse().unwrap(), options).unwrap());
        assert!(v6.only_v6().unwrap());
        assert!(v6.reuse_address().unwrap());
        let v4 = socket2::Socket::from(open("127.0.0.1:0".parse().unwrap(), options).unwrap());
        assert!(v4.reuse_address().unwrap());
    }

    /// reuseport asks for one socket per worker thread on Linux and for one elsewhere; without
    /// it every address gets one. Backlogs beyond what the system takes are capped.
    #[test]
    fn counts_sockets_per_address() {
        let mut settings = ServerSettings::default();
        assert_eq!(SocketOptions::new(&settings, 4).copies, 1);
        settings.reuseport = true;
        let expected = if cfg!(target_os = "linux") { 4 } else { 1 };
        assert_eq!(SocketOptions::new(&settings, 4).copies, expected);
        assert_eq!(SocketOptions::new(&settings, 4).backlog, 4096);
        settings.backlog = NonZeroU32::MAX;
        assert_eq!(SocketOptions::new(&settings, 4).backlog, i32::MAX);
    }
}
