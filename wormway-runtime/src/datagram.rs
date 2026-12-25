//! UDP listeners. What one client sends to one address of this machine belongs together, as a
//! flow, for as long as the service of the listener says, unless the service finds a session in
//! the datagrams: then that is what a flow goes by, and its client may move to another address.
//! Every socket has a loop that receives for all of its flows and hands each datagram over right
//! away; only the first one of a flow goes to the service, which starts the flow.

use std::collections::HashMap;
use std::io::{self, IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use arc_swap::ArcSwap;
use nix::libc::{in_addr, in_pktinfo, in6_addr, in6_pktinfo};
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::host::Host;
use crate::service::BoxFuture;
use crate::socket::pause_after;

/// Room for the largest datagram.
const MAX_LEN: usize = 64 * 1024;
/// Bytes of datagrams that the system may hold for a socket, as far as it allows that many: a
/// burst comes in faster than it is passed on.
const BUFFER: usize = 4 * 1024 * 1024;

/// Takes the datagrams of one client.
pub trait Flow: Send + Sync {
    /// Takes the next datagram, which it may change, or returns `false` if the flow takes nothing
    /// more: the datagram, as it was, then starts another flow. `client` is where it comes from,
    /// which is another address than before now and then if the flow goes by a session; nothing
    /// says that the datagram is from the client before the flow has checked that. The loop that
    /// calls it receives for every client of the socket, so it must not wait for anything.
    fn take(&self, client: &DatagramClient, datagram: &mut [u8]) -> bool;
}

/// A flow that a service has started.
pub struct StartedFlow {
    /// Takes the datagrams of the client after the first one.
    pub flow: Arc<dyn Flow>,
    /// Runs for as long as the flow lasts, such as to send the client what comes back. Whatever
    /// the client sends after it has ended starts another flow, so a flow has to refuse what
    /// comes from the moment on when it decides to end.
    pub until: BoxFuture<'static>,
}

/// A client of a UDP listener: who it is, and the way to answer it.
#[derive(Clone)]
pub struct DatagramClient {
    /// The socket that the client sends to.
    socket: Arc<DatagramSocket>,
    /// Its address.
    peer: SocketAddr,
    /// The address of this machine that it sends to.
    local: SocketAddr,
}

impl PartialEq for DatagramClient {
    /// Whether both are at the same address, and reach the same one over the same socket.
    fn eq(&self, other: &Self) -> bool {
        self.peer == other.peer
            && self.local == other.local
            && Arc::ptr_eq(&self.socket, &other.socket)
    }
}

impl Eq for DatagramClient {}

impl DatagramClient {
    /// Returns the address of the client.
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Returns the address of this machine that the client sends to.
    pub fn local(&self) -> SocketAddr {
        self.local
    }

    /// Sends `datagram` to the client, from the address that it sends to. It does not wait: when
    /// the system has no room, the datagram is lost with [`io::ErrorKind::WouldBlock`].
    pub fn send(&self, datagram: &[u8]) -> io::Result<()> {
        self.socket.send(datagram, self.peer, self.local.ip())
    }
}

/// Sends `header` and `datagram` as one datagram over `socket`, which is connected to the server
/// that gets it. It does not wait: when the system has no room, the datagram is lost with
/// [`io::ErrorKind::WouldBlock`].
pub fn send_datagram(socket: &UdpSocket, header: &[u8], datagram: &[u8]) -> io::Result<()> {
    let socket = SockRef::from(socket);
    // Not through tokio, which knows that a new socket has room only after a while.
    if header.is_empty() {
        socket.send(datagram)
    } else {
        socket.send_vectored(&[IoSlice::new(header), IoSlice::new(datagram)])
    }
    .map(drop)
}

/// Sends `datagram` to `to` over `socket`, without waiting, see [`send_datagram`].
pub fn send_datagram_to(socket: &UdpSocket, datagram: &[u8], to: SocketAddr) -> io::Result<()> {
    SockRef::from(socket)
        .send_to(datagram, &to.into())
        .map(drop)
}

/// Has `socket` take datagrams from `peer` only from now on, and send there. What had come in from
/// others before is still received.
pub fn connect_datagrams(socket: &UdpSocket, peer: SocketAddr) -> io::Result<()> {
    SockRef::from(socket).connect(&peer.into())
}

/// Opens a socket for datagrams to and from `peer` only, at the address `local` if set. There may
/// be one for every datagram, so this does no more than it has to: connecting picks an address and
/// a port already.
pub fn open_datagrams(peer: SocketAddr, local: Option<IpAddr>) -> io::Result<UdpSocket> {
    let socket = create(peer)?;
    if let Some(local) = local {
        socket.bind(&SocketAddr::new(local, 0).into())?;
    }
    socket.connect(&peer.into())?;
    UdpSocket::from_std(socket.into())
}

/// Waits until the system finds something wrong with what was sent over `socket`, which is connected
/// to the server that gets it, and returns what that is, such as that nobody listens there. Whoever
/// waits for an answer does not get to know on Linux, and is the only one who does elsewhere.
pub async fn datagram_error(socket: &UdpSocket) -> io::Error {
    let found = socket.async_io(Interest::ERROR, || {
        let error = SockRef::from(socket).take_error()?;
        error.ok_or_else(|| io::ErrorKind::WouldBlock.into())
    });
    found.await.unwrap_or_else(|error| error)
}

/// Opens a socket for datagrams at `addr` with room for bursts of them. One for IPv6 takes
/// nothing else.
pub fn bind_datagrams(addr: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::from_std(bind(addr, |_| Ok(()))?)
}

/// Opens a socket for datagrams at `addr`, see [`bind_datagrams`], after `prepare` has set what
/// it needs besides.
fn bind(
    addr: SocketAddr,
    prepare: impl FnOnce(&Socket) -> io::Result<()>,
) -> io::Result<std::net::UdpSocket> {
    let socket = create(addr)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // The system gives less where it is told to.
    let _ = socket.set_recv_buffer_size(BUFFER);
    let _ = socket.set_send_buffer_size(BUFFER);
    prepare(&socket)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// Creates a socket for datagrams of the version of IP that `addr` has. It never blocks.
fn create(addr: SocketAddr) -> io::Result<Socket> {
    // Linux does both at once.
    #[cfg(target_os = "linux")]
    let kind = Type::DGRAM.nonblocking();
    #[cfg(not(target_os = "linux"))]
    let kind = Type::DGRAM;
    let socket = Socket::new(Domain::for_address(addr), kind, Some(Protocol::UDP))?;
    #[cfg(not(target_os = "linux"))]
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// The socket of a UDP listener.
pub(crate) struct DatagramSocket {
    /// The socket.
    socket: UdpSocket,
    /// The address that it is bound to.
    local: SocketAddr,
}

impl DatagramSocket {
    /// Opens a socket bound to `addr`, which shares it with others if `shared`. IPv6 sockets take
    /// IPv6 datagrams only, so that the same port can listen on IPv4 too.
    pub(crate) fn open(addr: SocketAddr, shared: bool) -> io::Result<std::net::UdpSocket> {
        bind(addr, |socket| {
            #[cfg(target_os = "linux")]
            if shared {
                socket.set_reuse_port(true)?;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = shared;
            // A socket for every address of the machine has to learn which one each datagram was
            // sent to, or answers would leave from another one, which clients do not take.
            if addr.ip().is_unspecified() {
                if addr.is_ipv4() {
                    setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?;
                } else {
                    setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
                }
            }
            Ok(())
        })
    }

    /// Registers `socket` with the current runtime.
    pub(crate) fn from_std(socket: std::net::UdpSocket) -> io::Result<Self> {
        Ok(Self {
            local: socket.local_addr()?,
            socket: UdpSocket::from_std(socket)?,
        })
    }

    /// Receives a datagram into `buffer`. Returns its length, who sent it and the address that it
    /// was sent to. `control` is room for what the system tells besides.
    async fn receive(
        &self,
        buffer: &mut [u8],
        control: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, IpAddr)> {
        if !self.local.ip().is_unspecified() {
            let (len, peer) = self.socket.recv_from(buffer).await?;
            return Ok((len, peer, self.local.ip()));
        }
        let receive = || receive_with_address(&self.socket, buffer, control);
        self.socket.async_io(Interest::READABLE, receive).await
    }

    /// Sends `datagram` to `peer` from `local`, an address of this machine, without waiting.
    fn send(&self, datagram: &[u8], peer: SocketAddr, local: IpAddr) -> io::Result<()> {
        if self.local.ip().is_unspecified() {
            send_from(&self.socket, datagram, peer, local)
        } else {
            SockRef::from(&self.socket).send_to(datagram, &peer.into())
        }
        .map(drop)
    }
}

/// Receives a datagram from `socket`, which is for every address, along with the one that it was
/// sent to.
fn receive_with_address(
    socket: &UdpSocket,
    buffer: &mut [u8],
    control: &mut [u8],
) -> io::Result<(usize, SocketAddr, IpAddr)> {
    let mut parts = [IoSliceMut::new(buffer)];
    let message = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut parts,
        Some(control),
        MsgFlags::empty(),
    )?;
    let invalid = |problem| io::Error::new(io::ErrorKind::InvalidData, problem);
    let peer = message.address.as_ref().and_then(socket_address);
    let peer = peer.ok_or_else(|| invalid("a datagram without an address"))?;
    let mut local = None;
    for control in message.cmsgs()? {
        match control {
            ControlMessageOwned::Ipv4PacketInfo(info) => local = Some(local_v4(&info).into()),
            ControlMessageOwned::Ipv6PacketInfo(info) => {
                local = Some(Ipv6Addr::from(info.ipi6_addr.s6_addr).into());
            }
            _ => {}
        }
    }
    let local = local.ok_or_else(|| invalid("a datagram that does not tell its destination"))?;
    Ok((message.bytes, peer, local))
}

/// Returns the address of this machine that a datagram was sent to. Linux tells the one to answer
/// from apart from the destination, which may be a broadcast address.
fn local_v4(info: &in_pktinfo) -> Ipv4Addr {
    let address = if cfg!(target_os = "linux") {
        info.ipi_spec_dst
    } else {
        info.ipi_addr
    };
    Ipv4Addr::from(address.s_addr.to_ne_bytes())
}

/// Sends `datagram` from `local` through `socket`, which is for every address.
fn send_from(
    socket: &UdpSocket,
    datagram: &[u8],
    peer: SocketAddr,
    local: IpAddr,
) -> io::Result<usize> {
    let (parts, to) = ([IoSlice::new(datagram)], SockaddrStorage::from(peer));
    let send = |control: ControlMessage<'_>| {
        let flags = MsgFlags::empty();
        Ok(sendmsg(
            socket.as_raw_fd(),
            &parts,
            &[control],
            flags,
            Some(&to),
        )?)
    };
    match local {
        IpAddr::V4(local) => {
            let none = in_addr { s_addr: 0 };
            send(ControlMessage::Ipv4PacketInfo(&in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: in_addr {
                    s_addr: u32::from_ne_bytes(local.octets()),
                },
                ipi_addr: none,
            }))
        }
        IpAddr::V6(local) => send(ControlMessage::Ipv6PacketInfo(&in6_pktinfo {
            ipi6_addr: in6_addr {
                s6_addr: local.octets(),
            },
            ipi6_ifindex: 0,
        })),
    }
}

/// Returns `address` as the standard library has it, if it is an IP address with a port.
fn socket_address(address: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(address) = address.as_sockaddr_in() {
        return Some(SocketAddr::new(address.ip().into(), address.port()));
    }
    let address = address.as_sockaddr_in6()?;
    Some(std::net::SocketAddrV6::from(*address).into())
}

/// What tells flows apart.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum FlowKey {
    /// The client, and the address that it sends to.
    Addresses(SocketAddr, IpAddr),
    /// The session that the datagrams name.
    Session(u64),
}

/// The flows of an address, whose sockets share them: a client that moves to another address may
/// get to another socket.
#[derive(Default)]
pub(crate) struct Flows(Mutex<HashMap<FlowKey, Arc<dyn Flow>>>);

impl Flows {
    /// Locks the flows.
    fn lock(&self) -> MutexGuard<'_, HashMap<FlowKey, Arc<dyn Flow>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Takes a flow out of the flows of its address when it is dropped.
struct Entered {
    /// The flows of the address.
    flows: Arc<Flows>,
    /// What the flow goes by.
    key: FlowKey,
    /// The flow.
    flow: Arc<dyn Flow>,
}

impl Drop for Entered {
    /// Forgets the flow, so that the next datagram of the client starts another one, unless one
    /// has taken its place already.
    fn drop(&mut self) {
        let mut flows = self.flows.lock();
        let current = flows.get(&self.key);
        if current.is_some_and(|current| Arc::ptr_eq(current, &self.flow)) {
            flows.remove(&self.key);
        }
    }
}

/// Receives the datagrams of `socket` until `stop` is cancelled: those that belong to one of
/// `flows` go there, as long as it takes them, and others to the service of the host in `target`
/// at that time, to start one.
pub(crate) async fn receive_loop(
    socket: DatagramSocket,
    flows: Arc<Flows>,
    target: Arc<ArcSwap<Host>>,
    stop: CancellationToken,
) {
    let socket = Arc::new(socket);
    // Who has sent the datagram at hand. One for all of them, rather than counting another user
    // of the socket for each.
    let mut client = DatagramClient {
        peer: socket.local,
        local: socket.local,
        socket: socket.clone(),
    };
    let mut buffer = vec![0; MAX_LEN];
    let mut control = nix::cmsg_space!(in6_pktinfo);
    loop {
        let received = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            received = socket.receive(&mut buffer, &mut control) => received,
        };
        let (len, peer, local) = match received {
            Ok(received) => received,
            Err(error) => {
                pause_after(error).await;
                continue;
            }
        };
        client.peer = peer;
        client.local.set_ip(local);
        let (host, datagram) = (target.load(), &mut buffer[..len]);
        let session = host.session_of(datagram);
        let key = session.map_or(FlowKey::Addresses(peer, local), FlowKey::Session);
        let known = flows.lock().get(&key).cloned();
        if known.is_some_and(|flow| flow.take(&client, datagram)) {
            continue;
        }
        // Nothing else adds a flow with this key meanwhile: the system sends what comes from one
        // address to one socket, and a session hardly starts at two addresses at the same time.
        host.start_flow(&client, datagram, |flow| {
            flows.lock().insert(key, flow.clone());
            Entered {
                flows: flows.clone(),
                key,
                flow,
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// How long any exchange of a test may take, so that one that hangs fails instead.
    const LIMIT: Duration = Duration::from_secs(10);

    /// Whoever waits for an answer and for errors gets to know that nobody listens, every time.
    #[tokio::test]
    async fn tells_that_nobody_listens() {
        let socket = open_datagrams(wormway_testing::closed_port(), None).unwrap();
        for _ in 0..2 {
            send_datagram(&socket, b"any", b"body").unwrap();
            let mut buffer = [0; 16];
            let waiting = async {
                tokio::select! {
                    received = socket.recv(&mut buffer) => received.unwrap_err(),
                    error = datagram_error(&socket) => error,
                }
            };
            let error = tokio::time::timeout(LIMIT, waiting).await.unwrap();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
            // macOS 26 tells a socket the same again only after 100 ms.
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Datagrams come with the address that they were sent to, also on sockets for every address,
    /// and answers leave from there, however long they are.
    #[tokio::test]
    async fn answers_from_the_address_that_was_asked() {
        // Linux has the whole of 127.0.0.0/8 on its loopback interface.
        let second = if cfg!(target_os = "linux") {
            "127.0.0.2"
        } else {
            "127.0.0.1"
        };
        for (bound, asked) in [
            ("127.0.0.1:0", "127.0.0.1"),
            ("0.0.0.0:0", "127.0.0.1"),
            ("0.0.0.0:0", second),
            ("[::1]:0", "::1"),
            ("[::]:0", "::1"),
        ] {
            let socket = DatagramSocket::open(bound.parse().unwrap(), false).unwrap();
            let socket = DatagramSocket::from_std(socket).unwrap();
            let asked = SocketAddr::new(asked.parse().unwrap(), socket.local.port());
            let any: SocketAddr = if asked.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            let client = UdpSocket::bind(any).await.unwrap();
            // A connected socket takes answers from this address only.
            client.connect(asked).await.unwrap();
            for len in [0, 5, 8000] {
                let sent = vec![7; len];
                client.send(&sent).await.unwrap();
                let (mut buffer, mut control) = (vec![0; MAX_LEN], nix::cmsg_space!(in6_pktinfo));
                let received = socket.receive(&mut buffer, &mut control);
                let received = tokio::time::timeout(LIMIT, received).await.unwrap();
                let (read, peer, local) = received.unwrap();
                assert_eq!((read, local), (len, asked.ip()), "{bound}");
                assert_eq!(peer, client.local_addr().unwrap());
                socket.send(&buffer[..read], peer, local).unwrap();
                let answer = client.recv(&mut buffer);
                let answer = tokio::time::timeout(LIMIT, answer).await.unwrap();
                assert_eq!(answer.unwrap(), len, "{bound} {asked}");
            }
        }
    }
}
