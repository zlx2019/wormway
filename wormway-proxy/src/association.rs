//! Clients that send datagrams: whatever way those come in, each has its destination in front, and
//! those that come back have where they come from. With SOCKS5, a client gets a UDP port of its
//! own, for as long as it keeps the connection open that it asked for that on.

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::UdpSocket;
use tokio::time::{Instant, Interval, MissedTickBehavior, Sleep};
use wormway_core::config::PortRange;
use wormway_core::net::is_public;
use wormway_protocols::address::{self, Header};
use wormway_runtime::{Pass, Shutdown, Stream, bind_datagrams, connect_datagrams, send_datagram};

use crate::datagrams::{Datagrams, with_scratch};
use crate::tunnel::USED_UP;

/// How often an association looks for destinations that have become silent, and whether it is
/// silent altogether.
const LOOK_EVERY: Duration = Duration::from_secs(30);
/// The longest silence of an association that nobody ends. Those of Shadowsocks need a minute at
/// least, during which a datagram that is sent again is noticed.
pub(crate) const SESSION_IDLE: RangeInclusive<Duration> =
    Duration::from_secs(60)..=Duration::from_secs(120);
/// The same once the listener drains.
const LINGER: Duration = Duration::from_secs(1);

/// A datagram of a client.
pub(crate) struct Sent<'a> {
    /// The destination, as the client writes it.
    pub(crate) destination: &'a [u8],
    /// What goes there.
    pub(crate) payload: &'a [u8],
}

/// The side of a client that sends datagrams.
pub(crate) trait Caller: Send {
    /// Returns the next datagram of the client, or `None` once it is gone. It may be in `scratch`,
    /// which has room for any.
    fn poll_next<'a>(
        &'a mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Option<Sent<'a>>>;

    /// Sends the client `payload`, which comes from the place that is written as `from`. Datagrams
    /// get lost now and then, so nobody has to know if this one does.
    fn answer(&mut self, from: &[u8], payload: &[u8]);

    /// Has the answers leave that wait for others to go with. It is ready once the client cannot be
    /// reached any longer.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let _ = cx;
        Poll::Pending
    }

    /// Gives back what it holds only for when much comes at once.
    fn rest(&mut self) {}
}

/// A client that sends datagrams, and the way that they take.
pub(crate) struct Association {
    /// The client.
    pub(crate) caller: Box<dyn Caller>,
    /// Where its datagrams go.
    pub(crate) datagrams: Datagrams,
    /// How long it may be silent.
    pub(crate) idle: Duration,
    /// Tells that the listener drains, if the client does not tell when it is done.
    pub(crate) shutdown: Option<Shutdown>,
}

/// How far an association has got.
struct Progress {
    /// When something last went through.
    heard: Instant,
    /// Holds the client back, while the limits of the consumer say so.
    pause: Option<Pin<Box<Sleep>>>,
}

impl Association {
    /// Passes datagrams on until the client is gone, nothing goes through for a while, or it has to
    /// end.
    pub(crate) async fn run(mut self) {
        let whole = self.datagrams.whole();
        let mut ended = pin!(whole.ended());
        let mut drains = pin!(drained(self.shutdown.take()));
        let mut draining = false;
        let mut progress = Progress {
            heard: Instant::now(),
            pause: None,
        };
        let mut looks = tokio::time::interval(LOOK_EVERY.min(self.idle));
        looks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let reason = poll_fn(|cx| {
            if let Poll::Ready(reason) = ended.as_mut().poll(cx) {
                return Poll::Ready(Some(reason));
            }
            if !draining && drains.as_mut().poll(cx).is_ready() {
                draining = true;
                self.idle = self.idle.min(LINGER);
                looks = tokio::time::interval(self.idle);
            }
            self.poll(cx, &mut progress, &mut looks)
        })
        .await;
        self.datagrams.end(reason);
    }

    /// Does all that there is to do for now. It is ready once the association is over, with why
    /// if it should have gone on.
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        progress: &mut Progress,
        looks: &mut Interval,
    ) -> Poll<Option<&'static str>> {
        if let Poll::Ready(reason) = self.poll_caller(cx, progress) {
            return Poll::Ready(reason);
        }
        let Self {
            caller, datagrams, ..
        } = self;
        let polled = datagrams.poll(cx, |from, payload| {
            progress.heard = Instant::now();
            caller.answer(from, payload);
        });
        if let Poll::Ready(reason) = polled {
            return Poll::Ready(Some(reason));
        }
        if self.caller.poll_send(cx).is_ready() {
            return Poll::Ready(None);
        }
        while looks.poll_tick(cx).is_ready() {
            if progress.heard.elapsed() >= self.idle {
                return Poll::Ready(None);
            }
            self.datagrams.sweep();
            self.caller.rest();
        }
        Poll::Pending
    }

    /// Takes the datagrams of the client. It is ready once that is gone, or once the traffic of the
    /// consumer is used up, with why.
    fn poll_caller(
        &mut self,
        cx: &mut Context<'_>,
        progress: &mut Progress,
    ) -> Poll<Option<&'static str>> {
        if let Some(pause) = &mut progress.pause {
            ready!(pause.as_mut().poll(cx));
            progress.pause = None;
        }
        with_scratch(|scratch| {
            loop {
                let Some(sent) = ready!(self.caller.poll_next(cx, scratch)) else {
                    return Poll::Ready(None);
                };
                progress.heard = Instant::now();
                match self.datagrams.send(sent.destination, sent.payload) {
                    Pass::On => {}
                    Pass::After(wait) => {
                        let mut pause = Box::pin(tokio::time::sleep(wait));
                        if pause.as_mut().poll(cx).is_pending() {
                            progress.pause = Some(pause);
                            return Poll::Pending;
                        }
                    }
                    Pass::Stop => return Poll::Ready(Some(USED_UP)),
                }
            }
        })
    }
}

/// Waits until `shutdown` tells that the listener drains, for ever if there is none.
pub(crate) async fn drained(shutdown: Option<Shutdown>) {
    let Some(mut shutdown) = shutdown else {
        return std::future::pending().await;
    };
    // An error means that the listener is gone.
    let _ = shutdown.wait_for(|drains| *drains).await;
}

/// A client that has got a port with SOCKS5.
pub(crate) struct PortHolder {
    /// The connection that it keeps open meanwhile.
    control: Stream,
    /// The socket that it sends to.
    socket: UdpSocket,
    /// The address that it has to send from.
    address: IpAddr,
    /// Where it sends from, once it has.
    client: Option<SocketAddr>,
}

impl PortHolder {
    /// The client at `address` that has got the port of `socket`, for as long as `control` is open.
    pub(crate) fn new(control: Stream, socket: UdpSocket, address: IpAddr) -> Self {
        Self {
            control,
            socket,
            address,
            client: None,
        }
    }

    /// Is ready once the client has closed its connection, on which there is nothing to say.
    fn poll_control(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut bytes = [0; 64];
        loop {
            let mut buffer = ReadBuf::new(&mut bytes);
            match ready!(Pin::new(&mut self.control).poll_read(cx, &mut buffer)) {
                Ok(()) if !buffer.filled().is_empty() => {}
                _ => return Poll::Ready(()),
            }
        }
    }

    /// Whether a datagram from `from` is one of the client, which the system then leaves out all
    /// others for.
    fn is_client(&mut self, from: SocketAddr) -> bool {
        if !is_from(self.address, self.client, from) {
            return false;
        }
        if self.client.is_none() {
            if connect_datagrams(&self.socket, from).is_err() {
                return false;
            }
            self.client = Some(from);
        }
        true
    }
}

impl Caller for PortHolder {
    /// Receives from the port, until the client closes its connection.
    fn poll_next<'a>(
        &'a mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Option<Sent<'a>>> {
        if self.poll_control(cx).is_ready() {
            return Poll::Ready(None);
        }
        let length = loop {
            let mut buffer = ReadBuf::new(scratch);
            // An error is about something that was sent before.
            let Ok(from) = ready!(self.socket.poll_recv_from(cx, &mut buffer)) else {
                continue;
            };
            let received = buffer.filled();
            if address::split_datagram(received).is_some() && self.is_client(from) {
                break received.len();
            }
        };
        let sent = address::split_datagram(&scratch[..length]);
        Poll::Ready(sent.map(|(destination, payload)| Sent {
            destination,
            payload,
        }))
    }

    /// Sends the datagram from the port, once the client has sent something there.
    fn answer(&mut self, from: &[u8], payload: &[u8]) {
        if self.client.is_some()
            && let Some(header) = Header::new(from)
        {
            // Maybe the client does not listen any longer.
            let _ = send_datagram(&self.socket, header.as_bytes(), payload);
        }
    }
}

/// Opens a socket at `local` for the datagrams of one client, on a port among `ports` if set, of
/// which `turn` says where to begin.
pub(crate) fn open(local: IpAddr, ports: Option<PortRange>, turn: u16) -> io::Result<UdpSocket> {
    let Some(ports) = ports.map(PortRange::ports) else {
        return bind_datagrams(SocketAddr::new(local, 0));
    };
    let (first, count) = (*ports.start(), ports.len());
    let mut failure = io::Error::from(io::ErrorKind::AddrInUse);
    for step in 0..count {
        let offset = (usize::from(turn) + step) % count;
        let port = first + u16::try_from(offset).unwrap_or_default();
        match bind_datagrams(SocketAddr::new(local, port)) {
            Ok(socket) => return Ok(socket),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => failure = error,
            Err(error) => return Err(error),
        }
    }
    Err(failure)
}

/// Returns the address that a client at `client` is told to send its datagrams to, where `local`
/// is the one that it has connected to. If that cannot be the one that it knows, it gets none in
/// particular, which clients take for that one.
pub(crate) fn told(local: IpAddr, client: IpAddr) -> IpAddr {
    if !is_public(client) || is_public(local) {
        return local;
    }
    match local {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    }
}

/// Whether a datagram from `from` is one of the client at `address`, which sends from `known` once
/// it has sent something: the first port that it uses is the one that counts.
fn is_from(address: IpAddr, known: Option<SocketAddr>, from: SocketAddr) -> bool {
    match known {
        Some(known) => known == from,
        None => from.ip().to_canonical() == address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Others than the client get nothing in, from its address either once it has sent something.
    #[test]
    fn tells_the_client_from_others() {
        let client: IpAddr = "192.0.2.1".parse().unwrap();
        let [first, mapped, second, other] = [
            "192.0.2.1:5000",
            "[::ffff:192.0.2.1]:5000",
            "192.0.2.1:5001",
            "192.0.2.2:5000",
        ]
        .map(|from| from.parse().unwrap());
        assert!(is_from(client, None, first) && is_from(client, None, mapped));
        assert!(!is_from(client, None, other));
        assert!(is_from(client, Some(first), first));
        assert!(!is_from(client, Some(first), second) && !is_from(client, Some(first), other));
    }

    /// Clients are told an address that they can reach.
    #[test]
    fn tells_an_address_that_clients_can_reach() {
        for (local, client, expected) in [
            ("192.168.1.2", "192.168.1.9", "192.168.1.2"),
            ("1.1.1.1", "8.8.8.8", "1.1.1.1"),
            // The machine does not know the address that others reach it at.
            ("10.0.0.5", "8.8.8.8", "0.0.0.0"),
            ("fd00::5", "2001:4860:4860::8888", "::"),
            ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
        ] {
            let [local, client, expected] = [local, client, expected].map(|ip| ip.parse().unwrap());
            assert_eq!(told(local, client), expected, "{local} {client}");
        }
    }

    /// Ports come from the range, each one once, as long as there are some.
    #[tokio::test]
    async fn takes_ports_in_turn() {
        let local = IpAddr::from([127, 0, 0, 1]);
        // Two neighbours that are free, more or less.
        let (first, ports) = loop {
            let first = open(local, None, 0).unwrap().local_addr().unwrap().port();
            let ports = format!("{first}-{}", first.saturating_add(1)).parse().ok();
            let free = |port| std::net::UdpSocket::bind((local, port)).is_ok();
            if free(first) && first < u16::MAX && free(first + 1) {
                break (first, ports);
            }
        };
        let port = |socket: &UdpSocket| socket.local_addr().unwrap().port();
        let one = open(local, ports, 1).unwrap();
        assert_eq!(port(&one), first + 1);
        let two = open(local, ports, 1).unwrap();
        assert_eq!(port(&two), first);
        let none = open(local, ports, 0).unwrap_err();
        assert_eq!(none.kind(), io::ErrorKind::AddrInUse);
        drop(one);
        assert_eq!(port(&open(local, ports, 0).unwrap()), first + 1);
    }
}
