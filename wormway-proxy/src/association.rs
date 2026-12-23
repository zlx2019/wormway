//! Clients that send datagrams with SOCKS5: each one gets a UDP port of its own, for as long as it
//! keeps the connection open that it asked for that on. Every datagram has its destination in
//! front, and those that come back have where they come from.

use std::future::{pending, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, ReadBuf};
use tokio::net::UdpSocket;
use tokio::time::{Instant, Interval, MissedTickBehavior, Sleep};
use wormway_core::config::PortRange;
use wormway_core::net::is_public;
use wormway_runtime::{Pass, Stream, bind_datagrams, connect_datagrams, send_datagram};

use crate::address::{self, Written};
use crate::datagrams::{Datagrams, with_scratch};
use crate::tunnel::{CONSUMER_GONE, USED_UP};

/// How often an association looks for destinations that have become silent, and whether it is
/// silent altogether.
const LOOK_EVERY: Duration = Duration::from_secs(30);
/// What comes before the destination of a datagram: two bytes that mean nothing, and the number of
/// the fragment, which is 0 for whole ones.
const PREFIX: usize = 3;

/// A client that sends datagrams, and the way that they take.
pub(crate) struct Association {
    /// The connection that the client keeps open meanwhile.
    pub(crate) control: Stream,
    /// The socket that it sends to.
    pub(crate) socket: UdpSocket,
    /// The address that it has to send from.
    pub(crate) from: IpAddr,
    /// Where its datagrams go.
    pub(crate) datagrams: Datagrams,
    /// How long it may be silent.
    pub(crate) idle: Duration,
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

/// How far an association has got.
struct Progress {
    /// Where the client sends from, once it has.
    client: Option<SocketAddr>,
    /// When something last went through.
    heard: Instant,
    /// Holds the client back, while the limits of the consumer say so.
    pause: Option<Pin<Box<Sleep>>>,
}

impl Association {
    /// Passes datagrams on until the client closes its connection, nothing goes through for a
    /// while, or the consumer may not be connected any longer.
    pub(crate) async fn run(mut self) {
        let session = self.datagrams.session();
        let ended = async {
            match &session {
                Some(session) => session.ended().await,
                None => pending().await,
            }
        };
        let mut ended = pin!(ended);
        let mut progress = Progress {
            client: None,
            heard: Instant::now(),
            pause: None,
        };
        let mut looks = tokio::time::interval(LOOK_EVERY.min(self.idle));
        looks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let reason = poll_fn(|cx| {
            if ended.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Some(CONSUMER_GONE));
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
        if self.poll_control(cx).is_ready() {
            return Poll::Ready(None);
        }
        if self.poll_client(cx, progress).is_ready() {
            return Poll::Ready(Some(USED_UP));
        }
        let Self {
            socket, datagrams, ..
        } = self;
        let polled = datagrams.poll(cx, |from, payload| {
            progress.heard = Instant::now();
            // The client has not sent anything yet, or does not listen any longer.
            if progress.client.is_some() {
                let (header, length) = header(from);
                let _ = send_datagram(socket, &header[..length], payload);
            }
        });
        if let Poll::Ready(reason) = polled {
            return Poll::Ready(Some(reason));
        }
        while looks.poll_tick(cx).is_ready() {
            if progress.heard.elapsed() >= self.idle {
                return Poll::Ready(None);
            }
            self.datagrams.sweep();
        }
        Poll::Pending
    }

    /// Is ready once the client has closed its connection, on which there is nothing to say.
    fn poll_control(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut bytes = [0; 64];
        loop {
            let mut buffer = ReadBuf::new(&mut bytes);
            match Pin::new(&mut self.control).poll_read(cx, &mut buffer) {
                Poll::Ready(Ok(())) if !buffer.filled().is_empty() => {}
                Poll::Ready(_) => return Poll::Ready(()),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Takes the datagrams of the client. It is ready once the traffic of the consumer is used
    /// up.
    fn poll_client(&mut self, cx: &mut Context<'_>, progress: &mut Progress) -> Poll<()> {
        if let Some(pause) = &mut progress.pause {
            if pause.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            progress.pause = None;
        }
        with_scratch(|scratch| {
            loop {
                let mut buffer = ReadBuf::new(scratch);
                let received = match self.socket.poll_recv_from(cx, &mut buffer) {
                    Poll::Ready(received) => received,
                    Poll::Pending => return Poll::Pending,
                };
                // An error is about something that was sent before.
                let Ok(from) = received else { continue };
                if !self.is_client(from, progress) {
                    continue;
                }
                let Some((written, payload)) = split(buffer.filled()) else {
                    continue;
                };
                progress.heard = Instant::now();
                match self.datagrams.send(written, payload) {
                    Pass::On => {}
                    Pass::After(wait) => {
                        let mut pause = Box::pin(tokio::time::sleep(wait));
                        if pause.as_mut().poll(cx).is_pending() {
                            progress.pause = Some(pause);
                            return Poll::Pending;
                        }
                    }
                    Pass::Stop => return Poll::Ready(()),
                }
            }
        })
    }

    /// Whether a datagram from `from` is one of the client, which the system then leaves out all
    /// others for.
    fn is_client(&self, from: SocketAddr, progress: &mut Progress) -> bool {
        if !is_from(self.from, progress.client, from) {
            return false;
        }
        if progress.client.is_none() {
            if connect_datagrams(&self.socket, from).is_err() {
                return false;
            }
            progress.client = Some(from);
        }
        true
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

/// Splits a datagram of a client into its destination, as the client writes it, and what is for
/// that. Fragments are nobody's, as for most others.
fn split(datagram: &[u8]) -> Option<(&[u8], &[u8])> {
    let (prefix, rest) = datagram.split_at_checked(PREFIX)?;
    if prefix[PREFIX - 1] != 0 {
        return None;
    }
    rest.split_at_checked(address::length(rest)?)
}

/// Returns what goes in front of a datagram that comes from `from`, and how long that is.
fn header(from: SocketAddr) -> ([u8; PREFIX + address::MAX_LEN], usize) {
    let from = Written::from(from);
    let length = PREFIX + from.as_bytes().len();
    let mut header = [0; PREFIX + address::MAX_LEN];
    header[PREFIX..length].copy_from_slice(from.as_bytes());
    (header, length)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Datagrams are split behind their destination, and what is none is dropped.
    #[test]
    fn splits_datagrams() {
        let to: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let (header, length) = header(to);
        assert_eq!(&header[..length], b"\0\0\0\x01\xc0\x00\x02\x01\x00\x35");
        let datagram = [&header[..length], b"payload"].concat();
        let (written, payload) = split(&datagram).unwrap();
        assert_eq!(address::read(written).unwrap().to_string(), to.to_string());
        assert_eq!(payload, b"payload");
        assert_eq!(split(&header[..length]).unwrap().1, b"");
        for broken in [&b""[..], b"\0\0\0", b"\0\0\0\x01\xc0", b"\0\0\0\x09aaaaaaa"] {
            assert_eq!(split(broken), None, "{broken:?}");
        }
        let mut fragment = datagram.clone();
        fragment[2] = 1;
        assert_eq!(split(&fragment), None);
    }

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
