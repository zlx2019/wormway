//! Connects to destinations that have several addresses, as RFC 8305 has it: one address after
//! the other, without waiting for long before the next one gets its turn too.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinSet;
use wormway_runtime::keep_alive;

/// How long an address has to itself before the next one is tried at the same time.
const NEXT_ADDRESS: Duration = Duration::from_millis(250);

/// The addresses of this machine that connections come from, used in turn. Without any, the
/// system chooses.
#[derive(Debug, Default)]
pub(crate) struct Sources {
    /// The addresses.
    addresses: Box<[IpAddr]>,
    /// Whose turn it is.
    turn: AtomicUsize,
}

impl Sources {
    /// Takes `addresses` in turn.
    pub(crate) fn new(addresses: &[IpAddr]) -> Self {
        Self {
            addresses: addresses.into(),
            turn: AtomicUsize::new(0),
        }
    }

    /// Returns the address to reach `to` from, or `None` if that is for the system to choose. It
    /// is an error if there are some, but none of the same version of IP: the connection would
    /// come from an address that nobody asked for.
    pub(crate) fn next(&self, to: IpAddr) -> io::Result<Option<IpAddr>> {
        if self.addresses.is_empty() {
            return Ok(None);
        }
        let fits = |address: &&IpAddr| address.is_ipv4() == to.is_ipv4();
        let count = self.addresses.iter().filter(fits).count();
        let turn = self.turn.fetch_add(1, Ordering::Relaxed);
        let source = turn
            .checked_rem(count)
            .and_then(|turn| self.addresses.iter().filter(fits).nth(turn));
        let none = || {
            let version = if to.is_ipv4() { "IPv4" } else { "IPv6" };
            let problem = format!("no address to connect from with {version}");
            io::Error::new(io::ErrorKind::AddrNotAvailable, problem)
        };
        source.copied().map(Some).ok_or_else(none)
    }
}

/// Connects to `port` at the first of `addresses`, the preferred ones first, that takes the
/// connection, from one of `sources`. The error is that of the first address that failed.
pub(crate) async fn connect(
    addresses: &[IpAddr],
    port: u16,
    sources: &Sources,
) -> io::Result<TcpStream> {
    let connecting = race(addresses, |address| {
        let source = sources.next(address);
        async move { open(SocketAddr::new(address, port), source?).await }
    });
    let connected = connecting.await?;
    // The connection works without either.
    let _ = connected.set_nodelay(true);
    let _ = keep_alive(&connected);
    Ok(connected)
}

/// Connects to `address`, from `source` if set.
async fn open(address: SocketAddr, source: Option<IpAddr>) -> io::Result<TcpStream> {
    let Some(source) = source else {
        return TcpStream::connect(address).await;
    };
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }?;
    // The port is chosen when the socket connects: only then may connections to different
    // destinations share one, of which there are not many.
    #[cfg(target_os = "linux")]
    {
        use nix::sys::socket::{setsockopt, sockopt::IpBindAddressNoPort};
        let _ = setsockopt(&socket, IpBindAddressNoPort, &true);
    }
    socket.bind(SocketAddr::new(source, 0))?;
    socket.connect(address).await
}

/// Returns what `attempt` makes of the first of `addresses`, the preferred ones first, that it
/// succeeds with: each gets its turn when the one before has failed, or has not succeeded for
/// [`NEXT_ADDRESS`]. The error is that of the first one that failed.
pub(crate) async fn race<T, A>(addresses: &[IpAddr], attempt: impl Fn(IpAddr) -> A) -> io::Result<T>
where
    T: Send + 'static,
    A: Future<Output = io::Result<T>> + Send + 'static,
{
    if let [address] = addresses {
        return attempt(*address).await;
    }
    let mut waiting = alternate(addresses).into_iter();
    let mut attempts = JoinSet::new();
    let mut failure = None;
    loop {
        if let Some(address) = waiting.next() {
            attempts.spawn(attempt(address));
        } else if attempts.is_empty() {
            return Err(failure.unwrap_or_else(|| io::ErrorKind::AddrNotAvailable.into()));
        }
        let ended = if waiting.len() == 0 {
            attempts.join_next().await
        } else {
            let ended = tokio::time::timeout(NEXT_ADDRESS, attempts.join_next()).await;
            ended.ok().flatten()
        };
        match ended {
            // Dropping the others gives them up.
            Some(Ok(Ok(reached))) => return Ok(reached),
            Some(Ok(Err(error))) => {
                failure.get_or_insert(error);
            }
            Some(Err(_)) | None => {}
        }
    }
}

/// Returns `addresses` in an order in which the kinds take turns, beginning with that of the
/// first, so that a machine without a way to one kind soon gets to the other.
fn alternate(addresses: &[IpAddr]) -> Vec<IpAddr> {
    let first_is_v4 = addresses.first().is_some_and(IpAddr::is_ipv4);
    let of = |v4: bool| {
        addresses
            .iter()
            .filter(move |ip| ip.is_ipv4() == v4)
            .copied()
    };
    let (mut first, mut second) = (of(first_is_v4), of(!first_is_v4));
    let mut order = Vec::with_capacity(addresses.len());
    while order.len() < addresses.len() {
        order.extend(first.next());
        order.extend(second.next());
    }
    order
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;
    use std::time::Instant;

    use tokio::net::TcpListener;

    use super::*;

    /// Parses addresses.
    fn ips(texts: &[&str]) -> Vec<IpAddr> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    /// The kinds take turns, as long as there are some of both.
    #[test]
    fn takes_turns() {
        let mixed = ips(&["::1", "::2", "::3", "1.1.1.1", "2.2.2.2"]);
        let turns = ips(&["::1", "1.1.1.1", "::2", "2.2.2.2", "::3"]);
        assert_eq!(alternate(&mixed), turns);
        assert_eq!(alternate(&ips(&["1.1.1.1", "2.2.2.2"])).len(), 2);
        assert!(alternate(&[]).is_empty());
    }

    /// Addresses that refuse or do not answer give way to the next one.
    #[tokio::test]
    async fn goes_on_to_the_next_address() {
        let any = Sources::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let here = IpAddr::from([127, 0, 0, 1]);
        // Nobody listens there, but the system says so at once.
        let refusing = IpAddr::from(Ipv6Addr::LOCALHOST);
        // Set aside for examples: nothing answers.
        let silent = IpAddr::from([192, 0, 2, 1]);
        let began = Instant::now();
        let addresses = [refusing, silent, here];
        let stream = connect(&addresses, port, &any).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), here);
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{:?}",
            began.elapsed()
        );

        drop(listener);
        for addresses in [&[here][..], &[here, refusing]] {
            let error = connect(addresses, port, &any).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        }
        assert!(connect(&[], port, &any).await.is_err());
    }

    /// Connections come from the addresses that are set, in turn, and from no others.
    #[tokio::test]
    async fn connects_from_the_sources() {
        let sources = Sources::new(&ips(&["192.0.2.1", "::1", "192.0.2.2"]));
        let next = |to: &str| sources.next(to.parse().unwrap()).unwrap();
        let first = next("198.51.100.1");
        assert_ne!(first, next("198.51.100.1"));
        assert_eq!(first, next("198.51.100.1"));
        assert_eq!(next("2001:db8::1"), Some(IpAddr::from(Ipv6Addr::LOCALHOST)));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let here = IpAddr::from([127, 0, 0, 1]);
        let there = IpAddr::from(Ipv6Addr::LOCALHOST);
        let own = Sources::new(&[here]);
        let stream = connect(&[here], port, &own).await.unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), here);
        // The address of the other version is left out.
        let stream = connect(&[there, here], port, &own).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), here);
        for addresses in [&[there][..], &[there, there]] {
            let error = connect(addresses, port, &own).await.unwrap_err();
            assert_eq!(error.to_string(), "no address to connect from with IPv6");
        }
    }
}
