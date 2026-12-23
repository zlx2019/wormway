//! Connects to destinations that have several addresses, as RFC 8305 has it: one address after
//! the other, without waiting for long before the next one gets its turn too.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::task::JoinSet;

/// How long an address has to itself before the next one is tried at the same time.
const NEXT_ADDRESS: Duration = Duration::from_millis(250);

/// Connects to `port` at the first of `addresses`, the preferred ones first, that takes the
/// connection. The error is that of the first address that failed.
pub(crate) async fn connect(addresses: &[IpAddr], port: u16) -> io::Result<TcpStream> {
    let connected = match addresses {
        [address] => TcpStream::connect((*address, port)).await,
        _ => race(alternate(addresses), port).await,
    }?;
    // The connection works without it.
    let _ = connected.set_nodelay(true);
    Ok(connected)
}

/// Connects to `port` at one of `addresses`: each gets its turn when the one before has failed, or
/// has not succeeded for [`NEXT_ADDRESS`], and the first that succeeds wins.
async fn race(addresses: Vec<IpAddr>, port: u16) -> io::Result<TcpStream> {
    let mut waiting = addresses.into_iter();
    let mut attempts = JoinSet::new();
    let mut failure = None;
    loop {
        if let Some(address) = waiting.next() {
            attempts.spawn(TcpStream::connect((address, port)));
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
            Some(Ok(Ok(stream))) => return Ok(stream),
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
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let here = IpAddr::from([127, 0, 0, 1]);
        // Nobody listens there, but the system says so at once.
        let refusing = IpAddr::from(Ipv6Addr::LOCALHOST);
        // Set aside for examples: nothing answers.
        let silent = IpAddr::from([192, 0, 2, 1]);
        let began = Instant::now();
        let stream = connect(&[refusing, silent, here], port).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), here);
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{:?}",
            began.elapsed()
        );

        drop(listener);
        for addresses in [&[here][..], &[here, refusing]] {
            let error = connect(addresses, port).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        }
        assert!(connect(&[], port).await.is_err());
    }
}
