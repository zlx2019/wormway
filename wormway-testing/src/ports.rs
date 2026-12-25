//! Ports for tests that have to know one before somebody listens on it. Those that the system gives
//! to whoever asks for any go to the next one who asks as soon as they are free again, and there are
//! many who ask while other tests run.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};

/// The first port for tests. All of them are below those that Linux and macOS give away.
const FIRST: u32 = 20_000;
/// How many tests can have ports of their own at the same time.
const TESTS: u32 = 240;
/// How many ports a test has.
const EACH: u32 = 50;

/// Returns a port of this machine that nobody uses, over TCP or over UDP, and that no other test gets
/// while this one runs.
///
/// # Panics
///
/// If others use all ports of the test.
pub fn free_port() -> u16 {
    /// How many ports this process has looked at.
    static LOOKED_AT: AtomicU32 = AtomicU32::new(0);

    let first = FIRST + place() * EACH;
    // Each process begins elsewhere, so that a port rests for a while after a test is over.
    let next = || std::process::id().wrapping_add(LOOKED_AT.fetch_add(1, Ordering::Relaxed));
    let mut ports = (0..EACH).map(|_| (first + next() % EACH) as u16);
    ports
        .find(|port| is_free(*port))
        .unwrap_or_else(|| panic!("no port from {first} on is free"))
}

/// Returns an address of this machine where nobody listens, so that connections to it are refused.
///
/// # Panics
///
/// Like [`free_port`].
pub fn closed_port() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, free_port()).into()
}

/// Returns which of the ports belong to this test. nextest numbers the tests that run at the same
/// time; without it, those of a process share the ports of that.
fn place() -> u32 {
    let slot = std::env::var("NEXTEST_TEST_GLOBAL_SLOT");
    let Some(slot) = slot.ok().and_then(|slot| slot.parse::<u32>().ok()) else {
        return std::process::id() % TESTS;
    };
    // Another run at the same time has the same numbers.
    let mut hasher = DefaultHasher::new();
    std::env::var_os("NEXTEST_RUN_ID").hash(&mut hasher);
    let run = (hasher.finish() % u64::from(TESTS)) as u32;
    (run + slot % TESTS) % TESTS
}

/// Whether nobody uses `port`. Some systems let one have it on every address while another one has it
/// on this machine alone.
fn is_free(port: u16) -> bool {
    [Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST]
        .into_iter()
        .all(|address| {
            TcpListener::bind((address, port)).is_ok() && UdpSocket::bind((address, port)).is_ok()
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io::ErrorKind;
    use std::net::TcpStream;

    use super::*;

    /// Every port comes once, and those that somebody uses do not come at all.
    #[test]
    fn gives_each_port_once() {
        let port = free_port();
        let first = u32::from(port) - (u32::from(port) - FIRST) % EACH;
        assert_eq!(first, FIRST + place() * EACH);
        let taken = [
            TcpListener::bind((Ipv4Addr::LOCALHOST, free_port())).map(|_| ()),
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, free_port())).map(|_| ()),
        ];
        assert!(taken.iter().all(Result::is_ok), "{taken:?}");
        let ports: HashSet<u16> = (0..20).map(|_| free_port()).collect();
        assert!(ports.len() == 20 && !ports.contains(&port));

        let refused = TcpStream::connect(closed_port()).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
    }

    /// A port is free only if nobody has it, on any address and over either protocol.
    #[test]
    fn sees_who_uses_a_port() {
        let port = free_port();
        assert!(is_free(port));
        for address in [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED] {
            let _stays = TcpListener::bind((address, port)).unwrap();
            assert!(!is_free(port), "TCP on {address}");
        }
        for address in [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED] {
            let _stays = UdpSocket::bind((address, port)).unwrap();
            assert!(!is_free(port), "UDP on {address}");
        }
        assert!(is_free(port));
    }
}
