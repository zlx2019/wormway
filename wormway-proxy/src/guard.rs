//! Keeps clients away from what is not on the internet: private networks, and this machine.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use wormway_core::net::is_public;

/// How long the addresses of this machine stay as they were read.
const READ_AGAIN: Duration = Duration::from_secs(10);

/// Tells the addresses that are on the internet from others, those of this machine included.
#[derive(Default)]
pub(crate) struct Guard {
    /// The addresses of this machine, and when they were read.
    own: Mutex<Option<(Instant, Arc<HashSet<IpAddr>>)>>,
}

impl Guard {
    /// Whether `address` is on the internet for connections to `port`. A public address of this
    /// machine is only on `own_ports`, those that Wormway listens on: connections from the machine
    /// to itself pass its firewall, which may be all that protects other services.
    pub(crate) fn admits(&self, address: IpAddr, port: u16, own_ports: &HashSet<u16>) -> bool {
        is_public(address) && (own_ports.contains(&port) || !self.own().contains(&address))
    }

    /// Returns the addresses of this machine.
    fn own(&self) -> Arc<HashSet<IpAddr>> {
        let mut own = self.own.lock().unwrap_or_else(PoisonError::into_inner);
        match &*own {
            Some((read, addresses)) if read.elapsed() < READ_AGAIN => addresses.clone(),
            _ => {
                let addresses = Arc::new(own_addresses());
                *own = Some((Instant::now(), addresses.clone()));
                addresses
            }
        }
    }
}

/// Reads the addresses of the network interfaces of this machine.
fn own_addresses() -> HashSet<IpAddr> {
    let interfaces = match nix::ifaddrs::getifaddrs() {
        Ok(interfaces) => interfaces,
        Err(error) => {
            tracing::warn!("cannot read the addresses of this machine: {error}");
            return HashSet::new();
        }
    };
    interfaces
        .filter_map(|interface| {
            let address = interface.address?;
            let v4 = address.as_sockaddr_in().map(|v4| v4.ip().into());
            v4.or_else(|| address.as_sockaddr_in6().map(|v6| v6.ip().into()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The machine knows its own addresses, and those that are public are only there for the ports
    /// of Wormway.
    #[test]
    fn keeps_clients_off_this_machine() {
        assert!(own_addresses().contains(&IpAddr::from([127, 0, 0, 1])));
        let guard = Guard::default();
        let (own, other) = (IpAddr::from([1, 1, 1, 1]), IpAddr::from([1, 1, 1, 2]));
        *guard.own.lock().unwrap() = Some((Instant::now(), Arc::new(HashSet::from([own]))));
        let ports = HashSet::from([443]);
        assert!(guard.admits(own, 443, &ports) && !guard.admits(own, 6379, &ports));
        assert!(guard.admits(other, 6379, &ports));
        assert!(!guard.admits(IpAddr::from([127, 0, 0, 1]), 443, &ports));
        assert!(!guard.admits(IpAddr::from([10, 0, 0, 1]), 443, &ports));
    }
}
