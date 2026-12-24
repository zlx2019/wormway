//! The addresses of destinations, which those have to know that go straight there.

use std::net::IpAddr;

use tokio::sync::OnceCell;
use wormway_dns::{LookupError, Resolver};
use wormway_protocols::Host;

use crate::error::{ConnectError, Failure};

/// Whether clients may get to an address.
type Guard<'a> = &'a (dyn Fn(IpAddr) -> bool + Send + Sync);

/// The addresses of a destination, looked up once, when somebody asks.
pub struct Addresses<'a> {
    /// Looks the name up.
    resolver: &'a Resolver,
    /// The host.
    host: &'a Host,
    /// What was found.
    found: OnceCell<Result<Vec<IpAddr>, LookupError>>,
    /// Keeps clients from some of them.
    guard: Option<Guard<'a>>,
}

impl<'a> Addresses<'a> {
    /// The addresses of `host`, which `resolver` looks up.
    pub fn new(resolver: &'a Resolver, host: &'a Host) -> Self {
        Self {
            resolver,
            host,
            found: OnceCell::new(),
            guard: None,
        }
    }

    /// Has connections go only to those that `guard` says yes to.
    pub fn guarded(mut self, guard: &'a (dyn Fn(IpAddr) -> bool + Send + Sync)) -> Self {
        self.guard = Some(guard);
        self
    }

    /// Returns the addresses, at least one, in the order to try them, whether or not clients may
    /// get there.
    pub async fn get(&self) -> &Result<Vec<IpAddr>, LookupError> {
        let look_up = async || match self.host {
            Host::Ip(ip) => Ok(vec![*ip]),
            Host::Name(name) => self.resolver.lookup(name.as_str()).await,
        };
        self.found.get_or_init(look_up).await
    }

    /// Returns those that clients may get to, at least one.
    pub async fn open(&self) -> Result<Vec<IpAddr>, ConnectError> {
        let mut found = self.get().await.clone()?;
        if let Some(guard) = self.guard {
            found.retain(|ip| guard(*ip));
        }
        if found.is_empty() {
            return Err(ConnectError {
                failure: Failure::NotPublic,
                detail: "the destination is not on the internet".to_owned(),
            });
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use wormway_core::config::DnsSettings;

    use super::*;

    /// Clients get to those addresses only that they may, and hear so if there are none. Rules
    /// know all of them.
    #[tokio::test]
    async fn keeps_clients_away() {
        let mut settings = DnsSettings::default();
        let ips = ["10.0.0.1", "192.0.2.1"].map(|ip| ip.parse().unwrap());
        settings
            .hosts
            .insert("site.test".parse().unwrap(), ips.to_vec());
        let resolver = Resolver::new(settings);
        let host = Host::parse("site.test").unwrap();
        let [private, public] = ips;
        for (guard, expected) in [
            (&(|_| true) as Guard<'_>, Some(vec![private, public])),
            (&|ip| ip != private, Some(vec![public])),
            (&|_| false, None),
        ] {
            let addresses = Addresses::new(&resolver, &host).guarded(guard);
            assert_eq!(addresses.get().await.as_ref().unwrap(), &ips);
            let open = addresses.open().await;
            if expected.is_none() {
                let error = open.as_ref().unwrap_err();
                assert_eq!(error.failure, Failure::NotPublic);
            }
            assert_eq!(open.ok(), expected);
        }
        let nowhere = Host::parse("nowhere.invalid").unwrap();
        assert!(Addresses::new(&resolver, &nowhere).open().await.is_err());
    }
}
