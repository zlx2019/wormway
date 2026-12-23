//! The addresses of destinations, which those have to know that go straight there.

use std::net::IpAddr;

use wormway_dns::{LookupError, Resolver};
use wormway_protocols::Host;

/// The addresses of a destination, looked up once, when somebody asks.
pub struct Addresses<'a> {
    /// Looks the name up.
    resolver: &'a Resolver,
    /// The host.
    host: &'a Host,
    /// What was found.
    found: Option<Result<Vec<IpAddr>, LookupError>>,
}

impl<'a> Addresses<'a> {
    /// The addresses of `host`, which `resolver` looks up.
    pub fn new(resolver: &'a Resolver, host: &'a Host) -> Self {
        Self {
            resolver,
            host,
            found: None,
        }
    }

    /// Returns the addresses, at least one, in the order to try them.
    pub async fn get(&mut self) -> &Result<Vec<IpAddr>, LookupError> {
        let found = match self.found.take() {
            Some(found) => found,
            None => match self.host {
                Host::Ip(ip) => Ok(vec![*ip]),
                Host::Name(name) => self.resolver.lookup(name.as_str()).await,
            },
        };
        self.found.insert(found)
    }
}
