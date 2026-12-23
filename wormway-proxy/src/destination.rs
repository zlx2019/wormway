//! Where clients want to go, as they name it.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use wormway_core::config::DomainName;
use wormway_dns::{LookupError, Resolver};

/// Where a client wants to go.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Destination {
    /// The host.
    pub(crate) host: Host,
    /// The port.
    pub(crate) port: u16,
}

/// The host of a destination.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Host {
    /// A name, which has to be looked up.
    Name(DomainName),
    /// An address.
    Ip(IpAddr),
}

impl Destination {
    /// Returns the destination at `port` of `host`; there is nothing at port 0.
    pub(crate) fn new(host: Host, port: u16) -> Option<Self> {
        (port > 0).then_some(Self { host, port })
    }
}

impl Host {
    /// Returns the host that `text` is, an IP address, which may be in brackets, or a name;
    /// `None` if it is neither.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let bare = text
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'));
        match bare.unwrap_or(text).parse::<IpAddr>() {
            Ok(ip) => Some(ip.into()),
            // Names have no brackets.
            Err(_) if bare.is_some() => None,
            Err(_) => text.parse().ok().map(Self::Name),
        }
    }
}

impl From<IpAddr> for Host {
    /// Takes an address of version 4 as such, also when it is written as one of version 6.
    fn from(ip: IpAddr) -> Self {
        Self::Ip(ip.to_canonical())
    }
}

impl fmt::Display for Destination {
    /// Writes the host and the port, such as `example.com:443`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Name(name) => write!(f, "{name}:{}", self.port),
            Host::Ip(ip) => SocketAddr::new(*ip, self.port).fmt(f),
        }
    }
}

/// The addresses of a destination, looked up once, when somebody asks.
pub(crate) struct Addresses<'a> {
    /// Looks the name up.
    resolver: &'a Resolver,
    /// The host.
    host: &'a Host,
    /// What was found.
    found: Option<Result<Vec<IpAddr>, LookupError>>,
}

impl<'a> Addresses<'a> {
    /// The addresses of `host`, which `resolver` looks up.
    pub(crate) fn new(resolver: &'a Resolver, host: &'a Host) -> Self {
        Self {
            resolver,
            host,
            found: None,
        }
    }

    /// Returns the addresses, at least one, in the order to try them.
    pub(crate) async fn get(&mut self) -> &Result<Vec<IpAddr>, LookupError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Hosts are names, whatever their case, or addresses, also those in brackets and those of
    /// version 4 that are written as version 6.
    #[test]
    fn reads_hosts() {
        for (host, written) in [
            ("example.com", "example.com:80"),
            ("EXAMPLE.com.", "example.com:80"),
            ("no_such-host", "no_such-host:80"),
            ("192.0.2.1", "192.0.2.1:80"),
            ("2001:db8::1", "[2001:db8::1]:80"),
            ("[2001:db8::1]", "[2001:db8::1]:80"),
            ("::ffff:127.0.0.1", "127.0.0.1:80"),
        ] {
            let destination = Destination::new(Host::parse(host).unwrap(), 80);
            assert_eq!(destination.unwrap().to_string(), written, "{host}");
        }
        for host in [
            "",
            ".",
            "[example.com]",
            "[::1",
            "a b",
            "a/b",
            "user@example.com",
            "例子.com",
            "127.1",
            "2130706433",
            "0x7f.0.0.1",
            &"a.".repeat(130),
        ] {
            assert_eq!(Host::parse(host), None, "{host}");
        }
        assert_eq!(
            Destination::new(Host::parse("example.com").unwrap(), 0),
            None
        );
    }
}
