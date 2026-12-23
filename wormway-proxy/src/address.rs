//! Destinations as SOCKS5 writes them, which others have taken over: a byte for the kind of the
//! host, the host, and the port.

use std::net::{IpAddr, SocketAddr};

use crate::destination::{Destination, Host};

/// The kind of IPv4 addresses.
pub(crate) const IPV4: u8 = 1;
/// The kind of names, which have their length in front.
pub(crate) const NAME: u8 = 3;
/// The kind of IPv6 addresses.
pub(crate) const IPV6: u8 = 4;
/// Room for any IP address with its port.
pub(crate) const MAX_LEN: usize = 19;

/// Returns how long the destination is that `bytes` start with, if there is one.
pub(crate) fn length(bytes: &[u8]) -> Option<usize> {
    match bytes {
        [IPV4, ..] => Some(1 + 4 + 2),
        [NAME, length, ..] => Some(1 + 1 + usize::from(*length) + 2),
        [IPV6, ..] => Some(1 + 16 + 2),
        _ => None,
    }
}

/// Reads the destination that `written` is, as long as [`length`] says.
pub(crate) fn read(written: &[u8]) -> Option<Destination> {
    let (rest, port) = written.split_last_chunk::<2>()?;
    let (kind, host) = rest.split_first()?;
    let host = match *kind {
        IPV4 => IpAddr::from(<[u8; 4]>::try_from(host).ok()?).into(),
        NAME => Host::parse(str::from_utf8(host.get(1..)?).ok()?)?,
        IPV6 => IpAddr::from(<[u8; 16]>::try_from(host).ok()?).into(),
        _ => return None,
    };
    Destination::new(host, u16::from_be_bytes(*port))
}

/// An IP address with its port, as SOCKS5 writes them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Written {
    /// The bytes, and room for more.
    bytes: [u8; MAX_LEN],
    /// How many there are.
    length: usize,
}

impl From<SocketAddr> for Written {
    /// Writes `address`.
    fn from(address: SocketAddr) -> Self {
        let mut bytes = [0; MAX_LEN];
        let length = match address.ip().to_canonical() {
            IpAddr::V4(ip) => {
                bytes[0] = IPV4;
                bytes[1..5].copy_from_slice(&ip.octets());
                7
            }
            IpAddr::V6(ip) => {
                bytes[0] = IPV6;
                bytes[1..17].copy_from_slice(&ip.octets());
                MAX_LEN
            }
        };
        bytes[length - 2..length].copy_from_slice(&address.port().to_be_bytes());
        Self { bytes, length }
    }
}

impl Written {
    /// Returns the bytes.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Addresses are read the way they were written, and names in any case.
    #[test]
    fn reads_and_writes_destinations() {
        for address in ["192.0.2.1:53", "[2001:db8::1]:443"] {
            let written = Written::from(address.parse::<SocketAddr>().unwrap());
            let bytes = written.as_bytes();
            assert_eq!(length(bytes), Some(bytes.len()));
            assert_eq!(length(&[bytes, b"more"].concat()), Some(bytes.len()));
            assert_eq!(read(bytes).unwrap().to_string(), address);
        }
        let named = b"\x03\x09Site.Test\x01\xbb";
        assert_eq!(length(named), Some(named.len()));
        assert_eq!(read(named).unwrap().to_string(), "site.test:443");
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:53".parse().unwrap();
        assert_eq!(Written::from(mapped).as_bytes()[0], IPV4);
    }

    /// What is no destination, or none that can be reached, is not taken for one.
    #[test]
    fn rejects_what_is_no_destination() {
        for bytes in [&b""[..], b"\x03", b"\x02\x01\x01\x01\x01\x00\x35", b"\x05"] {
            assert_eq!(length(bytes), None, "{bytes:?}");
        }
        for written in [
            &b"\x01\x01\x01\x01\x01\x00\x00"[..],
            b"\x01\x01\x01\x01\x00\x35",
            b"\x03\x03a b\x00\x35",
            b"\x03\x01\xff\x00\x35",
            b"\x03\x00\x00\x35",
            b"\x00\x35",
        ] {
            assert_eq!(read(written), None, "{written:?}");
        }
    }
}
