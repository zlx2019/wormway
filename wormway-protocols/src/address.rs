//! Destinations as SOCKS5 writes them, which others have taken over: a byte for the kind of the
//! host, the host, and the port. Datagrams have theirs in front, after three bytes of which the
//! last one is the number of the fragment.

use std::net::{IpAddr, SocketAddr};

use crate::destination::{Destination, Host};

/// The kind of IPv4 addresses.
pub const IPV4: u8 = 1;
/// The kind of names, which have their length in front.
pub const NAME: u8 = 3;
/// The kind of IPv6 addresses.
pub const IPV6: u8 = 4;
/// Room for any IP address with its port.
pub const MAX_LEN: usize = 19;
/// What comes before the destination of a datagram, all of it 0 for whole ones.
pub const PREFIX: [u8; 3] = [0; 3];

/// What goes in front of a datagram.
pub struct Header {
    /// The bytes, and room for the longest destination.
    bytes: [u8; PREFIX.len() + 1 + 1 + 255 + 2],
    /// How many there are.
    length: usize,
}

impl Header {
    /// What goes in front of a datagram for the destination that is `written`, or from there.
    /// Nothing is that long but what is none.
    pub fn new(written: &[u8]) -> Option<Self> {
        let mut header = Self {
            bytes: [0; _],
            length: PREFIX.len() + written.len(),
        };
        let place = header.bytes.get_mut(PREFIX.len()..header.length)?;
        place.copy_from_slice(written);
        Some(header)
    }

    /// Returns the bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// Splits a datagram of SOCKS5 into the destination in front, as it is written, and what is for
/// that. Fragments are nobody's, as for most others.
pub fn split_datagram(datagram: &[u8]) -> Option<(&[u8], &[u8])> {
    let ([_, _, fragment], rest) = datagram.split_first_chunk()?;
    if *fragment != 0 {
        return None;
    }
    split(rest)
}

/// Splits `bytes` into the destination that they start with, as it is written, and the rest.
pub fn split(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    bytes.split_at_checked(length(bytes)?)
}

/// Writes `destination`. Names have room, since none has more than 253 bytes.
pub fn write(destination: &Destination) -> Vec<u8> {
    let Destination { host, port } = destination;
    let name = match host {
        Host::Ip(ip) => return Written::from(SocketAddr::new(*ip, *port)).as_bytes().into(),
        Host::Name(name) => name.as_str().as_bytes(),
    };
    let length = u8::try_from(name.len()).unwrap_or(u8::MAX);
    [&[NAME, length], name, &port.to_be_bytes()].concat()
}

/// Returns how long the destination is that `bytes` start with, if there is one.
pub fn length(bytes: &[u8]) -> Option<usize> {
    match bytes {
        [IPV4, ..] => Some(1 + 4 + 2),
        [NAME, length, ..] => Some(1 + 1 + usize::from(*length) + 2),
        [IPV6, ..] => Some(1 + 16 + 2),
        _ => None,
    }
}

/// Reads the destination that `written` is, as long as [`length`] says.
pub fn read(written: &[u8]) -> Option<Destination> {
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
pub struct Written {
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
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

#[cfg(test)]
mod tests {
    use wormway_testing::garbled;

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
        assert_eq!(write(&read(named).unwrap()), b"\x03\x09site.test\x01\xbb");
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:53".parse().unwrap();
        assert_eq!(Written::from(mapped).as_bytes()[0], IPV4);
    }

    /// Datagrams are split behind their destination, and what is none is dropped.
    #[test]
    fn splits_datagrams() {
        let to = Written::from("192.0.2.1:53".parse::<SocketAddr>().unwrap());
        let header = Header::new(to.as_bytes()).unwrap();
        assert_eq!(header.as_bytes(), b"\0\0\0\x01\xc0\x00\x02\x01\x00\x35");
        let datagram = [header.as_bytes(), b"payload"].concat();
        assert_eq!(
            split_datagram(&datagram),
            Some((to.as_bytes(), &b"payload"[..]))
        );
        assert_eq!(
            split_datagram(header.as_bytes()),
            Some((to.as_bytes(), &b""[..]))
        );
        assert!(Header::new(&[0; 259]).is_some() && Header::new(&[0; 260]).is_none());
        for broken in [&b""[..], b"\0\0\0", b"\0\0\0\x01\xc0", b"\0\0\0\x09aaaaaaa"] {
            assert_eq!(split_datagram(broken), None, "{broken:?}");
        }
        let mut fragment = datagram.clone();
        fragment[2] = 1;
        assert_eq!(split_datagram(&fragment), None);
    }

    /// Whatever a datagram holds, its parts are where they say, and a destination that was read
    /// is the same when it is written and read again.
    #[test]
    fn puts_up_with_anything() {
        let datagrams = [
            &b"\0\0\0\x01\xc0\x00\x02\x01\x00\x35payload"[..],
            b"\0\0\0\x03\x09site.test\x01\xbbpayload",
            b"\0\0\0\x03\x0b[2001:db8::1]\x01\xbb",
            b"\0\0\0\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01\x00\x35payload",
        ];
        let mut read = 0;
        for datagram in garbled(&datagrams, 20_000) {
            let Some((written, payload)) = split_datagram(&datagram) else {
                continue;
            };
            assert_eq!(datagram[PREFIX.len()..], [written, payload].concat());
            assert_eq!(length(written), Some(written.len()));
            if let Some(destination) = self::read(written) {
                let again = write(&destination);
                assert_eq!(self::read(&again), Some(destination), "{written:?}");
                read += 1;
            }
        }
        assert!(read > 1000, "{read}");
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
