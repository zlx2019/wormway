//! Networks of IP addresses, as the configuration writes them, sets of them that answer quickly
//! whether they hold an address, and lists of who is let through.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A network of IP addresses in CIDR notation, such as `10.0.0.0/8` or `2001:db8::/32`, or a
/// single address, such as `10.0.0.1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpNet {
    /// The first address of the network.
    address: IpAddr,
    /// How many leading bits the addresses of the network share.
    prefix: u8,
}

impl IpNet {
    /// Returns the first and the last address of the network.
    fn bounds(&self) -> (IpAddr, IpAddr) {
        let last = match self.address {
            IpAddr::V4(first) => {
                let hosts = u32::MAX.checked_shr(self.prefix.into()).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from_bits(first.to_bits() | hosts))
            }
            IpAddr::V6(first) => {
                let hosts = u128::MAX.checked_shr(self.prefix.into()).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from_bits(first.to_bits() | hosts))
            }
        };
        (self.address, last)
    }

    /// Whether `address` is in the network. An IPv4 address counts as one however it is written.
    pub fn contains(&self, address: IpAddr) -> bool {
        let (first, last) = self.bounds();
        (first..=last).contains(&address.to_canonical())
    }

    /// Whether the network is a single address.
    fn is_address(&self) -> bool {
        self.prefix == bits(self.address)
    }
}

/// Returns how many bits `address` has.
fn bits(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// Returns `address` with every bit after the first `prefix` ones cleared.
fn network_of(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(ip) => {
            let hosts = u32::MAX.checked_shr(prefix.into()).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from_bits(ip.to_bits() & !hosts))
        }
        IpAddr::V6(ip) => {
            let hosts = u128::MAX.checked_shr(prefix.into()).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & !hosts))
        }
    }
}

impl From<IpAddr> for IpNet {
    /// The network of this address only.
    fn from(address: IpAddr) -> Self {
        Self {
            address,
            prefix: bits(address),
        }
    }
}

impl FromStr for IpNet {
    type Err = InvalidIpNet;

    /// Parses a network or an address. The bits after the prefix must be zero, so that
    /// `10.0.0.1/8` is not taken for one address by mistake.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let malformed = || InvalidIpNet::Malformed(text.to_owned());
        let Some((address, prefix)) = text.split_once('/') else {
            let address: IpAddr = text.parse().map_err(|_| malformed())?;
            return Ok(address.into());
        };
        let address: IpAddr = address.parse().map_err(|_| malformed())?;
        // `parse` would take a sign and leading zeros too.
        if prefix.is_empty() || prefix.len() > 3 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(malformed());
        }
        let prefix: u8 = prefix.parse().map_err(|_| malformed())?;
        if prefix > bits(address) {
            return Err(malformed());
        }
        let network = network_of(address, prefix);
        if network != address {
            return Err(InvalidIpNet::HostBits {
                text: text.to_owned(),
                network: Self {
                    address: network,
                    prefix,
                }
                .to_string(),
            });
        }
        Ok(Self { address, prefix })
    }
}

impl TryFrom<String> for IpNet {
    type Error = InvalidIpNet;

    /// Parses a network, see [`IpNet::from_str`].
    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<IpNet> for String {
    /// Writes the network in the form it is read.
    fn from(net: IpNet) -> Self {
        net.to_string()
    }
}

impl fmt::Display for IpNet {
    /// Writes a single address without a prefix, and other networks with theirs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_address() {
            self.address.fmt(f)
        } else {
            write!(f, "{}/{}", self.address, self.prefix)
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for IpNet {
    /// Inlined: a named definition would add nothing to a plain string.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "IpNet".into()
    }

    /// An address with an optional prefix; the pattern only catches other kinds of text.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$"
        })
    }
}

/// Error for a string that is not a valid [`IpNet`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidIpNet {
    /// Neither an address nor a network.
    #[error(
        "invalid network {0:?}, expected an IP address or a network such as \"10.0.0.0/8\" or \"2001:db8::/32\""
    )]
    Malformed(String),
    /// A network whose address has bits set after the prefix.
    #[error(
        "invalid network {text:?}: the address has bits set after the prefix, write {network:?} for the whole network"
    )]
    HostBits {
        /// The network as written.
        text: String,
        /// The network it lies in.
        network: String,
    },
}

/// Whether `address` is one on the internet, rather than of this machine, of a private network,
/// or set aside for something else, such as multicast or examples. Addresses that stand for an
/// IPv4 address behind a gateway, as NAT64 and 6to4 have them, go by that one.
pub fn is_public(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => {
            let embedded = |high: u16, low: u16| {
                let bits = u32::from(high) << 16 | u32::from(low);
                is_public_v4(Ipv4Addr::from_bits(bits))
            };
            match address.segments() {
                [0x64, 0xff9b, 0, 0, 0, 0, high, low] | [0x2002, high, low, ..] => {
                    embedded(high, low)
                }
                // Protocol assignments, such as Teredo, and examples.
                [0x2001, ..0x200, ..] | [0x2001, 0xdb8, ..] | [0x3fff, ..0x1000, ..] => false,
                // Global unicast; the rest is local, multicast or not in use.
                [first, ..] => (0x2000..0x4000).contains(&first),
            }
        }
    }
}

/// Whether `address` is one on the internet: outside of the blocks that IANA has set aside for
/// something else.
fn is_public_v4(address: Ipv4Addr) -> bool {
    !matches!(
        address.octets(),
        // This network, private, shared, loopback and link-local ones.
        [0 | 10 | 127, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            // Protocol assignments, examples, the old relays of 6to4 and benchmarks.
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            // Multicast, reserved ones and broadcast.
            | [224..=255, ..]
    )
}

/// A set of IP addresses, made of networks. Lookups take a binary search, so that lists of
/// thousands of networks cost little.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpSet {
    /// First and last address of each range of IPv4 addresses, sorted, none next to another.
    v4: Box<[(u32, u32)]>,
    /// First and last address of each range of IPv6 addresses, likewise.
    v6: Box<[(u128, u128)]>,
}

impl IpSet {
    /// Builds the set of the addresses in `networks`.
    pub fn new<'a>(networks: impl IntoIterator<Item = &'a IpNet>) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for network in networks {
            match network.bounds() {
                (IpAddr::V4(first), IpAddr::V4(last)) => v4.push((first.to_bits(), last.to_bits())),
                (IpAddr::V6(first), IpAddr::V6(last)) => v6.push((first.to_bits(), last.to_bits())),
                // Both bounds come from one address.
                _ => unreachable!("a network is of one family"),
            }
        }
        Self {
            v4: merge(v4, |last| last.checked_add(1)),
            v6: merge(v6, |last| last.checked_add(1)),
        }
    }

    /// Whether the set holds `address`. An IPv4 address mapped to IPv6, as a dual-stack socket
    /// reports it, counts as IPv4.
    pub fn contains(&self, address: IpAddr) -> bool {
        match address.to_canonical() {
            IpAddr::V4(ip) => holds(&self.v4, ip.to_bits()),
            IpAddr::V6(ip) => holds(&self.v6, ip.to_bits()),
        }
    }

    /// Whether the set holds no address.
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

/// Which addresses are let through: those of a list, if there is one, except those of another.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessList {
    /// The only addresses let through; `None` for every address.
    allow: Option<IpSet>,
    /// Addresses refused all the same.
    deny: IpSet,
}

impl AccessList {
    /// Lets through the addresses of `allow`, or every address if it is empty, except those of
    /// `deny`.
    pub fn new(allow: &[IpNet], deny: &[IpNet]) -> Self {
        Self {
            allow: (!allow.is_empty()).then(|| IpSet::new(allow)),
            deny: IpSet::new(deny),
        }
    }

    /// Whether `address` is let through.
    pub fn admits(&self, address: IpAddr) -> bool {
        self.allow
            .as_ref()
            .is_none_or(|allow| allow.contains(address))
            && !self.deny.contains(address)
    }

    /// Whether every address is let through.
    pub fn is_open(&self) -> bool {
        self.allow.is_none() && self.deny.is_empty()
    }
}

/// Sorts `ranges` and joins those that overlap or touch; `after` returns the next address.
fn merge<T: Copy + Ord>(mut ranges: Vec<(T, T)>, after: impl Fn(T) -> Option<T>) -> Box<[(T, T)]> {
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match merged.last_mut() {
            // Nothing comes after the last address there is.
            Some((_, end)) if after(*end).is_none_or(|next| first <= next) => {
                *end = (*end).max(last);
            }
            _ => merged.push((first, last)),
        }
    }
    merged.into()
}

/// Whether one of `ranges`, sorted and apart, holds `address`.
fn holds<T: Copy + Ord>(ranges: &[(T, T)], address: T) -> bool {
    let after = ranges.partition_point(|(first, _)| *first <= address);
    after > 0 && ranges[after - 1].1 >= address
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parses a network.
    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    /// The set of the networks in `texts`.
    fn set(texts: &[&str]) -> IpSet {
        let networks: Vec<IpNet> = texts.iter().map(|text| net(text)).collect();
        IpSet::new(&networks)
    }

    /// Networks and addresses are written back in the form they were read; a prefix that spans
    /// the whole address reads as an address.
    #[test]
    fn reads_and_writes_networks() {
        for text in [
            "10.0.0.0/8",
            "192.168.1.1",
            "0.0.0.0/0",
            "::/0",
            "2001:db8::/32",
            "::1",
        ] {
            assert_eq!(net(text).to_string(), text);
            let json = format!("{text:?}");
            let read: IpNet = serde_json::from_str(&json).unwrap();
            assert_eq!(serde_json::to_string(&read).unwrap(), json);
        }
        assert_eq!(net("10.0.0.1/32").to_string(), "10.0.0.1");
        assert_eq!(net("::1/128"), net("::1"));
    }

    /// Other text is rejected, and a network with host bits comes with the one it lies in.
    #[test]
    fn rejects_malformed_networks() {
        for text in [
            "",
            "10.0.0.0/",
            "10.0.0.0/33",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0/8",
            "::/129",
            "example.com",
            "10.0.0.0/8/8",
            "10.0.0.1:80",
        ] {
            let error = text.parse::<IpNet>().unwrap_err();
            assert_eq!(error, InvalidIpNet::Malformed(text.to_owned()), "{text}");
        }
        let error = "10.1.2.3/8".parse::<IpNet>().unwrap_err();
        assert!(
            error.to_string().contains("write \"10.0.0.0/8\""),
            "{error}"
        );
        let error = "2001:db8::1/32".parse::<IpNet>().unwrap_err();
        assert!(error.to_string().contains("\"2001:db8::/32\""), "{error}");
    }

    /// Sets hold exactly the addresses of their networks, at the edges too, whichever way the
    /// networks overlap.
    #[test]
    fn holds_the_addresses_of_its_networks() {
        let nets = set(&[
            "10.1.0.0/16",
            "10.0.0.0/8",
            "192.168.0.0/24",
            "192.168.1.0/24",
            "203.0.113.7",
            "2001:db8::/32",
        ]);
        for inside in [
            "10.0.0.0",
            "10.255.255.255",
            "192.168.0.0",
            "192.168.1.255",
            "203.0.113.7",
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "::ffff:10.0.0.1",
        ] {
            assert!(nets.contains(inside.parse().unwrap()), "{inside}");
        }
        for outside in [
            "9.255.255.255",
            "11.0.0.0",
            "192.167.255.255",
            "192.168.2.0",
            "203.0.113.6",
            "203.0.113.8",
            "2001:db9::",
            "::1",
            "::10.0.0.1",
        ] {
            assert!(!nets.contains(outside.parse().unwrap()), "{outside}");
        }
        // Networks that overlap or touch become one range.
        assert_eq!(nets.v4.len(), 3);
        assert!(!nets.is_empty() && IpSet::default().is_empty());
    }

    /// Networks of every address hold the first and the last one, and only their family.
    #[test]
    fn holds_every_address() {
        let v4 = set(&["0.0.0.0/0", "255.255.255.255", "10.0.0.0/8"]);
        assert!(v4.contains("0.0.0.0".parse().unwrap()));
        assert!(v4.contains("255.255.255.255".parse().unwrap()));
        assert!(!v4.contains("::1".parse().unwrap()));
        assert_eq!(v4.v4.len(), 1);
        let v6 = set(&["::/0"]);
        assert!(v6.contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!v6.contains("10.0.0.1".parse().unwrap()));
    }

    /// Without a list of the addresses let through, every address but the refused ones is;
    /// with one, only those on it that are not refused.
    #[test]
    fn lets_addresses_through() {
        let nets = |texts: &[&str]| texts.iter().map(|text| net(text)).collect::<Vec<_>>();
        let admits = |list: &AccessList, address: &str| list.admits(address.parse().unwrap());
        let open = AccessList::new(&[], &[]);
        assert!(open.is_open() && admits(&open, "10.0.0.1"));
        let deny = AccessList::new(&[], &nets(&["10.0.0.0/8"]));
        assert!(!deny.is_open());
        assert!(!admits(&deny, "10.0.0.1") && admits(&deny, "::1"));
        let both = AccessList::new(&nets(&["10.0.0.0/8"]), &nets(&["10.0.0.13"]));
        assert!(admits(&both, "10.0.0.1") && admits(&both, "::ffff:10.0.0.1"));
        assert!(!admits(&both, "10.0.0.13") && !admits(&both, "192.168.0.1"));
    }

    /// Public addresses are those outside of every block that is set aside, at the edges too, and
    /// addresses that stand for another one go by that.
    #[test]
    fn tells_public_addresses() {
        for public in [
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "2001:200::1",
            "::ffff:1.1.1.1",
            "64:ff9b::1.1.1.1",
            "2002:101:101::1",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
        for other in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff:fff::1",
            "5f00::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(other.parse().unwrap()), "{other}");
        }
    }
}
