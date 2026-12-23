//! The wrong passwords of late, by the address that they came from: whoever guesses gets no
//! further than a few a minute.

use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use quick_cache::sync::Cache;

/// How many wrong passwords an address may send in [`WINDOW`].
const MOST: u32 = 10;
/// How long they count, from the first one on.
const WINDOW: Duration = Duration::from_secs(60);
/// Most addresses remembered. When there are more, those seen once go first.
const MAX_ADDRESSES: usize = 10_000;

/// Counts the wrong passwords of each address.
pub(crate) struct Guesses {
    /// When the first one of each address came, and how many there are since.
    wrong: Cache<IpAddr, (Instant, u32)>,
}

impl Default for Guesses {
    /// No wrong passwords.
    fn default() -> Self {
        Self {
            wrong: Cache::new(MAX_ADDRESSES),
        }
    }
}

impl Guesses {
    /// Whether so many wrong passwords came from address `from` that no more are looked at, at
    /// `now`.
    pub(crate) fn refuse(&self, from: IpAddr, now: Instant) -> bool {
        self.count(&place(from), now) >= MOST
    }

    /// Counts a wrong password from address `from` at `now`.
    pub(crate) fn add(&self, from: IpAddr, now: Instant) {
        let place = place(from);
        let count = self.count(&place, now) + 1;
        let first = match self.wrong.get(&place) {
            Some((first, _)) if count > 1 => first,
            _ => now,
        };
        // Two at once may count as one: the next ones make up for it.
        self.wrong.insert(place, (first, count));
        if count == MOST {
            tracing::warn!(client = %from, "too many wrong passwords, so no more are checked from this address for a minute");
        }
    }

    /// Returns how many wrong passwords of `place` count at `now`.
    fn count(&self, place: &IpAddr, now: Instant) -> u32 {
        self.wrong
            .get(place)
            .filter(|(first, _)| now.saturating_duration_since(*first) < WINDOW)
            .map_or(0, |(_, count)| count)
    }
}

/// Returns what stands for the place that `address` is at: the address, or for IPv6 the network
/// of 64 bits, whose addresses one machine can all use.
fn place(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into(),
        address => address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wrong passwords count for a minute after the first one, for each address, or for each
    /// network of 64 bits.
    #[test]
    fn counts_by_place() {
        let guesses = Guesses::default();
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        for (count, address) in ["192.0.2.1", "::ffff:192.0.2.1"]
            .iter()
            .cycle()
            .take(9)
            .enumerate()
        {
            guesses.add(ip(address), at(count as u64));
        }
        assert!(!guesses.refuse(ip("192.0.2.1"), at(9)));
        guesses.add(ip("192.0.2.1"), at(10));
        assert!(guesses.refuse(ip("192.0.2.1"), at(59)));
        assert!(!guesses.refuse(ip("192.0.2.2"), at(10)));
        assert!(!guesses.refuse(ip("192.0.2.1"), at(60)));
        guesses.add(ip("192.0.2.1"), at(61));
        assert!(!guesses.refuse(ip("192.0.2.1"), at(61)));

        for host in 0..10u32 {
            guesses.add(ip(&format!("2001:db8:0:1:{host:x}::1")), start);
        }
        assert!(guesses.refuse(ip("2001:db8:0:1::ffff"), start));
        assert!(!guesses.refuse(ip("2001:db8:0:2::1"), start));
    }
}
