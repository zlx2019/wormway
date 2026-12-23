//! Brutal, the congestion control of Hysteria: it sends at the speed that it was told, whatever
//! happens on the way. If something is lost, it sends that much more, up to a point.

use std::time::Instant;

/// How many seconds count for how much gets lost.
const SECONDS: usize = 5;
/// How many packets there have to be before that means anything.
const FEWEST_PACKETS: u64 = 50;
/// The smallest part that arrives, as far as this makes up for what does not.
const WORST: f64 = 0.8;

/// What became of the packets of a second.
#[derive(Clone, Copy, Debug, Default)]
struct Second {
    /// Which one it is, counted from the first.
    number: u64,
    /// The bytes that arrived.
    arrived: u64,
    /// Those that did not.
    lost: u64,
}

/// Knows how much gets lost.
#[derive(Clone, Copy, Debug)]
pub(super) struct Brutal {
    /// When the first second began.
    began: Instant,
    /// The last seconds.
    seconds: [Second; SECONDS],
}

impl Brutal {
    /// Begins `now`.
    pub(super) fn new(now: Instant) -> Self {
        Self {
            began: now,
            seconds: Default::default(),
        }
    }

    /// Counts `bytes` that arrived.
    pub(super) fn arrive(&mut self, now: Instant, bytes: u64) {
        self.second(now).arrived += bytes;
    }

    /// Counts `bytes` that got lost.
    pub(super) fn lose(&mut self, now: Instant, bytes: u64) {
        self.second(now).lost += bytes;
    }

    /// Returns how fast to send, in bytes per second, so that `speed` arrives, in packets of `mtu`
    /// bytes.
    pub(super) fn speed(&self, now: Instant, speed: u64, mtu: u64) -> f64 {
        speed as f64 / self.part(now, mtu)
    }

    /// Returns the counts for the second that it is `now`.
    fn second(&mut self, now: Instant) -> &mut Second {
        let number = now.saturating_duration_since(self.began).as_secs();
        let second = &mut self.seconds[(number % SECONDS as u64) as usize];
        if second.number != number {
            *second = Second {
                number,
                ..Second::default()
            };
        }
        second
    }

    /// Returns which part of what leaves arrives, as far as this makes up for the rest.
    fn part(&self, now: Instant, mtu: u64) -> f64 {
        let number = now.saturating_duration_since(self.began).as_secs();
        let recent = |second: &&Second| second.number + SECONDS as u64 > number;
        let recent = self.seconds.iter().filter(recent);
        let count =
            |(arrived, lost), second: &Second| (arrived + second.arrived, lost + second.lost);
        let (arrived, lost) = recent.fold((0, 0), count);
        if arrived + lost < FEWEST_PACKETS * mtu {
            return 1.0;
        }
        (arrived as f64 / (arrived + lost) as f64).max(WORST)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// What gets lost is made up for, but not if that is more than a fifth, and not before enough
    /// is known. What happened a while ago does not matter.
    #[test]
    fn makes_up_for_what_gets_lost() {
        let now = Instant::now();
        let after = |seconds| now + Duration::from_secs(seconds);
        let mut brutal = Brutal::new(now);
        brutal.lose(now, 40_000);
        assert_eq!(brutal.part(now, 1000), 1.0);
        brutal.arrive(after(1), 360_000);
        assert_eq!(brutal.part(after(1), 1000), 0.9);
        brutal.lose(after(2), 1_000_000);
        assert_eq!(brutal.part(after(2), 1000), WORST);
        assert_eq!(brutal.part(after(6), 1000), WORST);
        assert_eq!(brutal.part(after(7), 1000), 1.0);
        brutal.arrive(after(7), 100_000);
        assert_eq!(brutal.part(after(7), 1000), 1.0);
    }
}
