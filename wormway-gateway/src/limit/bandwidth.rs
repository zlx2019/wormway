//! How fast responses are sent: each on its own, by waiting between the pieces of its content.

use std::time::{Duration, Instant};

use wormway_core::config::BandwidthLimit;

/// Spreads the content of one response over time.
pub(crate) struct Pace {
    /// The most bytes per second.
    rate: u64,
    /// How many bytes go out at full speed first.
    after: u64,
    /// The bytes sent so far.
    sent: u64,
    /// When the first byte past `after` was sent.
    started: Option<Instant>,
}

impl Pace {
    /// Starts a response under `limit`.
    pub(crate) fn new(limit: &BandwidthLimit) -> Self {
        Self {
            rate: limit.rate.bytes().max(1),
            after: limit.after(),
            sent: 0,
            started: None,
        }
    }

    /// Returns how many bytes to send at once at most, so that slow responses flow rather than
    /// come in bursts: as many as go out in a second, though at least 1 KiB.
    pub(crate) fn piece(&self) -> u64 {
        self.rate.max(1024)
    }

    /// Counts the next `count` bytes, and returns how long to wait before they are sent, if at
    /// all, at `now`. A client that was slower than the limit may catch up.
    pub(crate) fn wait(&mut self, count: usize, now: Instant) -> Option<Duration> {
        let before = self.sent;
        self.sent = self.sent.saturating_add(count as u64);
        let paced = before.checked_sub(self.after)?;
        let started = *self.started.get_or_insert(now);
        // Exact in integers: at most 2^64 bytes in nanoseconds take 94 bits.
        let due = u128::from(paced) * 1_000_000_000 / u128::from(self.rate);
        let due = Duration::from_nanos(u64::try_from(due).unwrap_or(u64::MAX));
        due.checked_sub(now.saturating_duration_since(started))
            .filter(|wait| !wait.is_zero())
    }

    /// Counts `count` bytes that are sent right away, at `now`, and returns how long to wait
    /// before any more are.
    pub(crate) fn pause(&mut self, count: usize, now: Instant) -> Option<Duration> {
        self.wait(count, now);
        self.wait(0, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pace of `rate` bytes per second after `after` bytes.
    fn pace(rate: &str, after: Option<&str>) -> Pace {
        Pace::new(&BandwidthLimit {
            rate: rate.parse().unwrap(),
            after: after.map(|after| after.parse().unwrap()),
        })
    }

    /// The first piece goes out at once, and each next one when the pieces before it have had
    /// their time; time that passed otherwise counts.
    #[test]
    fn spreads_pieces_over_time() {
        let mut pace = pace("1000B", None);
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        assert_eq!(pace.wait(500, at(0)), None);
        assert_eq!(pace.wait(500, at(0)), Some(Duration::from_millis(500)));
        assert_eq!(pace.wait(1000, at(600)), Some(Duration::from_millis(400)));
        assert_eq!(pace.wait(100, at(5000)), None);
        assert_eq!(pace.wait(100, at(5000)), None);
    }

    /// What goes out at full speed does not count, not even the rest of the piece that passes
    /// its end.
    #[test]
    fn starts_after_the_free_part() {
        let mut pace = pace("1000B", Some("1000B"));
        let now = Instant::now();
        assert_eq!(pace.wait(800, now), None);
        assert_eq!(pace.wait(400, now), None);
        assert_eq!(pace.wait(100, now), Some(Duration::from_millis(200)));
        assert_eq!(pace.piece(), 1024);
    }

    /// Pieces that are sent right away are followed by a pause that makes up for them.
    #[test]
    fn pauses_after_pieces() {
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let mut always = pace("1000B", None);
        assert_eq!(always.pause(500, at(0)), Some(Duration::from_millis(500)));
        assert_eq!(always.pause(100, at(500)), Some(Duration::from_millis(100)));
        assert_eq!(always.pause(100, at(5000)), None);
        let mut later = pace("1000B", Some("1000B"));
        assert_eq!(later.pause(1000, at(0)), None);
        assert_eq!(later.pause(200, at(0)), Some(Duration::from_millis(200)));
    }
}
