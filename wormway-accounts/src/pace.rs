//! How fast bytes may go that several connections share.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How much of the time that nobody used is made up for: what waits goes on a little late.
const SLACK: u64 = 100_000_000;
/// Shorter pauses are left to the next piece, as timers are not that exact.
const SHORTEST: u64 = 1_000_000;

/// Spreads the bytes of several connections over time: each piece moves the moment on at which the
/// next one may go, and its connection waits for that moment. Connections that send at the same
/// time wait for each other's pieces, and so take turns.
#[derive(Debug)]
pub(crate) struct Pace {
    /// What times count from.
    start: Instant,
    /// When the next piece may go, in nanoseconds since then.
    next: AtomicU64,
}

impl Default for Pace {
    /// Nothing has gone yet.
    fn default() -> Self {
        Self {
            start: Instant::now(),
            next: AtomicU64::new(0),
        }
    }
}

impl Pace {
    /// Counts a piece of `bytes` that goes at `now`, when `rate` may go per second, and returns how
    /// long its connection waits before the next one, if it does.
    pub(crate) fn count(&self, bytes: usize, rate: u64, now: Instant) -> Option<Duration> {
        let since = now.saturating_duration_since(self.start).as_nanos();
        let now = u64::try_from(since).unwrap_or(u64::MAX);
        let takes = bytes as u128 * 1_000_000_000 / u128::from(rate.max(1));
        let takes = u64::try_from(takes).unwrap_or(u64::MAX);
        let after = |next: u64| next.max(now.saturating_sub(SLACK)).saturating_add(takes);
        let before = self
            .next
            .update(Ordering::Relaxed, Ordering::Relaxed, after);
        let wait = after(before).saturating_sub(now);
        (wait >= SHORTEST).then(|| Duration::from_nanos(wait))
    }
}

/// Returns the most bytes to send at once when `rate` may go per second: small pieces keep the
/// turns of many connections short.
pub(crate) fn piece(rate: u64) -> usize {
    usize::try_from(rate / 64)
        .unwrap_or(usize::MAX)
        .clamp(1024, 64 * 1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pieces go one after the other, whichever connection they are from, and time that nobody
    /// used is made up for only a little.
    #[test]
    fn shares_the_rate() {
        let pace = Pace::default();
        let at = |millis| pace.start + Duration::from_millis(millis);
        let count = |bytes, millis| {
            let wait = pace.count(bytes, 1000, at(millis));
            wait.map_or(0, |wait| wait.as_millis())
        };
        assert_eq!(count(500, 1000), 400);
        assert_eq!(count(500, 1000), 900);
        assert_eq!(count(100, 1900), 100);
        // Later than its time by 50 ms, which it makes up for.
        assert_eq!(count(100, 2050), 50);
        assert_eq!(count(100, 60_000), 0);
        assert_eq!(count(100, 60_000), 100);
        assert_eq!(pace.count(1, 1_000_000_000, at(60_100)), None);
    }

    /// Pieces are a part of a second, within bounds.
    #[test]
    fn sends_in_pieces() {
        assert_eq!(piece(1), 1024);
        assert_eq!(piece(1024 * 1024), 16 * 1024);
        assert_eq!(piece(u64::MAX), 64 * 1024);
    }
}
