//! How fast packets arrive at the other side, as far as the answers tell. Those come in bursts now
//! and then, so what counts is how much arrived between two of them and when that had left.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// What was known when something left.
#[derive(Clone, Copy, Debug)]
struct Departure {
    /// When it left.
    at: Instant,
    /// How many bytes had arrived by then.
    arrived: u64,
    /// When the last of those was known to have.
    arrived_at: Instant,
    /// When that one had left.
    since: Instant,
    /// Whether there was less to send than there could have been.
    idle: bool,
}

/// How fast something arrived.
#[derive(Clone, Copy, Debug)]
pub(super) struct Sample {
    /// The bytes per second.
    pub(super) speed: f64,
    /// How long it was on its way, there and back.
    pub(super) rtt: Duration,
    /// How many bytes had arrived when it left.
    pub(super) arrived: u64,
    /// Whether there was less to send than there could have been, so that it may well go faster.
    pub(super) idle: bool,
}

/// Keeps track of what arrives.
#[derive(Clone, Debug, Default)]
pub(super) struct Arrivals {
    /// What has left and may still arrive, in the order that it left in.
    departures: VecDeque<Departure>,
    /// How many bytes have arrived.
    pub(super) total: u64,
    /// When the last of them was known to have, and when it had left.
    last: Option<(Instant, Instant)>,
    /// Until so many bytes have arrived, what does depends on how little there was to send.
    idle_until: u64,
    /// When the newest packet left that has just arrived.
    newest: Option<Instant>,
}

impl Arrivals {
    /// Takes note of something that leaves `now`, while `in_flight` bytes are on their way already.
    pub(super) fn departs(&mut self, now: Instant, in_flight: u64) {
        if in_flight == 0 {
            // Nothing says how fast anything was while nothing was on its way.
            self.last = Some((now, now));
        }
        let (arrived_at, since) = *self.last.get_or_insert((now, now));
        if self.departures.back().is_none_or(|last| last.at < now) {
            self.departures.push_back(Departure {
                at: now,
                arrived: self.total,
                arrived_at,
                since,
                idle: self.total < self.idle_until,
            });
        }
    }

    /// Takes note of `bytes` that left at `departed`, and have arrived.
    pub(super) fn arrive(&mut self, departed: Instant, bytes: u64) {
        self.total += bytes;
        self.newest = self.newest.max(Some(departed));
    }

    /// Finds out how fast what has just arrived did, `now` that `in_flight` bytes are left on their
    /// way. If there was `idle` room, because there was not enough to send, nobody knows for these
    /// how fast they could have been.
    pub(super) fn sample(&mut self, now: Instant, in_flight: u64, idle: bool) -> Option<Sample> {
        let newest = self.newest.take()?;
        // What is older arrives late, if at all, and says nothing any longer.
        while self
            .departures
            .front()
            .is_some_and(|departure| departure.at < newest)
        {
            self.departures.pop_front();
        }
        self.last = Some((now, newest));
        if idle {
            self.idle_until = self.total + in_flight;
        }
        let departure = self
            .departures
            .front()
            .filter(|departure| departure.at == newest)?;
        // Answers that come together make it look faster than it can have been when it left.
        let left = departure.at.saturating_duration_since(departure.since);
        let arrived = now.saturating_duration_since(departure.arrived_at);
        let took = left.max(arrived).as_secs_f64();
        (took > 0.0).then(|| Sample {
            speed: (self.total - departure.arrived) as f64 / took,
            rtt: now.saturating_duration_since(newest),
            arrived: departure.arrived,
            idle: departure.idle,
        })
    }
}

/// The highest value of the last rounds.
#[derive(Clone, Debug)]
pub(super) struct Highest {
    /// The values that no later one has reached, with their round.
    kept: VecDeque<(u64, f64)>,
    /// How many rounds a value counts for.
    rounds: u64,
}

impl Highest {
    /// Remembers values for `rounds` rounds.
    pub(super) fn new(rounds: u64) -> Self {
        Self {
            kept: VecDeque::new(),
            rounds,
        }
    }

    /// Adds `value` in `round`, and forgets those that are too old.
    pub(super) fn add(&mut self, round: u64, value: f64) {
        while self.kept.back().is_some_and(|(_, last)| *last <= value) {
            self.kept.pop_back();
        }
        self.kept.push_back((round, value));
        while self
            .kept
            .front()
            .is_some_and(|(first, _)| first + self.rounds <= round)
        {
            self.kept.pop_front();
        }
    }

    /// Returns the highest one, or zero if there is none.
    pub(super) fn get(&self) -> f64 {
        self.kept.front().map_or(0.0, |(_, value)| *value)
    }

    /// Returns the highest one of `round`, or the last one before it, or zero if there is none.
    pub(super) fn latest(&self, round: u64) -> f64 {
        let of_round = self.kept.iter().find(|(first, _)| *first >= round);
        of_round
            .or(self.kept.back())
            .map_or(0.0, |(_, value)| *value)
    }

    /// Forgets all of them.
    pub(super) fn clear(&mut self) {
        self.kept.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The highest value counts until it is too old, and then the highest one after it.
    #[test]
    fn finds_the_highest_value() {
        let mut highest = Highest::new(3);
        assert_eq!(highest.get(), 0.0);
        for (round, value, expected) in [
            (0, 5.0, 5.0),
            (0, 3.0, 5.0),
            (1, 4.0, 5.0),
            (2, 1.0, 5.0),
            (3, 1.0, 4.0),
            (4, 0.5, 1.0),
            (5, 9.0, 9.0),
            (9, 0.0, 0.0),
        ] {
            highest.add(round, value);
            assert_eq!(highest.get(), expected, "{round} {value}");
        }
        highest.add(9, 2.0);
        highest.clear();
        assert_eq!((highest.get(), highest.latest(9)), (0.0, 0.0));
        for (round, value) in [(1, 9.0), (2, 5.0), (2, 3.0), (3, 2.0)] {
            highest.add(round, value);
        }
        assert_eq!(
            [1, 2, 3, 4].map(|round| highest.latest(round)),
            [9.0, 5.0, 2.0, 2.0]
        );
    }

    /// Bytes that arrive evenly do so at their speed, also when the answers come together or when
    /// a round trip takes much longer than they do, and nobody is taken in by a pause.
    #[test]
    fn measures_how_fast_packets_arrive() {
        let begin = Instant::now();
        let at = |ms: u64| begin + Duration::from_millis(ms);
        let mut arrivals = Arrivals::default();
        // A thousand bytes each millisecond, which take fifty there and back.
        for ms in 0..50 {
            arrivals.departs(at(ms), ms * 1000);
        }
        let mut last = None;
        for ms in 50..200 {
            arrivals.arrive(at(ms - 50), 1000);
            last = arrivals.sample(at(ms), 49_000, false);
            arrivals.departs(at(ms), 49_000);
        }
        let last = last.unwrap();
        assert!((900_000.0..=1_020_000.0).contains(&last.speed), "{last:?}");
        assert_eq!(last.rtt, Duration::from_millis(50));
        assert!(!last.idle);

        // Twenty answers at once.
        for ms in 200..220 {
            arrivals.arrive(at(ms - 50), 1000);
        }
        let together = arrivals.sample(at(220), 30_000, true).unwrap();
        assert!(together.speed < 1_050_000.0, "{together:?}");
        assert!(!together.idle, "it had left before");

        // Nothing to send for a second.
        arrivals.departs(at(1200), 0);
        arrivals.arrive(at(1200), 1000);
        let after = arrivals.sample(at(1250), 0, false).unwrap();
        assert!((19_000.0..=21_000.0).contains(&after.speed), "{after:?}");
        assert!(after.idle);
        assert!(arrivals.sample(at(1251), 0, false).is_none());
        assert!(arrivals.departures.len() <= 1);
    }
}
