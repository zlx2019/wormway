//! BBR: it finds out how much the way to the other side can carry, and how long that takes with
//! nothing in the way, and sends as much as that and no more. Losses alone do not slow it down,
//! since many of them have nothing to do with how much is sent. The one of quinn never takes back
//! a speed that it has once measured too high, and loses most of what it sends then.
//!
//! This is the first version of <https://datatracker.ietf.org/doc/draft-cardwell-iccrg-bbr-congestion-control/00/>
//! more or less, with the measurements of the later ones, and two things on top. Once much more gets
//! lost than what a bad line does to everything, only the last measurement counts. And several of
//! these on one line would each go by their best moments, which add up to more than there is room
//! for: where things get lost and wait as well, only the last round trip counts for a while.

use std::time::{Duration, Instant};

use super::arrivals::{Arrivals, Highest, Sample};

/// How many packets leave before anything is known.
const FIRST_PACKETS: u64 = 32;
/// The fewest packets that may be on their way.
const MIN_PACKETS: u64 = 4;
/// How long a packet is, at least.
const PACKET: u64 = 1200;
/// How many round trips the highest speed counts for.
const ROUNDS: u64 = 10;
/// How long the shortest round trip counts for.
const FRESH: Duration = Duration::from_secs(10);
/// How long it sends little to find a new one.
const QUIET: Duration = Duration::from_millis(200);
/// How much faster it sends than things arrive while that still grows. It doubles with every round
/// trip then.
const FASTER: f64 = 2.77;
/// How fast it sends once it does not, until the queue is gone that this has made.
const SLOWER: f64 = 1.0 / FASTER;
/// How much the speed has to grow in a round trip to count.
const GROWTH: f64 = 1.25;
/// How many round trips it may not.
const PATIENCE: u32 = 3;
/// The speeds that take turns once it is known: a little too fast, to see whether there is room for
/// that, then as much slower.
const TURNS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// How much may be on its way, compared with what has room there.
const ROOM: f64 = 2.0;
/// The same in a crowd: while others want to send as well.
const SHARED_ROOM: f64 = 1.25;
/// How much of a round is lost at least when too many want to send, and how much longer it takes
/// then. A bad line loses things without a queue.
const CROWDED: (f64, f64) = (0.02, 1.25);
/// For how many rounds that counts. For more of them, lines that lose things by themselves are not
/// used as well; for fewer, more gets lost in a crowd.
const CROWDED_ROUNDS: u64 = 5;
/// What may be on its way on any line, however short that is, so that both sides have something to
/// do: as much as leaves in this time, and at most so many bytes.
const WORK: (Duration, f64) = (Duration::from_millis(3), 3.0 * 65536.0);
/// How much there is on its way when it sends little.
const LITTLE: f64 = 0.5;
/// A little less than what has room, so that queues become shorter.
const MARGIN: f64 = 0.99;
/// How much faster it has to be after it was tried for that to be tried again at once.
const WORTH_IT: f64 = 1.12;
/// The part of a round that may get lost, as it does on bad lines.
const TOLERATED: f64 = 0.25;
/// How many packets have to be, for that to be more than chance.
const FEWEST_LOST: u64 = 50;
/// How many rounds in a row more than that may, before what was measured earlier counts for nothing.
const FLOODS: u32 = 2;
/// How many of the shortest round trips the queue may take to drain that this has made. Others may
/// keep it full.
const LONGEST_DRAIN: u32 = 5;
/// The longest burst of answers that there is room for.
const LONGEST_BURST: Duration = Duration::from_millis(100);

/// What it is about.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    /// It becomes faster as long as that helps: this was the best speed so far, and it was no better
    /// in the last rounds.
    Growing {
        /// The best speed.
        best: f64,
        /// How many rounds have passed since.
        rounds: u32,
    },
    /// The queue drains.
    Draining,
    /// It keeps the speed, with one of the [`TURNS`] since then.
    Steady {
        /// Which one.
        turn: usize,
        /// Since when.
        since: Instant,
        /// The speed when a higher one was last tried.
        before: f64,
    },
    /// It sends little, until then once that is so.
    Quiet {
        /// The end of it.
        until: Option<Instant>,
        /// The shortest round trip meanwhile.
        shortest: Option<Duration>,
    },
}

impl Phase {
    /// What it begins with.
    const BEGIN: Self = Self::Growing {
        best: 0.0,
        rounds: 0,
    };

    /// Keeps the speed from `now` on. Those who share a line should not all try a higher one at the
    /// same time, so any of the turns comes first, but not the one that makes up for that.
    /// The speed is `speed`.
    fn steady(now: Instant, speed: f64) -> Self {
        let turn = fastrand::usize(1..TURNS.len());
        Self::Steady {
            turn: if turn == 1 { 0 } else { turn },
            since: now,
            before: speed,
        }
    }
}

/// Finds out how fast to send.
#[derive(Clone, Debug)]
pub(super) struct Bbr {
    /// How fast things arrive.
    arrivals: Arrivals,
    /// How fast they did at best.
    speed: Highest,
    /// The shortest round trip, and when it was one.
    shortest: Option<(Duration, Instant)>,
    /// What it is about.
    phase: Phase,
    /// How many round trips there were.
    round: u64,
    /// How much has to arrive until the next one.
    round_ends: u64,
    /// How much had arrived when this one began.
    round_began: u64,
    /// How much was lost since.
    lost: u64,
    /// In how many rounds up to this one too much was.
    floods: u32,
    /// The round until which others want to send as well.
    crowded: u64,
    /// How much more arrives at once than it should.
    burst: Burst,
}

/// Answers that come together, which some networks make them do: until they come, more is on its
/// way than there seems to be room for.
#[derive(Clone, Debug)]
struct Burst {
    /// When it began.
    since: Option<Instant>,
    /// How much has arrived since.
    bytes: u64,
    /// By how much that was more than expected in the last rounds.
    highest: Highest,
}

impl Burst {
    /// Counts `bytes` that have arrived in `round`, `now` that `speed` is what is expected.
    fn arrive(&mut self, now: Instant, bytes: u64, round: u64, speed: f64) {
        let since = *self.since.get_or_insert(now);
        let expected = speed * now.saturating_duration_since(since).as_secs_f64();
        let more = if self.bytes as f64 <= expected {
            // It is over, or there was none.
            (self.since, self.bytes) = (Some(now), bytes);
            0.0
        } else {
            self.bytes += bytes;
            let more = self.bytes as f64 - expected;
            more.min(speed * LONGEST_BURST.as_secs_f64())
        };
        self.highest.add(round, more);
    }
}

impl Bbr {
    /// Knows nothing so far.
    pub(super) fn new() -> Self {
        Self {
            arrivals: Arrivals::default(),
            speed: Highest::new(ROUNDS),
            shortest: None,
            phase: Phase::BEGIN,
            round: 0,
            round_ends: 0,
            round_began: 0,
            lost: 0,
            floods: 0,
            crowded: 0,
            burst: Burst {
                since: None,
                bytes: 0,
                highest: Highest::new(ROUNDS),
            },
        }
    }

    /// Takes note of something that leaves `now`, while `in_flight` bytes are on their way already.
    pub(super) fn departs(&mut self, now: Instant, in_flight: u64) {
        self.arrivals.departs(now, in_flight);
    }

    /// Takes note of `bytes` that left at `departed`, and have arrived `now`.
    pub(super) fn arrive(&mut self, now: Instant, departed: Instant, bytes: u64) {
        self.arrivals.arrive(departed, bytes);
        self.burst.arrive(now, bytes, self.round, self.speed.get());
    }

    /// Takes note of `bytes` that were lost. If `everything` was for a while, what was measured
    /// before does not mean much any longer.
    pub(super) fn lose(&mut self, bytes: u64, everything: bool) {
        self.lost += bytes;
        if everything {
            self.speed.clear();
            self.shortest = None;
            self.phase = Phase::BEGIN;
        }
    }

    /// Learns from what has just arrived, `now` that `in_flight` bytes are left on their way, with
    /// `idle` room if there was not enough to send.
    pub(super) fn go_on(&mut self, now: Instant, in_flight: u64, idle: bool) {
        if let Some(sample) = self.arrivals.sample(now, in_flight, idle) {
            self.learn(now, &sample);
        }
        self.change(now, in_flight as f64, idle);
    }

    /// Returns the speed to send at, in bytes per second and packets of `mtu` bytes, if anything is
    /// known about that.
    pub(super) fn speed(&self, mtu: u64) -> Option<f64> {
        let (shortest, _) = self.shortest?;
        let speed = self.counts();
        Some(match self.phase {
            Phase::Growing { .. } => {
                // Nothing that small says much about the way.
                let first = (FIRST_PACKETS * mtu) as f64 / shortest.as_secs_f64().max(1e-6);
                speed.max(first) * FASTER
            }
            Phase::Draining => speed * SLOWER,
            Phase::Steady { turn, .. } => speed * TURNS[turn] * MARGIN,
            Phase::Quiet { .. } => speed,
        })
    }

    /// Whether it sends little for a moment, whatever there is room for.
    pub(super) fn is_quiet(&self) -> bool {
        matches!(self.phase, Phase::Quiet { .. })
    }

    /// Returns how much may always be on its way, in packets of `mtu` bytes: enough for the other side
    /// to answer at once.
    pub(super) fn least(mtu: u64) -> u64 {
        MIN_PACKETS * mtu
    }

    /// Returns how much may be on its way, in packets of `mtu` bytes.
    pub(super) fn window(&self, mtu: u64) -> u64 {
        let (room, burst) = (self.room(), self.burst.highest.get());
        let (time, most) = WORK;
        let work = (self.speed.get() * time.as_secs_f64()).min(most);
        let (window, fewest) = match self.phase {
            Phase::Growing { .. } => ((room * FASTER + burst).max(work), FIRST_PACKETS),
            Phase::Draining | Phase::Steady { .. } => {
                let factor = if self.is_crowded() { SHARED_ROOM } else { ROOM };
                ((room * factor + burst).max(work), MIN_PACKETS)
            }
            Phase::Quiet { .. } => (room * LITTLE, MIN_PACKETS),
        };
        (window as u64).max(fewest * mtu)
    }

    /// Whether others want to send as well, now that it is known how fast that is.
    fn is_crowded(&self) -> bool {
        self.round < self.crowded && !matches!(self.phase, Phase::Growing { .. })
    }

    /// Returns the speed that counts: the best of the last rounds, or what the last one had in a
    /// crowd.
    fn counts(&self) -> f64 {
        if self.is_crowded() {
            self.speed.latest(self.round)
        } else {
            self.speed.get()
        }
    }

    /// Returns how many bytes the way has room for without a queue.
    fn room(&self) -> f64 {
        let shortest = self.shortest.map(|(shortest, _)| shortest);
        self.counts() * shortest.unwrap_or_default().as_secs_f64()
    }

    /// Learns from `sample`, which was taken `now`.
    fn learn(&mut self, now: Instant, sample: &Sample) {
        if self
            .shortest
            .is_none_or(|(shortest, _)| sample.rtt <= shortest)
        {
            self.shortest = Some((sample.rtt, now));
        }
        if let Phase::Quiet { shortest, .. } = &mut self.phase {
            *shortest = Some(shortest.map_or(sample.rtt, |shortest| shortest.min(sample.rtt)));
        }
        // It is over once something arrives that left after it had begun.
        let is_over = sample.arrived >= self.round_ends;
        if is_over {
            let arrived = self.arrivals.total - self.round_began;
            let lost = std::mem::take(&mut self.lost);
            let is_flooded =
                lost >= FEWEST_LOST * PACKET && lost as f64 > TOLERATED * (lost + arrived) as f64;
            self.floods = if is_flooded { self.floods + 1 } else { 0 };
            self.round += 1;
            let shortest = self.shortest.map(|(shortest, _)| shortest);
            let (part, longer) = CROWDED;
            if lost as f64 > part * (lost + arrived) as f64
                && shortest.is_some_and(|shortest| sample.rtt > shortest.mul_f64(longer))
            {
                self.crowded = self.round + CROWDED_ROUNDS;
            }
            self.round_began = self.arrivals.total;
            self.round_ends = self.arrivals.total;
        }
        let is_flooded = self.floods >= FLOODS;
        if is_over && is_flooded {
            self.speed.clear();
        }
        if !sample.idle || sample.speed >= self.speed.get() {
            self.speed.add(self.round, sample.speed);
        }
        if let Phase::Growing { best, rounds } = &mut self.phase
            && is_over
            && !sample.idle
        {
            let speed = self.speed.get();
            if speed >= *best * GROWTH {
                (*best, *rounds) = (speed, 0);
            } else {
                *rounds += 1;
            }
            if *rounds >= PATIENCE || is_flooded {
                self.phase = Phase::Draining;
            }
        }
    }

    /// Does something else, if it is time for that.
    fn change(&mut self, now: Instant, in_flight: f64, idle: bool) {
        let Some((shortest, measured)) = self.shortest else {
            return;
        };
        let (room, speed) = (self.room(), self.speed.get());
        match &mut self.phase {
            Phase::Growing { .. } => {}
            Phase::Draining => {
                if in_flight <= room {
                    self.phase = Phase::steady(now, speed);
                }
            }
            Phase::Steady {
                turn,
                since,
                before,
            } => {
                if !idle && now.saturating_duration_since(measured) > FRESH {
                    self.phase = Phase::Quiet {
                        until: None,
                        shortest: None,
                    };
                    return;
                }
                let passed = now.saturating_duration_since(*since);
                let has_passed = passed > shortest;
                let is_done = match TURNS[*turn] {
                    // Until it can tell. There is a little less on its way than that says.
                    faster if faster > 1.0 => {
                        let enough = room * (1.0 + faster) / 2.0;
                        has_passed && (idle || self.lost > 0 || in_flight >= enough)
                    }
                    slower if slower < 1.0 => {
                        in_flight <= room || idle || passed > shortest * LONGEST_DRAIN
                    }
                    _ => has_passed,
                };
                if is_done {
                    // What it has come to shows a round trip or two later.
                    let has_helped = matches!(*turn, 1 | 2) && speed >= *before * WORTH_IT;
                    *turn = if has_helped {
                        0
                    } else {
                        (*turn + 1) % TURNS.len()
                    };
                    *since = now;
                    if *turn == 0 {
                        *before = speed;
                    }
                }
            }
            Phase::Quiet {
                until,
                shortest: found,
            } => match *until {
                None if in_flight <= room * (LITTLE + 0.1) || idle => {
                    *until = Some(now + QUIET.max(shortest));
                }
                Some(until) if now >= until => {
                    self.shortest = Some((found.unwrap_or(shortest), now));
                    self.phase = Phase::steady(now, speed);
                }
                _ => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long packets are.
    const MTU: u64 = 1200;

    /// Returns how much may be on its way once a packet has left every `step` for a while, each of
    /// which arrives `way` later.
    fn window(step: Duration, way: Duration) -> u64 {
        let (mut bbr, began, mut in_flight) = (Bbr::new(), Instant::now(), 0);
        let both = |packet| {
            let departed = began + step * packet;
            [(departed, None), (departed + way, Some(departed))]
        };
        let mut events: Vec<_> = (0..1000).flat_map(both).collect();
        events.sort();
        for (now, arrives) in events {
            if let Some(departed) = arrives {
                in_flight -= MTU;
                bbr.arrive(now, departed, MTU);
                bbr.go_on(now, in_flight, false);
            } else {
                bbr.departs(now, in_flight);
                in_flight += MTU;
            }
        }
        assert!(matches!(bbr.phase, Phase::Steady { .. }), "{bbr:?}");
        bbr.window(MTU)
    }

    /// However short the way is, enough may be on it for both sides to have something to do, which is
    /// little on a slow line.
    #[test]
    fn keeps_both_sides_busy() {
        let [fast, slow] = [(12, 50), (1200, 1250)].map(|(step, way)| {
            let [step, way] = [step, way].map(Duration::from_micros);
            window(step, way)
        });
        assert_eq!((fast, slow), (WORK.1 as u64, MIN_PACKETS * MTU));
    }

    /// Returns one that keeps its speed, on a way that takes 20 ms.
    fn steady() -> Bbr {
        let (mut bbr, now) = (Bbr::new(), Instant::now());
        bbr.shortest = Some((Duration::from_millis(20), now));
        bbr.phase = Phase::Steady {
            turn: 2,
            since: now,
            before: 0.0,
        };
        bbr
    }

    /// Things that get lost while others wait tell of a crowd. Neither of both does alone.
    #[test]
    fn notices_a_crowd() {
        for (lost, rtt, is_crowded) in [(3, 26, true), (1, 26, false), (3, 24, false)] {
            let mut bbr = steady();
            bbr.lose(lost * 1000, false);
            bbr.arrivals.total = (100 - lost) * 1000;
            let sample = Sample {
                speed: 5e6,
                rtt: Duration::from_millis(rtt),
                arrived: 0,
                idle: false,
            };
            bbr.learn(Instant::now(), &sample);
            assert_eq!(bbr.is_crowded(), is_crowded, "{lost}% lost, {rtt} ms");
        }
    }

    /// In a crowd, the last round trip counts, and little more may be on its way than there is room
    /// for. Before anything is known about the way, there is no telling.
    #[test]
    fn leaves_room_in_a_crowd() {
        let mut bbr = steady();
        bbr.speed.add(2, 10e6);
        bbr.speed.add(3, 5e6);
        bbr.crowded = 4;
        let mut limits = |round, phase| {
            (bbr.round, bbr.phase) = (round, phase);
            (bbr.speed(MTU).expect("a speed") as u64, bbr.window(MTU))
        };
        let steady = steady().phase;
        assert_eq!(limits(3, steady), (4_950_000, 125_000));
        assert_eq!(limits(4, steady), (9_900_000, 400_000));
        assert_eq!(limits(3, Phase::BEGIN), (27_700_000, 554_000));
    }
}
