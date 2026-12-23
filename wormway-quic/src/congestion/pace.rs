//! How a controller that knows a speed keeps to it. Quinn only asks how much may be on its way at
//! once, and spreads that over a round trip more or less. So whatever arrives lets more out: as
//! much as the speed allows for the time that has passed.

use std::time::{Duration, Instant};

/// Packets leave together that are due within this time, as far as [`BATCH`] allows, since that is
/// much less work than sending one by one.
const TOGETHER: Duration = Duration::from_millis(1);
/// The fewest and the most packets that are held back so that they leave together.
const BATCH: (u64, u64) = (2, 10);
/// The longest pause that others make before they answer, as nearly all do for a single packet, with
/// some time for them to notice that it is over. It must not slow anything down.
const PAUSE: Duration = Duration::from_millis(40);
/// How much longer answers may take where a network has them wait for one another.
const WAIT: Duration = Duration::from_millis(100);

/// Keeps what is sent to a speed.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Pace {
    /// How many bytes are on their way.
    pub(super) in_flight: u64,
    /// How many more may leave by now. It is negative after more than that did.
    credit: f64,
    /// When that was found out.
    counted: Option<Instant>,
    /// How long nothing may leave without a loss of what was due.
    usual: Duration,
    /// How much later than that the last answers were, less the time since then.
    late: Duration,
    /// How much has to be due before something leaves.
    batch: f64,
}

impl Pace {
    /// Counts `bytes` that have left `now`.
    pub(super) fn sent(&mut self, now: Instant, bytes: u64) {
        if self.in_flight == 0 {
            // There was nothing to send, or nothing would have been due.
            let since = now.checked_sub(self.usual);
            self.counted = self.counted.max(since);
        }
        self.in_flight += bytes;
        self.credit -= bytes as f64;
    }

    /// Lets out what is due at `speed`, in bytes per second, `now` that something has arrived and
    /// `in_flight` bytes are left on their way, in packets of `mtu` bytes. What was not used in the
    /// time of a round trip, `rtt`, is lost, unless the answers have just taken longer than that while
    /// there was enough to send, and it was not `idle`.
    pub(super) fn arrived(
        &mut self,
        now: Instant,
        in_flight: u64,
        idle: bool,
        speed: f64,
        (rtt, mtu): (Duration, u64),
    ) {
        let since = self.counted.replace(now).unwrap_or(now);
        self.usual = rtt.max(PAUSE);
        let passed = now.saturating_duration_since(since).min(self.usual + WAIT);
        self.late = match passed.checked_sub(self.usual) {
            _ if idle => Duration::ZERO,
            Some(late) => late,
            None => self.late.saturating_sub(passed),
        };
        let due = |time: Duration| speed * time.as_secs_f64();
        let most = due(self.usual + self.late);
        self.credit = (self.credit + due(passed)).clamp(-due(self.usual), most);
        self.in_flight = in_flight;
        let (fewest, largest) = ((BATCH.0 * mtu) as f64, (BATCH.1 * mtu) as f64);
        self.batch = (speed * TOGETHER.as_secs_f64()).clamp(fewest, largest);
    }

    /// Takes `bytes` out that are lost, and so no longer on their way.
    pub(super) fn lost(&mut self, bytes: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
    }

    /// Returns how much may be on its way in packets of `mtu` bytes. There always is one, whose
    /// answer lets the next ones out.
    pub(super) fn window(&self, mtu: u64) -> u64 {
        let credit = if self.credit < self.batch {
            0
        } else {
            self.credit as u64
        };
        // One more byte than that, or quinn keeps it back.
        (self.in_flight + credit).max(mtu + 1)
    }
}
