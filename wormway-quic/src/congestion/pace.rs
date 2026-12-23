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

/// Keeps what is sent to a speed.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Pace {
    /// How many bytes are on their way.
    pub(super) in_flight: u64,
    /// How many more may leave by now. It is negative after more than that did.
    credit: f64,
    /// When that was found out.
    counted: Option<Instant>,
    /// How much has to be due before something leaves.
    batch: f64,
}

impl Pace {
    /// Counts `bytes` that have left.
    pub(super) fn sent(&mut self, bytes: u64) {
        self.in_flight += bytes;
        self.credit -= bytes as f64;
    }

    /// Lets out what is due at `speed`, in bytes per second, `now` that something has arrived and
    /// `in_flight` bytes are left on their way, in packets of `mtu` bytes. What was not used in the
    /// time of a round trip, `rtt`, is lost.
    pub(super) fn arrived(
        &mut self,
        now: Instant,
        in_flight: u64,
        speed: f64,
        rtt: Duration,
        mtu: u64,
    ) {
        let since = self.counted.replace(now).unwrap_or(now);
        let passed = now.saturating_duration_since(since).as_secs_f64();
        let most = speed * rtt.max(PAUSE).as_secs_f64();
        self.credit = (self.credit + speed * passed).clamp(-most, most);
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
        // Hardly anything is left that would come back and let the others out.
        let is_drained = self.in_flight < BATCH.0 * mtu;
        let batch = if is_drained {
            (BATCH.0 * mtu) as f64
        } else {
            self.batch
        };
        let credit = if self.credit < batch {
            0
        } else {
            self.credit as u64
        };
        // One more byte than that, or quinn keeps it back.
        (self.in_flight + credit).max(mtu + 1)
    }
}
