//! What the other side of a link shows of itself. A link can be dead for a long time before anybody
//! gets to know: the machine at the other end is off, or something in between has forgotten it.

use std::time::Duration;

use quinn::ConnectionStats;
use tokio::time::Instant;

/// What has come over a link so far, and what has been sent that wants an answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    /// How much has come in: it does not matter of what.
    pub heard: u64,
    /// How many things were sent that the other side has to answer in some way.
    pub asked: u64,
}

impl From<&ConnectionStats> for Marks {
    /// Reads them off a connection over QUIC.
    fn from(stats: &ConnectionStats) -> Self {
        let sent = &stats.frame_tx;
        Self {
            heard: stats.udp_rx.datagrams,
            // Whatever gets lost, one of the first two asks for an answer again and again.
            asked: sent.ping + sent.immediate_ack + sent.stream + sent.datagram,
        }
    }
}

/// Notices when the other side falls silent.
#[derive(Debug)]
pub struct Signs {
    /// When somebody last looked.
    looked: Instant,
    /// How things were when something last came in.
    marks: Marks,
    /// Since when something waits for an answer, if anything does.
    waits: Option<Instant>,
}

impl Signs {
    /// Those of a link that is new `now`.
    pub fn new(now: Instant) -> Self {
        Self {
            looked: now,
            marks: Marks::default(),
            waits: None,
        }
    }

    /// Returns how long something has waited for a sign of the other side, `now` that things are as
    /// `marks` say.
    pub fn silence(&mut self, now: Instant, marks: Marks) -> Duration {
        if marks.heard != self.marks.heard {
            (self.marks, self.waits) = (marks, None);
        } else if marks.asked != self.marks.asked {
            // Nobody knows when exactly.
            self.waits.get_or_insert(self.looked);
        }
        self.looked = now;
        self.waits.map_or(Duration::ZERO, |since| now - since)
    }

    /// Returns since when something has been waiting, as of the last look.
    pub fn waits(&self) -> Option<Instant> {
        self.waits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The other side is silent if something waits for its answer, not if there was nothing to say.
    #[test]
    fn notices_silence() {
        let began = Instant::now();
        let at = |seconds| began + Duration::from_secs(seconds);
        let seconds = Duration::from_secs;
        let (mut signs, mut marks) = (Signs::new(began), Marks { heard: 5, asked: 5 });
        for time in 0..60 {
            assert_eq!(signs.silence(at(time), marks), seconds(0), "{time}");
        }
        for (time, expected) in [(60, 1), (62, 3), (90, 31)] {
            marks.asked += 1;
            assert_eq!(signs.silence(at(time), marks), seconds(expected), "{time}");
        }
        assert_eq!(signs.waits(), Some(at(59)));
        marks.heard += 1;
        for time in [91, 99] {
            assert_eq!(signs.silence(at(time), marks), seconds(0));
        }
        marks.asked += 1;
        assert_eq!(signs.silence(at(100), marks), seconds(1));
    }

    /// Everything that a connection over QUIC sends and has to be answered counts, and nothing
    /// else.
    #[test]
    fn reads_connections() {
        let mut stats = ConnectionStats::default();
        stats.udp_rx.datagrams = 7;
        stats.frame_tx.acks = 100;
        assert_eq!(Marks::from(&stats), Marks { heard: 7, asked: 0 });
        stats.frame_tx.ping = 1;
        stats.frame_tx.immediate_ack = 10;
        stats.frame_tx.stream = 100;
        stats.frame_tx.datagram = 1000;
        assert_eq!(Marks::from(&stats).asked, 1111);
    }
}
