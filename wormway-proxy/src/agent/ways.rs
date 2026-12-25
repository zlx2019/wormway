//! The datagrams that come in beside the streams of a link over QUIC. The other side gives each way
//! for them a number, which it asks for on a stream. A datagram may come in before that, since
//! nothing keeps them in order, and waits for a moment then.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use wormway_protocols::hysteria2::Piece;
use wormway_runtime::{Inbox, Reader};

/// How long a datagram waits for its way.
const PATIENCE: Duration = Duration::from_secs(1);
/// How many of them wait at a time.
const MOST_WAITING: usize = 64;

/// Where the datagrams of a link go.
#[derive(Default)]
pub(super) struct Ways(Mutex<State>);

/// What is known of them.
#[derive(Default)]
struct State {
    /// The ways that there are, by their numbers.
    open: HashMap<u32, Arc<Inbox<()>>>,
    /// Datagrams that have come in for others, with when that was.
    early: VecDeque<(Instant, u32, Box<[u8]>)>,
}

/// A way, which is forgotten when this is dropped.
pub(super) struct Way {
    /// All of them.
    ways: Arc<Ways>,
    /// Its number.
    number: u32,
}

impl Ways {
    /// Locks the ways, whatever has happened to somebody who had them before.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens the way with this `number`, and returns where its datagrams come in from now on, those
    /// that were too early among them.
    pub(super) fn open(self: &Arc<Self>, number: u32) -> (Reader<()>, Way) {
        let inbox = Arc::new(Inbox::default());
        let mut state = self.lock();
        for (since, other, datagram) in &state.early {
            if *other == number && since.elapsed() < PATIENCE {
                inbox.put(&(), datagram);
            }
        }
        state.early.retain(|(_, other, _)| *other != number);
        state.open.insert(number, inbox.clone());
        let way = Way {
            ways: self.clone(),
            number,
        };
        (Reader::new(inbox), way)
    }

    /// Leaves a `datagram` that has come in for its way, or has it wait for that.
    pub(super) fn sort(&self, datagram: &[u8]) {
        let Some(piece) = Piece::read(datagram) else {
            return;
        };
        let mut state = self.lock();
        if let Some(inbox) = state.open.get(&piece.session) {
            inbox.put(&(), datagram);
            return;
        }
        let is_late = |(since, _, _): &(Instant, _, _)| since.elapsed() >= PATIENCE;
        while state.early.len() >= MOST_WAITING || state.early.front().is_some_and(is_late) {
            state.early.pop_front();
        }
        let waiting = (Instant::now(), piece.session, datagram.into());
        state.early.push_back(waiting);
    }
}

impl Drop for Way {
    /// Has whatever else comes in dropped.
    fn drop(&mut self) {
        self.ways.lock().open.remove(&self.number);
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Waker};

    use tokio::time::advance;
    use wormway_protocols::hysteria2::Session;
    use wormway_runtime::Batch;

    use super::*;

    /// Returns what a datagram for the way with this `number` looks like.
    fn datagram(number: u32) -> Vec<u8> {
        let mut written = Vec::new();
        let mut session = Session::new(number);
        session.write(&[1, 192, 0, 2, 1, 0, 53], b"hello", 1200, |piece| {
            written.extend_from_slice(&piece);
        });
        written
    }

    /// Returns how many datagrams have come in there.
    fn count(inbox: &Reader<()>) -> usize {
        let mut batch = Batch::default();
        let mut cx = Context::from_waker(Waker::noop());
        let _ = inbox.poll_batch(&mut cx, &mut batch);
        std::iter::from_fn(|| batch.take_next().map(drop)).count()
    }

    /// Datagrams get to their way, also if they are a little early, and nothing is left of ways
    /// that are over.
    #[tokio::test(start_paused = true)]
    async fn waits_for_ways() {
        let ways = Arc::new(Ways::default());
        ways.sort(&datagram(1));
        ways.sort(&datagram(2));
        ways.sort(b"noise");
        let (one, _one) = ways.open(1);
        ways.sort(&datagram(1));
        assert_eq!(count(&one), 2);
        advance(PATIENCE).await;
        let (two, way) = ways.open(2);
        assert_eq!(count(&two), 0);
        ways.sort(&datagram(2));
        assert_eq!((count(&one), count(&two)), (0, 1));
        drop(way);
        assert_eq!(ways.lock().open.len(), 1);
        for _ in 0..2 * MOST_WAITING {
            ways.sort(&datagram(3));
        }
        assert_eq!(ways.lock().early.len(), MOST_WAITING);
        advance(PATIENCE).await;
        ways.sort(&datagram(4));
        assert_eq!(ways.lock().early.len(), 1);
    }
}
