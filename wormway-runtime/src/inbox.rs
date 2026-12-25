//! The way of datagrams from the loop that receives them for every client to the task of the
//! client that they are from. Whatever comes in while the task is busy lies behind each other in
//! one buffer, which the task takes as a whole, so that no datagram needs room of its own.

use std::mem;
use std::ops::RangeBounds;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};

use tokio::task::coop::poll_proceed;

use crate::datagram::{DatagramClient, Flow};

/// How much waits for a task at most, in bytes: more than the loop may take in before the task has
/// its turn. What is more gets lost, as it does where a network has no room.
const MAX_WAITING: usize = 256 * 1024;
/// What a datagram counts for besides its bytes, however short it is.
const OVERHEAD: usize = 64;
/// The most bytes that an inbox holds on to while nothing comes in.
const MAX_KEPT: usize = 4 * 1024;

/// Datagrams of clients, each known as a `C`, that lie behind each other.
pub struct Batch<C> {
    /// The datagrams.
    bytes: Vec<u8>,
    /// Where each of them ends.
    ends: Vec<usize>,
    /// Who has sent them: each client with the number of the first datagram that is from there.
    senders: Vec<(usize, C)>,
    /// How many of them were taken out.
    taken: usize,
}

impl<C> Default for Batch<C> {
    /// None at all.
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            ends: Vec::new(),
            senders: Vec::new(),
            taken: 0,
        }
    }
}

impl<C: Clone + PartialEq> Batch<C> {
    /// Holds `parts` of a datagram behind each other, which are not one to take out.
    pub fn of_parts(parts: [&[u8]; 2]) -> Self {
        Self {
            bytes: parts.concat(),
            ..Self::default()
        }
    }

    /// Returns this part of its bytes.
    pub fn part(&self, part: impl RangeBounds<usize>) -> &[u8] {
        let part = (part.start_bound().cloned(), part.end_bound().cloned());
        &self.bytes[part]
    }

    /// Adds a `datagram` from `client`, unless there is no room for it.
    fn add(&mut self, client: &C, datagram: &[u8]) {
        let bytes = self.bytes.len() + datagram.len() + self.ends.len() * OVERHEAD;
        // The largest one gets in when there is no other.
        if bytes > MAX_WAITING && !self.ends.is_empty() {
            return;
        }
        let last = self.senders.last();
        if last.is_none_or(|(_, last)| last != client) {
            self.senders.push((self.ends.len(), client.clone()));
        }
        self.bytes.extend_from_slice(datagram);
        self.ends.push(self.bytes.len());
    }

    /// Returns the next datagram with the place where it starts, and who has sent it.
    pub fn take_next(&mut self) -> Option<(usize, &mut [u8], &C)> {
        let number = self.taken;
        let end = *self.ends.get(number)?;
        let start = number.checked_sub(1).map_or(0, |last| self.ends[last]);
        self.taken += 1;
        let mut senders = self.senders.iter().rev();
        let (_, sender) = senders.find(|(first, _)| *first <= number)?;
        Some((start, &mut self.bytes[start..end], sender))
    }

    /// Takes everything out, and keeps the room for more.
    fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
        self.senders.clear();
        self.taken = 0;
    }

    /// Gives back room that was needed only once.
    fn shrink(&mut self) {
        if self.bytes.capacity() > MAX_KEPT {
            self.bytes.shrink_to(MAX_KEPT);
            self.ends.shrink_to(MAX_KEPT / OVERHEAD);
        }
    }
}

/// What waits for a task.
struct Waiting<C> {
    /// The datagrams.
    batch: Batch<C>,
    /// Wakes the task, if it waits for some.
    waker: Option<Waker>,
    /// Whether the task takes nothing more.
    closed: bool,
}

/// The inbox of a client.
pub struct Inbox<C>(Mutex<Waiting<C>>);

impl<C> Default for Inbox<C> {
    /// An empty one.
    fn default() -> Self {
        Self(Mutex::new(Waiting {
            batch: Batch::default(),
            waker: None,
            closed: false,
        }))
    }
}

impl<C> Inbox<C> {
    /// Locks what waits.
    fn lock(&self) -> MutexGuard<'_, Waiting<C>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the task has ended that takes the datagrams out.
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }
}

impl<C: Clone + PartialEq> Inbox<C> {
    /// Leaves a `datagram` from `client` for the task. Returns `false` if that has ended.
    pub fn put(&self, client: &C, datagram: &[u8]) -> bool {
        let waker = {
            let mut waiting = self.lock();
            if waiting.closed {
                return false;
            }
            waiting.batch.add(client, datagram);
            waiting.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }
}

impl Flow for Inbox<DatagramClient> {
    /// Leaves the datagram for the task, unless that has ended.
    fn take(&self, client: &DatagramClient, datagram: &mut [u8]) -> bool {
        self.put(client, datagram)
    }
}

/// The side of an inbox that takes the datagrams out. Nothing more gets in once it is dropped.
pub struct Reader<C>(Arc<Inbox<C>>);

impl<C: Clone + PartialEq> Reader<C> {
    /// Reads from `inbox`, which has no other reader.
    pub fn new(inbox: Arc<Inbox<C>>) -> Self {
        Self(inbox)
    }

    /// Has `batch`, all of which was taken out, hold what has come in since the last time, once
    /// there is something. Now and then it lets other tasks have their turn first, however much
    /// comes in.
    pub fn poll_batch(&self, cx: &mut Context<'_>, batch: &mut Batch<C>) -> Poll<()> {
        batch.clear();
        let turn = ready!(poll_proceed(cx));
        let mut waiting = self.0.lock();
        if waiting.batch.ends.is_empty() {
            let known = waiting.waker.as_ref();
            if known.is_none_or(|waker| !waker.will_wake(cx.waker())) {
                waiting.waker = Some(cx.waker().clone());
            }
            return Poll::Pending;
        }
        mem::swap(&mut waiting.batch, batch);
        turn.made_progress();
        Poll::Ready(())
    }

    /// Gives back the room that is needed only when much comes in, there and in `batch`.
    pub fn shrink(&self, batch: &mut Batch<C>) {
        if batch.taken == batch.ends.len() {
            batch.clear();
            batch.shrink();
        }
        let mut waiting = self.0.lock();
        if waiting.batch.ends.is_empty() {
            waiting.batch.shrink();
        }
    }
}

impl<C> Drop for Reader<C> {
    /// Has the next datagram of the client start another session.
    fn drop(&mut self) {
        self.0.lock().closed = true;
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use super::*;

    /// Returns what is in `batch` with who has sent it.
    fn read(batch: &mut Batch<u8>) -> Vec<(Vec<u8>, u8)> {
        let next = || {
            let (_, datagram, sender) = batch.take_next()?;
            Some((datagram.to_vec(), *sender))
        };
        std::iter::from_fn(next).collect()
    }

    /// Returns a batch with what has come in since the last time, if anything has.
    fn poll(reader: &Reader<u8>, batch: &mut Batch<u8>) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        reader.poll_batch(&mut cx, batch).is_ready()
    }

    /// Datagrams come out in their order, each with who has sent it.
    #[test]
    fn keeps_datagrams_apart() {
        let inbox = Arc::new(Inbox::default());
        let (reader, mut batch) = (Reader::new(inbox.clone()), Batch::default());
        assert!(!poll(&reader, &mut batch));
        for (sender, datagram) in [(1, &b"one"[..]), (1, b""), (2, b"two"), (1, b"three")] {
            assert!(inbox.put(&sender, datagram));
        }
        assert!(poll(&reader, &mut batch));
        let expected = [
            (b"one".to_vec(), 1),
            (Vec::new(), 1),
            (b"two".to_vec(), 2),
            (b"three".to_vec(), 1),
        ];
        assert_eq!(read(&mut batch), expected);
        assert!(!poll(&reader, &mut batch));
        assert!(inbox.put(&3, b"four"));
        assert!(poll(&reader, &mut batch));
        assert_eq!(read(&mut batch), [(b"four".to_vec(), 3)]);
        assert!(!inbox.is_closed());
        drop(reader);
        assert!(inbox.is_closed() && !inbox.put(&3, b"late"));
    }

    /// However much comes in, other tasks have their turn now and then.
    #[tokio::test]
    async fn lets_others_have_their_turn() {
        let inbox = Arc::new(Inbox::default());
        let (reader, mut batch) = (Reader::new(inbox.clone()), Batch::default());
        for _ in 0..2 {
            let count = poll_fn(|cx| {
                let more = (0..10_000).take_while(|_| {
                    inbox.put(&1, b"more");
                    reader.poll_batch(cx, &mut batch).is_ready()
                });
                Poll::Ready(more.count())
            });
            let count = count.await;
            assert!(count > 0 && count < 10_000, "{count}");
            tokio::task::yield_now().await;
        }
    }

    /// Only so much waits, however long the datagrams are, but any single one gets in. Room for
    /// much is given back when it is no longer needed.
    #[test]
    fn holds_only_so_much() {
        for (length, most) in [(1400, 179), (0, 4097), (65_000, 4), (MAX_WAITING + 1, 1)] {
            let inbox = Arc::new(Inbox::default());
            let (reader, mut batch) = (Reader::new(inbox.clone()), Batch::default());
            let datagram = vec![7; length];
            assert!((0..5000).all(|_| inbox.put(&1, &datagram)));
            assert!(poll(&reader, &mut batch));
            let count = read(&mut batch).len();
            assert_eq!(count, most, "{length}");
            assert!(batch.bytes.capacity() >= count * length);

            reader.shrink(&mut batch);
            assert!(batch.bytes.capacity() <= MAX_KEPT);
            assert!(inbox.put(&1, b"more") && poll(&reader, &mut batch));
            // What was not looked at yet stays.
            reader.shrink(&mut batch);
            assert_eq!(read(&mut batch), [(b"more".to_vec(), 1)]);
        }
    }
}
