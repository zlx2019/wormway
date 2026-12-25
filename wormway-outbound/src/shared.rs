//! The datagrams of one client on a connection over QUIC that it shares with others, as Hysteria 2
//! has them: each says which session it belongs to, and where it goes or comes from.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use quinn::Connection;
use wormway_protocols::hysteria2::{self, Payload, Piece};
use wormway_runtime::{Batch, Inbox, Reader};

use crate::datagrams::Received;

/// Where the datagrams of all sessions on a connection come in.
#[derive(Default)]
pub(crate) struct Inboxes {
    /// Those that there are, by the numbers of the sessions.
    open: Mutex<HashMap<u32, Arc<Inbox<()>>>>,
    /// How many there were.
    count: AtomicU32,
}

impl Inboxes {
    /// Opens one for another session.
    pub(crate) fn open(self: &Arc<Self>) -> Place {
        let (number, inbox) = (self.count.fetch_add(1, Ordering::Relaxed), Arc::default());
        self.lock().insert(number, Arc::clone(&inbox));
        Place {
            number,
            inbox: Reader::new(inbox),
            all: self.clone(),
        }
    }

    /// Leaves a `datagram` that has come in for its session, if there still is one.
    pub(crate) fn sort(&self, datagram: &[u8]) {
        if let Some(piece) = Piece::read(datagram)
            && let Some(inbox) = self.lock().get(&piece.session)
        {
            inbox.put(&(), datagram);
        }
    }

    /// Locks those that there are, whatever has happened to somebody who had them before.
    fn lock(&self) -> MutexGuard<'_, HashMap<u32, Arc<Inbox<()>>>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Where the datagrams of a session come in, for as long as this is there.
pub(crate) struct Place {
    /// The number of the session.
    pub(crate) number: u32,
    /// What has come in.
    inbox: Reader<()>,
    /// All of them.
    all: Arc<Inboxes>,
}

impl Drop for Place {
    /// Has whatever else comes in dropped.
    fn drop(&mut self) {
        self.all.lock().remove(&self.number);
    }
}

/// A session on a connection: like a port of the other side that is only for one client.
pub(crate) struct Session {
    /// The connection.
    connection: Connection,
    /// The address of the other side.
    peer: SocketAddr,
    /// Where datagrams come in.
    place: Place,
    /// Those that are being looked at.
    batch: Batch<()>,
    /// Knows what they say.
    ends: hysteria2::Session,
    /// Is ready once the session is over, and gone after that.
    ended: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl Session {
    /// The one on `connection`, which leads to `peer`, whose datagrams come in at `place`. It is
    /// over once `ended` is, which lasts for no longer than the session.
    pub(crate) fn new(
        connection: Connection,
        peer: SocketAddr,
        place: Place,
        ended: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            connection,
            peer,
            batch: Batch::default(),
            ends: hysteria2::Session::new(place.number),
            place,
            ended: Some(Box::pin(ended)),
        }
    }

    /// Returns the address of the other side.
    pub(crate) fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Sends `payload` for the destination that is `written`, in pieces if there is no room for all of
    /// it in one datagram.
    pub(crate) fn send(&mut self, written: &[u8], payload: &[u8]) -> io::Result<()> {
        let most = self.connection.max_datagram_size();
        let most = most.ok_or(io::ErrorKind::Unsupported)?;
        let mut sent = Ok(());
        self.ends.write(written, payload, most, |piece| {
            if let Err(error) = self.connection.send_datagram(piece) {
                sent = Err(io::Error::other(error));
            }
        });
        sent
    }

    /// Gives back what the last burst has needed.
    pub(crate) fn rest(&mut self) {
        self.place.inbox.shrink(&mut self.batch);
        self.ends.rest();
    }

    /// Receives a datagram, which is put into `scratch`. It is `None` once the session is over.
    pub(crate) fn poll_receive<'a>(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Option<Received<'a>>> {
        loop {
            let Some((_, datagram, ())) = self.batch.take_next() else {
                let inbox = &self.place.inbox;
                if inbox.poll_batch(cx, &mut self.batch).is_ready() {
                    continue;
                }
                let ended = self.ended.as_mut();
                if ended.is_some_and(|ended| ended.as_mut().poll(cx).is_pending()) {
                    return Poll::Pending;
                }
                self.ended = None;
                return Poll::Ready(None);
            };
            let taken = self.ends.take(datagram);
            let payload = match taken {
                Some(Payload::Last(length)) => &datagram[datagram.len() - length..],
                Some(Payload::Joined) => self.ends.joined(),
                None => continue,
            };
            let from = self.ends.address();
            let (middle, end) = (from.len(), from.len() + payload.len());
            // No datagram is longer than that.
            if end <= scratch.len() {
                scratch[..middle].copy_from_slice(from);
                scratch[middle..end].copy_from_slice(payload);
                let (from, payload) = scratch[..end].split_at(middle);
                return Poll::Ready(Some(Received { from, payload }));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    /// Returns what a datagram for the session with this `number` looks like.
    fn datagram(number: u32) -> Vec<u8> {
        let mut written = Vec::new();
        let mut session = hysteria2::Session::new(number);
        session.write(&[1, 192, 0, 2, 1, 0, 53], b"hello", 1200, |piece| {
            written.extend_from_slice(&piece);
        });
        written
    }

    /// Datagrams get to the session that they are for, and nothing is left of those that have
    /// ended.
    #[test]
    fn keeps_sessions_apart() {
        let inboxes = Arc::new(Inboxes::default());
        let (one, two) = (inboxes.open(), inboxes.open());
        assert_ne!(one.number, two.number);
        for number in [two.number, 7, two.number] {
            inboxes.sort(&datagram(number));
        }
        inboxes.sort(b"noise");
        let count = |place: &Place| {
            let mut batch = Batch::default();
            let mut cx = Context::from_waker(Waker::noop());
            let _ = place.inbox.poll_batch(&mut cx, &mut batch);
            std::iter::from_fn(|| batch.take_next().map(drop)).count()
        };
        assert_eq!([count(&one), count(&two)], [0, 2]);
        let last = two.number;
        drop((one, two));
        assert!(inboxes.lock().is_empty());
        inboxes.sort(&datagram(last));
        assert!(inboxes.open().number > last);
    }
}
