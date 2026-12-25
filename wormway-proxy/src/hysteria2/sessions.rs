//! The datagrams of consumers. All of those on a connection come in one after the other, and belong
//! to sessions, each of which is like a port of the client. Nobody tells when one is over, so it
//! ends once it has been silent for a while.

use std::collections::HashMap;
use std::ops::Range;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use quinn::Connection;
use tokio::task::JoinSet;
use wormway_protocols::hysteria2::{Payload, Piece, Session};
use wormway_runtime::{Batch, Inbox, Reader, Shutdown};

use super::PROTOCOL;
use super::user::User;
use crate::association::{Association, Caller, SESSION_IDLE, Sent, drained};
use crate::datagrams::Datagrams;
use crate::passage::Tally;
use crate::refusal::Refusal;

/// The most sessions of a connection at a time. Each has sockets of its own.
const MAX_SESSIONS: usize = 1024;

/// The sessions of a connection.
pub(super) struct Sessions {
    /// The consumer that they are from.
    user: User,
    /// Tells that the listener drains.
    shutdown: Shutdown,
    /// Where datagrams go, by the numbers that the client has given the sessions.
    inboxes: HashMap<u32, Arc<Inbox<()>>>,
    /// The sessions, which return their number at the end.
    open: JoinSet<u32>,
}

impl Sessions {
    /// Those of `user`, none so far.
    pub(super) fn new(user: User, shutdown: Shutdown) -> Self {
        Self {
            user,
            shutdown,
            inboxes: HashMap::new(),
            open: JoinSet::new(),
        }
    }

    /// Hands datagrams to their sessions until the connection ends and they with it, or until there
    /// are none left once the listener drains.
    pub(super) async fn run(mut self) {
        let mut drains = pin!(drained(Some(self.shutdown.clone())));
        let mut is_draining = false;
        loop {
            tokio::select! {
                received = self.user.connection.read_datagram() => match received {
                    Ok(datagram) => self.sort(&datagram),
                    Err(_) => break,
                },
                Some(ended) = self.open.join_next() => {
                    if let Ok(number) = ended {
                        forget(&mut self.inboxes, number);
                    }
                }
                () = &mut drains, if !is_draining => is_draining = true,
            }
            if is_draining && self.open.is_empty() {
                return;
            }
        }
        while self.open.join_next().await.is_some() {}
    }

    /// Hands `datagram` to its session, which starts if there is none yet.
    fn sort(&mut self, datagram: &[u8]) {
        let Some(piece) = Piece::read(datagram) else {
            return;
        };
        let known = self.inboxes.get(&piece.session);
        if known.is_some_and(|inbox| inbox.put(&(), datagram)) || self.open.len() >= MAX_SESSIONS {
            return;
        }
        let inbox = Arc::new(Inbox::default());
        match self.start(piece.session, inbox.clone()) {
            Ok(session) => {
                inbox.put(&(), datagram);
                self.inboxes.insert(piece.session, inbox);
                let number = piece.session;
                self.open.spawn(async move {
                    session.run().await;
                    number
                });
            }
            Err(refusal) => tracing::debug!(
                listener = %self.user.service.listener, client = %self.user.client.address,
                "datagram dropped: {}", refusal.into_error()
            ),
        }
    }

    /// Returns the session with this `number`, which gets its datagrams from `inbox`.
    fn start(&self, number: u32, inbox: Arc<Inbox<()>>) -> Result<Association, Refusal> {
        let User {
            service,
            connection,
            client,
            account,
            ..
        } = &self.user;
        let opened = account.open_uncounted(&service.listener)?;
        let tally = Arc::new(Tally::new(service.clone(), Some(opened)));
        let idle = service.idle_timeout;
        let ending = connection.clone();
        Ok(Association {
            caller: Box::new(Open::new(
                connection.clone(),
                Reader::new(inbox),
                number,
                async move {
                    ending.closed().await;
                },
            )),
            datagrams: Datagrams::new(service.clone(), *client, PROTOCOL, tally)?,
            idle: idle.clamp(*SESSION_IDLE.start(), *SESSION_IDLE.end()),
            shutdown: Some(self.shutdown.clone()),
        })
    }
}

/// Takes the one of the session with this `number` out of `inboxes`, which has ended, unless there
/// is another session with the same number by now.
fn forget(inboxes: &mut HashMap<u32, Arc<Inbox<()>>>, number: u32) {
    let ended = inboxes.get(&number);
    if ended.is_some_and(|inbox| inbox.is_closed()) {
        inboxes.remove(&number);
    }
}

/// A session on a connection that others share.
pub(crate) struct Open {
    /// The connection that carries its datagrams.
    connection: Connection,
    /// Where they come in.
    inbox: Reader<()>,
    /// Those that are being looked at.
    batch: Batch<()>,
    /// Knows what they say.
    session: Session,
    /// Is ready once the session is over.
    ended: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl Open {
    /// The one with this `number` on `connection`, whose datagrams come in at `inbox`, until it has
    /// `ended`.
    pub(crate) fn new(
        connection: Connection,
        inbox: Reader<()>,
        number: u32,
        ended: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            connection,
            inbox,
            batch: Batch::default(),
            session: Session::new(number),
            ended: Box::pin(ended),
        }
    }
}

/// Where the payload of a client's datagram is.
enum Place {
    /// In the batch.
    Batch(Range<usize>),
    /// In the session, which has put it together.
    Session,
}

impl Caller for Open {
    /// Returns the next datagram that is whole and has a destination, until the session is over.
    fn poll_next<'a>(
        &'a mut self,
        cx: &mut Context<'_>,
        _: &'a mut [u8],
    ) -> Poll<Option<Sent<'a>>> {
        let place = loop {
            let Some((start, datagram, ())) = self.batch.take_next() else {
                if self.inbox.poll_batch(cx, &mut self.batch).is_pending() {
                    ready!(self.ended.as_mut().poll(cx));
                    return Poll::Ready(None);
                }
                continue;
            };
            let end = start + datagram.len();
            match self.session.take(datagram) {
                Some(Payload::Last(length)) => break Place::Batch(end - length..end),
                Some(Payload::Joined) => break Place::Session,
                None => {}
            }
        };
        Poll::Ready(Some(Sent {
            destination: self.session.address(),
            payload: match place {
                Place::Batch(place) => self.batch.part(place),
                Place::Session => self.session.joined(),
            },
        }))
    }

    /// Sends the datagram over the connection, in pieces if there is no room for all of it in one.
    fn answer(&mut self, from: &[u8], payload: &[u8]) {
        let Some(most) = self.connection.max_datagram_size() else {
            return;
        };
        self.session.write(from, payload, most, |piece| {
            // Maybe the client is gone.
            let _ = self.connection.send_datagram(piece);
        });
    }

    /// Gives back what the last burst has needed.
    fn rest(&mut self) {
        self.inbox.shrink(&mut self.batch);
        self.session.rest();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session is forgotten when it has ended, but not in place of the next one with its number.
    #[test]
    fn forgets_only_what_has_ended() {
        let (first, second) = (Arc::new(Inbox::default()), Arc::new(Inbox::default()));
        let (one, _two) = (Reader::new(first.clone()), Reader::new(second.clone()));
        let mut inboxes = HashMap::from([(1, first), (2, second.clone())]);
        drop(one);
        forget(&mut inboxes, 2);
        forget(&mut inboxes, 3);
        assert_eq!(inboxes.len(), 2);
        inboxes.insert(1, second);
        forget(&mut inboxes, 1);
        assert_eq!(inboxes.len(), 2);
        let ended = Arc::new(Inbox::default());
        drop(Reader::new(ended.clone()));
        inboxes.insert(1, ended);
        forget(&mut inboxes, 1);
        assert!(!inboxes.contains_key(&1) && inboxes.contains_key(&2));
    }
}
