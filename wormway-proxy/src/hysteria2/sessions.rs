//! The datagrams of consumers. All of those on a connection come in one after the other, and belong
//! to sessions, each of which is like a port of the client. Nobody tells when one is over, so it
//! ends once it has been silent for a while.

use std::collections::HashMap;
use std::ops::Range;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use quinn::Connection;
use tokio::task::JoinSet;
use wormway_protocols::address;
use wormway_protocols::hysteria2::{Assembly, Piece, read_address};
use wormway_runtime::Shutdown;

use super::PROTOCOL;
use super::user::User;
use crate::association::{Association, Caller, SESSION_IDLE, Sent, drained};
use crate::datagrams::Datagrams;
use crate::inbox::{Batch, Inbox, Reader};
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

    /// Hands datagrams to their sessions until the connection ends, or until there are no sessions
    /// left once the listener drains.
    pub(super) async fn run(mut self) {
        let mut drains = pin!(drained(Some(self.shutdown.clone())));
        let mut is_draining = false;
        loop {
            tokio::select! {
                received = self.user.connection.read_datagram() => match received {
                    Ok(datagram) => self.sort(&datagram),
                    Err(_) => return,
                },
                Some(ended) = self.open.join_next() => {
                    if let Ok(number) = ended {
                        self.forget(number);
                    }
                }
                () = &mut drains, if !is_draining => is_draining = true,
            }
            if is_draining && self.open.is_empty() {
                return;
            }
        }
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
        Ok(Association {
            caller: Box::new(Session {
                connection: connection.clone(),
                number,
                inbox: Reader::new(inbox),
                batch: Batch::default(),
                assembly: Assembly::default(),
                to: Address::default(),
                from: Address::default(),
                packets: 0,
            }),
            datagrams: Datagrams::new(service.clone(), *client, PROTOCOL, tally)?,
            idle: idle.clamp(*SESSION_IDLE.start(), *SESSION_IDLE.end()),
            shutdown: Some(self.shutdown.clone()),
        })
    }

    /// Forgets the session with this `number` that has ended, unless there is another one with the
    /// same number by now.
    fn forget(&mut self, number: u32) {
        let ended = self.inboxes.get(&number);
        if ended.is_some_and(|inbox| inbox.is_closed()) {
            self.inboxes.remove(&number);
        }
    }
}

/// A session.
struct Session {
    /// The connection that carries its datagrams.
    connection: Connection,
    /// Its number.
    number: u32,
    /// Where they come in.
    inbox: Reader<()>,
    /// Those that are being looked at.
    batch: Batch<()>,
    /// Those that came in several pieces.
    assembly: Assembly,
    /// Where the last one went.
    to: Address,
    /// Where the last answer came from.
    from: Address,
    /// How many answers there were. Those in pieces are told apart by it.
    packets: u16,
}

/// Where the next datagram of a client is.
enum Place {
    /// In the batch.
    Batch(Range<usize>),
    /// All of its pieces have been put together.
    Assembly,
}

impl Caller for Session {
    /// Returns the next datagram that is whole and has a destination.
    fn poll_next<'a>(
        &'a mut self,
        cx: &mut Context<'_>,
        _: &'a mut [u8],
    ) -> Poll<Option<Sent<'a>>> {
        let place = loop {
            let Some((start, datagram, ())) = self.batch.next() else {
                ready!(self.inbox.poll_batch(cx, &mut self.batch));
                continue;
            };
            let Some(piece) = Piece::read(datagram) else {
                continue;
            };
            if !self.to.read(piece.address) {
                continue;
            }
            if piece.count <= 1 {
                let end = start + datagram.len();
                break Place::Batch(end - piece.payload.len()..end);
            }
            if self.assembly.add(&piece) {
                break Place::Assembly;
            }
        };
        Poll::Ready(Some(Sent {
            destination: &self.to.written,
            payload: match place {
                Place::Batch(place) => self.batch.part(place),
                Place::Assembly => self.assembly.whole(),
            },
        }))
    }

    /// Sends the datagram over the connection, in pieces if there is no room for all of it in one.
    fn answer(&mut self, from: &[u8], payload: &[u8]) {
        let Some(most) = self.connection.max_datagram_size() else {
            return;
        };
        if !self.from.write(from) {
            return;
        }
        self.packets = self.packets.wrapping_add(1);
        let whole = Piece {
            session: self.number,
            packet: self.packets,
            number: 0,
            count: 1,
            address: &self.from.text,
            payload,
        };
        whole.write(most, |piece| {
            // Maybe the client is gone.
            let _ = self.connection.send_datagram(piece);
        });
    }

    /// Gives back what the last burst has needed.
    fn rest(&mut self) {
        self.inbox.shrink(&mut self.batch);
        self.assembly.rest();
    }
}

/// An address both ways that it is written. Most datagrams go to the one that the last has gone to.
#[derive(Default)]
struct Address {
    /// As text, such as `192.0.2.1:53`.
    text: Vec<u8>,
    /// In the form of SOCKS5.
    written: Vec<u8>,
}

impl Address {
    /// Takes the one that `text` is. Returns `false` if it is none.
    fn read(&mut self, text: &[u8]) -> bool {
        if self.text != text {
            let Some(destination) = read_address(text) else {
                return false;
            };
            self.written = address::write(&destination);
            self.text.clear();
            self.text.extend_from_slice(text);
        }
        true
    }

    /// Takes the one that is `written`. Returns `false` if it is none.
    fn write(&mut self, written: &[u8]) -> bool {
        if self.written != written {
            let Some(destination) = address::read(written) else {
                return false;
            };
            self.text = destination.to_string().into_bytes();
            self.written.clear();
            self.written.extend_from_slice(written);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Addresses are the same both ways, and what is none leaves the last one as it was.
    #[test]
    fn keeps_the_last_address() {
        let mut address = Address::default();
        assert!(address.read(b"192.0.2.1:53"));
        assert_eq!(address.written, b"\x01\xc0\x00\x02\x01\x00\x35");
        assert!(!address.read(b"192.0.2.1") && !address.write(b"\x09"));
        assert_eq!(address.text, b"192.0.2.1:53");
        assert!(address.write(b"\x03\x09site.test\x01\xbb"));
        assert_eq!(address.text, b"site.test:443");
        assert!(address.read(b"site.test:443"));
        assert_eq!(address.written, b"\x03\x09site.test\x01\xbb");
    }
}
