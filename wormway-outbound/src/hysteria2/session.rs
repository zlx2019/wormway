//! The datagrams of one client on a connection that it shares with others.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use wormway_protocols::hysteria2::{self, Payload};
use wormway_runtime::{Batch, Reader};

use super::link::{Link, User};
use crate::datagrams::Received;

/// A session on a link: like a port of the server that is only for one client.
pub(crate) struct Session {
    /// Has the link stay.
    user: User,
    /// Its number.
    number: u32,
    /// Where datagrams come in.
    inbox: Reader<()>,
    /// Those that are being looked at.
    batch: Batch<()>,
    /// Knows what they say.
    ends: hysteria2::Session,
    /// Is ready once the connection has ended, and gone after that.
    ended: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl Session {
    /// Opens one on `link`, unless that has ended.
    pub(super) fn open(link: &Arc<Link>) -> Option<Self> {
        let user = link.join()?;
        let (number, inbox) = link.expect_datagrams();
        let connection = link.connection().clone();
        Some(Self {
            user,
            number,
            inbox,
            batch: Batch::default(),
            ends: hysteria2::Session::new(number),
            ended: Some(Box::pin(async move {
                connection.closed().await;
            })),
        })
    }

    /// Returns the address of the server.
    pub(crate) fn peer(&self) -> SocketAddr {
        self.user.link().peer()
    }

    /// Sends `payload` for the destination that is `written`, in pieces if there is no room for all of
    /// it in one datagram.
    pub(crate) fn send(&mut self, written: &[u8], payload: &[u8]) -> io::Result<()> {
        let connection = self.user.link().connection();
        let most = connection.max_datagram_size();
        let most = most.ok_or(io::ErrorKind::Unsupported)?;
        let mut sent = Ok(());
        self.ends.write(written, payload, most, |piece| {
            if let Err(error) = connection.send_datagram(piece) {
                sent = Err(io::Error::other(error));
            }
        });
        sent
    }

    /// Gives back what the last burst has needed.
    pub(crate) fn rest(&mut self) {
        self.inbox.shrink(&mut self.batch);
        self.ends.rest();
    }

    /// Receives a datagram, which is put into `scratch`. It is `None` once the connection has ended.
    pub(crate) fn poll_receive<'a>(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &'a mut [u8],
    ) -> Poll<Option<Received<'a>>> {
        loop {
            let Some((_, datagram, ())) = self.batch.take_next() else {
                if self.inbox.poll_batch(cx, &mut self.batch).is_ready() {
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

impl Drop for Session {
    /// Has the link forget it. The server does so too, once nothing has come for a while.
    fn drop(&mut self) {
        self.user.link().forget(self.number);
    }
}
