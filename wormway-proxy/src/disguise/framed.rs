//! Clients that send their datagrams over the connection that they have, and get those that come
//! back the same way.

use std::task::{Context, Poll};

use wormway_protocols::Carrier;
use wormway_runtime::Stream;

use crate::association::{Caller, Sent};

impl Caller for Carrier<Stream> {
    /// Returns the next datagram on the connection.
    fn poll_next<'a>(
        &'a mut self,
        cx: &mut Context<'_>,
        _: &'a mut [u8],
    ) -> Poll<Option<Sent<'a>>> {
        let datagram = Self::poll_next(self, cx);
        datagram.map(|datagram| {
            datagram.map(|(destination, payload)| Sent {
                destination,
                payload,
            })
        })
    }

    /// Puts the datagram behind the others that are to go out.
    fn answer(&mut self, from: &[u8], payload: &[u8]) {
        self.push(from, payload);
    }

    /// Sends what has come back, all in one go.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        Self::poll_send(self, cx)
    }

    /// Gives back the room of the last burst.
    fn rest(&mut self) {
        Self::rest(self);
    }
}
