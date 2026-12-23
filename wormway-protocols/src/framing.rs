//! Datagrams that go over a connection, one behind the other.

use std::ops::Range;

use bytes::BytesMut;

/// How long a datagram on a connection may be, with all that is in front of it. Several of the
/// programs that others use give the whole connection up when a longer one comes, which hardly
/// exist, so those get lost instead.
const MAX_LENGTH: usize = 8192;

/// Returns the length of `payload` as it is written behind `front` bytes, or `None` if it is too
/// long.
pub(crate) fn length_of(payload: &[u8], front: usize) -> Option<u16> {
    let length = u16::try_from(payload.len()).ok()?;
    (front + payload.len() <= MAX_LENGTH).then_some(length)
}

/// How a protocol tells the datagrams on a connection apart. One side of a connection has one for
/// both directions. Destinations are in the form of SOCKS5, see [`crate::address`].
pub trait Framing: Send {
    /// Returns where the payload of the first datagram in `bytes` is, or `None` if not all of it is
    /// there so far. The next one starts right behind it.
    fn find(&mut self, bytes: &[u8]) -> Result<Option<Range<usize>>, Over>;

    /// Returns the destination of the datagram that was found last, or where it comes from: that is
    /// the first one in `bytes`.
    fn address<'a>(&'a self, bytes: &'a [u8]) -> &'a [u8];

    /// Writes `payload`, which goes to `address` or comes from there, at the end of `out`. Nothing
    /// is written if it is too long, which hardly any datagram is.
    fn write(&mut self, address: &[u8], payload: &[u8], out: &mut BytesMut);
}

/// No datagram comes any longer: the other side is done, or it sends something that makes no sense,
/// and nobody knows where the next one would start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("no more datagrams")]
pub struct Over;
