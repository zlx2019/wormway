//! What the datagrams of QUIC carry for Hysteria 2: those of clients and for them, each with an
//! address, and in several pieces if one has no room for it. All of them belong to sessions.

use std::mem;
use std::ops::Range;

use bytes::{BufMut, Bytes, BytesMut};

use super::{MAX_ADDRESS, Reader, put_text, read_address, width};
use crate::address;

/// The longest datagram. UDP has none that are longer.
const MAX_DATAGRAM: usize = 65_535;

/// What a datagram of QUIC carries: one of a client or for it, or a piece of that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece<'a> {
    /// The session that it belongs to.
    pub session: u32,
    /// What it has in common with the other pieces.
    pub packet: u16,
    /// Which one of them it is, from 0 on.
    pub number: u8,
    /// How many there are.
    pub count: u8,
    /// Where it goes, or where it comes from, such as `192.0.2.1:53`.
    pub address: &'a [u8],
    /// What is in it.
    pub payload: &'a [u8],
}

impl<'a> Piece<'a> {
    /// Reads what is in the `bytes` of a datagram, if it makes sense.
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let ([a, b, c, d, high, low, number, count], rest) = bytes.split_first_chunk()?;
        let mut reader = Reader(rest);
        let address = reader.text(MAX_ADDRESS).ok()??;
        // One that is whole may say that it is one of none.
        let makes_sense = !address.is_empty() && (*number == 0 || number < count);
        makes_sense.then_some(Self {
            session: u32::from_be_bytes([*a, *b, *c, *d]),
            packet: u16::from_be_bytes([*high, *low]),
            number: *number,
            count: *count,
            address,
            payload: reader.0,
        })
    }

    /// Writes a datagram, of which this is the only piece so far, in as many as it takes for none
    /// of them to have more than `most` bytes, and hands each one to `send`. One that there cannot
    /// be enough of them for gets lost.
    pub fn write(&self, most: usize, mut send: impl FnMut(Bytes)) {
        let front = 8 + width(self.address.len()) + self.address.len();
        let room = most.saturating_sub(front);
        if room == 0 {
            return;
        }
        let Ok(count) = u8::try_from(self.payload.len().div_ceil(room).max(1)) else {
            return;
        };
        for number in 0..count {
            let start = usize::from(number) * room;
            let end = self.payload.len().min(start + room);
            let mut out = BytesMut::with_capacity(front + end - start);
            out.put_u32(self.session);
            out.put_u16(self.packet);
            out.put_u8(number);
            out.put_u8(count);
            put_text(&mut out, self.address);
            out.put_slice(&self.payload[start..end]);
            send(out.freeze());
        }
    }
}

/// Puts the pieces of datagrams together again. It has one at a time: when a piece of another one
/// comes, what is missing of the last one got lost on the way.
#[derive(Default)]
pub struct Assembly {
    /// What its pieces have in common.
    packet: u16,
    /// Where each of its pieces is, once it is there.
    pieces: Vec<Option<Range<usize>>>,
    /// How many are still missing.
    missing: usize,
    /// The pieces, in the order that they came in.
    arrived: Vec<u8>,
    /// Room to put them in the right order, if that is another one.
    sorted: Vec<u8>,
}

impl Assembly {
    /// Takes in a `piece` of a datagram that has several. Returns whether the datagram is whole now,
    /// which [`Assembly::whole`] returns until the next piece.
    pub fn add(&mut self, piece: &Piece<'_>) -> bool {
        let (number, count) = (usize::from(piece.number), usize::from(piece.count));
        if self.packet != piece.packet || self.pieces.len() != count || self.missing == 0 {
            self.packet = piece.packet;
            self.pieces.clear();
            self.pieces.resize(count, None);
            self.missing = count;
            self.arrived.clear();
        }
        let start = self.arrived.len();
        let end = start + piece.payload.len();
        let Some(place @ None) = self.pieces.get_mut(number) else {
            return false;
        };
        if end > MAX_DATAGRAM {
            return false;
        }
        *place = Some(start..end);
        self.arrived.extend_from_slice(piece.payload);
        self.missing -= 1;
        if self.missing > 0 {
            return false;
        }
        let pieces = self.pieces.iter().flatten();
        if !pieces.clone().is_sorted_by_key(|piece| piece.start) {
            self.sorted.clear();
            for piece in pieces {
                self.sorted.extend_from_slice(&self.arrived[piece.clone()]);
            }
            mem::swap(&mut self.arrived, &mut self.sorted);
        }
        true
    }

    /// Returns what is in the datagram that has become whole.
    pub fn whole(&self) -> &[u8] {
        &self.arrived
    }

    /// Gives back the room that it does not need until the next piece comes.
    pub fn rest(&mut self) {
        if self.missing == 0 {
            *self = Self::default();
        }
    }
}

/// One end of a session: what goes in and out there, each datagram with the address of the other
/// side in the form of SOCKS5. Most of them have the same one as the last.
pub struct Session {
    /// Its number.
    number: u32,
    /// The address of the last datagram that came in.
    of: Address,
    /// The address of the last one that went out.
    to: Address,
    /// Those that come in several pieces.
    assembly: Assembly,
    /// How many have gone out. The pieces of one are known by it.
    packets: u16,
}

/// Where the payload of a datagram is that has come in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payload {
    /// So many bytes at the end of what the datagram of QUIC carries.
    Last(usize),
    /// In [`Session::joined`], since it came in several pieces.
    Joined,
}

impl Session {
    /// The session with this `number`.
    pub fn new(number: u32) -> Self {
        Self {
            number,
            of: Address::default(),
            to: Address::default(),
            assembly: Assembly::default(),
            packets: 0,
        }
    }

    /// Takes in the `bytes` of a datagram of QUIC. Returns where the payload of the datagram is that
    /// is whole with it, if one is, and makes sense. Its address is [`Session::address`] then.
    pub fn take(&mut self, bytes: &[u8]) -> Option<Payload> {
        let piece = Piece::read(bytes)?;
        if !self.of.read(piece.address) {
            return None;
        }
        if piece.count <= 1 {
            return Some(Payload::Last(piece.payload.len()));
        }
        self.assembly.add(&piece).then_some(Payload::Joined)
    }

    /// Returns the address of the datagram that has come in last.
    pub fn address(&self) -> &[u8] {
        &self.of.written
    }

    /// Returns the payload of the datagram that has come in last, if that came in several pieces.
    pub fn joined(&self) -> &[u8] {
        self.assembly.whole()
    }

    /// Hands `payload`, the one of a datagram with this `address`, to `send` in as many pieces of up
    /// to `most` bytes as it takes. If the address is none, the datagram gets lost.
    pub fn write(&mut self, address: &[u8], payload: &[u8], most: usize, send: impl FnMut(Bytes)) {
        if !self.to.write(address) {
            return;
        }
        self.packets = self.packets.wrapping_add(1);
        let whole = Piece {
            session: self.number,
            packet: self.packets,
            number: 0,
            count: 1,
            address: &self.to.text,
            payload,
        };
        whole.write(most, send);
    }

    /// Gives back what the last burst has needed.
    pub fn rest(&mut self) {
        self.assembly.rest();
    }
}

/// An address both ways that it is written.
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
    use wormway_testing::garbled;

    use super::*;

    /// Returns a datagram with `payload` that has not been cut.
    fn whole(payload: &[u8]) -> Piece<'_> {
        Piece {
            session: 7,
            packet: 9,
            number: 0,
            count: 1,
            address: b"192.0.2.1:53",
            payload,
        }
    }

    /// Returns the pieces that `piece` is written in, of `most` bytes each.
    fn cut(piece: &Piece<'_>, most: usize) -> Vec<Bytes> {
        let mut pieces = Vec::new();
        piece.write(most, |piece| pieces.push(piece));
        assert!(pieces.iter().all(|piece| piece.len() <= most));
        pieces
    }

    /// Datagrams are one piece as long as there is room, and as many as it takes otherwise.
    #[test]
    fn cuts_datagrams() {
        let payload: Vec<u8> = (0..1000).map(|at| at as u8).collect();
        let piece = whole(&payload);
        let front = 8 + 1 + 12;
        for (most, count) in [(front + 1000, 1), (front + 999, 2), (front + 100, 10)] {
            let written = cut(&piece, most);
            assert_eq!(written.len(), count, "{most}");
            for (number, written) in written.iter().enumerate() {
                let read = Piece::read(written).unwrap();
                let (at, of) = (usize::from(read.number), usize::from(read.count));
                assert_eq!((at, of), (number, count));
                assert_eq!((read.session, read.packet), (7, 9));
                assert_eq!(read.address, piece.address);
            }
        }
        assert_eq!(cut(&whole(b""), 100).len(), 1);
        // Too many, or no room at all.
        assert_eq!(cut(&piece, front + 3).len(), 0);
        assert_eq!(cut(&whole(&payload[..255]), front + 1).len(), 255);
        assert_eq!(cut(&piece, front).len(), 0);
        assert_eq!(cut(&piece, 5).len(), 0);
    }

    /// What was cut is put together again, whatever the order, and nothing else is.
    #[test]
    fn puts_datagrams_together() {
        let first: Vec<u8> = (0..1000).map(|at| (at % 251) as u8).collect();
        let second = vec![7; 500];
        let (one, other) = (cut(&whole(&first), 321), cut(&whole(&second), 321));
        assert_eq!((one.len(), other.len()), (4, 2));
        let mut assembly = Assembly::default();
        let mut add = |bytes: &Bytes, packet| {
            let piece = Piece::read(bytes).unwrap();
            let is_whole = assembly.add(&Piece { packet, ..piece });
            is_whole.then(|| assembly.whole().to_vec())
        };
        for order in [[0, 1, 2, 3], [3, 0, 2, 1], [1, 0, 3, 2]] {
            let mut added = order.iter().map(|at| add(&one[*at], 1));
            assert_eq!(added.nth(3).unwrap().as_ref(), Some(&first), "{order:?}");
        }
        // One piece twice, then one of another datagram.
        assert_eq!(add(&one[0], 2), None);
        assert_eq!(add(&one[0], 2), None);
        assert_eq!(add(&one[1], 2), None);
        assert_eq!(add(&other[1], 3), None);
        assert_eq!(add(&one[2], 2), None);
        assert_eq!(add(&one[3], 2), None);
        assert_eq!(add(&other[0], 4), None);
        assert_eq!(add(&other[1], 4).as_ref(), Some(&second));
        // The last one of a datagram, and all but that of the next one.
        assert_eq!(add(&one[3], 5), None);
        for piece in &one[..3] {
            assert_eq!(add(piece, 6), None);
        }

        let mut assembly = Assembly::default();
        let long = vec![0; MAX_DATAGRAM / 2 + 1];
        for number in 0..2 {
            let (count, piece) = (2, whole(&long));
            let piece = Piece {
                number,
                count,
                ..piece
            };
            assert!(!assembly.add(&piece));
        }
    }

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

    /// Whatever one end of a session writes, in one piece or in several, the other one reads.
    #[test]
    fn talks_to_the_other_end() {
        let (mut client, mut server) = (Session::new(7), Session::new(7));
        let [here, there] = [&b"\x01\xc0\x00\x02\x01\x00\x35"[..], b"\x03\x01a\x00\x07"];
        for (address, length, count) in [
            (here, 0, 1),
            (here, 900, 1),
            (there, 900, 1),
            (there, 3000, 4),
            (here, 2500, 3),
        ] {
            let payload: Vec<u8> = (0..length).map(|at| (at % 251) as u8).collect();
            let mut pieces = Vec::new();
            client.write(address, &payload, 1000, |piece| pieces.push(piece));
            assert_eq!(pieces.len(), count);
            let last = pieces.pop().unwrap();
            assert!(pieces.iter().all(|piece| server.take(piece).is_none()));
            let read = match server.take(&last).unwrap() {
                Payload::Last(length) => &last[last.len() - length..],
                Payload::Joined => server.joined(),
            };
            assert_eq!((server.address(), read), (address, &payload[..]));
        }
        client.write(b"\x09", b"nowhere", 1000, |_| panic!("no address"));
        assert_eq!(server.take(b"\0\0\0\x07\0\0\0\x01\x05hello"), None);
    }

    /// Nothing that anyone sends does any harm.
    #[test]
    fn puts_up_with_anything() {
        let messages = [
            cut(&whole(&[7; 300]), 200)[1].to_vec(),
            cut(&whole(&[7; 30]), 200)[0].to_vec(),
        ];
        let (mut session, mut read) = (Session::new(7), 0);
        for bytes in garbled(&messages, 20_000) {
            if let Some(Payload::Last(length)) = session.take(&bytes) {
                assert!(length <= bytes.len());
                read += 1;
            }
        }
        assert!(read > 500, "{read}");
        for broken in [&b""[..], &[0; 8], &[0; 9], &[0, 0, 0, 1, 0, 0, 2, 2, 1, 1]] {
            assert_eq!(Piece::read(broken), None, "{broken:?}");
        }
    }
}
