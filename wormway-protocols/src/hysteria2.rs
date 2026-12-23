//! Hysteria 2, see <https://v2.hysteria.network/docs/developers/Protocol/>: a client connects over
//! QUIC and signs in with a request over HTTP/3, whose answer has a status that nobody else uses.
//! To whoever does not sign in, the server is one for HTTP/3 like any other.
//!
//! After that, each stream is a connection to a destination, which the client names first. What it
//! sends as datagrams goes in those of QUIC, in several pieces if one has no room for it, and what
//! comes back likewise. They belong to sessions, each of which is like a port of the client.

use std::mem;
use std::ops::Range;

use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::destination::Destination;
use crate::random;

/// The host that clients sign in at.
pub const HOST: &str = "hysteria";
/// The path there, which gets a `POST`.
pub const PATH: &str = "/auth";
/// The status that says that a client has signed in.
pub const SIGNED_IN: u16 = 233;

/// The header with what a client shows.
const AUTH: HeaderName = HeaderName::from_static("hysteria-auth");
/// The header with how many bytes a side can receive in a second.
const RECEIVES: HeaderName = HeaderName::from_static("hysteria-cc-rx");
/// The header that says whether a server takes datagrams.
const DATAGRAMS: HeaderName = HeaderName::from_static("hysteria-udp");
/// The header that makes messages longer.
const PADDING: HeaderName = HeaderName::from_static("hysteria-padding");
/// What a server says in place of a speed that the client has to find out.
const FIND_OUT: &str = "auto";

/// What the stream for a connection begins with, a kind of frame that HTTP/3 does not have.
const CONNECT: u64 = 0x401;
/// The longest destination.
const MAX_ADDRESS: usize = 2048;
/// The longest reason why there is no connection.
const MAX_REASON: usize = 2048;
/// The most bytes that a message is made longer by.
const MAX_PADDING: usize = 4096;
/// The most bytes that Wormway makes one longer by.
const FILLER: [u8; 2048] = [b'x'; _];
/// The longest datagram. UDP has none that are longer.
const MAX_DATAGRAM: usize = 65_535;

/// Returns bytes to make a message longer by, at least `least` and at most `most`: the lengths of
/// the first messages would give them away otherwise. Nobody else sees what they are.
fn padding(least: usize, most: usize) -> &'static [u8] {
    &FILLER[..least + random::up_to(most - least)]
}

/// Something that makes no sense.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("malformed")]
pub struct Malformed;

/// What a client signs in with.
#[derive(Clone, PartialEq, Eq)]
pub struct SignIn {
    /// What it shows: a password, or a name and a password with a colon in between.
    pub credentials: String,
    /// How many bytes it can receive in a second, or 0 if it does not know.
    pub receives: u64,
}

impl SignIn {
    /// Reads what the `headers` of a request say.
    pub fn read(headers: &HeaderMap) -> Self {
        let credentials = headers.get(AUTH).map(HeaderValue::as_bytes);
        Self {
            credentials: String::from_utf8_lossy(credentials.unwrap_or_default()).into_owned(),
            receives: speed(headers).unwrap_or_default(),
        }
    }

    /// Returns the headers of a request that say this, or `None` if a header cannot have the
    /// credentials.
    pub fn write(&self) -> Option<HeaderMap> {
        let mut credentials = HeaderValue::from_bytes(self.credentials.as_bytes()).ok()?;
        credentials.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(AUTH, credentials);
        headers.insert(RECEIVES, self.receives.into());
        headers.insert(PADDING, HeaderValue::from_static(filler(256, 2047)));
        Some(headers)
    }
}

/// What a server tells a client that has signed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Welcome {
    /// Whether it takes datagrams.
    pub datagrams: bool,
    /// How many bytes it takes in a second, or 0 if there is no limit. Without any, the client has to
    /// find out how fast it can send, whatever speed it thought of.
    pub receives: Option<u64>,
}

impl Welcome {
    /// Reads what the `headers` of an answer say.
    pub fn read(headers: &HeaderMap) -> Self {
        let datagrams = headers.get(DATAGRAMS).map(HeaderValue::as_bytes);
        let finds_out = headers.get(RECEIVES).is_some_and(|speed| speed == FIND_OUT);
        Self {
            datagrams: datagrams == Some(b"true"),
            receives: (!finds_out).then(|| speed(headers).unwrap_or_default()),
        }
    }

    /// Returns the headers of an answer that say this.
    pub fn write(&self) -> HeaderMap {
        let datagrams = if self.datagrams { "true" } else { "false" };
        let receives = self.receives.map(HeaderValue::from);
        let mut headers = HeaderMap::new();
        headers.insert(DATAGRAMS, HeaderValue::from_static(datagrams));
        headers.insert(
            RECEIVES,
            receives.unwrap_or(HeaderValue::from_static(FIND_OUT)),
        );
        headers.insert(PADDING, HeaderValue::from_static(filler(256, 2047)));
        headers
    }
}

/// Returns the speed that `headers` tell, if they do.
fn speed(headers: &HeaderMap) -> Option<u64> {
    headers.get(RECEIVES)?.to_str().ok()?.parse().ok()
}

/// Returns [`padding`] as text.
fn filler(least: usize, most: usize) -> &'static str {
    str::from_utf8(padding(least, most)).unwrap_or_default()
}

/// Reads one thing after the other from bytes that may be too few.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Reads a number in the form that QUIC has for them.
    fn number(&mut self) -> Option<u64> {
        let (first, _) = self.0.split_first()?;
        let bytes = self.take(1 << (first >> 6))?;
        let first = u64::from(first & 0x3f);
        let rest = bytes[1..].iter();
        Some(rest.fold(first, |number, byte| number << 8 | u64::from(*byte)))
    }

    /// Takes the next `length` bytes.
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    /// Reads bytes that have their length in front, which are no more than `most`.
    fn text(&mut self, most: usize) -> Result<Option<&'a [u8]>, Malformed> {
        let Some(length) = self.number() else {
            return Ok(None);
        };
        let length = usize::try_from(length).map_err(|_| Malformed)?;
        if length > most {
            return Err(Malformed);
        }
        Ok(self.take(length))
    }
}

/// Returns how many bytes `number` takes in the form that QUIC has.
fn width(number: usize) -> usize {
    match number {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        _ => 4,
    }
}

/// Writes `number`, which is one of a few bytes at most, at the end of `out`.
fn put_number(out: &mut impl BufMut, number: usize) {
    let number = u32::try_from(number).unwrap_or(u32::MAX >> 2);
    match number {
        0..0x40 => out.put_u8(number as u8),
        0x40..0x4000 => out.put_u16(number as u16 | 0x4000),
        _ => out.put_u32(number | 0x8000_0000),
    }
}

/// Writes `text` with its length in front at the end of `out`.
fn put_text(out: &mut impl BufMut, text: &[u8]) {
    put_number(out, text.len());
    out.put_slice(text);
}

/// What the stream for a connection begins with: where that is to go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request(pub Destination);

impl Request {
    /// Reads what a client asks for from the first `bytes` of a stream, and returns it with the
    /// number of bytes that it takes, or `None` if there are too few so far.
    pub fn read(bytes: &[u8]) -> Result<Option<(Self, usize)>, Malformed> {
        let mut reader = Reader(bytes);
        match reader.number() {
            None => return Ok(None),
            Some(kind) if kind != CONNECT => return Err(Malformed),
            Some(_) => {}
        }
        let Some(address) = reader.text(MAX_ADDRESS)? else {
            return Ok(None);
        };
        let destination = read_address(address).ok_or(Malformed)?;
        if reader.text(MAX_PADDING)?.is_none() {
            return Ok(None);
        }
        Ok(Some((Self(destination), bytes.len() - reader.0.len())))
    }

    /// Writes the request.
    pub fn write(&self) -> Vec<u8> {
        let (address, padding) = (self.0.to_string(), padding(64, 511));
        let mut out = Vec::with_capacity(8 + address.len() + padding.len());
        put_number(&mut out, CONNECT as usize);
        put_text(&mut out, address.as_bytes());
        put_text(&mut out, padding);
        out
    }
}

/// Reads a destination such as `site.test:443`.
pub fn read_address(address: &[u8]) -> Option<Destination> {
    Destination::parse(str::from_utf8(address).ok()?)
}

/// What a server answers to a [`Request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The rest of the stream is the connection.
    Connected,
    /// There is none, for this reason.
    Refused(String),
}

impl Answer {
    /// Reads an answer from the first `bytes` of a stream, and returns it with the number of bytes
    /// that it takes, or `None` if there are too few so far.
    pub fn read(bytes: &[u8]) -> Result<Option<(Self, usize)>, Malformed> {
        let mut reader = Reader(bytes);
        let Some([status]) = reader.take(1) else {
            return Ok(None);
        };
        let Some(reason) = reader.text(MAX_REASON)? else {
            return Ok(None);
        };
        if reader.text(MAX_PADDING)?.is_none() {
            return Ok(None);
        }
        let answer = match status {
            0 => Self::Connected,
            _ => Self::Refused(String::from_utf8_lossy(reason).into_owned()),
        };
        Ok(Some((answer, bytes.len() - reader.0.len())))
    }

    /// Writes the answer.
    pub fn write(&self) -> Vec<u8> {
        let (status, reason) = match self {
            Self::Connected => (0, ""),
            Self::Refused(reason) => (1, reason.as_str()),
        };
        let reason = &reason.as_bytes()[..reason.len().min(MAX_REASON)];
        let padding = padding(128, 1023);
        let mut out = Vec::with_capacity(8 + reason.len() + padding.len());
        out.put_u8(status);
        put_text(&mut out, reason);
        put_text(&mut out, padding);
        out
    }
}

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

#[cfg(test)]
mod tests {
    use wormway_testing::garbled;

    use super::*;

    /// Where a client wants to go.
    fn destination() -> Destination {
        Destination::parse("site.test:443").unwrap()
    }

    /// Both sides say the same with their headers as those of the original do.
    #[test]
    fn signs_in() {
        let sign_in = SignIn {
            credentials: "alice:s3cret ünicode".to_owned(),
            receives: 12_500_000,
        };
        let headers = sign_in.write().unwrap();
        assert_eq!(headers["Hysteria-CC-RX"], "12500000");
        assert_eq!(
            headers["Hysteria-Auth"].as_bytes(),
            sign_in.credentials.as_bytes()
        );
        assert!((256..2048).contains(&headers["Hysteria-Padding"].len()));
        assert!(SignIn::read(&headers) == sign_in);
        let nothing = SignIn::read(&HeaderMap::new());
        assert_eq!((nothing.credentials.as_str(), nothing.receives), ("", 0));
        let line = "no\nheader".to_owned();
        let unspeakable = SignIn {
            credentials: line,
            receives: 0,
        };
        assert!(unspeakable.write().is_none());

        for (welcome, datagrams, receives) in [
            (
                Welcome {
                    datagrams: true,
                    receives: Some(0),
                },
                "true",
                "0",
            ),
            (
                Welcome {
                    datagrams: false,
                    receives: None,
                },
                "false",
                "auto",
            ),
        ] {
            let headers = welcome.write();
            assert_eq!(headers["Hysteria-UDP"], datagrams);
            assert_eq!(headers["Hysteria-CC-RX"], receives);
            assert_eq!(Welcome::read(&headers), welcome);
        }
        let mut headers = HeaderMap::new();
        headers.insert(RECEIVES, HeaderValue::from_static("fast"));
        assert_eq!(SignIn::read(&headers).receives, 0);
        assert_eq!(Welcome::read(&headers).receives, Some(0));
    }

    /// Numbers are written as short as possible, and read however they are written.
    #[test]
    fn reads_and_writes_numbers() {
        for (number, written) in [
            (0, &[0][..]),
            (63, &[63]),
            (64, &[0x40, 64]),
            (0x401, &[0x44, 1]),
            (16383, &[0x7f, 0xff]),
            (16384, &[0x80, 0, 0x40, 0]),
        ] {
            let mut out = Vec::new();
            put_number(&mut out, number);
            assert_eq!((&out[..], width(number)), (written, written.len()));
            assert_eq!(Reader(&out).number(), Some(number as u64));
            assert_eq!(Reader(&out[..out.len() - 1]).number(), None);
        }
        let long = [0xc0, 0, 0, 0, 0, 0, 4, 1];
        assert_eq!(Reader(&long).number(), Some(CONNECT));
    }

    /// A request is what the original has for one, and is read once all of it is there.
    #[test]
    fn reads_and_writes_requests() {
        let request = Request(destination());
        let written = request.write();
        assert_eq!(written[..3], [0x44, 1, 13]);
        assert_eq!(&written[3..16], b"site.test:443");
        assert!((2 + 1 + 13 + 2 + 64..2 + 1 + 13 + 2 + 512).contains(&written.len()));
        let more = [&written[..], b"hello"].concat();
        assert_eq!(Request::read(&more), Ok(Some((request, written.len()))));
        for length in 0..written.len() {
            assert_eq!(Request::read(&written[..length]), Ok(None), "{length}");
        }
        for (address, host) in [("[2001:db8::1]:53", "[2001:db8::1]:53"), ("A.b:1", "a.b:1")] {
            let mut bytes = vec![0x44, 1, address.len() as u8];
            bytes.extend_from_slice(address.as_bytes());
            bytes.push(0);
            let (request, _) = Request::read(&bytes).unwrap().unwrap();
            assert_eq!(request.0.to_string(), host);
        }
        for bytes in [
            &[1, 1][..],
            &[0x44, 1, 0],
            &[0x44, 1, 3, b'a', b':', b'0'],
            &[0x44, 1, 4, b'a', b' ', b':', b'1'],
            // 2049 bytes for the destination, then 4097 for what follows it.
            &[0x44, 1, 0x48, 1],
            &[0x44, 1, 3, b'a', b':', b'1', 0x50, 1],
        ] {
            assert_eq!(Request::read(bytes), Err(Malformed), "{bytes:?}");
        }
    }

    /// Answers say that there is a connection, or why there is none.
    #[test]
    fn reads_and_writes_answers() {
        for (answer, status) in [
            (Answer::Connected, 0),
            (Answer::Refused("no such host".to_owned()), 1),
        ] {
            let written = answer.write();
            assert_eq!(written[0], status);
            assert!((128 + 4..1024 + 16).contains(&written.len()));
            let more = [&written[..], b"hello"].concat();
            assert_eq!(Answer::read(&more), Ok(Some((answer, written.len()))));
            for length in 0..written.len() {
                assert_eq!(Answer::read(&written[..length]), Ok(None), "{length}");
            }
        }
        // As the original says it.
        let original = [&[0, 9][..], b"Connected", &[2], b"ab"].concat();
        let read = Answer::read(&original);
        assert_eq!(read, Ok(Some((Answer::Connected, original.len()))));
        assert_eq!(Answer::read(&[0, 0x48, 1]), Err(Malformed));
        let long = Answer::Refused("n".repeat(MAX_REASON + 1)).write();
        assert!(Answer::read(&long).unwrap().is_some());
    }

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

    /// Nothing that anyone sends does any harm.
    #[test]
    fn puts_up_with_anything() {
        let messages = [
            Request(destination()).write(),
            Answer::Refused("no".to_owned()).write(),
            cut(&whole(&[7; 300]), 200)[1].to_vec(),
        ];
        let (mut assembly, mut read) = (Assembly::default(), [0; 3]);
        for bytes in garbled(&messages, 20_000) {
            if let Ok(Some((_, length))) = Request::read(&bytes) {
                assert!(length <= bytes.len());
                read[0] += 1;
            }
            if let Ok(Some((_, length))) = Answer::read(&bytes) {
                assert!(length <= bytes.len());
                read[1] += 1;
            }
            if let Some(piece) = Piece::read(&bytes) {
                assembly.add(&piece);
                read[2] += 1;
            }
        }
        assert!(read.iter().all(|count| *count > 500), "{read:?}");
        for broken in [&b""[..], &[0; 8], &[0; 9], &[0, 0, 0, 1, 0, 0, 2, 2, 1, 1]] {
            assert_eq!(Piece::read(broken), None, "{broken:?}");
        }
    }
}
