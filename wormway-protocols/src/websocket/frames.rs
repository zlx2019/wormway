//! The frames that everything is in, as in section 5 of RFC 6455.

/// The longest header of a frame: two bytes, eight for a long length, and four for the mask.
pub(super) const MAX_HEADER: usize = 14;
/// The longest payload of a frame that is about the connection itself.
const MAX_CONTROL: u64 = 125;
/// The bit of the first byte that says that nothing more belongs to the message.
const LAST: u8 = 0x80;
/// The bit of the second byte that says that there is a mask.
const MASKED: u8 = 0x80;
/// What the second byte has in place of a length that takes two bytes.
const TWO_BYTES: u8 = 126;
/// What it has in place of one that takes eight.
const EIGHT_BYTES: u8 = 127;

/// Four bytes that the payload of a frame is mixed with, over and over.
pub(super) type Mask = [u8; 4];

/// What a frame is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// Bytes for whoever reads: binary ones, text, or more of either.
    Data,
    /// Says that nothing more comes.
    Close,
    /// Wants an answer with the same bytes.
    Ping,
    /// That answer.
    Pong,
}

/// A frame that makes no sense.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum Problem {
    /// It is not known what it is for.
    #[error("a frame of an unknown kind")]
    Kind,
    /// It is about the connection, but longer than that may be, or in pieces.
    #[error("a control frame that is too long, or in pieces")]
    Control,
    /// Clients have to put a mask on what they send, and servers must not.
    #[error("a frame of the wrong side: clients mask what they send, and servers do not")]
    Mask,
    /// It is longer than anything can be.
    #[error("a frame of an impossible length")]
    Length,
}

/// What the header of a frame says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Header {
    /// What the frame is for.
    pub(super) kind: Kind,
    /// How long its payload is.
    pub(super) length: u64,
    /// What that is mixed with.
    pub(super) mask: Option<Mask>,
}

impl Header {
    /// Returns how many bytes the header has that starts with `start`: two if that is not known
    /// yet.
    pub(super) fn wants(start: &[u8]) -> usize {
        let Some(second) = start.get(1) else {
            return 2;
        };
        let length = match second & !MASKED {
            TWO_BYTES => 2,
            EIGHT_BYTES => 8,
            _ => 0,
        };
        let mask = if second & MASKED == 0 { 0 } else { 4 };
        2 + length + mask
    }

    /// Reads a header from `bytes`, which are as many as it [`wants`](Self::wants).
    pub(super) fn read(bytes: &[u8]) -> Result<Self, Problem> {
        let [first, second, rest @ ..] = bytes else {
            return Err(Problem::Length);
        };
        // Pieces of a message are as good as whole ones here. The other bits mean something only if
        // both sides have agreed on it.
        let kind = match first & !LAST {
            0..=2 => Kind::Data,
            8 => Kind::Close,
            9 => Kind::Ping,
            10 => Kind::Pong,
            _ => return Err(Problem::Kind),
        };
        let number = |bytes: &[u8]| {
            let digits = bytes.iter();
            digits.fold(0, |number, byte| (number << 8) | u64::from(*byte))
        };
        let (length, rest) = match second & !MASKED {
            TWO_BYTES => rest.split_at_checked(2).ok_or(Problem::Length)?,
            EIGHT_BYTES => rest.split_at_checked(8).ok_or(Problem::Length)?,
            _ => (&[][..], rest),
        };
        let length = match length {
            [] => u64::from(second & !MASKED),
            bytes => number(bytes),
        };
        if length > i64::MAX as u64 {
            return Err(Problem::Length);
        }
        let is_whole = first & LAST != 0;
        if kind != Kind::Data && (length > MAX_CONTROL || !is_whole) {
            return Err(Problem::Control);
        }
        let mask = rest.first_chunk().copied();
        Ok(Self { kind, length, mask })
    }

    /// Writes the header of a frame that is a whole message, and returns how long it is.
    pub(super) fn write(&self, room: &mut [u8; MAX_HEADER]) -> usize {
        let kind = match self.kind {
            Kind::Data => 2,
            Kind::Close => 8,
            Kind::Ping => 9,
            Kind::Pong => 10,
        };
        room[0] = LAST | kind;
        let mut end = match self.length {
            // The first bytes are zeros then.
            length @ 0..=125 => {
                room[1] = length.to_be_bytes()[7];
                2
            }
            length @ 126..=0xffff => {
                room[1] = TWO_BYTES;
                room[2..4].copy_from_slice(&length.to_be_bytes()[6..]);
                4
            }
            length => {
                room[1] = EIGHT_BYTES;
                room[2..10].copy_from_slice(&length.to_be_bytes());
                10
            }
        };
        if let Some(mask) = self.mask {
            room[1] |= MASKED;
            room[end..end + mask.len()].copy_from_slice(&mask);
            end += mask.len();
        }
        end
    }
}

/// Mixes `bytes` with `mask`, or separates them again, which is the same. Returns the mask for the
/// bytes that come behind them in the same frame.
pub(super) fn mix(bytes: &mut [u8], mut mask: Mask) -> Mask {
    let whole = u32::from_ne_bytes(mask);
    let (chunks, rest) = bytes.as_chunks_mut();
    for chunk in chunks {
        *chunk = (u32::from_ne_bytes(*chunk) ^ whole).to_ne_bytes();
    }
    for (byte, mask) in rest.iter_mut().zip(mask) {
        *byte ^= mask;
    }
    mask.rotate_left(rest.len());
    mask
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header of a frame with bytes, of this length and with this mask.
    fn data(length: u64, mask: Option<Mask>) -> Header {
        Header {
            kind: Kind::Data,
            length,
            mask,
        }
    }

    /// Headers are as in the examples of RFC 6455, and read as they were written, whatever length
    /// they have.
    #[test]
    fn writes_and_reads_headers() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let written = |header: Header| {
            let mut room = [0; MAX_HEADER];
            let length = header.write(&mut room);
            room[..length].to_vec()
        };
        let examples: [(Header, &[u8]); 9] = [
            (data(5, None), &[0x82, 5]),
            (data(5, Some(mask)), &[0x82, 0x85, 0x37, 0xfa, 0x21, 0x3d]),
            (data(125, None), &[0x82, 125]),
            (data(126, None), &[0x82, 126, 0, 126]),
            (data(256, None), &[0x82, 126, 1, 0]),
            (data(0xffff, None), &[0x82, 126, 0xff, 0xff]),
            (data(0x1_0000, None), &[0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0]),
            (
                data(i64::MAX as u64, Some(mask)),
                &[
                    0x82, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x37, 0xfa, 0x21,
                    0x3d,
                ],
            ),
            (data(0, None), &[0x82, 0]),
        ];
        for (header, bytes) in examples {
            assert_eq!(written(header), bytes);
            assert_eq!(Header::read(bytes), Ok(header));
            for start in 2..bytes.len() {
                assert_eq!(Header::wants(&bytes[..start]), bytes.len(), "{bytes:?}");
            }
        }
        assert_eq!((Header::wants(&[]), Header::wants(&[0x82])), (2, 2));
        for (kind, first) in [(Kind::Close, 0x88), (Kind::Ping, 0x89), (Kind::Pong, 0x8a)] {
            let header = Header {
                kind,
                length: 125,
                mask: None,
            };
            assert_eq!(written(header), [first, 125]);
            assert_eq!(Header::read(&[first, 125]), Ok(header));
        }
    }

    /// Text, and messages in pieces, are bytes like any others.
    #[test]
    fn takes_every_kind_of_data() {
        for first in [0x81, 0x82, 0x01, 0x02, 0x00, 0x80] {
            assert_eq!(Header::read(&[first, 3]), Ok(data(3, None)), "{first:x}");
        }
    }

    /// Frames that nobody has agreed on, that are too long, or that are cut are no frames.
    #[test]
    fn turns_nonsense_down() {
        let cases: [(&[u8], Problem); 11] = [
            (&[0x83, 0], Problem::Kind),
            (&[0x8b, 0], Problem::Kind),
            // Compressed, which is only for those who have said that they can do it.
            (&[0xc2, 0], Problem::Kind),
            (&[0xa2, 0], Problem::Kind),
            (&[0x92, 0], Problem::Kind),
            (&[0x89, 126, 0, 126], Problem::Control),
            (&[0x08, 0], Problem::Control),
            (&[0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0], Problem::Length),
            (&[0x82, 126, 1], Problem::Length),
            (&[0x82, 127, 0, 0, 0, 0, 0, 0, 1], Problem::Length),
            (&[0x82], Problem::Length),
        ];
        for (bytes, problem) in cases {
            assert_eq!(Header::read(bytes), Err(problem), "{bytes:x?}");
        }
    }

    /// Mixing is as in the example of RFC 6455, undoes itself, and goes on where it has stopped
    /// however the bytes are cut.
    #[test]
    fn mixes_bytes() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut hello = *b"Hello";
        mix(&mut hello, mask);
        assert_eq!(hello, [0x7f, 0x9f, 0x4d, 0x51, 0x58]);

        let plain: Vec<u8> = (0..=255).cycle().take(1000).collect();
        let expected: Vec<u8> = plain
            .iter()
            .zip(mask.into_iter().cycle())
            .map(|(byte, mask)| byte ^ mask)
            .collect();
        for first in 0..70 {
            let mut mixed = plain.clone();
            let (start, end) = mixed.split_at_mut(first);
            let next = mix(start, mask);
            mix(end, next);
            assert_eq!(mixed, expected, "{first}");
            mix(&mut mixed, mask);
            assert_eq!(mixed, plain);
        }
    }
}
