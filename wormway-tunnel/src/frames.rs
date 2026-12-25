//! How datagrams lie on a stream over HTTP/2, which has nothing else for them: one behind the
//! other, each with its length and its address in front.

use std::ops::Range;

use bytes::{BufMut, BytesMut};
use wormway_protocols::{Framing, Over, address};

/// How many bytes the length takes.
const LENGTH: usize = 2;

/// Tells the datagrams of one client on a stream apart.
#[derive(Debug, Default)]
pub struct Frames {
    /// How long the address of the last one is.
    address: usize,
}

impl Framing for Frames {
    /// Reads the length and the address.
    fn find(&mut self, bytes: &[u8]) -> Result<Option<Range<usize>>, Over> {
        let Some((length, rest)) = bytes.split_first_chunk::<LENGTH>() else {
            return Ok(None);
        };
        let address = match (address::length(rest), rest) {
            (Some(address), _) => address,
            (None, [] | [address::NAME]) => return Ok(None),
            (None, _) => return Err(Over),
        };
        self.address = address;
        let start = LENGTH + address;
        let end = start + usize::from(u16::from_be_bytes(*length));
        Ok((bytes.len() >= end).then_some(start..end))
    }

    /// Returns what is behind the length.
    fn address<'a>(&'a self, bytes: &'a [u8]) -> &'a [u8] {
        &bytes[LENGTH..][..self.address]
    }

    /// Puts the length and the address in front.
    fn write(&mut self, address: &[u8], payload: &[u8], out: &mut BytesMut) {
        // There is none that is longer.
        let Ok(length) = u16::try_from(payload.len()) else {
            return;
        };
        out.reserve(LENGTH + address.len() + payload.len());
        out.put_u16(length);
        out.put_slice(address);
        out.put_slice(payload);
    }
}

#[cfg(test)]
mod tests {
    use wormway_testing::garbled;

    use super::*;

    /// Addresses of every kind, as SOCKS5 writes them.
    const ADDRESSES: [&[u8]; 3] = [
        &[1, 192, 0, 2, 1, 0, 53],
        b"\x03\x07nas.lan\x01\xbb",
        &[
            4, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0xbb,
        ],
    ];

    /// Datagrams of any length are read the way they were written, as soon as all of one is there.
    #[test]
    fn keeps_datagrams_apart() {
        let sent = ADDRESSES.iter().flat_map(|address| {
            [0, 1, 1200, 65_535].map(|length| (*address, vec![address[0]; length]))
        });
        let sent: Vec<_> = sent.collect();
        let (mut frames, mut bytes) = (Frames::default(), BytesMut::new());
        for (address, payload) in &sent {
            frames.write(address, payload, &mut bytes);
        }
        let mut left = &bytes[..];
        for (address, payload) in &sent {
            let found = frames.find(left).unwrap().expect("a datagram");
            assert_eq!(frames.address(left), *address);
            assert!(left[found.clone()] == payload[..]);
            for short in [0, 1, 2, 3, 5, found.end - 1] {
                let short = short.min(found.end - 1);
                assert_eq!(Frames::default().find(&left[..short]), Ok(None), "{short}");
            }
            left = &left[found.end..];
        }
        assert!(left.is_empty());
        // What no datagram can hold is none.
        let length = bytes.len();
        frames.write(ADDRESSES[0], &[0; 65_536], &mut bytes);
        assert_eq!(bytes.len(), length);
    }

    /// Whatever comes instead, nobody looks for more than there is.
    #[test]
    fn takes_no_nonsense() {
        assert_eq!(Frames::default().find(&[0, 1, 9, 0]), Err(Over));
        let sound = ADDRESSES.map(|address| {
            let mut bytes = BytesMut::new();
            Frames::default().write(address, b"question", &mut bytes);
            bytes.to_vec()
        });
        for bytes in garbled(&sound, 5000) {
            let mut frames = Frames::default();
            if let Ok(Some(found)) = frames.find(&bytes) {
                assert!(
                    found.end <= bytes.len() && found.start == 2 + frames.address(&bytes).len()
                );
            }
        }
    }
}
