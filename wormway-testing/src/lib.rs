//! What the tests of several crates need: input for what reads bytes from strangers, messages with
//! changes that nobody would think of, and ports of their own. The messages are the same ones in every
//! run, so that a test that fails keeps failing.

mod ports;

pub use crate::ports::{closed_port, free_port};

/// Bytes that mean something to many formats.
const SPECIAL: &[u8] = b"\0\x01\x7f\x80\xff \r\n\t\"%&,-./0:;=?[]";
/// The most bytes that a change takes away, repeats or puts in.
const PIECE: usize = 12;
/// The most changes that a message gets.
const CHANGES: usize = 4;

/// Returns `count` messages: those of `messages` as they are, then ones with some changes each, and
/// now and then one that is nothing but random bytes.
pub fn garbled<M: AsRef<[u8]>>(messages: &[M], count: usize) -> impl Iterator<Item = Vec<u8>> {
    let mut random = Random(0x5EED);
    (0..count).map(move |index| match messages.get(index) {
        Some(message) => message.as_ref().to_vec(),
        None if messages.is_empty() || index % 16 == 0 => {
            let length = random.below(64);
            random.bytes(length)
        }
        None => random.garble(messages),
    })
}

/// Random numbers, the same ones in every run: xorshift64*.
struct Random(u64);

impl Random {
    /// Returns the next number below `limit`, or 0 if there is none.
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        // The high bits are the better ones.
        let number = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32;
        number as usize % limit.max(1)
    }

    /// Returns `length` bytes, half of them special ones.
    fn bytes(&mut self, length: usize) -> Vec<u8> {
        let mut byte = || match self.below(2) {
            0 => SPECIAL[self.below(SPECIAL.len())],
            _ => self.below(256) as u8,
        };
        (0..length).map(|_| byte()).collect()
    }

    /// Returns a copy of one of `messages` with some changes.
    fn garble<M: AsRef<[u8]>>(&mut self, messages: &[M]) -> Vec<u8> {
        let mut message = messages[self.below(messages.len())].as_ref().to_vec();
        // Few more often than many, which leave nothing to go on with.
        let more = self.below(CHANGES).min(self.below(CHANGES));
        for _ in 0..=more {
            let start = self.below(message.len() + 1);
            let end = message.len().min(start + 1 + self.below(PIECE));
            match self.below(6) {
                0 => message.truncate(start),
                1 => drop(message.drain(start..end)),
                2 => {
                    let piece = message[start..end].to_vec();
                    message.splice(start..start, piece);
                }
                3 => {
                    // What another message has there.
                    let other = messages[self.below(messages.len())].as_ref();
                    let piece = other.get(start..).unwrap_or_default().to_vec();
                    message.splice(start.., piece);
                }
                4 => {
                    let length = 1 + self.below(PIECE);
                    let piece = self.bytes(length);
                    message.splice(start..start, piece);
                }
                _ => {
                    let piece = self.bytes(end - start);
                    message.splice(start..end, piece);
                }
            }
        }
        message
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// The messages come first, then many others, which are the same ones every time.
    #[test]
    fn garbles_messages() {
        let messages = [&b"GET / HTTP/1.1"[..], b"hello"];
        let garble = || garbled(&messages, 1000).collect::<Vec<_>>();
        let garbled = garble();
        assert_eq!(garbled[..2], messages);
        assert_eq!(garbled, garble());
        let different: HashSet<&Vec<u8>> = garbled.iter().collect();
        assert!(different.len() > 500, "{}", different.len());
        let longer = garbled.iter().filter(|message| message.len() > 14).count();
        assert!((100..900).contains(&longer), "{longer}");
    }

    /// Without any message, there are random bytes.
    #[test]
    fn makes_random_bytes() {
        let none: [&[u8]; 0] = [];
        let made: HashSet<Vec<u8>> = garbled(&none, 100).collect();
        assert!(made.len() > 80, "{}", made.len());
    }
}
