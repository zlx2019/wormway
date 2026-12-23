//! Salamander, which hides what datagrams are: each one is mixed with a hash of a password and of
//! some random bytes, which go in front of it. To everyone else, all of them are noise.

use std::fmt;

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};

/// How many random bytes there are in front of a datagram.
const SALT: usize = 8;

/// Hides datagrams behind a password.
#[derive(Clone)]
pub struct Salamander {
    /// The hash, once it has taken the password in.
    begun: Blake2b<U32>,
}

impl Salamander {
    /// How many bytes longer it makes a datagram.
    pub const OVERHEAD: usize = SALT;
    /// The fewest bytes of a password that everyone else takes.
    pub const SHORTEST: usize = 4;

    /// Hides datagrams behind `password`, which the other side needs as well.
    pub fn new(password: &[u8]) -> Self {
        Self {
            begun: Blake2b::new_with_prefix(password),
        }
    }

    /// Adds what `datagram` looks like on its way at the end of `out`.
    pub fn seal(&self, datagram: &[u8], out: &mut Vec<u8>) {
        // They only have to differ: the datagrams are encrypted already.
        let salt = fastrand::u64(..).to_ne_bytes();
        out.reserve(SALT + datagram.len());
        out.extend_from_slice(&salt);
        let start = out.len();
        out.extend_from_slice(datagram);
        self.mix(&salt, &mut out[start..]);
    }

    /// Undoes [`Salamander::seal`] in place, and returns the datagram, or `None` if there is none.
    /// Whether it makes any sense is not known here.
    pub fn open<'a>(&self, sealed: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let (salt, datagram) = sealed.split_first_chunk_mut::<SALT>()?;
        if datagram.is_empty() {
            return None;
        }
        self.mix(salt, datagram);
        Some(datagram)
    }

    /// Mixes `bytes` with the hash that goes with `salt`, over and over. Doing so twice changes
    /// nothing.
    fn mix(&self, salt: &[u8; SALT], bytes: &mut [u8]) {
        let hash: [u8; 32] = self.begun.clone().chain_update(salt).finalize().into();
        for chunk in bytes.chunks_mut(hash.len()) {
            for (byte, other) in chunk.iter_mut().zip(&hash) {
                *byte ^= other;
            }
        }
    }
}

impl fmt::Debug for Salamander {
    /// Keeps the password to itself.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Salamander").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Datagrams of any length come out as they went in, look different every time, and mean
    /// nothing with another password.
    #[test]
    fn hides_datagrams() {
        let (ours, others) = (Salamander::new(b"password"), Salamander::new(b"passwort"));
        for length in [1, 31, 32, 33, 1452] {
            let datagram: Vec<u8> = (0..length).map(|at| (at % 251) as u8).collect();
            let (mut sealed, mut again) = (b"front".to_vec(), Vec::new());
            ours.seal(&datagram, &mut sealed);
            ours.seal(&datagram, &mut again);
            assert_eq!(&sealed[..5], b"front");
            let sealed = &mut sealed[5..];
            assert_eq!(sealed.len(), Salamander::OVERHEAD + length);
            // A single byte may well look the same.
            if length > 1 {
                assert_ne!(sealed, again);
                assert_ne!(sealed[SALT..], datagram);
                assert_ne!(others.open(&mut again).unwrap(), datagram);
            }
            assert_eq!(ours.open(sealed).unwrap(), datagram);
        }
        for length in 0..=SALT {
            assert_eq!(ours.open(&mut vec![0; length]), None, "{length}");
        }
    }

    /// The hash is that of the password and the salt behind it, as with every other program:
    /// `hashlib.blake2b(b"password" + bytes(range(8)), digest_size=32)` in Python.
    #[test]
    fn mixes_as_others_do() {
        let mut sealed = [0; SALT + 40];
        for (at, byte) in sealed.iter_mut().take(SALT).enumerate() {
            *byte = at as u8;
        }
        let opened = Salamander::new(b"password").open(&mut sealed).unwrap();
        let hash = [HASH, HASH].concat();
        assert_eq!(opened, &hash[..40]);
    }

    /// See above.
    const HASH: [u8; 32] = [
        0xb1, 0x86, 0x36, 0x44, 0x8f, 0x2d, 0x59, 0x60, 0xab, 0xcc, 0xa2, 0x38, 0x0a, 0x00, 0x79,
        0x19, 0x33, 0xf8, 0x6e, 0xde, 0xb2, 0xac, 0x10, 0x2f, 0x29, 0xe3, 0xb2, 0xd1, 0x71, 0xf4,
        0x16, 0x3c,
    ];
}
