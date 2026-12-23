//! Trojan: over TLS, a client starts with a hash of its password, and then says where it wants to
//! go. Whatever starts otherwise is for the web server that the server looks like.
//!
//! After the request, a connection is as good as one to the destination. Clients that send
//! datagrams have each one behind its destination and its length, on the same connection, and
//! what comes back likewise.

use std::ops::Range;

use aws_lc_rs::digest::{SHA224, digest};
use bytes::{BufMut, BytesMut};

use crate::address;
use crate::destination::Destination;
use crate::framing::{self, Framing, Over};
use crate::led::Led;

/// What stands for a password: the digits of its SHA-224.
pub type PasswordHash = [u8; 56];
/// The end of a line.
const END: [u8; 2] = *b"\r\n";
/// The command that asks for a connection.
const CONNECT: u8 = 1;
/// The command that announces datagrams.
const ASSOCIATE: u8 = 3;

/// Returns what stands for `password`.
pub fn hash(password: &str) -> PasswordHash {
    let hash = digest(&SHA224, password.as_bytes());
    let mut digits = [0; 56];
    for (pair, byte) in digits.as_chunks_mut().0.iter_mut().zip(hash.as_ref()) {
        let digit = |value: u8| b"0123456789abcdef"[usize::from(value)];
        *pair = [digit(byte >> 4), digit(byte & 0xf)];
    }
    digits
}

/// What a client starts with.
#[derive(Debug, PartialEq, Eq)]
pub enum Opening<'a> {
    /// The hash of a password, and what comes after it.
    Password(&'a PasswordHash, &'a [u8]),
    /// Something else.
    Other,
    /// Too little to tell.
    More,
}

impl<'a> Opening<'a> {
    /// Looks at the first `bytes` of a client.
    pub fn read(bytes: &'a [u8]) -> Self {
        let digits = bytes.len().min(size_of::<PasswordHash>());
        let is_digit = |byte: &u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
        if !bytes[..digits].iter().all(is_digit) {
            return Self::Other;
        }
        let Some((hash, rest)) = bytes.split_first_chunk() else {
            return Self::More;
        };
        match rest {
            [b'\r', b'\n', rest @ ..] => Self::Password(hash, rest),
            [] | [b'\r'] => Self::More,
            _ => Self::Other,
        }
    }
}

/// Something that makes no sense.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("malformed")]
pub struct Malformed;

/// What a client asks for after its password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// A connection to this destination.
    Connect(Destination),
    /// To send datagrams.
    Associate,
}

impl Request {
    /// Reads what a client asks for from `bytes`, and returns it with the number of bytes that it
    /// takes, or `None` if there are too few so far.
    pub fn read(bytes: &[u8]) -> Result<Option<(Self, usize)>, Malformed> {
        let [command, rest @ ..] = bytes else {
            return Ok(None);
        };
        if !matches!(*command, CONNECT | ASSOCIATE) {
            return Err(Malformed);
        }
        let Some((written, rest)) = split_address(rest)? else {
            return Ok(None);
        };
        let Some((end, _)) = rest.split_first_chunk() else {
            return Ok(None);
        };
        if *end != END {
            return Err(Malformed);
        }
        let request = match *command {
            CONNECT => Self::Connect(address::read(written).ok_or(Malformed)?),
            // Where the client would like to send them says nothing yet.
            _ => Self::Associate,
        };
        Ok(Some((request, 1 + written.len() + END.len())))
    }

    /// Writes the request of a client with the password that `hash` stands for.
    pub fn write(&self, hash: &PasswordHash) -> Vec<u8> {
        match self {
            Self::Connect(destination) => request(hash, CONNECT, &address::write(destination)),
            // No destination in particular.
            Self::Associate => request(hash, ASSOCIATE, &[address::IPV4, 0, 0, 0, 0, 0, 0]),
        }
    }
}

/// Returns the request of a client with the password that `hash` stands for: `command`, about the
/// destination that is `written`.
fn request(hash: &PasswordHash, command: u8, written: &[u8]) -> Vec<u8> {
    [&hash[..], &END, &[command], written, &END].concat()
}

/// Asks for `request` over `stream`, as a client with the password that `hash` stands for. That
/// leaves with the first bytes that are written, or when everything has to. There is no answer: what
/// comes back is from the destination.
pub fn ask<S>(stream: S, hash: &PasswordHash, request: &Request) -> Led<S> {
    Led::new(request.write(hash).into(), stream)
}

/// What bytes start with, and the rest of them.
type Split<'a> = (&'a [u8], &'a [u8]);

/// Splits `bytes` behind the destination that they start with, or returns `None` if there are too
/// few of them so far.
fn split_address(bytes: &[u8]) -> Result<Option<Split<'_>>, Malformed> {
    match (address::length(bytes), bytes) {
        (Some(length), _) => Ok(bytes.split_at_checked(length)),
        (None, [] | [address::NAME]) => Ok(None),
        (None, _) => Err(Malformed),
    }
}

/// How the datagrams on a connection are told apart: each is behind its destination and its length.
#[derive(Default)]
pub struct Frames {
    /// What stands for the password of a client that has not asked for anything yet.
    asking: Option<Box<PasswordHash>>,
    /// How long the destination of the last one is.
    address: usize,
}

impl Frames {
    /// Those of a client with the password that `hash` stands for, whose request leaves with the
    /// first datagram. It is about the destination of that one: most servers do not care, but some
    /// send whatever comes there.
    pub fn asking(hash: PasswordHash) -> Self {
        Self {
            asking: Some(Box::new(hash)),
            address: 0,
        }
    }
}

impl Framing for Frames {
    /// Reads the destination and the length.
    fn find(&mut self, bytes: &[u8]) -> Result<Option<Range<usize>>, Over> {
        let Some((written, rest)) = split_address(bytes).map_err(|Malformed| Over)? else {
            return Ok(None);
        };
        let Some(([high, low, end @ ..], rest)) = rest.split_first_chunk::<4>() else {
            return Ok(None);
        };
        if *end != END {
            return Err(Over);
        }
        self.address = written.len();
        let start = written.len() + 4;
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        Ok((rest.len() >= length).then_some(start..start + length))
    }

    /// Returns what the datagram starts with.
    fn address<'a>(&'a self, bytes: &'a [u8]) -> &'a [u8] {
        &bytes[..self.address]
    }

    /// Puts the destination and the length in front.
    fn write(&mut self, address: &[u8], payload: &[u8], out: &mut BytesMut) {
        let front = address.len() + 4;
        let Some(length) = framing::length_of(payload, front) else {
            return;
        };
        if let Some(hash) = self.asking.take() {
            out.put_slice(&request(&hash, ASSOCIATE, address));
        }
        out.reserve(front + payload.len());
        out.put_slice(address);
        out.put_u16(length);
        out.put_slice(&END);
        out.put_slice(payload);
    }
}

#[cfg(test)]
mod tests {
    use wormway_testing::garbled;

    use super::*;
    use crate::destination::Host;

    /// The hash of `password` as `printf password | shasum -a 224` prints it.
    const HASH: &[u8; 56] = b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";

    /// Where a client wants to go.
    fn destination() -> Destination {
        Destination::new(Host::parse("site.test").unwrap(), 443).unwrap()
    }

    /// Passwords are told from whatever else a client may start with as soon as possible.
    #[test]
    fn tells_passwords_from_other_openings() {
        assert_eq!(&hash("password"), HASH);
        let line = [&HASH[..], b"\r\n\x01rest"].concat();
        assert_eq!(Opening::read(&line), Opening::Password(HASH, b"\x01rest"));
        for length in [0, 1, 20, 56, 57] {
            assert_eq!(Opening::read(&line[..length]), Opening::More, "{length}");
        }
        for other in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            b"abc GET",
            &[&HASH[..], b"\n"].concat(),
            &[&HASH[..], b"\r\r"].concat(),
            &HASH.to_ascii_uppercase(),
            &[&HASH[..], b"0\r\n"].concat(),
        ] {
            assert_eq!(Opening::read(other), Opening::Other, "{other:?}");
        }
    }

    /// Requests are read the way that they were written, once all of them is there.
    #[test]
    fn reads_and_writes_requests() {
        for request in [Request::Connect(destination()), Request::Associate] {
            let written = request.write(HASH);
            let Opening::Password(hash, rest) = Opening::read(&written) else {
                panic!("no password");
            };
            assert_eq!(hash, HASH);
            for length in 0..rest.len() {
                assert_eq!(Request::read(&rest[..length]), Ok(None), "{length}");
            }
            let more = [rest, b"more"].concat();
            assert_eq!(Request::read(&more), Ok(Some((request, rest.len()))));
        }
        for broken in [
            &b"\x02\x01\x7f\0\0\x01\0\x50\r\n"[..],
            b"\x01\x02",
            b"\x01\x01\x7f\0\0\x01\0\x50\n\n",
            b"\x01\x01\x7f\0\0\x01\0\0\r\n",
        ] {
            assert_eq!(Request::read(broken), Err(Malformed), "{broken:?}");
        }
    }

    /// Datagrams on a connection are split where one ends and the next one starts.
    #[test]
    fn reads_and_writes_datagrams() {
        let to = address::write(&destination());
        let (mut frames, mut bytes) = (Frames::default(), BytesMut::new());
        for payload in [&b"one"[..], b"", &[7; 1400]] {
            frames.write(&to, payload, &mut bytes);
        }
        let mut rest = &bytes[..];
        for payload in [&b"one"[..], b"", &[7; 1400]] {
            for length in 0..to.len() + 4 + payload.len() {
                assert_eq!(frames.find(&rest[..length]), Ok(None), "{length}");
            }
            let found = frames.find(rest).unwrap().unwrap();
            assert_eq!(frames.address(rest), to);
            assert_eq!(rest[found.clone()], *payload);
            rest = &rest[found.end..];
        }
        assert_eq!(frames.find(rest), Ok(None));
        for broken in [&b"\x05"[..], b"\x01\x7f\0\0\x01\0\x50\0\x01ab"] {
            assert_eq!(frames.find(broken), Err(Over), "{broken:?}");
        }
        let before = bytes.len();
        for length in [8193 - to.len() - 4, 0x10000] {
            frames.write(&to, &vec![0; length], &mut bytes);
            assert_eq!(bytes.len(), before, "{length}");
        }
        frames.write(&to, &vec![0; 8192 - to.len() - 4], &mut bytes);
        assert_eq!(bytes.len(), before + 8192);
    }

    /// The request of a client leaves with the first datagram that it can send, and is about the
    /// destination of that one.
    #[test]
    fn asks_with_the_first_datagram() {
        let to = address::write(&destination());
        let (mut frames, mut bytes) = (Frames::asking(*HASH), BytesMut::new());
        frames.write(&to, &[0; 10_000], &mut bytes);
        assert!(bytes.is_empty());
        frames.write(&to, b"one", &mut bytes);
        let another = [address::IPV4, 192, 0, 2, 1, 0, 53];
        frames.write(&another, b"two", &mut bytes);
        let Opening::Password(HASH, rest) = Opening::read(&bytes) else {
            panic!("no password");
        };
        assert_eq!(rest[..=to.len()], [&[ASSOCIATE], &to[..]].concat());
        let (request, length) = Request::read(rest).unwrap().unwrap();
        assert_eq!(request, Request::Associate);
        let mut rest = &rest[length..];
        let mut frames = Frames::default();
        for (address, payload) in [(&to[..], b"one"), (&another, b"two")] {
            let found = frames.find(rest).unwrap().unwrap();
            assert_eq!(frames.address(rest), address);
            assert_eq!(rest[found.clone()], *payload);
            rest = &rest[found.end..];
        }
        assert!(rest.is_empty());
    }

    /// Returns the bytes that `digits` stand for.
    fn bytes(digits: &str) -> Vec<u8> {
        let (pairs, _) = digits.as_bytes().as_chunks::<2>();
        let byte = |pair: &[u8; 2]| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16);
        pairs.iter().map(|pair| byte(pair).unwrap()).collect()
    }

    /// What mihomo 1.19.4 sends with this password: a request for site.test:443 with `hello`
    /// behind it, and a datagram for 192.0.2.9:443 with `question` in it.
    #[test]
    fn understands_another_client() {
        let password = "62653637386563623065316531336664306331343430393935663433323235\
                        636138336165623636373137653865613739306238363766320d0a";
        let requests = [
            ("010309736974652e7465737401bb0d0a", "68656c6c6f"),
            (
                "0301c000020901bb0d0a",
                "01c000020901bb00080d0a7175657374696f6e",
            ),
        ];
        let [connect, associate] = requests.map(|(request, rest)| {
            let sent = bytes(&[password, request, rest].concat());
            let Opening::Password(shown, asked) = Opening::read(&sent) else {
                panic!("no password");
            };
            assert_eq!(*shown, hash("correct horse"));
            let (request, length) = Request::read(asked).unwrap().unwrap();
            (request, asked[length..].to_vec())
        });
        assert_eq!(connect.0, Request::Connect(destination()));
        assert_eq!(connect.1, b"hello");
        assert_eq!(associate.0, Request::Associate);
        let mut frames = Frames::default();
        let found = frames.find(&associate.1).unwrap().unwrap();
        let to = address::read(frames.address(&associate.1)).unwrap();
        assert_eq!(to.to_string(), "192.0.2.9:443");
        assert_eq!(&associate.1[found], b"question");
    }

    /// Whatever comes in, what is read is where it says, and never more than there is.
    #[test]
    fn puts_up_with_anything() {
        let to = address::write(&destination());
        let (mut frames, mut datagrams) = (Frames::default(), BytesMut::new());
        frames.write(&to, b"payload", &mut datagrams);
        let messages = [
            Request::Connect(destination()).write(HASH),
            Request::Associate.write(HASH),
            datagrams.to_vec(),
        ];
        let mut read = 0;
        for bytes in garbled(&messages, 20_000) {
            if let Opening::Password(_, rest) = Opening::read(&bytes)
                && let Ok(Some((_, length))) = Request::read(rest)
            {
                assert!(length <= rest.len());
                read += 1;
            }
            if let Ok(Some(found)) = frames.find(&bytes) {
                assert!(frames.address(&bytes).len() < found.start);
                assert!(found.end <= bytes.len());
                read += 1;
            }
        }
        assert!(read > 1000, "{read}");
    }
}
