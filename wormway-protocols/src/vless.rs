//! VLESS: over TLS, a client starts with its UUID, and says where it wants to go. Whatever starts
//! otherwise is for the web server that the server looks like.
//!
//! What goes to the client starts with a short header, see [`answering`]. Clients that send
//! datagrams have each one behind its length if all of them go to the same destination. Most
//! clients send them to several over one connection, though, in the frames of a protocol that
//! shares a connection for many, known as Mux.Cool, or as XUDP if it is for datagrams only.

use std::io::{self, IoSlice};
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wormway_core::config::Uuid;

use crate::address;
use crate::destination::Destination;
use crate::framing::{self, Framing, Over};
use crate::led::Led;

/// The only version of the protocol.
const VERSION: u8 = 0;
/// What goes in front of everything that a client gets: the version, and no further settings.
const ANSWER: [u8; 2] = [VERSION, 0];

/// The command that asks for a connection.
const CONNECT: u8 = 1;
/// The command that announces datagrams for one destination.
const DATAGRAMS: u8 = 2;
/// The command that announces frames, for any number of destinations.
const FRAMES: u8 = 3;

/// The kind of IPv4 addresses.
const IPV4: u8 = 1;
/// The kind of names, which have their length in front.
const NAME: u8 = 2;
/// The kind of IPv6 addresses.
const IPV6: u8 = 3;

/// Returns the UUID that stands for `text`, as the clients take it that have such a text for their
/// UUID: the one that it is, or one of version 5 that is made from it.
pub fn uuid_of(text: &str) -> Uuid {
    text.parse().unwrap_or_else(|_| {
        // The namespace is the UUID that is all zero.
        let mut hash = digest::Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        hash.update(&[0; 16]);
        hash.update(text.as_bytes());
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&hash.finish().as_ref()[..16]);
        bytes[6] = bytes[6] & 0x0f | 0x50;
        bytes[8] = bytes[8] & 0x3f | 0x80;
        bytes.into()
    })
}

/// What a client starts with.
#[derive(Debug, PartialEq, Eq)]
pub enum Opening<'a> {
    /// The UUID of somebody, and what comes after it.
    Uuid(Uuid, &'a [u8]),
    /// Something else.
    Other,
    /// Too little to tell.
    More,
}

impl<'a> Opening<'a> {
    /// Looks at the first `bytes` of a client.
    pub fn read(bytes: &'a [u8]) -> Self {
        let Some((version, rest)) = bytes.split_first() else {
            return Self::More;
        };
        if *version != VERSION {
            return Self::Other;
        }
        match rest.split_first_chunk() {
            Some((uuid, rest)) => Self::Uuid(Uuid::from(*uuid), rest),
            None => Self::More,
        }
    }
}

/// What a client asks for after its UUID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// A connection to this destination.
    Connect(Destination),
    /// To send datagrams to this destination, see [`Frames::of_one`].
    Datagrams(Destination),
    /// To send datagrams to several, see [`Frames::of_many`].
    Associate,
}

/// Why a client does not get what it asks for, before anybody has looked at what that is.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// It makes no sense.
    #[error("malformed request")]
    Malformed,
    /// It wants the bytes of the connection to have this shape.
    #[error("the client asks for flow {0:?}, which there is none of here")]
    Flow(String),
    /// It wants to have several connections over one.
    #[error("the client shares its connection for several (mux), which it cannot do here")]
    Shared,
}

/// Returns `value` if it is there, or says that there are too few bytes so far.
macro_rules! there {
    ($value:expr) => {
        match $value {
            Some(value) => value,
            None => return Ok(None),
        }
    };
}

impl Request {
    /// Reads what a client asks for from `bytes`, and returns it with the number of bytes that it
    /// takes, or `None` if there are too few so far.
    pub fn read(bytes: &[u8]) -> Result<Option<(Self, usize)>, Problem> {
        let (length, rest) = there!(bytes.split_first());
        let (settings, rest) = there!(rest.split_at_checked(usize::from(*length)));
        let (command, rest) = there!(rest.split_first());
        if let Some(flow) = flow(settings)? {
            return Err(Problem::Flow(flow));
        }
        let taken = bytes.len() - rest.len();
        if *command == FRAMES {
            return first_frame(rest).map(|frame| frame.map(|()| (Self::Associate, taken)));
        }
        if !matches!(*command, CONNECT | DATAGRAMS) {
            return Err(Problem::Malformed);
        }
        let length = there!(length_of(rest).map_err(|Over| Problem::Malformed)?);
        let (written, _) = there!(rest.split_at_checked(length));
        let mut address = Vec::with_capacity(length);
        to_socks(written, &mut address);
        let destination = address::read(&address).ok_or(Problem::Malformed)?;
        let request = match *command {
            CONNECT => Self::Connect(destination),
            _ => Self::Datagrams(destination),
        };
        Ok(Some((request, taken + length)))
    }

    /// Writes the request of a client with this `uuid`.
    pub fn write(&self, uuid: &Uuid) -> Vec<u8> {
        let mut out = vec![VERSION];
        out.extend_from_slice(uuid.bytes());
        // No settings.
        out.push(0);
        let (command, destination) = match self {
            Self::Connect(destination) => (CONNECT, destination),
            Self::Datagrams(destination) => (DATAGRAMS, destination),
            Self::Associate => {
                out.push(FRAMES);
                return out;
            }
        };
        out.push(command);
        from_socks(&address::write(destination), &mut out);
        out
    }
}

/// Returns the flow that the `settings` of a request ask for, if it is one in particular. They are
/// a message of Protocol Buffers, whose first field that is.
fn flow(settings: &[u8]) -> Result<Option<String>, Problem> {
    match settings {
        [] => Ok(None),
        // A text that has fewer than 128 bytes.
        [0x0a, length @ 0..=0x7f, rest @ ..] => {
            let text = rest.get(..usize::from(*length)).ok_or(Problem::Malformed)?;
            let text = String::from_utf8_lossy(text).into_owned();
            Ok(Some(text).filter(|text| !text.is_empty()))
        }
        // Whatever else there is does not change the bytes after it.
        _ => Ok(None),
    }
}

/// Checks that the first frame of a client, which `bytes` start with, is about datagrams. Returns
/// `None` if there are too few so far.
fn first_frame(bytes: &[u8]) -> Result<Option<()>, Problem> {
    let ([_, _, _, _, status, _, transport], _) = there!(bytes.split_first_chunk());
    match (*status, *transport) {
        (NEW, OVER_UDP) => Ok(Some(())),
        (NEW, _) => Err(Problem::Shared),
        _ => Err(Problem::Malformed),
    }
}

/// Puts what a client gets in front of the first bytes that go to it over `stream`.
pub fn answering<S>(stream: S) -> Led<S> {
    Led::new(Bytes::from_static(&ANSWER), stream)
}

/// Asks for `request` over `stream`, as a client with this `uuid`. That leaves with the first bytes
/// that are written, or when everything has to.
pub fn ask<S>(stream: S, uuid: &Uuid, request: &Request) -> Answered<Led<S>> {
    Answered {
        stream: Led::new(request.write(uuid).into(), stream),
        missing: Missing::Version,
    }
}

/// A connection to a server, without what that puts in front of everything else.
#[derive(Debug)]
pub struct Answered<S> {
    /// The connection.
    stream: S,
    /// What is missing of the answer.
    missing: Missing,
}

/// What a client still waits for before the first byte from the destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Missing {
    /// The whole answer, which starts with the version.
    Version,
    /// What comes after the version: how many bytes of settings there are.
    Length,
    /// This many bytes of settings, which mean nothing to clients that asked for none.
    Settings(u8),
}

impl Missing {
    /// Nothing.
    const NOTHING: Self = Self::Settings(0);

    /// Takes what is missing from the front of `bytes`, and returns how much that is.
    fn take(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut taken = 0;
        while let (true, Some(byte)) = (*self != Self::NOTHING, bytes.get(taken)) {
            *self = match *self {
                Self::Version if *byte != VERSION => {
                    let problem = "the server does not answer with VLESS";
                    return Err(io::Error::new(io::ErrorKind::InvalidData, problem));
                }
                Self::Version => Self::Length,
                Self::Length => Self::Settings(*byte),
                Self::Settings(count) => Self::Settings(count - 1),
            };
            taken += 1;
        }
        Ok(taken)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Answered<S> {
    /// Reads from the connection, and leaves the answer out.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let start = buffer.filled().len();
        loop {
            let result = ready!(Pin::new(&mut this.stream).poll_read(cx, buffer));
            if this.missing == Missing::NOTHING || buffer.capacity() == start {
                return Poll::Ready(result);
            }
            // TLS that ends without saying so is an end like others.
            if let Err(error) = result
                && error.kind() != io::ErrorKind::UnexpectedEof
            {
                return Poll::Ready(Err(error));
            }
            let read = &mut buffer.filled_mut()[start..];
            if read.is_empty() {
                let problem = "the server has left without an answer";
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    problem,
                )));
            }
            let taken = this.missing.take(read);
            let left = read.len() - *taken.as_ref().unwrap_or(&read.len());
            read.copy_within(read.len() - left.., 0);
            // Nothing may be left behind with an error.
            buffer.set_filled(start + left);
            taken?;
            if left > 0 {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Answered<S> {
    /// Writes to the connection.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    /// Writes several pieces to the connection.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bytes)
    }

    /// Whether the connection takes several pieces at once.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    /// Flushes the connection.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// Finishes writing to the connection.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// The status of a frame that starts something.
const NEW: u8 = 1;
/// The status of one that goes on with it.
const KEEP: u8 = 2;
/// The status of one that keeps the connection alive.
const KEEP_ALIVE: u8 = 4;
/// The option of frames with something in them.
const WITH_DATA: u8 = 1;
/// What goes to a destination over UDP.
const OVER_UDP: u8 = 2;

/// How the datagrams on a connection are told apart.
pub struct Frames {
    /// Where the last one goes, or where it comes from.
    address: Vec<u8>,
    /// What the frames are like, if each datagram is in one.
    kind: Option<Kind>,
}

/// What the frames of datagrams are like.
struct Kind {
    /// The number of what they belong to, which there is only one of.
    id: [u8; 2],
    /// The status of the next one to write.
    status: u8,
}

impl Frames {
    /// Each datagram is behind its length, and all of them go to `destination`.
    pub fn of_one(destination: &Destination) -> Self {
        Self {
            address: address::write(destination),
            kind: None,
        }
    }

    /// Each datagram is in a frame, for wherever that says. This is the side of the server.
    pub fn of_many() -> Self {
        Self::with_status(KEEP)
    }

    /// As [`Frames::of_many`], for the side of the client.
    pub fn to_many() -> Self {
        Self::with_status(NEW)
    }

    /// Each datagram is in a frame, the first one in one with this `status`.
    fn with_status(status: u8) -> Self {
        let id = [0; 2];
        Self {
            address: Vec::new(),
            kind: Some(Kind { id, status }),
        }
    }

    /// Reads the frame that `bytes` start with. Returns where its content is, and whether that is a
    /// datagram, or `None` if not all of it is there so far.
    fn frame(&mut self, bytes: &[u8]) -> Result<Option<(Range<usize>, bool)>, Over> {
        let ([high, low], rest) = there!(bytes.split_first_chunk());
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        let (about, rest) = there!(rest.split_at_checked(length));
        let ([one, two, status, option], about) = about.split_first_chunk().ok_or(Over)?;
        let has_data = option & WITH_DATA != 0;
        match *status {
            NEW => {
                if let Some(kind) = &mut self.kind {
                    kind.id = [*one, *two];
                }
                self.follow(about)?;
            }
            // Without an address, it goes where the last one went.
            KEEP if about.is_empty() => {}
            KEEP => self.follow(about)?,
            KEEP_ALIVE => {}
            // The last one, or something that makes no sense.
            _ => return Err(Over),
        }
        let start = 2 + length;
        if !has_data {
            return Ok(Some((start..start, false)));
        }
        let ([high, low], rest) = there!(rest.split_first_chunk());
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        let start = start + 2;
        let found = (start..start + length, *status != KEEP_ALIVE);
        Ok((rest.len() >= length).then_some(found))
    }

    /// Takes the address from what a frame says `about` its datagram.
    fn follow(&mut self, about: &[u8]) -> Result<(), Over> {
        let (transport, written) = about.split_first().ok_or(Over)?;
        if *transport != OVER_UDP {
            return Err(Over);
        }
        let length = length_of(written)?.ok_or(Over)?;
        let written = written.get(..length).ok_or(Over)?;
        self.address.clear();
        to_socks(written, &mut self.address);
        Ok(())
    }
}

impl Framing for Frames {
    /// Skips the frames without a datagram.
    fn find(&mut self, bytes: &[u8]) -> Result<Option<Range<usize>>, Over> {
        if self.kind.is_none() {
            let ([high, low], rest) = there!(bytes.split_first_chunk());
            let length = usize::from(u16::from_be_bytes([*high, *low]));
            return Ok((rest.len() >= length).then_some(2..2 + length));
        }
        let mut start = 0;
        loop {
            let (found, is_datagram) = there!(self.frame(&bytes[start..])?);
            if is_datagram {
                return Ok(Some(start + found.start..start + found.end));
            }
            start += found.end;
        }
    }

    /// Returns what the last frame said, or the only destination.
    fn address<'a>(&'a self, _: &'a [u8]) -> &'a [u8] {
        &self.address
    }

    /// Puts the length in front, or what else a frame has. If there is only one destination, whatever
    /// comes back is taken for its answer.
    fn write(&mut self, address: &[u8], payload: &[u8], out: &mut BytesMut) {
        // That of a frame, which is the longer one.
        let front = 7 + address.len() + 2;
        let Some(length) = framing::length_of(payload, front) else {
            return;
        };
        out.reserve(front + payload.len());
        if let Some(kind) = &mut self.kind {
            let start = out.len();
            // The length of this is not known yet.
            out.put_slice(&[
                0,
                0,
                kind.id[0],
                kind.id[1],
                kind.status,
                WITH_DATA,
                OVER_UDP,
            ]);
            from_socks(address, out);
            let about = u16::try_from(out.len() - start - 2).unwrap_or_default();
            out[start..start + 2].copy_from_slice(&about.to_be_bytes());
            kind.status = KEEP;
        }
        out.put_u16(length);
        out.put_slice(payload);
    }
}

/// Returns how long the destination is that `bytes` start with, or `None` if there are too few so
/// far.
fn length_of(bytes: &[u8]) -> Result<Option<usize>, Over> {
    match bytes {
        [_, _, IPV4, ..] => Ok(Some(2 + 1 + 4)),
        [_, _, NAME, length, ..] => Ok(Some(2 + 1 + 1 + usize::from(*length))),
        [_, _, IPV6, ..] => Ok(Some(2 + 1 + 16)),
        [_, _, NAME] | [] | [_] | [_, _] => Ok(None),
        _ => Err(Over),
    }
}

/// Writes the destination that is `written` as this protocol does it, as long as [`length_of`]
/// says, in the form of SOCKS5 at the end of `out`: the port moves behind the host.
fn to_socks(written: &[u8], out: &mut Vec<u8>) {
    if let [high, low, kind, host @ ..] = written {
        out.push(match *kind {
            NAME => address::NAME,
            IPV6 => address::IPV6,
            _ => address::IPV4,
        });
        out.extend_from_slice(host);
        out.extend_from_slice(&[*high, *low]);
    }
}

/// Writes the destination that is `written` in the form of SOCKS5 as this protocol does it, at the
/// end of `out`.
fn from_socks(written: &[u8], out: &mut impl BufMut) {
    if let [kind, host @ .., high, low] = written {
        let kind = match *kind {
            address::NAME => NAME,
            address::IPV6 => IPV6,
            _ => IPV4,
        };
        out.put_slice(&[*high, *low, kind]);
        out.put_slice(host);
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use wormway_testing::garbled;

    use super::*;
    use crate::destination::Host;

    /// The UUID of the client in most tests, which stands for `correct horse`.
    const UUID: &str = "118a2e53-8afe-5e8d-9408-345492c700f1";

    /// Where a client wants to go.
    fn destination(host: &str, port: u16) -> Destination {
        Destination::new(Host::parse(host).unwrap(), port).unwrap()
    }

    /// Returns the bytes that `digits` stand for.
    fn bytes(digits: &str) -> Vec<u8> {
        let (pairs, _) = digits.as_bytes().as_chunks::<2>();
        let byte = |pair: &[u8; 2]| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16);
        pairs.iter().map(|pair| byte(pair).unwrap()).collect()
    }

    /// Texts stand for the same UUIDs as with other programs, among them `uuid5` of Python.
    #[test]
    fn makes_uuids_of_texts() {
        for (text, uuid) in [
            ("correct horse", UUID),
            ("example", "feb54431-301b-52bb-a6dd-e1e93e81bb9e"),
            ("一段文字", "b453da7e-0ad5-5f74-8ce0-bfcbc0776610"),
            (UUID, UUID),
        ] {
            assert_eq!(uuid_of(text).to_string(), uuid, "{text}");
        }
    }

    /// Requests are read the way that they were written, once all of them is there, and told from
    /// what else a client may start with.
    #[test]
    fn reads_and_writes_requests() {
        let uuid = uuid_of(UUID);
        for (request, more) in [
            (Request::Connect(destination("site.test", 443)), &b""[..]),
            (Request::Connect(destination("192.0.2.1", 80)), b""),
            (Request::Datagrams(destination("2001:db8::1", 53)), b""),
            // What they look like shows only in the first frame.
            (Request::Associate, &[0, 20, 0, 0, NEW, WITH_DATA, OVER_UDP]),
        ] {
            let written = request.write(&uuid);
            let sent = [&written[..], more].concat();
            for length in 0..17 {
                assert_eq!(Opening::read(&sent[..length]), Opening::More, "{length}");
            }
            for length in 17..sent.len() {
                let Opening::Uuid(shown, rest) = Opening::read(&sent[..length]) else {
                    panic!("no UUID");
                };
                assert_eq!(shown, uuid);
                assert_eq!(Request::read(rest), Ok(None), "{length}");
            }
            let taken = written.len() - 17;
            let sent = [&sent[17..], b"more"].concat();
            assert_eq!(Request::read(&sent), Ok(Some((request, taken))));
        }
        assert_eq!(Opening::read(b"GET / HTTP/1.1\r\n"), Opening::Other);
        assert_eq!(Opening::read(&[1; 40]), Opening::Other);
    }

    /// What there is none of here is told by name, so that somebody can turn it off.
    #[test]
    fn tells_what_it_cannot_do() {
        for (request, problem) in [
            // No such command, kind of address and port.
            (&[0, 4, 1, 187, 1, 1, 1, 1, 1][..], Problem::Malformed),
            (&[0, CONNECT, 1, 187, 9, 1], Problem::Malformed),
            (&[0, CONNECT, 0, 0, IPV4, 1, 1, 1, 1], Problem::Malformed),
            // A frame that goes on with something, and one for a connection.
            (&[0, FRAMES, 0, 4, 0, 0, KEEP, 1, 2], Problem::Malformed),
            (&[0, FRAMES, 0, 12, 0, 1, NEW, 1, 1], Problem::Shared),
            (b"\x04\x0a\x02ab\x01", Problem::Flow("ab".to_owned())),
            (b"\x03\x0a\x09a\x01", Problem::Malformed),
        ] {
            assert_eq!(Request::read(request), Err(problem), "{request:?}");
        }
        // Settings that change nothing.
        for settings in [&b"\x02\x0a\x00"[..], b"\x03\x12\x01a"] {
            let request = [settings, &[CONNECT, 0, 80, IPV4, 1, 1, 1, 1]].concat();
            let wish = Request::Connect(destination("1.1.1.1", 80));
            assert_eq!(Request::read(&request), Ok(Some((wish, request.len()))));
        }
    }

    /// What mihomo 1.19.4 sends with this UUID: a request for site.test:443 with `hello` behind it,
    /// and a datagram for 192.0.2.9:443 with `question` in it.
    #[test]
    fn understands_another_client() {
        let start = "00118a2e538afe5e8d9408345492c700f100";
        let requests = ["0101bb0209736974652e746573", "03"];
        let [connect, associate] = requests.map(|request| {
            let rest = match request {
                "03" => {
                    "0014000001010201bb01c00002097b17dc6ae837209000087175657374696f6e".to_owned()
                }
                _ => "7468656c6c6f".to_owned(),
            };
            let sent = bytes(&[start, request, &rest].concat());
            let Opening::Uuid(uuid, asked) = Opening::read(&sent) else {
                panic!("no UUID");
            };
            assert_eq!(uuid.to_string(), UUID);
            let (request, length) = Request::read(asked).unwrap().unwrap();
            (request, asked[length..].to_vec())
        });
        assert_eq!(connect.0, Request::Connect(destination("site.test", 443)));
        assert_eq!(connect.1, b"hello");
        assert_eq!(associate.0, Request::Associate);
        let mut frames = Frames::of_many();
        let found = frames.find(&associate.1).unwrap().unwrap();
        let to = address::read(frames.address(&associate.1)).unwrap();
        assert_eq!(to.to_string(), "192.0.2.9:443");
        assert_eq!(&associate.1[found], b"question");
        assert_eq!(frames.kind.unwrap().id, [0, 0]);
    }

    /// Datagrams for one destination are split by their lengths.
    #[test]
    fn reads_and_writes_datagrams_for_one() {
        let to = destination("site.test", 53);
        let (mut frames, mut bytes) = (Frames::of_one(&to), BytesMut::new());
        let from = address::write(&destination("192.0.2.1", 53));
        for payload in [&b"one"[..], b"", &[7; 1400]] {
            frames.write(&from, payload, &mut bytes);
        }
        let mut rest = &bytes[..];
        for payload in [&b"one"[..], b"", &[7; 1400]] {
            for length in 0..2 + payload.len() {
                assert_eq!(frames.find(&rest[..length]), Ok(None), "{length}");
            }
            let found = frames.find(rest).unwrap().unwrap();
            assert_eq!(frames.address(rest), address::write(&to));
            assert_eq!(rest[found.clone()], *payload);
            rest = &rest[found.end..];
        }
        assert_eq!(rest, b"");
        let before = bytes.len();
        assert_eq!(before, 2 + 3 + 2 + 2 + 1400);
        for length in [8193 - 7 - from.len() - 2, 0x10000] {
            frames.write(&from, &vec![0; length], &mut bytes);
            assert_eq!(bytes.len(), before, "{length}");
        }
        frames.write(&from, &vec![0; 8192 - 7 - from.len() - 2], &mut bytes);
        assert!(bytes.len() > before);
    }

    /// Datagrams in frames go where those say, or where the last one went, and frames without any
    /// are skipped.
    #[test]
    fn reads_frames() {
        let new = [
            &[0, 13, 0, 7, NEW, 1, OVER_UDP, 0, 53, NAME, 4],
            &b"host"[..],
        ]
        .concat();
        let sent = [
            &new[..],
            &[0, 1, b'a'],
            &[0, 4, 0, 7, KEEP, 1, 0, 1, b'b'],
            &[0, 4, 0, 7, KEEP_ALIVE, 0],
            &[0, 4, 0, 7, KEEP_ALIVE, 1, 0, 2, b'x', b'x'],
            &[0, 4, 0, 7, KEEP, 0],
            // With more about it than anybody knows.
            &[0, 14, 0, 7, KEEP, 1, OVER_UDP, 0, 80, IPV4, 1, 2, 3, 4],
            &[9, 9, 0, 1, b'c'],
            &[0, 4, 0, 7, 3, 0],
        ]
        .concat();
        let mut frames = Frames::of_many();
        let mut start = 0;
        for (to, payload) in [("host:53", b'a'), ("host:53", b'b'), ("1.2.3.4:80", b'c')] {
            let mut length = 0;
            let found = loop {
                match frames.find(&sent[start..start + length]).unwrap() {
                    Some(found) => break found,
                    None => length += 1,
                }
            };
            assert_eq!(length, found.end);
            let address = address::read(frames.address(&[])).unwrap();
            assert_eq!(address.to_string(), to);
            assert_eq!(sent[start + found.start..start + found.end], [payload]);
            start += found.end;
        }
        assert_eq!(frames.find(&sent[start..]), Err(Over));
        assert_eq!(frames.kind.unwrap().id, [0, 7]);
        for broken in [
            &[0, 3, 0, 0, KEEP][..],
            &[0, 5, 0, 0, KEEP, 1, 1],
            &[0, 8, 0, 0, NEW, 1, OVER_UDP, 0, 53, IPV4],
            &[0, 8, 0, 0, NEW, 1, OVER_UDP, 0, 53, 9],
        ] {
            assert_eq!(Frames::of_many().find(broken), Err(Over), "{broken:?}");
        }
    }

    /// Frames are read the way that they were written, with the number that the client has chosen.
    #[test]
    fn writes_frames() {
        let (mut frames, mut bytes) = (Frames::of_many(), BytesMut::new());
        let hello = [0, 12, 0, 7, NEW, 1, OVER_UDP, 0, 53, IPV4, 1, 1, 1, 1, 0, 0];
        assert_eq!(frames.find(&hello), Ok(Some(16..16)));
        for host in ["192.0.2.1", "2001:db8::1", "site.test"] {
            let from = address::write(&destination(host, 443));
            frames.write(&from, b"answer", &mut bytes);
            assert_eq!(bytes[2..7], [0, 7, KEEP, WITH_DATA, OVER_UDP]);
            let found = frames.find(&bytes).unwrap().unwrap();
            assert_eq!(
                (frames.address(&bytes), found.end),
                (&from[..], bytes.len())
            );
            assert_eq!(bytes[found], *b"answer");
            bytes.clear();
        }
    }

    /// Clients start with the frame that a server wants to see first, and go on with others.
    #[test]
    fn starts_with_the_right_frame() {
        let (mut client, mut bytes) = (Frames::to_many(), BytesMut::new());
        let to = address::write(&destination("site.test", 443));
        for status in [NEW, KEEP, KEEP] {
            bytes.clear();
            client.write(&to, b"question", &mut bytes);
            assert_eq!(bytes[4], status);
            assert_eq!(first_frame(&bytes).is_ok(), status == NEW);
            let mut server = Frames::of_many();
            let found = server.find(&bytes).unwrap().unwrap();
            assert_eq!(
                (server.address(&[]), &bytes[found]),
                (&to[..], &b"question"[..])
            );
        }
    }

    /// Both sides of a connection understand each other: the first bytes have the request and the
    /// answer in front, however they are cut, and nobody gets to see those.
    #[tokio::test]
    async fn asks_and_answers() {
        let uuid = uuid_of(UUID);
        let request = Request::Connect(destination("site.test", 443));
        let (near, mut far) = duplex(1000);
        let mut client = ask(near, &uuid, &request);
        client.write_all(b"hello").await.unwrap();
        let mut sent = vec![0; request.write(&uuid).len() + 5];
        far.read_exact(&mut sent).await.unwrap();
        assert_eq!(sent, [&request.write(&uuid)[..], b"hello"].concat());
        let mut server = answering(far);
        server.write_all(b"world").await.unwrap();
        let mut got = [0; 5];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"world");

        // An answer with settings that nobody asked for, in every way that it can be cut.
        let answer = b"\0\x03abcworld";
        for cut in 1..answer.len() {
            for room in 1..8 {
                let (near, mut far) = duplex(1000);
                let mut client = ask(near, &uuid, &request);
                let talk = async {
                    far.write_all(&answer[..cut]).await.unwrap();
                    tokio::task::yield_now().await;
                    far.write_all(&answer[cut..]).await.unwrap();
                    drop(far);
                };
                let listen = async {
                    let (mut got, mut buffer) = (Vec::new(), vec![0; room]);
                    while let length @ 1.. = client.read(&mut buffer).await.unwrap() {
                        got.extend_from_slice(&buffer[..length]);
                    }
                    got
                };
                let ((), got) = tokio::join!(talk, listen);
                assert_eq!(got, b"world", "{cut} {room}");
            }
        }

        // Whoever has no room for anything learns nothing.
        let mut client = Answered {
            stream: &b""[..],
            missing: Missing::Version,
        };
        assert_eq!(client.read(&mut []).await.unwrap(), 0);

        for (answer, kind) in [
            (&b""[..], io::ErrorKind::ConnectionAborted),
            (b"\0\x03ab", io::ErrorKind::ConnectionAborted),
            (b"HTTP/1.1 400 Bad Request", io::ErrorKind::InvalidData),
        ] {
            let mut client = Answered {
                stream: answer,
                missing: Missing::Version,
            };
            let error = client.read_to_end(&mut Vec::new()).await.unwrap_err();
            assert_eq!(error.kind(), kind, "{answer:?}");
        }
    }

    /// Whatever comes in, what is read is where it says, and never more than there is.
    #[test]
    fn puts_up_with_anything() {
        let uuid = uuid_of(UUID);
        let frame = b"\0\x14\0\0\x01\x01\x02\x01\xbb\x01\xc0\0\x02\x09\x7b\x17\xdc\x6a\xe8\x37\x20\x90\0\x08question";
        let messages = [
            Request::Connect(destination("site.test", 443)).write(&uuid),
            Request::Datagrams(destination("2001:db8::1", 53)).write(&uuid),
            [&Request::Associate.write(&uuid)[..], frame].concat(),
            [&frame[..], &frame[..]].concat(),
        ];
        let mut read = 0;
        for bytes in garbled(&messages, 20_000) {
            if let Opening::Uuid(_, rest) = Opening::read(&bytes)
                && let Ok(Some((_, length))) = Request::read(rest)
            {
                assert!(length <= rest.len());
                read += 1;
            }
            let mut frames = Frames::of_many();
            let mut rest = &bytes[..];
            while let Ok(Some(found)) = frames.find(rest) {
                assert!(found.start <= found.end && found.end <= rest.len());
                rest = &rest[found.end..];
                read += 1;
            }
        }
        assert!(read > 1000, "{read}");
    }
}
