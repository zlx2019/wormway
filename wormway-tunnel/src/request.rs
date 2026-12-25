//! What a stream of a link begins with: the server says what it is for, and the agent how that
//! went. Whatever else goes over it is for the destination, and from there.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use wormway_protocols::{Destination, address};

/// Asks for a connection.
const CONNECT: u8 = 1;
/// Asks for a way for datagrams.
const DATAGRAMS: u8 = 2;
/// Says that it is there. Any other answer is a [`Problem`].
const GRANTED: u8 = 0;

/// What the server wants of the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// A connection to this destination, whose name the agent looks up.
    Connect(Destination),
    /// A way for datagrams, which go to any destination, for as long as the stream is open. Over
    /// QUIC, they go in those of the connection, with this number. Over HTTP/2, they go over the
    /// stream, as [`Frames`](crate::Frames).
    Datagrams(u32),
}

impl Request {
    /// Returns how it is written.
    pub fn write(&self) -> Vec<u8> {
        match self {
            Self::Connect(destination) => [&[CONNECT], &address::write(destination)[..]].concat(),
            Self::Datagrams(number) => [&[DATAGRAMS], &number.to_be_bytes()[..]].concat(),
        }
    }

    /// Reads the one that `stream` begins with, and nothing of what comes behind it.
    pub async fn read(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        match stream.read_u8().await? {
            CONNECT => {
                // The kind of the address, and the length of a name.
                let mut written = vec![0; 2];
                stream.read_exact(&mut written).await?;
                let length = address::length(&written).ok_or(io::ErrorKind::InvalidData)?;
                written.resize(length, 0);
                stream.read_exact(&mut written[2..]).await?;
                let destination = address::read(&written).ok_or(io::ErrorKind::InvalidData)?;
                Ok(Self::Connect(destination))
            }
            DATAGRAMS => Ok(Self::Datagrams(stream.read_u32().await?)),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

/// Why the server does not get what it wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The destination has no address.
    NoSuchHost,
    /// Nobody could say which address it has.
    NotLookedUp,
    /// The destination refused the connection.
    Refused,
    /// There is no way to its network.
    NetworkUnreachable,
    /// There is no way to it.
    HostUnreachable,
    /// It did not answer in time.
    TimedOut,
    /// The agent does not let anybody get there.
    NotAllowed,
    /// Something else.
    Other,
}

impl Problem {
    /// All of them. Their numbers on the wire are their places, from 1 on.
    const ALL: [Self; 8] = [
        Self::NoSuchHost,
        Self::NotLookedUp,
        Self::Refused,
        Self::NetworkUnreachable,
        Self::HostUnreachable,
        Self::TimedOut,
        Self::NotAllowed,
        Self::Other,
    ];
}

/// What the agent says to a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It is there.
    Granted,
    /// It is not, because of this problem, about which there is more to say.
    Denied(Problem, String),
}

impl Answer {
    /// Returns how it is written.
    pub fn write(&self) -> Vec<u8> {
        let Self::Denied(problem, detail) = self else {
            return vec![GRANTED];
        };
        let place = Problem::ALL.iter().position(|other| other == problem);
        let number = place.map_or(Problem::ALL.len(), |place| place + 1) as u8;
        // The beginning says the most, and nobody has to read half of a letter.
        let length = detail.floor_char_boundary(u8::MAX.into());
        let detail = &detail.as_bytes()[..length];
        [&[number, length as u8], detail].concat()
    }

    /// Reads the one that `stream` begins with, and nothing of what comes behind it.
    pub async fn read(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let number = stream.read_u8().await?;
        let Some(place) = number.checked_sub(1) else {
            return Ok(Self::Granted);
        };
        let mut detail = vec![0; stream.read_u8().await?.into()];
        stream.read_exact(&mut detail).await?;
        // Later versions may know more of them.
        let problem = Problem::ALL.get(usize::from(place));
        let problem = problem.copied().unwrap_or(Problem::Other);
        let detail = String::from_utf8_lossy(&detail).into_owned();
        Ok(Self::Denied(problem, detail))
    }
}

/// A stream on which the server has asked for something, for those that do not wait for the answer
/// of the agent. It is taken off what comes in, and if the agent does not have what was asked for,
/// reading fails.
pub struct Answered<S> {
    /// The stream.
    stream: S,
    /// Whether the answer was there.
    is_answered: bool,
}

impl<S> Answered<S> {
    /// Takes the answer off what comes in on `stream`.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            is_answered: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Answered<S> {
    /// Reads what comes behind the answer.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.is_answered {
            let mut answer = [0];
            let mut room = ReadBuf::new(&mut answer);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut room))?;
            match room.filled() {
                [GRANTED] => self.is_answered = true,
                [] => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                _ => return Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into())),
            }
        }
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Answered<S> {
    /// Writes to the stream.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    /// Writes several pieces to the stream.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bytes)
    }

    /// Whether the stream takes several pieces at once.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    /// Flushes the stream.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// Finishes writing to the stream.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use wormway_protocols::Host;
    use wormway_testing::garbled;

    use super::*;

    /// Returns the destination at `host` and `port`.
    fn destination(host: &str, port: u16) -> Destination {
        Destination::new(Host::parse(host).unwrap(), port).unwrap()
    }

    /// Requests are read the way they were written, up to what is for the destination.
    #[tokio::test]
    async fn reads_and_writes_requests() {
        for request in [
            Request::Connect(destination("192.168.1.10", 5000)),
            Request::Connect(destination("fd00::10", 443)),
            Request::Connect(destination("nas.lan", 80)),
            Request::Connect(destination(&["a"; 126].join("."), 1)),
            Request::Datagrams(0x0102_0304),
        ] {
            let bytes = [&request.write()[..], b"rest"].concat();
            let mut left = &bytes[..];
            assert_eq!(Request::read(&mut left).await.unwrap(), request);
            assert_eq!(left, b"rest");
        }
        for broken in [
            &[][..],
            &[0],
            &[3, 1],
            &[1, 9, 0],
            &[1, 1, 127, 0, 0, 1, 0],
            &[2, 0],
        ] {
            assert!(Request::read(&mut &broken[..]).await.is_err(), "{broken:?}");
        }
    }

    /// So are answers, and those that are not known yet are something else.
    #[tokio::test]
    async fn reads_and_writes_answers() {
        let denied = Problem::ALL.map(|problem| Answer::Denied(problem, format!("{problem:?}")));
        for answer in denied.into_iter().chain([Answer::Granted]) {
            let bytes = [&answer.write()[..], b"rest"].concat();
            let mut left = &bytes[..];
            assert_eq!(Answer::read(&mut left).await.unwrap(), answer);
            assert_eq!(left, b"rest");
        }
        let unknown = Answer::read(&mut &[200, 2, b'n', b'o'][..]).await.unwrap();
        assert_eq!(unknown, Answer::Denied(Problem::Other, "no".to_owned()));
        // Every one of these letters takes two bytes, and there is room for an odd number.
        let long = Answer::Denied(Problem::Other, "\u{e9}".repeat(200)).write();
        let read = Answer::read(&mut &long[..]).await.unwrap();
        assert_eq!(read, Answer::Denied(Problem::Other, "\u{e9}".repeat(127)));
    }

    /// Whoever does not wait for the answer gets what comes behind it, or none of it.
    #[tokio::test]
    async fn takes_answers_off() {
        let denied = Answer::Denied(Problem::NotAllowed, "no".to_owned()).write();
        for (answer, expected) in [
            (Answer::Granted.write(), Ok("rest")),
            (denied, Err(io::ErrorKind::ConnectionRefused)),
            (Vec::new(), Err(io::ErrorKind::UnexpectedEof)),
        ] {
            let (near, mut far) = tokio::io::duplex(64);
            let mut stream = Answered::new(near);
            // What goes the other way has nothing to wait for.
            stream.write_all(b"first").await.unwrap();
            let mut first = [0; 5];
            far.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"first");
            if !answer.is_empty() {
                far.write_all(&answer).await.unwrap();
                far.write_all(b"rest").await.unwrap();
            }
            drop(far);
            let mut rest = String::new();
            let read = stream.read_to_string(&mut rest).await;
            assert_eq!(
                read.map(|_| &rest[..]).map_err(|error| error.kind()),
                expected
            );
        }
    }

    /// Whatever comes instead, there is an answer to it, and nobody takes more than there is.
    #[tokio::test]
    async fn takes_no_nonsense() {
        let sound = [
            Request::Connect(destination("nas.lan", 80)).write(),
            Request::Datagrams(7).write(),
            Answer::Denied(Problem::Refused, "refused".to_owned()).write(),
        ];
        for bytes in garbled(&sound, 5000) {
            if let Ok(request) = Request::read(&mut &bytes[..]).await {
                assert!(bytes.starts_with(&request.write()[..1]), "{bytes:?}");
            }
            let _ = Answer::read(&mut &bytes[..]).await;
        }
    }
}
