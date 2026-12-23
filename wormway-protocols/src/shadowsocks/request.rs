//! The requests of clients for connections: how servers read them, and how clients make them.

use std::io;
use std::net::IpAddr;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::chunks::{FIXED, LENGTH, MAX_OLD_CHUNK, Opener, Sealer, request};
use super::cipher::{BLOCK, BlockDecryptor, Broken, Sequence, TAG};
use super::keys::Kind;
use super::{FROM_CLIENT, Key, Keys, MAX_PADDING, Password, Replays, Salt, Stream, check_time};
use crate::address;
use crate::destination::Destination;

/// How much of a request is read at once. Most of them fit, with what clients say first.
const FIRST_READ: usize = 2048;

/// The request of a client that a server has read.
pub struct Accepted {
    /// The user that the client is, by its place among those that the server has keys of, unless
    /// all have the same key.
    pub user: Option<usize>,
    /// Where it wants to go.
    pub destination: Destination,
    /// What it has sent there already.
    pub first: Bytes,
    /// What it takes to go on.
    pub speech: Speech,
}

/// Why a server does not serve a client.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{problem}")]
pub struct Refused {
    /// The user that the client is, if it got that far.
    pub user: Option<usize>,
    /// What is wrong.
    pub problem: Problem,
}

/// What is wrong with a request, an answer or a datagram.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// The client left without a word.
    #[error("the client said nothing")]
    Silent,
    /// The client was gone before it had said everything.
    #[error("the client left")]
    Left,
    /// It has no key that the server knows, or does not speak Shadowsocks at all.
    #[error("no user of this server, or not Shadowsocks with its method")]
    Unknown,
    /// The clocks of both sides are too far apart. The other one is ahead by this many seconds.
    #[error("the clock of the other side is {0} seconds ahead")]
    Clock(i64),
    /// It was seen before.
    #[error("sent again by someone who has seen it")]
    Replayed,
    /// It makes no sense.
    #[error("malformed")]
    Malformed,
}

impl From<Problem> for Refused {
    /// Nobody knows which user it was.
    fn from(problem: Problem) -> Self {
        Self {
            user: None,
            problem,
        }
    }
}

impl From<Broken> for Problem {
    /// What does not go with the key could be from anyone.
    fn from(_: Broken) -> Self {
        Self::Unknown
    }
}

impl From<Broken> for Refused {
    /// What does not go with the key could be from anyone.
    fn from(broken: Broken) -> Self {
        Problem::from(broken).into()
    }
}

/// What it takes to go on with a connection once the request was read.
pub struct Speech {
    /// Opens what the client sends.
    opener: Opener,
    /// What it has sent after the request.
    rest: BytesMut,
    /// Seals the answer.
    sealer: Sealer,
}

impl Speech {
    /// Goes on over `inner`, where the request came from.
    pub fn over<S>(self, inner: S) -> Stream<S> {
        Stream::new(inner, self.opener, &self.rest, self.sealer)
    }
}

/// Asks the server at the other side of `inner` for a connection to `destination`, with
/// `password`. The request goes there together with what is written first, or when the stream is
/// flushed before that.
pub fn connect<S>(
    inner: S,
    password: Password,
    destination: &Destination,
) -> io::Result<Stream<S>> {
    let (opener, sealer) =
        request(password, address::write(destination)).map_err(io::Error::other)?;
    Ok(Stream::new(inner, opener, &[], sealer))
}

/// Reads the request of a client at `from`, who has one of `keys`, from the start of `stream`. It
/// must not have come before, as far as `replays` can tell.
///
/// Whoever does not know a key should learn nothing about the server from how it takes what it
/// gets. With the methods of 2022, it reads once and decides, so that breaking the connection
/// off right away says the same however much was sent. With the others, clients may send a request
/// in pieces, so the server has to go on reading, whatever comes, before it closes the connection.
pub async fn accept<S>(
    stream: &mut S,
    keys: &Keys,
    replays: &Replays,
    from: IpAddr,
) -> Result<Accepted, Refused>
where
    S: AsyncRead + Unpin,
{
    let mut received = BytesMut::with_capacity(FIRST_READ);
    fill(stream, &mut received)
        .await
        .map_err(|_| Problem::Silent)?;
    let found = if keys.method().is_2022() {
        Found::dated(&mut received, keys, replays)?
    } else {
        while received.len() < keys.method().key_len() + LENGTH {
            fill(stream, &mut received).await?;
        }
        Found::undated(&received, keys, replays, from)?
    };
    let user = found.user;
    let refused = |problem| Refused { user, problem };
    let end = found.start + found.length + TAG;
    received.reserve(end.saturating_sub(received.len()));
    while received.len() < end {
        fill(stream, &mut received).await.map_err(refused)?;
    }
    found.finish(received).map_err(refused)
}

/// Reads more from `stream` into `received`.
async fn fill<S>(stream: &mut S, received: &mut BytesMut) -> Result<(), Problem>
where
    S: AsyncRead + Unpin,
{
    match stream.read_buf(received).await {
        Ok(0) | Err(_) => Err(Problem::Left),
        Ok(_) => Ok(()),
    }
}

/// What the start of a request tells: whom it is from, and how much there is of it.
struct Found {
    /// The user.
    user: Option<usize>,
    /// The key of the user.
    key: Key,
    /// The salt.
    salt: Salt,
    /// Opens the rest.
    sequence: Sequence,
    /// Where the message starts that has the destination in it.
    start: usize,
    /// How long that is before it is sealed.
    length: usize,
}

impl Found {
    /// Looks at the start of a request that tells when it was sent, all of which has to be there.
    fn dated(received: &mut [u8], keys: &Keys, replays: &Replays) -> Result<Self, Refused> {
        let method = keys.method();
        let sealed = method.key_len() + keys.hidden_len();
        let start = sealed + FIXED + TAG;
        if received.len() < start {
            return Err(Problem::Unknown.into());
        }
        let salt = salt(&received[..method.key_len()]);
        let salted = &salt[..method.key_len()];
        let (user, key) = match &keys.kind {
            Kind::Shared { key, .. } => (None, key),
            Kind::Hidden { server, users, .. } => {
                let mut identity = [0; BLOCK];
                identity.copy_from_slice(&received[method.key_len()..sealed]);
                let hiding = BlockDecryptor::new(server.hiding(salted).bytes())?;
                hiding.decrypt(&mut identity)?;
                let (user, key) = users.get(&identity).ok_or(Problem::Unknown)?;
                (Some(*user), key)
            }
            Kind::Tried(_) => return Err(Problem::Unknown.into()),
        };
        let mut sequence = Sequence::new(key.session(salted)?);
        let header = sequence.open(&mut received[sealed..start])?;
        let refused = |problem| Refused { user, problem };
        let malformed = || refused(Problem::Malformed);
        let (kind, rest) = header.split_first().ok_or_else(malformed)?;
        let (time, length) = rest.split_first_chunk().ok_or_else(malformed)?;
        let length = <[u8; 2]>::try_from(length).map_err(|_| malformed())?;
        if *kind != FROM_CLIENT {
            return Err(malformed());
        }
        check_time(u64::from_be_bytes(*time)).map_err(refused)?;
        if !replays.is_new(method, salted) {
            return Err(refused(Problem::Replayed));
        }
        Ok(Self {
            user,
            key: key.clone(),
            salt,
            sequence,
            start,
            length: u16::from_be_bytes(length).into(),
        })
    }

    /// Looks at the start of a request of a client at `from` that does not tell when it was sent:
    /// at its salt and the length of its first chunk.
    fn undated(
        received: &[u8],
        keys: &Keys,
        replays: &Replays,
        from: IpAddr,
    ) -> Result<Self, Refused> {
        let method = keys.method();
        let start = method.key_len() + LENGTH;
        let (salted, rest) = received.split_at(method.key_len());
        let mut length = [0; 2];
        let found = keys.try_each(from, |key| {
            let mut sequence = Sequence::new(key.session(salted).ok()?);
            let opened = sequence.open_into(&rest[..LENGTH], &mut length);
            opened.ok().map(|()| sequence)
        });
        let (user, key, sequence) = found.ok_or(Problem::Unknown)?;
        let refused = |problem| Refused { user, problem };
        let length = usize::from(u16::from_be_bytes(length));
        if length > MAX_OLD_CHUNK {
            return Err(refused(Problem::Malformed));
        }
        if !replays.is_new(method, salted) {
            return Err(refused(Problem::Replayed));
        }
        Ok(Self {
            user,
            key: key.clone(),
            salt: salt(salted),
            sequence,
            start,
            length,
        })
    }

    /// Opens the message with the destination, all of which is in `received` now.
    fn finish(mut self, mut received: BytesMut) -> Result<Accepted, Problem> {
        let method = self.key.method();
        let end = self.start + self.length;
        let opened = self.sequence.open(&mut received[self.start..end + TAG])?;
        let (written, rest) = address::split(opened).ok_or(Problem::Malformed)?;
        let first = if method.is_2022() {
            skip_padding(rest).ok_or(Problem::Malformed)?
        } else {
            rest
        };
        let destination = address::read(written).ok_or(Problem::Malformed)?;
        let first = first.len();
        received.advance(end - first);
        let first = received.split_to(first).freeze();
        received.advance(TAG);
        Ok(Accepted {
            user: self.user,
            destination,
            first,
            speech: Speech {
                opener: Opener::after_request(method, self.sequence),
                rest: received,
                sealer: Sealer::of_answer(self.key, self.salt),
            },
        })
    }
}

/// Returns what comes after the padding that `rest` of a header starts with. There is some if
/// nothing else comes.
fn skip_padding(rest: &[u8]) -> Option<&[u8]> {
    let (length, rest) = rest.split_first_chunk()?;
    let length = usize::from(u16::from_be_bytes(*length));
    let first = rest.get(length..)?;
    let sound = length <= MAX_PADDING && (length > 0 || !first.is_empty());
    sound.then_some(first)
}

/// Takes the bytes of a salt.
fn salt(bytes: &[u8]) -> Salt {
    let mut salt = Salt::default();
    salt[..bytes.len()].copy_from_slice(bytes);
    salt
}
