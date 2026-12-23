//! What goes over a connection once it is clear where to: chunks, each one behind a message with
//! its length, and what each side has in front of its first one.

use super::cipher::{Broken, Sequence, TAG};
use super::{FROM_CLIENT, FROM_SERVER, MAX_PADDING, Method, Problem, Salt};
use super::{Key, Password, check_time, unix_time};
use crate::random;

/// The length of the message in front of a chunk.
pub(super) const LENGTH: usize = 2 + TAG;
/// The longest chunk with the methods before 2022.
pub(super) const MAX_OLD_CHUNK: usize = 0x3fff;
/// The longest chunk that this side makes with the methods of 2022, which allow longer ones: the
/// other side cannot open a part of one.
const MAX_OWN_CHUNK: usize = 0x4000;
/// The bytes of the header of a request that are always there: what it is, when, and the length of
/// the rest.
pub(super) const FIXED: usize = 1 + 8 + 2;

/// Opens what the other side of a connection sends, message by message.
pub(super) struct Opener {
    /// The method.
    method: Method,
    /// What comes next.
    next: Next,
}

/// What comes next from the other side.
enum Next {
    /// The start of its answer to this request.
    Answer(Box<Awaited>),
    /// The length of a chunk.
    Length(Sequence),
    /// A chunk of this length.
    Chunk(Sequence, usize),
    /// Nothing that could be opened: something was broken.
    Nothing,
}

/// What an answer has to match.
struct Awaited {
    /// The key of the client.
    key: Key,
    /// The salt of its request.
    request: Salt,
}

/// What was in a message.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Opened {
    /// Only something about what comes after it.
    Header,
    /// The chunk, which is in the room for it.
    Chunk,
}

impl Opener {
    /// Goes on after a request that was sealed with `method`, of which `sequence` has counted the
    /// messages so far.
    pub(super) fn after_request(method: Method, sequence: Sequence) -> Self {
        Self {
            method,
            next: Next::Length(sequence),
        }
    }

    /// Opens the answer to the request with the salt `request` of a client with `key`.
    fn of_answer(key: Key, request: Salt) -> Self {
        Self {
            method: key.method(),
            next: Next::Answer(Box::new(Awaited { key, request })),
        }
    }

    /// Returns how long the next message is.
    pub(super) fn wants(&self) -> usize {
        match &self.next {
            Next::Answer(_) if self.method.is_2022() => 2 * self.method.key_len() + FIXED + TAG,
            Next::Answer(_) => self.method.key_len(),
            Next::Length(_) => LENGTH,
            Next::Chunk(_, length) => length + TAG,
            Next::Nothing => 0,
        }
    }

    /// Returns the length of the next message if that is a chunk.
    pub(super) fn chunk_len(&self) -> Option<usize> {
        match self.next {
            Next::Chunk(_, length) => Some(length),
            _ => None,
        }
    }

    /// Whether the other side may end here.
    pub(super) fn may_end(&self) -> bool {
        // One that has nothing to say does not answer either.
        matches!(self.next, Next::Length(_) | Next::Answer(_))
    }

    /// Opens `message`, which is the next one, into `room` if it is a chunk.
    pub(super) fn open(&mut self, message: &[u8], room: &mut [u8]) -> Result<Opened, Problem> {
        let (next, opened) = match std::mem::replace(&mut self.next, Next::Nothing) {
            Next::Answer(awaited) => (awaited.open(message)?, Opened::Header),
            Next::Length(mut sequence) => {
                let mut length = [0; 2];
                sequence.open_into(message, &mut length)?;
                let length = usize::from(u16::from_be_bytes(length));
                if length > MAX_OLD_CHUNK && !self.method.is_2022() {
                    return Err(Problem::Malformed);
                }
                (Next::Chunk(sequence, length), Opened::Header)
            }
            Next::Chunk(mut sequence, _) => {
                sequence.open_into(message, room)?;
                (Next::Length(sequence), Opened::Chunk)
            }
            Next::Nothing => return Err(Problem::Malformed),
        };
        self.next = next;
        Ok(opened)
    }
}

impl Awaited {
    /// Opens the start of the answer, and returns what comes after it.
    fn open(&self, message: &[u8]) -> Result<Next, Problem> {
        let method = self.key.method();
        let length = method.key_len();
        let (salt, sealed) = message.split_at_checked(length).ok_or(Broken)?;
        let mut sequence = Sequence::new(self.key.session(salt)?);
        if !method.is_2022() {
            return Ok(Next::Length(sequence));
        }
        let mut header = [0; FIXED + 32];
        let header = &mut header[..FIXED + length];
        sequence.open_into(sealed, header)?;
        let (kind, rest) = header.split_first().ok_or(Broken)?;
        let (time, rest) = rest.split_first_chunk::<8>().ok_or(Broken)?;
        let (request, first) = rest.split_last_chunk::<2>().ok_or(Broken)?;
        if *kind != FROM_SERVER || *request != self.request[..length] {
            return Err(Problem::Malformed);
        }
        check_time(u64::from_be_bytes(*time))?;
        let first = usize::from(u16::from_be_bytes(*first));
        Ok(Next::Chunk(sequence, first))
    }
}

/// Seals what goes to the other side of a connection.
pub(super) enum Sealer {
    /// Nothing so far: what goes in front comes with the first bytes.
    Start(Box<Start>),
    /// Chunks, with this method.
    Chunks(Method, Sequence),
    /// Nothing more: something went wrong.
    Broken,
}

/// What goes in front of the first bytes.
pub(super) enum Start {
    /// A request of a client with this password for the destination that is written like this.
    Request(Password, Salt, Vec<u8>),
    /// The answer of a server to a user with this key, whose request had this salt.
    Answer(Key, Salt),
}

/// Makes the salt of a request or an answer with `method`.
fn new_salt(method: Method) -> Result<Salt, Broken> {
    let mut salt = [0; 32];
    random::fill(&mut salt[..method.key_len()])?;
    Ok(salt)
}

/// Returns both directions of a connection that a client with `password` asks for, to the
/// destination that is `written` in the form of SOCKS5.
pub(super) fn request(password: Password, written: Vec<u8>) -> Result<(Opener, Sealer), Broken> {
    let salt = new_salt(password.method())?;
    let opener = Opener::of_answer(password.user.clone(), salt);
    let start = Start::Request(password, salt, written);
    Ok((opener, Sealer::Start(Box::new(start))))
}

impl Sealer {
    /// Seals the answer of a server to a user with `key`, whose request had the salt `request`.
    pub(super) fn of_answer(key: Key, request: Salt) -> Self {
        Self::Start(Box::new(Start::Answer(key, request)))
    }

    /// Whether there is a request that was not sealed yet.
    pub(super) fn has_request(&self) -> bool {
        matches!(self, Self::Start(start) if matches!(**start, Start::Request(..)))
    }

    /// Seals `bytes`, which are not many times as long as a chunk, at the end of `out`.
    pub(super) fn seal(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> Result<(), Broken> {
        let (method, mut sequence, rest) = match std::mem::replace(self, Self::Broken) {
            Self::Start(start) => {
                let (sequence, taken) = start.seal(bytes, out)?;
                (start.method(), sequence, &bytes[taken..])
            }
            Self::Chunks(method, sequence) => (method, sequence, bytes),
            Self::Broken => return Err(Broken),
        };
        for chunk in rest.chunks(chunk_len(method, rest.len())) {
            sequence.seal(&length(chunk.len()), out)?;
            sequence.seal(chunk, out)?;
        }
        *self = Self::Chunks(method, sequence);
        Ok(())
    }
}

/// Returns how long the chunks for `bytes` bytes are: as few as possible, none much shorter than
/// the others.
fn chunk_len(method: Method, bytes: usize) -> usize {
    let most = if method.is_2022() {
        MAX_OWN_CHUNK
    } else {
        MAX_OLD_CHUNK
    };
    bytes.div_ceil(bytes.div_ceil(most).max(1)).max(1)
}

/// Writes a length that a chunk may have.
fn length(bytes: usize) -> [u8; 2] {
    u16::try_from(bytes).unwrap_or(u16::MAX).to_be_bytes()
}

impl Start {
    /// Returns the method.
    fn method(&self) -> Method {
        match self {
            Self::Request(password, ..) => password.method(),
            Self::Answer(key, _) => key.method(),
        }
    }

    /// Seals what goes in front of `bytes` at the end of `out`, and with it as many of those as
    /// belong into the same message. Returns what counts the messages from now on, and how many
    /// bytes it took.
    fn seal(&self, bytes: &[u8], out: &mut Vec<u8>) -> Result<(Sequence, usize), Broken> {
        match self {
            Self::Request(password, salt, written) => {
                Self::seal_request(password, salt, written, bytes, out)
            }
            Self::Answer(key, request) => Self::seal_answer(key, request, bytes, out),
        }
    }

    /// Seals the start of the answer to a user with `key`, whose request had the salt `request`.
    fn seal_answer(
        key: &Key,
        request: &Salt,
        bytes: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(Sequence, usize), Broken> {
        let method = key.method();
        let salt = &new_salt(method)?[..method.key_len()];
        let mut sequence = Sequence::new(key.session(salt)?);
        out.extend_from_slice(salt);
        if !method.is_2022() {
            return Ok((sequence, 0));
        }
        let first = &bytes[..chunk_len(method, bytes.len()).min(bytes.len())];
        let mut header = Vec::with_capacity(FIXED + salt.len());
        header.push(FROM_SERVER);
        header.extend_from_slice(&unix_time().to_be_bytes());
        header.extend_from_slice(&request[..salt.len()]);
        header.extend_from_slice(&length(first.len()));
        sequence.seal(&header, out)?;
        sequence.seal(first, out)?;
        Ok((sequence, first.len()))
    }

    /// Seals the request for the destination that is `written`, with the first of `bytes`.
    fn seal_request(
        password: &Password,
        salt: &Salt,
        written: &[u8],
        bytes: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(Sequence, usize), Broken> {
        let method = password.method();
        let salt = &salt[..method.key_len()];
        let mut sequence = Sequence::new(password.user.session(salt)?);
        out.extend_from_slice(salt);
        if !method.is_2022() {
            let first = &bytes[..bytes.len().min(MAX_OLD_CHUNK - written.len())];
            let chunk = [written, first].concat();
            sequence.seal(&length(chunk.len()), out)?;
            sequence.seal(&chunk, out)?;
            return Ok((sequence, first.len()));
        }
        password.hide_user(salt, out)?;
        let first = &bytes[..bytes.len().min(MAX_OWN_CHUNK)];
        // Only requests without anything in them need some.
        let padding = if first.is_empty() {
            random::up_to(MAX_PADDING)
        } else {
            0
        };
        let mut header = written.to_vec();
        header.extend_from_slice(&length(padding));
        header.resize(header.len() + padding, 0);
        header.extend_from_slice(first);
        let mut fixed = [FROM_CLIENT; FIXED];
        fixed[1..9].copy_from_slice(&unix_time().to_be_bytes());
        fixed[9..].copy_from_slice(&length(header.len()));
        sequence.seal(&fixed, out)?;
        sequence.seal(&header, out)?;
        Ok((sequence, first.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes are split into few chunks that are about as long as each other.
    #[test]
    fn splits_bytes_into_chunks() {
        for (method, bytes, expected) in [
            (Method::Aes128Gcm, 0, 1),
            (Method::Aes128Gcm, 1, 1),
            (Method::Aes128Gcm, 0x3fff, 0x3fff),
            (Method::Aes128Gcm, 0x4000, 0x2000),
            (Method::Aes128Gcm, 0x10000, 13108),
            (Method::Blake3Aes128Gcm, 0x4000, 0x4000),
            (Method::Blake3Aes128Gcm, 0x10000, 0x4000),
        ] {
            assert_eq!(chunk_len(method, bytes), expected, "{method} {bytes}");
        }
    }
}
