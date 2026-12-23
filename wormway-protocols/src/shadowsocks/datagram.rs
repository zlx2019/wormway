//! Datagrams. With the methods of 2022, those of a client make up a session with a number, and
//! each has a number in it, so that none is taken twice and the client may move to another
//! address. With the others, each stands for itself.
//!
//! A sealed datagram of 2022 starts with a header, a single encrypted block with both numbers.
//! Then, from clients of servers with several users, comes who the user is, and then what is
//! sealed with the key of the session: when it was sent, a padding, where it goes or comes from,
//! and what is in it.

use std::net::IpAddr;
use std::ops::Range;

use super::cipher::{Aead, BLOCK, BlockDecryptor, BlockEncryptor, Broken, TAG};
use super::keys::Kind;
use super::replay::Window;
use super::{FROM_CLIENT, FROM_SERVER, Key, Keys, MAX_PADDING, Password, Problem, Refused};
use super::{check_time, unix_time};
use crate::{address, random};

/// The nonce of datagrams whose key is their own.
const FIRST: [u8; 12] = [0; 12];
/// The port of DNS, whose messages are padded: they are short, and their length tells much.
const DNS: [u8; 2] = 53_u16.to_be_bytes();

/// The number of a session.
type Session = [u8; 8];
/// The header of a datagram: the numbers of its session and of itself.
type Header = [u8; BLOCK];

/// The first datagram of a client that a server has opened.
pub struct Started {
    /// The user that the client is, by its place among those that the server has keys of, unless
    /// all have the same key.
    pub user: Option<usize>,
    /// What goes on with the datagrams after it.
    pub session: ServerSession,
    /// Where the parts of the datagram are.
    pub parts: Parts,
}

/// The datagrams of a client, as its server sees them.
pub struct ServerSession(ServerSide);

/// How a server goes on with a client.
enum ServerSide {
    /// With the methods of 2022.
    Numbered(Box<Numbered>),
    /// With the others: this is the key of the user.
    Single(Key),
}

/// Both sides of a session as the server sees it.
struct Numbered {
    /// What the client sends.
    incoming: Incoming,
    /// What goes there.
    outgoing: Outgoing,
    /// Encrypts the headers of that.
    headers: BlockEncryptor,
    /// The bytes between the header and what is sealed.
    hidden: usize,
}

/// One direction of a session, for the side that seals.
struct Outgoing {
    /// The number of the session.
    session: Session,
    /// The number of the next datagram.
    next: u64,
    /// The key of the session.
    key: Aead,
}

/// One direction of a session, for the side that opens.
struct Incoming {
    /// The number of the session.
    session: Session,
    /// The key of the session.
    key: Aead,
    /// The numbers of the datagrams so far.
    seen: Window,
}

/// Where the parts of a datagram are that was opened in its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parts {
    /// Where it goes or comes from, in the form of SOCKS5.
    pub address: Range<usize>,
    /// What is in it.
    pub payload: Range<usize>,
}

impl Parts {
    /// Finds the parts of what `plain` holds, which starts at `start` of the datagram.
    fn find(plain: &[u8], start: usize) -> Result<Self, Problem> {
        let (address, payload) = address::split(plain).ok_or(Problem::Malformed)?;
        let middle = start + address.len();
        Ok(Self {
            address: start..middle,
            payload: middle..middle + payload.len(),
        })
    }

    /// Returns the parts of `datagram`, the address and the payload.
    pub fn of<'a>(&self, datagram: &'a [u8]) -> (&'a [u8], &'a [u8]) {
        (
            &datagram[self.address.clone()],
            &datagram[self.payload.clone()],
        )
    }
}

impl Outgoing {
    /// Starts a session with a key made from `key`.
    fn new(key: &Key) -> Result<Self, Broken> {
        let mut session = Session::default();
        random::fill(&mut session)?;
        Ok(Self {
            key: key.session(&session)?,
            session,
            next: 0,
        })
    }

    /// Returns the header of the next datagram.
    fn header(&mut self) -> Header {
        let mut header = Header::default();
        header[..8].copy_from_slice(&self.session);
        header[8..].copy_from_slice(&self.next.to_be_bytes());
        // Nobody gets to the end of it.
        self.next = self.next.wrapping_add(1);
        header
    }

    /// Seals a datagram with `header` at the end of `out`: when it is sent, by the side that
    /// `kind` says, in answer to the session `echoed`, and `payload`, which goes to `address` or
    /// comes from there.
    fn seal(
        &self,
        header: &Header,
        (kind, echoed): (u8, &[u8]),
        (address, payload): (&[u8], &[u8]),
        out: &mut Vec<u8>,
    ) -> Result<(), Broken> {
        let start = out.len();
        let padding = if address.ends_with(&DNS) {
            random::up_to(MAX_PADDING.saturating_sub(payload.len()))
        } else {
            0
        };
        let written = u16::try_from(padding).unwrap_or_default();
        out.push(kind);
        out.extend_from_slice(&unix_time().to_be_bytes());
        out.extend_from_slice(echoed);
        out.extend_from_slice(&written.to_be_bytes());
        out.resize(out.len() + usize::from(written), 0);
        out.extend_from_slice(address);
        out.extend_from_slice(payload);
        self.key.seal_from(nonce(header), start, out)
    }
}

/// Returns the nonce of the datagram with `header`: the end of it.
fn nonce(header: &Header) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce.copy_from_slice(&header[4..]);
    nonce
}

/// Returns the number of the session that `header` has in it.
fn session_in(header: &Header) -> Session {
    let mut session = Session::default();
    session.copy_from_slice(&header[..8]);
    session
}

impl Incoming {
    /// Takes the session that `header` tells, of someone with `key`.
    fn new(key: &Key, header: &Header) -> Result<Self, Broken> {
        let session = session_in(header);
        Ok(Self {
            key: key.session(&session)?,
            session,
            seen: Window::new(),
        })
    }

    /// Opens what `datagram` has sealed from `start` on in its place, unless it was seen before.
    /// It has to be from the side that `kind` says, in answer to the session `echoed`.
    fn open(
        &mut self,
        (kind, echoed): (u8, &[u8]),
        datagram: &mut [u8],
        start: usize,
    ) -> Result<Parts, Problem> {
        let header = *datagram.first_chunk::<BLOCK>().ok_or(Broken)?;
        let number = header
            .last_chunk()
            .map(|number| u64::from_be_bytes(*number));
        let number = number.filter(|number| self.seen.is_new(*number));
        let number = number.ok_or(Problem::Replayed)?;
        let sealed = datagram.get_mut(start..).ok_or(Broken)?;
        let plain = &*self.key.open(nonce(&header), sealed)?;
        let rest = plain.strip_prefix(&[kind]).ok_or(Problem::Malformed)?;
        let (time, rest) = rest.split_first_chunk().ok_or(Problem::Malformed)?;
        check_time(u64::from_be_bytes(*time))?;
        let rest = rest.strip_prefix(echoed).ok_or(Problem::Malformed)?;
        let (padding, rest) = rest.split_first_chunk().ok_or(Problem::Malformed)?;
        let padding = usize::from(u16::from_be_bytes(*padding));
        let rest = rest.get(padding..).ok_or(Problem::Malformed)?;
        let parts = Parts::find(rest, start + plain.len() - rest.len())?;
        self.seen.add(number);
        Ok(parts)
    }
}

/// Opens `datagram` in its place, which has a key of its own made from `key`.
fn open_single(key: &Key, datagram: &mut [u8]) -> Result<Parts, Problem> {
    let start = key.method().key_len();
    let (salt, sealed) = datagram.split_at_mut_checked(start).ok_or(Broken)?;
    let plain = key.session(salt)?.open(FIRST, sealed)?;
    Parts::find(plain, start)
}

/// Seals `payload`, which goes to `address` or comes from there, with a key of its own made from
/// `key`, at the end of `out`.
fn seal_single(
    key: &Key,
    (address, payload): (&[u8], &[u8]),
    out: &mut Vec<u8>,
) -> Result<(), Broken> {
    let mut salt = [0; 32];
    let salt = &mut salt[..key.method().key_len()];
    random::fill(salt)?;
    out.extend_from_slice(salt);
    let start = out.len();
    out.extend_from_slice(address);
    out.extend_from_slice(payload);
    key.session(salt)?.seal_from(FIRST, start, out)
}

impl Keys {
    /// Decrypts the header of `datagram`, and returns the number of the session that it belongs
    /// to. Whatever is done with the datagram after that takes the header as it is now. Without a
    /// number, the method has none, and the address of the client tells what belongs together.
    pub fn session_of(&self, datagram: &mut [u8]) -> Option<u64> {
        let (Kind::Shared { headers, .. } | Kind::Hidden { headers, .. }) = &self.kind else {
            return None;
        };
        let header = datagram.first_chunk_mut::<BLOCK>()?;
        headers.decrypt(header).ok()?;
        Some(u64::from_be_bytes(session_in(header)))
    }

    /// Opens the first datagram of a client at `from` in its place, after
    /// [`Keys::session_of`] has looked at it.
    pub fn start_session(&self, datagram: &mut [u8], from: IpAddr) -> Result<Started, Refused> {
        let (user, key) = match &self.kind {
            Kind::Shared { key, .. } => (None, key),
            Kind::Hidden { headers, users, .. } => {
                let (header, rest) = datagram.split_first_chunk().ok_or(Broken)?;
                let mut identity = *rest.first_chunk::<BLOCK>().ok_or(Broken)?;
                headers.decrypt(&mut identity)?;
                mix(&mut identity, header);
                let (user, key) = users.get(&identity).ok_or(Problem::Unknown)?;
                (Some(*user), key)
            }
            Kind::Tried(_) => return self.try_session(datagram, from),
        };
        let refused = |problem| Refused { user, problem };
        let header = datagram.first_chunk().ok_or(Broken)?;
        let mut incoming = Incoming::new(key, header)?;
        let hidden = self.hidden_len();
        let opened = incoming.open((FROM_CLIENT, &[]), datagram, BLOCK + hidden);
        let parts = opened.map_err(refused)?;
        let session = ServerSide::Numbered(Box::new(Numbered {
            incoming,
            outgoing: Outgoing::new(key)?,
            headers: BlockEncryptor::new(key.bytes())?,
            hidden,
        }));
        Ok(Started::new(user, session, parts))
    }

    /// Does the work of [`Keys::start_session`] where only trying tells whose key it is.
    fn try_session(&self, datagram: &mut [u8], from: IpAddr) -> Result<Started, Refused> {
        let start = self.method().key_len();
        let (salt, sealed) = datagram.split_at_mut_checked(start).ok_or(Broken)?;
        let mut plain = vec![0; sealed.len().checked_sub(TAG).ok_or(Broken)?];
        let found = self.try_each(from, |key| {
            let aead = key.session(salt).ok()?;
            aead.open_into(FIRST, sealed, &mut plain).ok()
        });
        let (user, key, ()) = found.ok_or(Problem::Unknown)?;
        sealed[..plain.len()].copy_from_slice(&plain);
        let parts = Parts::find(&plain, start).map_err(|problem| Refused { user, problem })?;
        Ok(Started::new(user, ServerSide::Single(key.clone()), parts))
    }
}

impl Started {
    /// The session of `user`, whose first datagram has these `parts`.
    fn new(user: Option<usize>, session: ServerSide, parts: Parts) -> Self {
        Self {
            user,
            session: ServerSession(session),
            parts,
        }
    }
}

/// Mixes `block` with `other`.
fn mix(block: &mut Header, other: &Header) {
    for (byte, other) in block.iter_mut().zip(other) {
        *byte ^= other;
    }
}

impl ServerSession {
    /// Opens the next `datagram` of the client in its place, after [`Keys::session_of`] has looked
    /// at it.
    pub fn open(&mut self, datagram: &mut [u8]) -> Result<Parts, Problem> {
        match &mut self.0 {
            ServerSide::Numbered(numbered) => {
                let start = BLOCK + numbered.hidden;
                numbered.incoming.open((FROM_CLIENT, &[]), datagram, start)
            }
            ServerSide::Single(key) => open_single(key, datagram),
        }
    }

    /// Seals `payload`, which comes from `address`, in the form of SOCKS5, as a datagram for the
    /// client, which takes the place of what is in `out`.
    pub fn seal(
        &mut self,
        address: &[u8],
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Broken> {
        out.clear();
        let numbered = match &mut self.0 {
            ServerSide::Numbered(numbered) => numbered,
            ServerSide::Single(key) => return seal_single(key, (address, payload), out),
        };
        let header = numbered.outgoing.header();
        let mut hidden = header;
        numbered.headers.encrypt(&mut hidden)?;
        out.extend_from_slice(&hidden);
        let echoed = &numbered.incoming.session[..];
        let (from, what) = ((FROM_SERVER, echoed), (address, payload));
        numbered.outgoing.seal(&header, from, what, out)
    }
}

/// The datagrams of a client, as it sees them itself.
pub struct ClientSession(ClientSide);

/// How a client goes on.
enum ClientSide {
    /// With the methods of 2022.
    Numbered(Box<NumberedClient>),
    /// With the others: this is its key.
    Single(Key),
}

/// Both sides of a session as the client sees it.
struct NumberedClient {
    /// What it needs to get in.
    password: Password,
    /// What it sends.
    outgoing: Outgoing,
    /// Encrypts the blocks of that: with the key of the server, or its own if that has none.
    headers: BlockEncryptor,
    /// Decrypts the headers of what comes back.
    answers: BlockDecryptor,
    /// The session of the server.
    incoming: Option<Incoming>,
    /// The one before, if the server has started another one: some may be on their way still.
    before: Option<Incoming>,
}

impl ClientSession {
    /// Starts to send datagrams to a server with `password`.
    pub fn new(password: Password) -> Result<Self, Broken> {
        if !password.method().is_2022() {
            return Ok(Self(ClientSide::Single(password.user)));
        }
        let first = password.servers.first().unwrap_or(&password.user);
        Ok(Self(ClientSide::Numbered(Box::new(NumberedClient {
            headers: BlockEncryptor::new(first.bytes())?,
            answers: BlockDecryptor::new(password.user.bytes())?,
            outgoing: Outgoing::new(&password.user)?,
            incoming: None,
            before: None,
            password,
        }))))
    }

    /// Seals `payload`, which goes to `address`, in the form of SOCKS5, as a datagram for the
    /// server, which takes the place of what is in `out`.
    pub fn seal(
        &mut self,
        address: &[u8],
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Broken> {
        out.clear();
        let numbered = match &mut self.0 {
            ClientSide::Numbered(numbered) => numbered,
            ClientSide::Single(key) => return seal_single(key, (address, payload), out),
        };
        let header = numbered.outgoing.header();
        let mut hidden = header;
        numbered.headers.encrypt(&mut hidden)?;
        out.extend_from_slice(&hidden);
        for (server, mut identity) in numbered.password.hops() {
            mix(&mut identity, &header);
            BlockEncryptor::new(server.bytes())?.encrypt(&mut identity)?;
            out.extend_from_slice(&identity);
        }
        let what = (address, payload);
        numbered
            .outgoing
            .seal(&header, (FROM_CLIENT, &[]), what, out)
    }

    /// Opens an answer of the server in its place.
    pub fn open(&mut self, datagram: &mut [u8]) -> Result<Parts, Problem> {
        match &mut self.0 {
            ClientSide::Numbered(numbered) => numbered.open(datagram),
            ClientSide::Single(key) => open_single(key, datagram),
        }
    }
}

impl NumberedClient {
    /// Opens an answer of the server in its place. The server has started another session if the
    /// number says so, once an answer of that turns out to be sound.
    fn open(&mut self, datagram: &mut [u8]) -> Result<Parts, Problem> {
        let header = datagram.first_chunk_mut::<BLOCK>().ok_or(Broken)?;
        self.answers.decrypt(header)?;
        let session = session_in(header);
        let from = (FROM_SERVER, &self.outgoing.session[..]);
        let known = [&mut self.incoming, &mut self.before].into_iter().flatten();
        for incoming in known {
            if incoming.session == session {
                return incoming.open(from, datagram, BLOCK);
            }
        }
        let mut incoming = Incoming::new(&self.password.user, header)?;
        let parts = incoming.open(from, datagram, BLOCK)?;
        self.before = self.incoming.replace(incoming);
        Ok(parts)
    }
}
