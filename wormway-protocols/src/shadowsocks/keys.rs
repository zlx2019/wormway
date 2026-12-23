//! The keys of a server, and how it finds out which of its users a client is.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use super::cipher::{BLOCK, BlockDecryptor, Broken};
use super::{Key, Method};

/// The keys of a server and of its users.
pub struct Keys {
    /// How it encrypts.
    method: Method,
    /// Whose keys there are.
    pub(super) kind: Kind,
}

/// Whose keys a server has.
pub(super) enum Kind {
    /// One that all clients have, for a method of 2022.
    Shared {
        /// The key.
        key: Key,
        /// Decrypts the headers of datagrams with it.
        headers: BlockDecryptor,
    },
    /// Its own, for a method of 2022, which clients hide with it which user they are.
    Hidden {
        /// The key of the server.
        server: Key,
        /// Decrypts the headers of datagrams with it.
        headers: BlockDecryptor,
        /// The users and their keys, by what the server knows them by.
        users: HashMap<[u8; BLOCK], (usize, Key)>,
    },
    /// Those that a client may have, for the other methods. Only trying tells which one it is.
    Tried(Vec<Candidate>),
}

/// A key that a client may have.
pub(super) struct Candidate {
    /// The user, if they are told apart.
    user: Option<usize>,
    /// The key.
    key: Key,
    /// Stands for the address of the client that had it last.
    last: AtomicU64,
}

impl Keys {
    /// The keys of a server whose clients all have `key`.
    pub fn shared(key: Key) -> Result<Self, Broken> {
        let method = key.method();
        let kind = if method.is_2022() {
            let headers = BlockDecryptor::new(key.bytes())?;
            Kind::Shared { key, headers }
        } else {
            Kind::Tried(vec![Candidate::new(None, key)])
        };
        Ok(Self { method, kind })
    }

    /// The keys of a server with `method` whose `users` have one each. They are known by their
    /// place among them from now on. The methods of 2022 need the key of the `server` as well.
    pub fn of_users(
        method: Method,
        server: Option<Key>,
        users: impl IntoIterator<Item = Key>,
    ) -> Result<Self, Broken> {
        let users = users.into_iter().enumerate();
        let kind = if method.is_2022() {
            let server = server.ok_or(Broken)?;
            Kind::Hidden {
                headers: BlockDecryptor::new(server.bytes())?,
                server,
                users: users
                    .map(|(user, key)| (key.identity(), (user, key)))
                    .collect(),
            }
        } else {
            Kind::Tried(
                users
                    .map(|(user, key)| Candidate::new(Some(user), key))
                    .collect(),
            )
        };
        Ok(Self { method, kind })
    }

    /// Returns how the server encrypts.
    pub fn method(&self) -> Method {
        self.method
    }

    /// Returns the bytes between the salt of a request and what is sealed, or after the header of
    /// a datagram, that tell which user it is from.
    pub(super) fn hidden_len(&self) -> usize {
        match self.kind {
            Kind::Hidden { .. } => BLOCK,
            Kind::Shared { .. } | Kind::Tried(_) => 0,
        }
    }

    /// Tries the keys that a client at `from` may have until `attempt` gets somewhere with one:
    /// first those that a client with this address had last. Returns the user, the key, and what
    /// the attempt came to.
    pub(super) fn try_each<T>(
        &self,
        from: IpAddr,
        mut attempt: impl FnMut(&Key) -> Option<T>,
    ) -> Option<(Option<usize>, &Key, T)> {
        let Kind::Tried(candidates) = &self.kind else {
            return None;
        };
        let from = stands_for(from);
        let was_here = |candidate: &&Candidate| candidate.last.load(Ordering::Relaxed) == from;
        let first = candidates.iter().filter(was_here);
        let others = candidates.iter().filter(|candidate| !was_here(candidate));
        first.chain(others).find_map(|candidate| {
            let found = attempt(&candidate.key)?;
            candidate.last.store(from, Ordering::Relaxed);
            Some((candidate.user, &candidate.key, found))
        })
    }
}

impl Candidate {
    /// The key of `user`, which nobody has had so far.
    fn new(user: Option<usize>, key: Key) -> Self {
        Self {
            user,
            key,
            last: AtomicU64::new(0),
        }
    }
}

/// Returns a number that stands for `address`: only the order of keys goes by it.
fn stands_for(address: IpAddr) -> u64 {
    let mut hasher = DefaultHasher::new();
    address.hash(&mut hasher);
    hasher.finish()
}

impl fmt::Debug for Keys {
    /// Writes the method, but not the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keys({}, ..)", self.method)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key that an address had last is tried first the next time.
    #[test]
    fn tries_the_last_key_of_an_address_first() {
        let method = Method::Aes128Gcm;
        let users: Vec<Key> = ["a", "b", "c"]
            .map(|text| Key::of_user(method, text))
            .into();
        let keys = Keys::of_users(method, None, users.clone()).unwrap();
        let [here, there] = ["192.0.2.1", "192.0.2.2"].map(|ip| ip.parse().unwrap());
        let tries = |from, wanted: usize| {
            let mut count = 0;
            let found = keys.try_each(from, |key| {
                count += 1;
                (*key == users[wanted]).then_some(())
            });
            assert_eq!(found.unwrap().0, Some(wanted));
            count
        };
        assert_eq!((tries(here, 2), tries(here, 2), tries(there, 1)), (3, 1, 2));
        assert_eq!(
            (tries(there, 1), tries(there, 2), tries(there, 2)),
            (1, 3, 2)
        );
        assert!(keys.try_each(here, |_| None::<()>).is_none());
    }

    /// With the methods of 2022, servers with several users have a key of their own.
    #[test]
    fn needs_the_key_of_the_server() {
        let method = Method::Blake3Aes256Gcm;
        assert!(Keys::of_users(method, None, [Key::of_user(method, "a")]).is_err());
        let server = Some(Key::of_user(method, "server"));
        let keys = Keys::of_users(method, server, [Key::of_user(method, "a")]).unwrap();
        assert_eq!(keys.hidden_len(), BLOCK);
        assert!(
            keys.try_each(IpAddr::from([127, 0, 0, 1]), |_| Some(()))
                .is_none()
        );
        let shared = Keys::shared(Key::of_user(method, "a")).unwrap();
        assert_eq!((shared.hidden_len(), shared.method()), (0, method));
    }
}
