//! What clients have to get in.

use std::fmt;

use super::cipher::{BLOCK, BlockEncryptor, Broken};
use super::{InvalidKey, Key, Method};

/// What a client needs to use a server: its own key, and with the methods of 2022 the key of the
/// server in front of it, if that has several users, or those of several servers that pass a
/// connection on to each other.
#[derive(Clone, PartialEq, Eq)]
pub struct Password {
    /// The keys of the servers that tell their users apart, in the order of the way.
    pub(super) servers: Vec<Key>,
    /// The key of the client.
    pub(super) user: Key,
}

impl Password {
    /// Reads the password for `method` as clients have it: with the methods of 2022, keys in
    /// Base64 with colons in between, of which the last one is that of the client.
    pub fn read(method: Method, text: &str) -> Result<Self, InvalidKey> {
        let (servers, user) = match text.rsplit_once(':') {
            Some((servers, user)) if method.is_2022() => (Some(servers), user),
            _ => (None, text),
        };
        let servers = servers.into_iter().flat_map(|servers| servers.split(':'));
        Ok(Self {
            servers: servers
                .map(|key| Key::read(method, key))
                .collect::<Result<_, _>>()?,
            user: Key::read(method, user)?,
        })
    }

    /// Returns the method that it is for.
    pub fn method(&self) -> Method {
        self.user.method()
    }

    /// Returns the key of each server with what it knows the next one by, or the user behind the
    /// last one.
    pub(super) fn hops(&self) -> impl Iterator<Item = (&Key, [u8; BLOCK])> {
        let next = self.servers.iter().skip(1).chain([&self.user]);
        self.servers.iter().zip(next.map(Key::identity))
    }

    /// Writes at the end of `out` who the user of a connection with `salt` is, for each server
    /// that has to know.
    pub(super) fn hide_user(&self, salt: &[u8], out: &mut Vec<u8>) -> Result<(), Broken> {
        for (server, mut identity) in self.hops() {
            BlockEncryptor::new(server.hiding(salt).bytes())?.encrypt(&mut identity)?;
            out.extend_from_slice(&identity);
        }
        Ok(())
    }
}

impl fmt::Debug for Password {
    /// Writes the method, but not the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Password({}, ..)", self.method())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Passwords of 2022 are lists of keys, others are any text.
    #[test]
    fn reads_passwords() {
        let key = "AAECAwQFBgcICQoLDA0ODw==";
        let read = |text: &str| Password::read(Method::Blake3Aes128Gcm, text);
        assert!(read(key).unwrap().servers.is_empty());
        let several = read(&format!("{key}:{key}:{key}")).unwrap();
        assert_eq!(several.servers.len(), 2);
        assert!(!format!("{several:?}").contains("AAEC"));
        for text in ["", ":", &format!("{key}:"), &format!(":{key}"), "secret"] {
            assert!(read(text).is_err(), "{text}");
        }
        let old = Password::read(Method::Aes128Gcm, "a:b").unwrap();
        assert!(old.servers.is_empty());
        assert_eq!(old.user, Key::read(Method::Aes128Gcm, "a:b").unwrap());
    }
}
