//! The keys of servers and their users, and those that are made from them for each connection.

use std::fmt;

use aws_lc_rs::hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, KeyType, Salt};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use md5::{Digest, Md5};

use super::Method;
use super::cipher::{Aead, BLOCK, Broken};

/// What the keys of connections are made for, with the methods of 2022.
const SESSION: &str = "shadowsocks 2022 session subkey";
/// What the keys are made for that hide which user a client is.
const IDENTITY: &str = "shadowsocks 2022 identity subkey";
/// What the keys of users are made for whose passwords are none by themselves.
const USER: &str = "wormway 2026-12-23 shadowsocks 2022 user key";
/// What the keys of connections are made for, with the other methods.
const SUBKEY: &[u8] = b"ss-subkey";
/// Room for every key.
const MAX_LEN: usize = 32;

/// The key of a server, or of one of its users.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// The method that it is for.
    method: Method,
    /// Its bytes, and zeros behind them.
    bytes: [u8; MAX_LEN],
}

/// A key that is no Base64 of as many bytes as its method takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "method \"{method}\" takes {length} random bytes in Base64, as openssl rand -base64 {length} prints",
    length = method.key_len()
)]
pub struct InvalidKey {
    /// The method.
    pub method: Method,
}

impl Key {
    /// Reads a key for `method`: random bytes in Base64 for those of 2022; for the others, `text`
    /// is a password that the key comes from.
    pub fn read(method: Method, text: &str) -> Result<Self, InvalidKey> {
        if !method.is_2022() {
            return Ok(Self::from_text(method, text));
        }
        let bytes = BASE64.decode(text).unwrap_or_default();
        if bytes.len() == method.key_len() {
            Ok(Self::new(method, &bytes))
        } else {
            Err(InvalidKey { method })
        }
    }

    /// Returns the key for `method` of a user with `password`: the password itself if it is a key,
    /// otherwise the one that comes from it, which is as hard to guess as the password.
    pub fn of_user(method: Method, password: &str) -> Self {
        Self::read(method, password).unwrap_or_else(|_| {
            let derived = blake3::derive_key(USER, password.as_bytes());
            Self::new(method, &derived[..method.key_len()])
        })
    }

    /// Makes the key for `method` that OpenSSL makes from `password` with MD5: hashes of the one
    /// before and the password, until there are enough bytes.
    fn from_text(method: Method, password: &str) -> Self {
        let mut bytes = Vec::with_capacity(MAX_LEN);
        while bytes.len() < method.key_len() {
            let last = bytes.len().saturating_sub(Md5::output_size());
            let hash = Md5::new()
                .chain_update(&bytes[last..])
                .chain_update(password)
                .finalize();
            bytes.extend_from_slice(&hash);
        }
        Self::new(method, &bytes)
    }

    /// Takes the first of `bytes`, as many as `method` says.
    fn new(method: Method, bytes: &[u8]) -> Self {
        let length = method.key_len();
        let mut key = [0; MAX_LEN];
        key[..length].copy_from_slice(&bytes[..length]);
        Self { method, bytes: key }
    }

    /// Returns the method that it is for.
    pub fn method(&self) -> Method {
        self.method
    }

    /// Returns its bytes.
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.method.key_len()]
    }

    /// Returns what a server knows its user by: the start of the hash of the key.
    pub(super) fn identity(&self) -> [u8; BLOCK] {
        let mut identity = [0; BLOCK];
        identity.copy_from_slice(&blake3::hash(self.bytes()).as_bytes()[..BLOCK]);
        identity
    }

    /// Returns the key for the direction of a connection, or for the datagrams, that has `salt`:
    /// the salt itself, or the number of a session.
    pub(super) fn session(&self, salt: &[u8]) -> Result<Aead, Broken> {
        let mut key = [0; MAX_LEN];
        let key = &mut key[..self.method.key_len()];
        if self.method.is_2022() {
            key.copy_from_slice(&self.derive(SESSION, salt)[..key.len()]);
        } else {
            let hidden = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(self.bytes());
            hidden.expand(&[SUBKEY], Length(key.len()))?.fill(key)?;
        }
        Aead::new(self.method, key)
    }

    /// Returns the bytes of the key that hides which user the client of a connection with `salt`
    /// is.
    pub(super) fn hiding(&self, salt: &[u8]) -> Self {
        Self::new(self.method, &self.derive(IDENTITY, salt))
    }

    /// Makes a key for `purpose` from this one and `salt`.
    fn derive(&self, purpose: &str, salt: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(purpose);
        hasher.update(self.bytes()).update(salt);
        hasher.finalize().into()
    }
}

impl fmt::Display for Key {
    /// Writes the key as clients have it, in Base64.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&BASE64.encode(self.bytes()))
    }
}

impl fmt::Debug for Key {
    /// Writes the method, but not the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({}, ..)", self.method)
    }
}

/// A number of bytes to make.
struct Length(usize);

impl KeyType for Length {
    /// Returns the number.
    fn len(&self) -> usize {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes `bytes` in hexadecimal digits.
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Passwords make the keys that `openssl enc -nosalt -P -md md5` prints for them.
    #[test]
    fn makes_keys_from_passwords() {
        for (method, password, expected) in [
            (
                Method::Aes128Gcm,
                "correct horse",
                "3cb4e732631f47e6eb961f34554b7cde",
            ),
            (
                Method::Aes256Gcm,
                "correct horse",
                "3cb4e732631f47e6eb961f34554b7cde8ace33bdac244269f1a356b6733e4cf5",
            ),
        ] {
            let key = Key::read(method, password).unwrap();
            assert_eq!(hex(key.bytes()), expected);
        }
        let chacha = Key::read(Method::ChaCha20Poly1305, "correct horse").unwrap();
        let aes = Key::read(Method::Aes256Gcm, "correct horse").unwrap();
        assert_eq!(chacha.bytes(), aes.bytes());
    }

    /// The methods of 2022 take random bytes, as many as they need, and users of theirs have a key
    /// whatever their password is.
    #[test]
    fn reads_keys() {
        let [short, long] = [
            "AAECAwQFBgcICQoLDA0ODw==",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ];
        let read = |method, text: &str| Key::read(method, text);
        let key = read(Method::Blake3Aes128Gcm, short).unwrap();
        assert_eq!(key.bytes(), (0..16).collect::<Vec<u8>>());
        assert_eq!(key.to_string(), short);
        assert!(!format!("{key:?}").contains("AAEC"));
        let key = read(Method::Blake3Aes256Gcm, long).unwrap();
        assert_eq!((key.bytes().len(), key.to_string()), (32, long.to_owned()));
        for (method, text) in [
            (Method::Blake3Aes128Gcm, long),
            (Method::Blake3Aes256Gcm, short),
            (Method::Blake3Aes128Gcm, "correct horse"),
            (Method::Blake3Aes128Gcm, ""),
        ] {
            let error = read(method, text).unwrap_err();
            assert!(error.to_string().contains("openssl rand"), "{error}");
        }

        let method = Method::Blake3Aes128Gcm;
        assert_eq!(Key::of_user(method, short), read(method, short).unwrap());
        let [one, two] = ["correct horse", "correct horsf"].map(|text| Key::of_user(method, text));
        assert!(one != two && one.identity() != two.identity());
        assert_eq!(one, Key::of_user(method, "correct horse"));
    }
}
