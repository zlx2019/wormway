//! The ciphers that seal and open messages, and single blocks.

use aws_lc_rs::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey,
};
use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::error::Unspecified;

use super::Method;

/// How much longer a message is once it is sealed.
pub(super) const TAG: usize = 16;
/// The length of a block.
pub(super) const BLOCK: usize = 16;

/// A message that nobody has sealed who has the key, or that was changed on its way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a message that does not go with the key")]
pub struct Broken;

impl From<Unspecified> for Broken {
    /// The library does not say more either.
    fn from(_: Unspecified) -> Self {
        Self
    }
}

/// A key that seals and opens messages, each with a nonce of its own.
pub(super) struct Aead(LessSafeKey);

impl Aead {
    /// Takes `key`, which has as many bytes as `method` says.
    pub(super) fn new(method: Method, key: &[u8]) -> Result<Self, Broken> {
        let algorithm = match method {
            Method::Blake3Aes128Gcm | Method::Aes128Gcm => &AES_128_GCM,
            Method::Blake3Aes256Gcm | Method::Aes256Gcm => &AES_256_GCM,
            Method::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        };
        Ok(Self(LessSafeKey::new(UnboundKey::new(algorithm, key)?)))
    }

    /// Opens `message` in its place, and returns what was in it. What does not go with the key is
    /// spoiled.
    pub(super) fn open<'a>(
        &self,
        nonce: [u8; NONCE_LEN],
        message: &'a mut [u8],
    ) -> Result<&'a mut [u8], Broken> {
        let nonce = Nonce::assume_unique_for_key(nonce);
        Ok(self.0.open_in_place(nonce, Aad::empty(), message)?)
    }

    /// Opens `message` into `plain`, which is as long as what is in it. The message stays as it
    /// is.
    pub(super) fn open_into(
        &self,
        nonce: [u8; NONCE_LEN],
        message: &[u8],
        plain: &mut [u8],
    ) -> Result<(), Broken> {
        let nonce = Nonce::assume_unique_for_key(nonce);
        let (sealed, tag) = message.split_last_chunk::<TAG>().ok_or(Broken)?;
        let opened = self
            .0
            .open_separate_gather(nonce, Aad::empty(), sealed, tag, plain);
        Ok(opened?)
    }

    /// Seals `plain` as a message at the end of `out`.
    pub(super) fn seal(
        &self,
        nonce: [u8; NONCE_LEN],
        plain: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Broken> {
        let nonce = Nonce::assume_unique_for_key(nonce);
        let sealed = self
            .0
            .seal_out_of_place_append(nonce, Aad::empty(), plain, &[], out);
        Ok(sealed?)
    }

    /// Seals what `out` has from `start` on.
    pub(super) fn seal_from(
        &self,
        nonce: [u8; NONCE_LEN],
        start: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Broken> {
        let nonce = Nonce::assume_unique_for_key(nonce);
        let plain = out.get_mut(start..).ok_or(Broken)?;
        let sealed = self
            .0
            .seal_in_place_separate_tag(nonce, Aad::empty(), plain);
        out.extend_from_slice(sealed?.as_ref());
        Ok(())
    }
}

/// A key for the messages of one direction of a connection, whose nonces count them.
pub(super) struct Sequence {
    /// The key.
    key: Aead,
    /// The number of the next message.
    next: u64,
}

impl Sequence {
    /// Starts to count.
    pub(super) fn new(key: Aead) -> Self {
        Self { key, next: 0 }
    }

    /// Returns the nonce of the next message: its number, with the lowest byte first.
    fn nonce(&mut self) -> [u8; NONCE_LEN] {
        let mut nonce = [0; NONCE_LEN];
        nonce[..8].copy_from_slice(&self.next.to_le_bytes());
        // Nobody gets to the end of it.
        self.next = self.next.wrapping_add(1);
        nonce
    }

    /// Opens the next message in its place, see [`Aead::open`].
    pub(super) fn open<'a>(&mut self, message: &'a mut [u8]) -> Result<&'a mut [u8], Broken> {
        let nonce = self.nonce();
        self.key.open(nonce, message)
    }

    /// Opens the next message into `plain`, see [`Aead::open_into`].
    pub(super) fn open_into(&mut self, message: &[u8], plain: &mut [u8]) -> Result<(), Broken> {
        let nonce = self.nonce();
        self.key.open_into(nonce, message, plain)
    }

    /// Seals the next message at the end of `out`.
    pub(super) fn seal(&mut self, plain: &[u8], out: &mut Vec<u8>) -> Result<(), Broken> {
        let nonce = self.nonce();
        self.key.seal(nonce, plain, out)
    }
}

/// Returns `key` as one of AES, if it has a length that AES knows.
fn block_key(key: &[u8]) -> Result<UnboundCipherKey, Broken> {
    let algorithm = match key.len() {
        16 => &AES_128,
        _ => &AES_256,
    };
    Ok(UnboundCipherKey::new(algorithm, key)?)
}

/// A key that encrypts single blocks. They look like others only if no two of them are the same,
/// which the protocol sees to.
pub(super) struct BlockEncryptor(EncryptingKey);

impl BlockEncryptor {
    /// Takes `key`, of 16 or 32 bytes.
    pub(super) fn new(key: &[u8]) -> Result<Self, Broken> {
        Ok(Self(EncryptingKey::ecb(block_key(key)?)?))
    }

    /// Encrypts `block` in its place.
    pub(super) fn encrypt(&self, block: &mut [u8; BLOCK]) -> Result<(), Broken> {
        self.0.encrypt(block)?;
        Ok(())
    }
}

/// A key that decrypts single blocks.
pub(super) struct BlockDecryptor(DecryptingKey);

impl BlockDecryptor {
    /// Takes `key`, of 16 or 32 bytes.
    pub(super) fn new(key: &[u8]) -> Result<Self, Broken> {
        Ok(Self(DecryptingKey::ecb(block_key(key)?)?))
    }

    /// Decrypts `block` in its place.
    pub(super) fn decrypt(&self, block: &mut [u8; BLOCK]) -> Result<(), Broken> {
        self.0.decrypt(block, DecryptionContext::None)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every method.
    const METHODS: [Method; 5] = [
        Method::Blake3Aes128Gcm,
        Method::Blake3Aes256Gcm,
        Method::Aes128Gcm,
        Method::Aes256Gcm,
        Method::ChaCha20Poly1305,
    ];

    /// What was sealed one way or the other is opened one way or the other, in the same order, and
    /// not if a bit of it is another one.
    #[test]
    fn seals_and_opens_messages() {
        for method in METHODS {
            let key = [7; 32];
            let aead = || Aead::new(method, &key[..method.key_len()]).unwrap();
            let (mut sealer, mut opener) = (Sequence::new(aead()), Sequence::new(aead()));
            let mut sealed = Vec::new();
            for message in [&b"first"[..], b"", b"third"] {
                sealer.seal(message, &mut sealed).unwrap();
                assert_eq!(sealed.len(), message.len() + TAG);
                let mut plain = vec![0; message.len()];
                opener.open_into(&sealed, &mut plain).unwrap();
                assert_eq!(plain, message);
                sealed.clear();
            }
            let mut again = Sequence::new(aead());
            sealer.next = 0;
            sealer.seal(b"first", &mut sealed).unwrap();
            assert_eq!(again.open(&mut sealed).unwrap(), b"first");

            let mut out = b"in front".to_vec();
            out.extend_from_slice(b"message");
            aead().seal_from([1; 12], 8, &mut out).unwrap();
            assert_eq!(&out[..8], b"in front");
            let mut changed = out.clone();
            changed[9] ^= 1;
            assert_eq!(aead().open([1; 12], &mut changed[8..]), Err(Broken));
            assert_eq!(aead().open([1; 12], &mut out[8..]).unwrap(), b"message");
            assert!(aead().open_into([1; 12], b"short", &mut []).is_err());
        }
    }

    /// Blocks are encrypted as FIPS 197 says.
    #[test]
    fn encrypts_blocks() {
        let key: Vec<u8> = (0..32).collect();
        let plain: [u8; 16] = std::array::from_fn(|i| (i * 0x11) as u8);
        for (length, start) in [(16, [0x69, 0xc4, 0xe0]), (32, [0x8e, 0xa2, 0xb7])] {
            let mut block = plain;
            let key = &key[..length];
            BlockEncryptor::new(key)
                .unwrap()
                .encrypt(&mut block)
                .unwrap();
            assert_eq!(block[..3], start);
            BlockDecryptor::new(key)
                .unwrap()
                .decrypt(&mut block)
                .unwrap();
            assert_eq!(block, plain);
        }
        assert!(BlockEncryptor::new(&key[..5]).is_err());
    }
}
