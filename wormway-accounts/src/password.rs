//! The checks of passwords. bcrypt takes milliseconds of CPU on purpose, so it runs on the
//! blocking pool, at most once per CPU core at the same time, and once for requests that show
//! the same password at the same time. What it has accepted is not checked again for as long as
//! the consumer keeps the same hash. Passwords that are known themselves are compared.

use std::hash::{BuildHasher, RandomState};
use std::num::NonZero;
use std::sync::Arc;

use quick_cache::sync::Cache;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

use crate::account::{Password, Refusal};

/// Most passwords remembered. When there are more, those seen once go first.
const MAX_ACCEPTED: usize = 10_000;

/// Checks passwords, and remembers the right ones.
pub(crate) struct PasswordChecks {
    /// What each password matched, by the SHA-256 of the salt, the name of the consumer and the
    /// password.
    accepted: Cache<[u8; 32], Arc<str>>,
    /// Random bytes hashed in front of each password, so that the keys do not give them away.
    salt: [u8; 16],
    /// One permit per CPU core: a flood of guesses waits for them rather than taking every core
    /// from everything else.
    permits: Arc<Semaphore>,
}

impl Default for PasswordChecks {
    /// Nothing accepted yet, a new salt, and a permit per CPU core.
    fn default() -> Self {
        // Keyed with random numbers of the system.
        let random = RandomState::new();
        let mut salt = [0; 16];
        salt[..8].copy_from_slice(&random.hash_one(0).to_ne_bytes());
        salt[8..].copy_from_slice(&random.hash_one(1).to_ne_bytes());
        let cores = std::thread::available_parallelism().map_or(1, NonZero::get);
        Self {
            accepted: Cache::new(MAX_ACCEPTED),
            salt,
            permits: Arc::new(Semaphore::new(cores)),
        }
    }
}

impl PasswordChecks {
    /// Checks `password` of the consumer called `name` against what is `known` about it. Passwords
    /// that were not accepted before are not checked while `refuses` holds.
    pub(crate) async fn check(
        &self,
        name: &str,
        password: &[u8],
        known: Password,
        refuses: impl Fn() -> bool,
    ) -> Result<(), Refusal> {
        let key = self.key(name, password);
        let hash = match known {
            Password::Hash(hash) => hash,
            Password::Text(text) => return self.compare(key, password, text, refuses),
        };
        loop {
            // Whoever comes while another request has the same password checked waits for that.
            let guard = match self.accepted.get_value_or_guard_async(&key).await {
                Ok(matched) if matched == hash => return Ok(()),
                Ok(_) => {
                    // The consumer has another hash by now.
                    self.accepted.remove_if(&key, |matched| *matched != hash);
                    continue;
                }
                Err(guard) => guard,
            };
            if refuses() {
                return Err(Refusal::TooManyGuesses);
            }
            let permit = self.permits.clone().acquire_owned().await;
            let permit = permit.map_err(|_| Refusal::NotChecked)?;
            // Others from the same place may have been wrong while this one waited.
            if refuses() {
                return Err(Refusal::TooManyGuesses);
            }
            let (password, against) = (password.to_vec(), hash.clone());
            let checked = tokio::task::spawn_blocking(move || {
                // The permit goes with the check, which runs to its end even if the request
                // stops waiting for it.
                let _permit = permit;
                bcrypt::verify(password, &against)
            })
            .await;
            return match checked {
                Ok(Ok(true)) => {
                    // It fails only if the entry was removed in between: the next one checks again.
                    let _ = guard.insert(hash);
                    Ok(())
                }
                Ok(Ok(false)) => Err(Refusal::WrongPassword),
                Ok(Err(error)) => {
                    tracing::error!(consumer = name, "cannot check the password: {error}");
                    Err(Refusal::NotChecked)
                }
                Err(error) => {
                    tracing::error!(consumer = name, "cannot check the password: {error}");
                    Err(Refusal::NotChecked)
                }
            };
        }
    }

    /// Compares `password`, which has this `key`, with `text`, the right one. While `refuses`
    /// holds, one that was not accepted before learns nothing.
    fn compare(
        &self,
        key: [u8; 32],
        password: &[u8],
        text: Arc<str>,
        refuses: impl Fn() -> bool,
    ) -> Result<(), Refusal> {
        if self.accepted.get(&key).is_some_and(|known| known == text) {
            return Ok(());
        }
        if refuses() {
            return Err(Refusal::TooManyGuesses);
        }
        if !bool::from(password.ct_eq(text.as_bytes())) {
            return Err(Refusal::WrongPassword);
        }
        self.accepted.insert(key, text);
        Ok(())
    }

    /// Returns the key of `password` of the consumer called `name`.
    fn key(&self, name: &str, password: &[u8]) -> [u8; 32] {
        // Names hold no zero bytes, so nothing else has the same input.
        Sha256::new()
            .chain_update(self.salt)
            .chain_update(name)
            .chain_update([0])
            .chain_update(password)
            .finalize()
            .into()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// How long any check of a test may take, so that a test that hangs fails instead.
    const LIMIT: Duration = Duration::from_secs(10);

    /// The bcrypt hash of `password` with the lowest cost.
    fn hash(password: &str) -> Arc<str> {
        bcrypt::hash(password, 4).unwrap().into()
    }

    /// Never refuses.
    fn never() -> bool {
        false
    }

    /// What bcrypt accepted needs no other check, and so no permit, as long as the hash stays the
    /// same; what it did not accept does.
    #[tokio::test]
    async fn remembers_right_passwords() {
        let checks = PasswordChecks::default();
        let (old, new) = (hash("secret"), hash("secret"));
        let check = async |name, password: &str, hash: &Arc<str>| {
            let hash = Password::Hash(hash.clone());
            let checked = checks.check(name, password.as_bytes(), hash, never);
            tokio::time::timeout(Duration::from_millis(300), checked).await
        };
        assert_eq!(check("a", "secret", &old).await, Ok(Ok(())));
        let wrong = Ok(Err(Refusal::WrongPassword));
        assert_eq!(check("a", "Secret", &old).await, wrong);
        let all = u32::try_from(checks.permits.available_permits()).unwrap();
        let taken = checks.permits.clone().acquire_many_owned(all).await;
        assert_eq!(check("a", "secret", &old).await, Ok(Ok(())));
        // Guesses that are refused do not touch what was accepted.
        let hash_of = |hash: &Arc<str>| Password::Hash(hash.clone());
        let refused = checks.check("a", b"secret", hash_of(&old), || true).await;
        assert_eq!(refused, Ok(()));
        for (name, password, hash) in [
            ("a", "Secret", &old),
            ("b", "secret", &old),
            ("a", "secret", &new),
        ] {
            assert!(
                check(name, password, hash).await.is_err(),
                "{name} {password}"
            );
        }
        drop(taken);
        assert_eq!(check("a", "secret", &new).await, Ok(Ok(())));
        let refused = checks.check("b", b"secret", hash_of(&old), || true).await;
        assert_eq!(refused, Err(Refusal::TooManyGuesses));

        // The keys do not give the passwords away.
        let key = checks.key("a", b"secret");
        assert_ne!(key, PasswordChecks::default().key("a", b"secret"));
        assert_ne!(key, checks.key("a", b"secret "));
    }

    /// Passwords that are known are compared, and those that were right before still count while
    /// no more are looked at.
    #[tokio::test]
    async fn compares_known_passwords() {
        let checks = PasswordChecks::default();
        let known = |text: &str| Password::Text(text.into());
        let check = async |password: &str, text: &str, refuses: bool| {
            let password = password.as_bytes();
            checks.check("a", password, known(text), || refuses).await
        };
        assert_eq!(
            check("one", "one", true).await,
            Err(Refusal::TooManyGuesses)
        );
        for wrong in ["", "on", "One", "one "] {
            let refused = check(wrong, "one", false).await;
            assert_eq!(refused, Err(Refusal::WrongPassword), "{wrong:?}");
        }
        assert_eq!(check("one", "one", false).await, Ok(()));
        assert_eq!(check("one", "one", true).await, Ok(()));
        // It has another one by now.
        assert_eq!(
            check("one", "two", true).await,
            Err(Refusal::TooManyGuesses)
        );
        assert_eq!(
            check("one", "two", false).await,
            Err(Refusal::WrongPassword)
        );
    }

    /// Requests that show the same password at once have it checked once, unless it is wrong.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn checks_the_same_password_once() {
        let checks = Arc::new(PasswordChecks::default());
        let all = u32::try_from(checks.permits.available_permits()).unwrap();
        let taken = checks.permits.clone().acquire_many_owned(all).await;
        let hash = hash("secret");
        let looked = Arc::new(AtomicUsize::new(0));
        let mut waiting = Vec::new();
        for _ in 0..20 {
            let (checks, hash, looked) = (checks.clone(), hash.clone(), looked.clone());
            waiting.push(tokio::spawn(async move {
                let count = || {
                    looked.fetch_add(1, Ordering::SeqCst);
                    false
                };
                let hash = Password::Hash(hash);
                checks.check("a", b"secret", hash, count).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(taken);
        for request in waiting {
            let checked = tokio::time::timeout(LIMIT, request).await;
            assert_eq!(checked.unwrap().unwrap(), Ok(()));
        }
        // The one that checks asks twice whether it may: before it waits, and after.
        assert_eq!(looked.load(Ordering::SeqCst), 2);
    }
}
