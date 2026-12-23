//! The consumers of Wormway while it runs: who they are, by a password or an API key, whether
//! they may come in, and what each one uses.
//!
//! [`Accounts`] is shared by everything that lets consumers in. [`Accounts::register`] adds the
//! engine that takes the consumers of each configuration. The [`Account`] of a consumer lives for
//! as long as the consumer is in the configuration, whatever else about it changes, so that its
//! connections and its traffic are counted on. When a consumer is removed or turned off, or has
//! expired, its [`Session`]s are told to end.

mod account;
mod guesses;
mod pace;
mod password;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use sha2::{Digest, Sha256};
use wormway_core::config::{Config, Consumer, Issue, Name};
use wormway_runtime::{BoxFuture, Engine, Services, Staged};

pub use crate::account::{Account, Refusal, Session};
use crate::guesses::Guesses;
use crate::password::PasswordChecks;

/// How often the accounts are looked at for those that have expired and for periods of quotas
/// that have ended.
const LOOK_EVERY: Duration = Duration::from_secs(5);

/// The accounts of the consumers in effect. Clones share them.
#[derive(Clone, Default)]
pub struct Accounts {
    /// What the clones share.
    shared: Arc<Shared>,
}

/// What the clones of [`Accounts`] share.
#[derive(Default)]
struct Shared {
    /// The accounts of the configuration in effect.
    index: ArcSwap<Index>,
    /// The checks of passwords.
    passwords: PasswordChecks,
    /// The wrong passwords of late.
    guesses: Guesses,
    /// Whether a task looks at the accounts.
    watched: AtomicBool,
}

/// Accounts and the ways to find them.
#[derive(Default)]
struct Index {
    /// By the name of the consumer.
    by_name: BTreeMap<Name, Arc<Account>>,
    /// By the SHA-256 of each API key.
    by_key: HashMap<[u8; 32], Arc<Account>>,
}

impl Accounts {
    /// Creates accounts without any consumer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the engine that takes the consumers of each configuration.
    pub fn register(&self, services: &mut Services) {
        services.add_engine(self.clone());
    }

    /// Returns the account of the consumer called `name`.
    pub fn find(&self, name: &str) -> Option<Arc<Account>> {
        self.shared.index.load().by_name.get(name).cloned()
    }

    /// Returns every account, in the order of the names.
    pub fn list(&self) -> Vec<Arc<Account>> {
        self.shared.index.load().by_name.values().cloned().collect()
    }

    /// Returns the account that API key `key` belongs to, if its consumer may come in.
    pub fn by_api_key(&self, key: &[u8]) -> Result<Arc<Account>, Refusal> {
        let hash: [u8; 32] = Sha256::digest(key).into();
        let account = self.shared.index.load().by_key.get(&hash).cloned();
        let account = account.ok_or(Refusal::UnknownApiKey)?;
        account.check(SystemTime::now())?;
        Ok(account)
    }

    /// Returns the account of the consumer called `name` if `password` is the one of the consumer,
    /// who may come in. After several wrong passwords from the address `from`, no more are
    /// checked for a while but those that have been right before.
    pub async fn sign_in(
        &self,
        name: &str,
        password: &[u8],
        from: IpAddr,
    ) -> Result<Arc<Account>, Refusal> {
        let Shared {
            passwords, guesses, ..
        } = &*self.shared;
        let refuses = || guesses.refuse(from, Instant::now());
        let known = self.find(name);
        let known = known.and_then(|account| Some((account.password()?, account)));
        let Some((hash, account)) = known else {
            if refuses() {
                return Err(Refusal::TooManyGuesses);
            }
            guesses.add(from, Instant::now());
            return Err(Refusal::UnknownConsumer);
        };
        let checked = passwords.check(name, password, hash, refuses).await;
        if checked == Err(Refusal::WrongPassword) {
            guesses.add(from, Instant::now());
        }
        checked?;
        account.check(SystemTime::now())?;
        Ok(account)
    }
}

impl Engine for Accounts {
    /// Takes the consumers of `config`, which have no problems that validation misses.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            if !self.shared.watched.swap(true, Ordering::Relaxed) {
                tokio::spawn(watch(Arc::downgrade(&self.shared)));
            }
            let next: Box<dyn Staged> = Box::new(Next {
                shared: self.shared.clone(),
                consumers: config.consumers.clone(),
            });
            Ok(next)
        })
    }
}

/// The consumers of the next configuration.
struct Next {
    /// Where they go.
    shared: Arc<Shared>,
    /// The consumers.
    consumers: BTreeMap<Name, Consumer>,
}

impl Staged for Next {
    /// Gives the consumers that stay their new settings, adds the new ones, and ends the sessions
    /// of those that are gone.
    fn commit(self: Box<Self>) {
        let now = SystemTime::now();
        let running = self.shared.index.load_full();
        let mut next = Index::default();
        for (name, consumer) in &self.consumers {
            let account = match running.by_name.get(name) {
                Some(account) => account.clone(),
                None => Arc::new(Account::new(name.clone())),
            };
            account.update(consumer, now);
            for key in &consumer.api_keys {
                next.by_key.insert(*key.bytes(), account.clone());
            }
            next.by_name.insert(name.clone(), account);
        }
        for (name, account) in &running.by_name {
            if !next.by_name.contains_key(name) {
                account.close();
            }
        }
        self.shared.index.store(Arc::new(next));
    }
}

/// Looks at the accounts every now and then, for as long as there are any.
async fn watch(shared: Weak<Shared>) {
    let mut ticks = tokio::time::interval(LOOK_EVERY);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        let Some(shared) = shared.upgrade() else {
            return;
        };
        let now = SystemTime::now();
        for account in shared.index.load().by_name.values() {
            account.look(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use wormway_runtime::{Direction, Meter, Pass};

    use super::*;

    /// The SHA-256 of `test`.
    const TEST_KEY: &str =
        "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    /// Where passwords come from in these tests.
    const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// Puts the consumers of `text` in effect.
    async fn apply(accounts: &Accounts, text: &str) {
        let config = Config::from_toml(&format!("version = 1\n{text}")).unwrap();
        accounts.prepare(&config).await.ok().unwrap().commit();
    }

    /// The bcrypt hash of `password` with the lowest cost.
    fn hash(password: &str) -> String {
        bcrypt::hash(password, 4).unwrap()
    }

    /// Returns the name that `result` lets in, or why it does not.
    fn name(result: Result<Arc<Account>, Refusal>) -> Result<String, Refusal> {
        result.map(|account| account.name().to_string())
    }

    /// Consumers come in with their password or an API key, for as long as the configuration
    /// has them.
    #[tokio::test]
    async fn lets_consumers_in() {
        let accounts = Accounts::new();
        let alice = format!(
            "[consumers.alice]\npassword_hash = \"{}\"\napi_keys = [\"{TEST_KEY}\"]\n",
            hash("secret")
        );
        apply(&accounts, &format!("{alice}[consumers.bob]\n")).await;
        let sign_in = async |user: &str, password: &str| {
            name(accounts.sign_in(user, password.as_bytes(), HERE).await)
        };
        assert_eq!(sign_in("alice", "secret").await, Ok("alice".to_owned()));
        assert_eq!(
            sign_in("alice", "Secret").await,
            Err(Refusal::WrongPassword)
        );
        for unknown in ["bob", "carol", "Alice", ""] {
            let refused = sign_in(unknown, "secret").await;
            assert_eq!(refused, Err(Refusal::UnknownConsumer), "{unknown}");
        }
        assert_eq!(name(accounts.by_api_key(b"test")), Ok("alice".to_owned()));
        assert_eq!(
            name(accounts.by_api_key(b"tset")),
            Err(Refusal::UnknownApiKey)
        );
        let names: Vec<_> = accounts
            .list()
            .iter()
            .map(|a| a.name().to_string())
            .collect();
        assert_eq!(names, ["alice", "bob"]);

        apply(&accounts, "[consumers.bob]\n").await;
        assert_eq!(
            sign_in("alice", "secret").await,
            Err(Refusal::UnknownConsumer)
        );
        assert_eq!(
            name(accounts.by_api_key(b"test")),
            Err(Refusal::UnknownApiKey)
        );
    }

    /// Consumers that are turned off or have expired are not let in, whatever they show, and
    /// their sessions end; those that stay keep theirs.
    #[tokio::test]
    async fn ends_sessions_of_consumers_that_leave() {
        let accounts = Accounts::new();
        let consumer = |name: &str, more: &str| {
            format!(
                "[consumers.{name}]\npassword_hash = \"{}\"\n{more}\n",
                hash("secret")
            )
        };
        let all = |more: &str| {
            ["off", "past", "gone", "stays"]
                .map(|name| consumer(name, more))
                .concat()
        };
        apply(&accounts, &all("")).await;
        let session = |name: &str| accounts.find(name).unwrap().open().unwrap();
        let sessions = ["off", "past", "gone", "stays"].map(session);
        let next = [
            consumer("off", "enabled = false"),
            consumer("past", "expires_at = 2020-01-01T00:00:00Z"),
            consumer("stays", "expires_at = 2999-01-01T00:00:00Z"),
        ];
        apply(&accounts, &next.concat()).await;
        for session in &sessions[..3] {
            let ended = tokio::time::timeout(Duration::from_secs(5), session.ended()).await;
            assert!(ended.is_ok(), "{}", session.account().name());
        }
        let still = tokio::time::timeout(Duration::from_millis(50), sessions[3].ended()).await;
        assert!(still.is_err());
        for (user, refusal) in [("off", Refusal::TurnedOff), ("past", Refusal::Expired)] {
            assert_eq!(
                name(accounts.sign_in(user, b"secret", HERE).await),
                Err(refusal)
            );
            assert_eq!(accounts.find(user).unwrap().open().err(), Some(refusal));
        }
        // Nobody comes back through what was found before.
        assert_eq!(sessions[2].account().open().err(), Some(Refusal::TurnedOff));

        // Those that come back can connect again, and count on.
        apply(&accounts, &all("")).await;
        let off = accounts.find("off").unwrap();
        assert!(Arc::ptr_eq(&off, sessions[0].account()));
        let again = off.open().unwrap();
        assert_eq!(off.connections(), 2);
        drop(again);
        assert_eq!(off.connections(), 1);
    }

    /// Limits and quotas hold for the sessions of a consumer together, and changes of them for
    /// those that are open.
    #[tokio::test]
    async fn keeps_consumers_to_their_limits() {
        let accounts = Accounts::new();
        apply(
            &accounts,
            "[consumers.a]\nlimits = { connections = 2 }\nquota = { traffic = \"1000B\" }\n",
        )
        .await;
        let account = accounts.find("a").unwrap();
        let (one, two) = (account.open().unwrap(), account.open().unwrap());
        assert_eq!(account.open().err(), Some(Refusal::TooManyConnections));
        assert_eq!(one.count(Direction::Up, 600), Pass::On);
        assert_eq!(two.count(Direction::Down, 400), Pass::On);
        assert_eq!((account.used(), account.traffic()), (1000, (600, 400)));
        assert_eq!(account.check(SystemTime::now()), Err(Refusal::QuotaUsedUp));
        assert_eq!(one.count(Direction::Down, 1), Pass::Stop);
        drop(two);
        assert_eq!(account.open().err(), Some(Refusal::QuotaUsedUp));

        apply(
            &accounts,
            "[consumers.a]\nlimits = { bandwidth = \"1000B\" }\nquota = { traffic = \"1GiB\" }\n",
        )
        .await;
        let two = account.open().unwrap();
        let pauses = [
            one.count(Direction::Down, 500),
            two.count(Direction::Down, 500),
        ];
        let waits = pauses.map(|pass| match pass {
            Pass::After(wait) => wait.as_millis(),
            other => panic!("{other:?}"),
        });
        assert!((400..=500).contains(&waits[0]), "{waits:?}");
        assert!((900..=1000).contains(&waits[1]), "{waits:?}");
        assert!(
            matches!(two.count(Direction::Up, 500), Pass::After(wait) if wait.as_millis() <= 500)
        );
        assert_eq!(account.traffic(), (1100, 1401));
    }

    /// After ten wrong passwords from an address, no more are checked from there for a minute,
    /// but consumers whose password has been right before still come in.
    #[tokio::test]
    async fn stops_guesses() {
        let accounts = Accounts::new();
        let text = ["alice", "bob"].map(|name| {
            format!(
                "[consumers.{name}]\npassword_hash = \"{}\"\n",
                hash("secret")
            )
        });
        apply(&accounts, &text.concat()).await;
        let sign_in = async |user: &str, password: &str, from: IpAddr| {
            name(accounts.sign_in(user, password.as_bytes(), from).await)
        };
        let alice = Ok("alice".to_owned());
        assert_eq!(sign_in("alice", "secret", HERE).await, alice);
        for guess in 0..5 {
            let guess = guess.to_string();
            let refused = sign_in("alice", &guess, HERE).await;
            assert_eq!(refused, Err(Refusal::WrongPassword));
            let refused = sign_in(&guess, "secret", HERE).await;
            assert_eq!(refused, Err(Refusal::UnknownConsumer));
        }
        let refused = Err(Refusal::TooManyGuesses);
        assert_eq!(sign_in("bob", "secret", HERE).await, refused);
        assert_eq!(sign_in("carol", "secret", HERE).await, refused);
        assert_eq!(sign_in("alice", "secret", HERE).await, alice);
        let elsewhere = "192.0.2.1".parse().unwrap();
        assert_eq!(
            sign_in("bob", "secret", elsewhere).await,
            Ok("bob".to_owned())
        );
    }

    /// The accounts are looked at while they are in use, and forgotten with the last clone.
    #[tokio::test(start_paused = true)]
    async fn looks_at_the_accounts() {
        let accounts = Accounts::new();
        apply(
            &accounts,
            "[consumers.a]\nquota = { traffic = \"10B\", per = \"day\" }\n",
        )
        .await;
        let account = accounts.find("a").unwrap();
        account.add(Direction::Up, 10);
        assert_eq!(account.used(), 10);
        account.pretend_period_ended();
        tokio::time::sleep(LOOK_EVERY * 2).await;
        assert_eq!(account.used(), 0);
        let shared = Arc::downgrade(&accounts.shared);
        drop(accounts);
        assert!(shared.upgrade().is_none());
    }
}
