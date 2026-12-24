//! The consumers of Wormway while it runs: who they are, by a password or an API key, whether
//! they may come in, and what each one uses.
//!
//! [`Accounts`] is shared by everything that lets consumers in. [`Accounts::register`] adds the
//! engine that takes the consumers of each configuration. The [`Account`] of a consumer lives for
//! as long as the consumer is in the configuration, whatever else about it changes, so that its
//! connections and its traffic are counted on. When a consumer is removed or turned off, or has
//! expired, its [`Session`]s are told to end.
//!
//! What goes through the listeners is counted by consumer with a [`Counter`]. With a
//! [`UsageStore`], [`Accounts::run`] saves it every minute, and quotas go on after a restart
//! where they were.

mod account;
mod guesses;
mod pace;
mod password;
mod usage;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use wormway_core::config::{Config, Consumer, Issue, Name, Secret, Uuid};
use wormway_runtime::{
    AccountsReport, BoxError, BoxFuture, ConsumerReport, Engine, Services, Staged,
};

pub use crate::account::{Account, Refusal, Session};
use crate::account::{Period, period_of};
use crate::guesses::Guesses;
use crate::password::PasswordChecks;
use crate::usage::Ledger;
pub use crate::usage::{Counter, UsageStore, Used};

/// How often the accounts are looked at for those that have expired and for periods of quotas
/// that have ended.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// How often what was used is saved, on the minute.
const SAVE_EVERY: Duration = Duration::from_secs(60);

/// The accounts of the consumers in effect. Clones share them. By default there are none.
#[derive(Clone, Default)]
pub struct Accounts {
    /// What the clones share.
    shared: Arc<Shared>,
}

/// What the clones of [`Accounts`] share.
#[derive(Default)]
struct Shared {
    /// The directory that the files with passwords are relative to.
    base: PathBuf,
    /// Where what was used is saved, if anywhere.
    store: Option<Arc<dyn UsageStore>>,
    /// What was used and is not saved yet.
    ledger: Arc<Ledger>,
    /// Held while it is saved.
    saved: Mutex<Saved>,
    /// The accounts of the configuration in effect.
    index: ArcSwap<Index>,
    /// The checks of passwords.
    passwords: PasswordChecks,
    /// The wrong passwords of late.
    guesses: Guesses,
    /// Whether a task looks at the accounts.
    watched: AtomicBool,
}

/// What was saved last.
struct Saved {
    /// The hour of it, which what was used since belongs to: the last save of each hour is at its
    /// end.
    hour: SystemTime,
    /// The totals of the accounts then.
    totals: HashMap<Name, u64>,
}

impl Default for Saved {
    /// Nothing until now.
    fn default() -> Self {
        Self {
            hour: usage::hour(SystemTime::now()),
            totals: HashMap::new(),
        }
    }
}

/// Accounts and the ways to find them.
#[derive(Default)]
struct Index {
    /// By the name of the consumer.
    by_name: BTreeMap<Name, Arc<Account>>,
    /// By the SHA-256 of each API key.
    by_key: HashMap<[u8; 32], Arc<Account>>,
    /// Those of whom something is known that nobody else has.
    known: Arc<Vec<Known>>,
}

/// A consumer of whom something is known that only it and its clients have.
pub struct Known {
    /// Its account.
    pub account: Arc<Account>,
    /// Its password, if that is known itself, rather than its hash.
    pub password: Option<Arc<str>>,
    /// Its UUID, if the configuration has one.
    pub uuid: Option<Uuid>,
}

impl Accounts {
    /// Creates accounts without any consumer, whose usage is forgotten when the program ends.
    /// Files with passwords are relative to `base`, the directory of the configuration.
    pub fn new(base: impl Into<PathBuf>) -> Self {
        Self {
            shared: Arc::new(Shared {
                base: base.into(),
                ..Shared::default()
            }),
        }
    }

    /// Creates accounts like [`Accounts::new`] whose usage is kept in `store`: [`Accounts::run`]
    /// saves it, and [`Accounts::save`] what is left in the end.
    pub fn with_store(base: impl Into<PathBuf>, store: impl UsageStore) -> Self {
        Self {
            shared: Arc::new(Shared {
                base: base.into(),
                store: Some(Arc::new(store)),
                ..Shared::default()
            }),
        }
    }

    /// Adds the engine that takes the consumers of each configuration, and the report of what
    /// they use.
    pub fn register(&self, services: &mut Services) {
        services.add_engine(self.clone());
        services.set_accounts_report(self.clone());
    }

    /// Returns the account of the consumer called `name`.
    pub fn find(&self, name: &str) -> Option<Arc<Account>> {
        self.shared.index.load().by_name.get(name).cloned()
    }

    /// Returns every account, in the order of the names.
    pub fn list(&self) -> Vec<Arc<Account>> {
        self.shared.index.load().by_name.values().cloned().collect()
    }

    /// Returns the consumers with a password that is known itself, or a UUID, in the order of their
    /// names, for protocols that know a client by nothing else. The list is the same one until the
    /// configuration changes. Whoever is on it may still have been turned off or have expired:
    /// [`Account::open`] tells.
    pub fn known(&self) -> Arc<Vec<Known>> {
        self.shared.index.load().known.clone()
    }

    /// Returns what counts the traffic of clients on `listener` that nobody knows.
    pub fn strangers(&self, listener: &Name) -> Counter {
        Counter::new(None, self.shared.ledger.entry(None, listener))
    }

    /// Saves what was used every minute, for as long as it is polled.
    pub async fn run(self) {
        loop {
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            let past = now.unwrap_or_default().as_millis() % SAVE_EVERY.as_millis();
            let past = u64::try_from(past).unwrap_or_default();
            tokio::time::sleep(SAVE_EVERY - Duration::from_millis(past)).await;
            self.save().await;
        }
    }

    /// Saves what was used since the last time, if there is somewhere to save it. What cannot be
    /// saved is tried again the next time.
    pub async fn save(&self) {
        let mut saved = self.shared.saved.lock().await;
        self.save_since(&mut saved).await;
    }

    /// Does the work of [`Accounts::save`] with what was `saved` last.
    async fn save_since(&self, saved: &mut Saved) {
        let Shared { store, ledger, .. } = &*self.shared;
        let Some(store) = store else { return };
        let accounts = self.list().into_iter();
        let totals = accounts.map(|account| (account.name().clone(), account.total()));
        let (totals, used) = (totals.collect(), ledger.take());
        if !used.is_empty()
            && let Err(error) = store.save(saved.hour, &used).await
        {
            tracing::warn!("cannot save the usage of consumers, trying again later: {error}");
            ledger.put_back(&used);
            return;
        }
        saved.hour = usage::hour(SystemTime::now());
        saved.totals = totals;
    }

    /// Does the work of [`AccountsReport::reset_quota`].
    async fn start_anew(&self, name: &Name) -> Result<bool, BoxError> {
        let Some(account) = self.find(name.as_str()) else {
            return Ok(false);
        };
        // Held to the end, so that nothing is saved in between.
        let mut saved = self.shared.saved.lock().await;
        self.save_since(&mut saved).await;
        let since = account.since();
        if let Some(store) = &self.shared.store {
            store.reset_quota(name, since).await?;
        }
        account.begin(since);
        Ok(true)
    }

    /// Returns what is known about the periods of `consumers` at `now` whose traffic is counted
    /// from another moment on than before.
    async fn restore(
        &self,
        consumers: &BTreeMap<Name, Consumer>,
        now: SystemTime,
    ) -> HashMap<Name, Period> {
        let Some(store) = &self.shared.store else {
            return HashMap::new();
        };
        let changed = consumers.iter().filter_map(|(name, consumer)| {
            let start = period_of(consumer.quota).start(now);
            let known = self.find(name.as_str());
            known
                .is_none_or(|account| account.since() != start)
                .then_some((name, start))
        });
        let changed: Vec<_> = changed.collect();
        let starts: BTreeSet<_> = changed.iter().map(|(_, start)| *start).collect();
        let mut restored = HashMap::new();
        if starts.is_empty() {
            return restored;
        }
        let mut saved = self.shared.saved.lock().await;
        self.save_since(&mut saved).await;
        for start in starts {
            let used = match store.used_since(start).await {
                Ok(used) => used,
                Err(error) => {
                    tracing::warn!("cannot read what consumers have used, counting anew: {error}");
                    continue;
                }
            };
            let of_start = changed.iter().filter(|(_, of)| *of == start);
            restored.extend(of_start.map(|(name, start)| {
                let period = Period {
                    start: *start,
                    used: used.get(*name).copied().unwrap_or_default(),
                    total: saved.totals.get(*name).copied().unwrap_or_default(),
                };
                ((*name).clone(), period)
            }));
        }
        restored
    }

    /// Returns the account that API key `key` belongs to, if its consumer may come in.
    pub fn by_api_key(&self, key: &[u8]) -> Result<Arc<Account>, Refusal> {
        let hash: [u8; 32] = Sha256::digest(key).into();
        let account = self.shared.index.load().by_key.get(&hash).cloned();
        let account = account.ok_or(Refusal::UnknownApiKey)?;
        account.check(SystemTime::now())?;
        Ok(account)
    }

    /// Returns what `find` finds for a client at the address `from` that shows something made from
    /// a password. To find nothing counts as a wrong password, and after several of those from an
    /// address, nothing is looked for any more for a while.
    pub fn look_up<T>(&self, from: IpAddr, find: impl FnOnce() -> Option<T>) -> Result<T, Refusal> {
        let guesses = &self.shared.guesses;
        if guesses.refuse(from, Instant::now()) {
            return Err(Refusal::TooManyGuesses);
        }
        find().ok_or_else(|| {
            guesses.add(from, Instant::now());
            Refusal::UnknownConsumer
        })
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
        let Some((known, account)) = known else {
            if refuses() {
                return Err(Refusal::TooManyGuesses);
            }
            guesses.add(from, Instant::now());
            return Err(Refusal::UnknownConsumer);
        };
        let checked = passwords.check(name, password, known, refuses).await;
        if checked == Err(Refusal::WrongPassword) {
            guesses.add(from, Instant::now());
        }
        checked?;
        account.check(SystemTime::now())?;
        Ok(account)
    }
}

impl AccountsReport for Accounts {
    /// Asks every account.
    fn consumers(&self) -> Vec<ConsumerReport> {
        let now = SystemTime::now();
        let accounts = self.list().into_iter();
        accounts.map(|account| account.report(now)).collect()
    }

    fn save_usage(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.save())
    }

    fn reset_quota<'a>(&'a self, name: &'a Name) -> BoxFuture<'a, Result<bool, BoxError>> {
        Box::pin(self.start_anew(name))
    }
}

impl Engine for Accounts {
    /// Takes the consumers of `config`, and reads the passwords that are kept somewhere else.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            if !self.shared.watched.swap(true, Ordering::Relaxed) {
                tokio::spawn(watch(Arc::downgrade(&self.shared)));
            }
            let next: Box<dyn Staged> = Box::new(Next {
                passwords: read_passwords(&config.consumers, &self.shared.base).await?,
                periods: self.restore(&config.consumers, SystemTime::now()).await,
                shared: self.shared.clone(),
                consumers: config.consumers.clone(),
            });
            Ok(next)
        })
    }
}

/// Reads the passwords of `consumers` that are known themselves, from files relative to `base` if
/// they are in some.
async fn read_passwords(
    consumers: &BTreeMap<Name, Consumer>,
    base: &Path,
) -> Result<BTreeMap<Name, Arc<str>>, Vec<Issue>> {
    let secrets = consumers.iter().filter_map(|(name, consumer)| {
        let secret = consumer.password.clone()?;
        Some((name.clone(), secret))
    });
    let (secrets, base): (Vec<_>, _) = (secrets.collect(), base.to_owned());
    let reading = tokio::task::spawn_blocking(move || {
        let read = |(name, secret): (Name, Secret)| {
            let text = secret.read(&base);
            (name, text)
        };
        secrets.into_iter().map(read).collect::<Vec<_>>()
    });
    let read = reading.await.map_err(|error| {
        let problem = format!("cannot read the passwords: {error}");
        vec![Issue::new("consumers", problem)]
    })?;
    let (mut passwords, mut issues) = (BTreeMap::new(), Vec::new());
    let mut owners: HashMap<Arc<str>, Name> = HashMap::new();
    for (name, text) in read {
        let checked = text.and_then(|text| {
            let text: Arc<str> = text.into();
            match owners.insert(text.clone(), name.clone()) {
                Some(owner) => Err(format!("also that of consumer \"{owner}\"")),
                None => Ok(text),
            }
        });
        match checked {
            Ok(text) => drop(passwords.insert(name, text)),
            Err(problem) => {
                issues.push(Issue::new(format!("consumers.{name}.password"), problem));
            }
        }
    }
    if issues.is_empty() {
        Ok(passwords)
    } else {
        Err(issues)
    }
}

/// The consumers of the next configuration.
struct Next {
    /// Where they go.
    shared: Arc<Shared>,
    /// The consumers.
    consumers: BTreeMap<Name, Consumer>,
    /// The passwords that are known.
    passwords: BTreeMap<Name, Arc<str>>,
    /// The periods of those that start to count from another moment.
    periods: HashMap<Name, Period>,
}

impl Staged for Next {
    /// Gives the consumers that stay their new settings, adds the new ones, and ends the sessions
    /// of those that are gone.
    fn commit(self: Box<Self>) {
        let now = SystemTime::now();
        let running = self.shared.index.load_full();
        let (mut next, mut known) = (Index::default(), Vec::new());
        for (name, consumer) in &self.consumers {
            let account = match running.by_name.get(name) {
                Some(account) => account.clone(),
                None => Arc::new(Account::new(name.clone(), self.shared.ledger.clone())),
            };
            let password = self.passwords.get(name).cloned();
            let period = self.periods.get(name).copied();
            account.update(consumer, password.clone(), period, now);
            if password.is_some() || consumer.uuid.is_some() {
                known.push(Known {
                    account: account.clone(),
                    password,
                    uuid: consumer.uuid,
                });
            }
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
        next.known = Arc::new(known);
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
    use std::sync::Mutex as Lock;

    use wormway_runtime::{ConsumerState, Direction, Meter, Pass};

    use super::*;

    /// The SHA-256 of `test`.
    const TEST_KEY: &str =
        "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    /// Where passwords come from in these tests.
    const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// Returns `text` as a name.
    fn to_name(text: &str) -> Name {
        text.parse().unwrap()
    }

    /// Returns the name of the listener of these tests.
    fn web() -> Name {
        to_name("web")
    }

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
        let accounts = Accounts::new("");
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

    /// Passwords can be known themselves, wherever they are kept: they let consumers in as those
    /// with a hash do, and everybody who asks learns them. Those that are missing or the same are
    /// refused.
    #[tokio::test]
    async fn knows_passwords() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("bob"), "b-secret\n").unwrap();
        let accounts = Accounts::new(dir.path());
        let uuid = "0b31381d-6324-4d53-ad4f-8cda48b30811";
        let text = format!(
            "[consumers.alice]\npassword = \"a-secret\"\nuuid = \"{uuid}\"\n\
             [consumers.bob]\npassword = {{ file = \"bob\" }}\n\
             [consumers.carol]\npassword_hash = \"{}\"\n\
             [consumers.dave]\nuuid = \"{}\"\n",
            hash("secret"),
            uuid.replace('0', "1")
        );
        apply(&accounts, &text).await;
        let known = accounts.known();
        let told = known.iter().map(|known| {
            let uuid = known.uuid.map(|uuid| uuid.to_string());
            (
                known.account.name().as_str(),
                known.password.as_deref(),
                uuid,
            )
        });
        assert_eq!(
            told.collect::<Vec<_>>(),
            [
                ("alice", Some("a-secret"), Some(uuid.to_owned())),
                ("bob", Some("b-secret"), None),
                ("dave", None, Some(uuid.replace('0', "1")))
            ]
        );
        assert!(Arc::ptr_eq(&known, &accounts.known()));
        for (user, password) in [("alice", "a-secret"), ("bob", "b-secret")] {
            let signed_in = accounts.sign_in(user, password.as_bytes(), HERE).await;
            assert_eq!(name(signed_in), Ok(user.to_owned()));
            let wrong = accounts.sign_in(user, b"secret", HERE).await;
            assert_eq!(name(wrong), Err(Refusal::WrongPassword));
        }

        let text = "[consumers.alice]\npassword = \"b-secret\"\n\
                    [consumers.bob]\npassword = { file = \"bob\" }\n\
                    [consumers.carol]\npassword = { file = \"carol\" }\n";
        let config = Config::from_toml(&format!("version = 1\n{text}")).unwrap();
        let Err(issues) = accounts.prepare(&config).await else {
            panic!("no issues");
        };
        let told: Vec<String> = issues.iter().map(ToString::to_string).collect();
        assert_eq!(
            told[0],
            "consumers.bob.password: also that of consumer \"alice\""
        );
        assert!(told[1].starts_with("consumers.carol.password: cannot read "));
        // Nothing has changed.
        assert_eq!(accounts.known().len(), 3);
    }

    /// Consumers that are turned off or have expired are not let in, whatever they show, and
    /// their sessions end, as do connections that carry some; those that stay keep theirs.
    #[tokio::test]
    async fn ends_sessions_of_consumers_that_leave() {
        let accounts = Accounts::new("");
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
        let session = |name: &str| accounts.find(name).unwrap().open(&web()).unwrap();
        let sessions = ["off", "past", "gone", "stays"].map(session);
        let watch = |session: &Session| session.account().watch().unwrap();
        let watches = sessions.each_ref().map(watch);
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
        let over = watches.each_ref().map(|watch| watch.is_cancelled());
        assert_eq!(over, [true, true, true, false]);
        for (user, refusal) in [("off", Refusal::TurnedOff), ("past", Refusal::Expired)] {
            assert_eq!(
                name(accounts.sign_in(user, b"secret", HERE).await),
                Err(refusal)
            );
            let account = accounts.find(user).unwrap();
            assert_eq!(account.open(&web()).err(), Some(refusal));
            assert_eq!(account.watch().err(), Some(refusal));
        }
        // Nobody comes back through what was found before.
        let refused = sessions[2].account().open(&web()).err();
        assert_eq!(refused, Some(Refusal::TurnedOff));

        // Those that come back can connect again, and count on.
        apply(&accounts, &all("")).await;
        let off = accounts.find("off").unwrap();
        assert!(Arc::ptr_eq(&off, sessions[0].account()));
        let again = off.open(&web()).unwrap();
        assert_eq!(off.connections(), 2);
        drop(again);
        assert_eq!(off.connections(), 1);
    }

    /// Limits and quotas hold for the sessions of a consumer together, and changes of them for
    /// those that are open.
    #[tokio::test]
    async fn keeps_consumers_to_their_limits() {
        let accounts = Accounts::new("");
        apply(
            &accounts,
            "[consumers.a]\nlimits = { connections = 2 }\nquota = { traffic = \"1000B\" }\n",
        )
        .await;
        let account = accounts.find("a").unwrap();
        let open = || account.open(&web());
        let (one, two) = (open().unwrap(), open().unwrap());
        assert_eq!(open().err(), Some(Refusal::TooManyConnections));
        // Some do not count, whether they are there or gone.
        let uncounted = account.open_uncounted(&web()).unwrap();
        assert_eq!(account.connections(), 2);
        drop(uncounted);
        assert_eq!(account.connections(), 2);
        assert_eq!(one.count(Direction::Up, 600), Pass::On);
        assert_eq!(two.count(Direction::Down, 400), Pass::On);
        assert_eq!(account.used(), 1000);
        assert_eq!(account.check(SystemTime::now()), Err(Refusal::QuotaUsedUp));
        assert_eq!(one.count(Direction::Down, 1), Pass::Stop);
        drop(two);
        assert_eq!(open().err(), Some(Refusal::QuotaUsedUp));

        apply(
            &accounts,
            "[consumers.a]\nlimits = { bandwidth = \"1000B\" }\nquota = { traffic = \"1GiB\" }\n",
        )
        .await;
        let two = open().unwrap();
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
        let used = accounts.shared.ledger.take();
        assert_eq!(used, [used_by(Some("a"), "web", (1100, 1401, 4))]);
        assert_eq!(account.used(), 2501);
    }

    /// After ten wrong passwords from an address, no more are checked from there for a minute,
    /// but consumers whose password has been right before still come in.
    #[tokio::test]
    async fn stops_guesses() {
        let accounts = Accounts::new("");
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

    /// Whatever stands for a password counts as a wrong one if nobody has it, together with those.
    #[tokio::test]
    async fn stops_guesses_at_what_stands_for_passwords() {
        let accounts = Accounts::new("");
        for _ in 0..9 {
            assert_eq!(accounts.look_up(HERE, || Some(7)), Ok(7));
            let refused = accounts.look_up(HERE, || None::<u8>);
            assert_eq!(refused, Err(Refusal::UnknownConsumer));
        }
        let refused = name(accounts.sign_in("alice", b"secret", HERE).await);
        assert_eq!(refused, Err(Refusal::UnknownConsumer));
        let refused = accounts.look_up(HERE, || Some(7));
        assert_eq!(refused, Err(Refusal::TooManyGuesses));
        let elsewhere = "192.0.2.1".parse().unwrap();
        assert_eq!(accounts.look_up(elsewhere, || Some(7)), Ok(7));
    }

    /// The accounts are looked at while they are in use, and forgotten with the last clone.
    #[tokio::test(start_paused = true)]
    async fn looks_at_the_accounts() {
        let accounts = Accounts::new("");
        apply(
            &accounts,
            "[consumers.a]\nquota = { traffic = \"10B\", per = \"day\" }\n",
        )
        .await;
        let account = accounts.find("a").unwrap();
        account.counter(&web()).add(Direction::Up, 10);
        assert_eq!(account.used(), 10);
        account.begin(UNIX_EPOCH);
        account.counter(&web()).add(Direction::Up, 10);
        assert_eq!(account.used(), 10);
        tokio::time::sleep(LOOK_EVERY * 2).await;
        assert_eq!(account.used(), 0);
        let shared = Arc::downgrade(&accounts.shared);
        drop((account, accounts));
        assert!(shared.upgrade().is_none());
    }

    /// Returns what `consumer` has used on `listener`: the bytes from it, those to it, and the
    /// connections.
    fn used_by(consumer: Option<&str>, listener: &str, numbers: (u64, u64, u64)) -> Used {
        let (up, down, connections) = numbers;
        Used {
            consumer: consumer.map(to_name),
            listener: to_name(listener),
            up,
            down,
            connections,
        }
    }

    /// A store in memory, which outlives the accounts of a test. Clones share what it keeps.
    #[derive(Clone, Default)]
    struct Memory(Arc<Lock<Kept>>);

    /// What a [`Memory`] keeps.
    #[derive(Default)]
    struct Kept {
        /// What was saved, with the hour of it.
        rows: Vec<(SystemTime, Used)>,
        /// The consumers whose quota was reset, with the period and the rows until then.
        resets: Vec<(Name, SystemTime, usize)>,
        /// How often it was read.
        reads: usize,
        /// Whether nothing works.
        broken: bool,
        /// Whether nothing can be written.
        full: bool,
    }

    impl Memory {
        /// Does `act` with what is kept, unless nothing works.
        fn act<T: Send + 'static>(
            &self,
            act: impl FnOnce(&mut Kept) -> T,
        ) -> BoxFuture<'static, Result<T, BoxError>> {
            let mut kept = self.0.lock().unwrap();
            let done = if kept.broken {
                Err("broken".into())
            } else {
                Ok(act(&mut kept))
            };
            Box::pin(std::future::ready(done))
        }

        /// Makes the store work or not, or reading it only if it is `full`.
        fn set_state(&self, broken: bool, full: bool) {
            let mut kept = self.0.lock().unwrap();
            (kept.broken, kept.full) = (broken, full);
        }

        /// Moves what is kept `by` some time into the past.
        fn age(&self, by: Duration) {
            for (hour, _) in &mut self.0.lock().unwrap().rows {
                *hour -= by;
            }
        }

        /// Returns what is kept, in the order of the consumers and listeners.
        fn rows(&self) -> Vec<Used> {
            let kept = self.0.lock().unwrap();
            let mut rows: Vec<_> = kept.rows.iter().map(|(_, used)| used.clone()).collect();
            rows.sort_by_key(|used| (used.consumer.clone(), used.listener.clone()));
            rows
        }
    }

    impl UsageStore for Memory {
        fn save<'a>(
            &'a self,
            hour: SystemTime,
            used: &'a [Used],
        ) -> BoxFuture<'a, Result<(), BoxError>> {
            if self.0.lock().unwrap().full {
                return Box::pin(std::future::ready(Err("full".into())));
            }
            self.act(|kept| {
                kept.rows
                    .extend(used.iter().map(|used| (hour, used.clone())))
            })
        }

        fn used_since(
            &self,
            since: SystemTime,
        ) -> BoxFuture<'_, Result<HashMap<Name, u64>, BoxError>> {
            self.act(|kept| {
                kept.reads += 1;
                let mut sums = HashMap::new();
                for (index, (hour, used)) in kept.rows.iter().enumerate() {
                    let Some(consumer) = &used.consumer else {
                        continue;
                    };
                    let mut resets = kept.resets.iter();
                    let reset = resets.any(|(name, of, until)| {
                        (name, of) == (consumer, &since) && index < *until
                    });
                    if *hour >= since && !reset {
                        *sums.entry(consumer.clone()).or_default() += used.up + used.down;
                    }
                }
                sums
            })
        }

        fn reset_quota<'a>(
            &'a self,
            consumer: &'a Name,
            since: SystemTime,
        ) -> BoxFuture<'a, Result<(), BoxError>> {
            let consumer = consumer.clone();
            self.act(|kept| {
                let rows = kept.rows.len();
                kept.resets.push((consumer, since, rows));
            })
        }
    }

    /// What consumers use is saved by listener, and quotas go on where they were after a restart,
    /// until they are reset; so they do when a quota gets another period.
    #[tokio::test]
    async fn goes_on_after_a_restart() {
        let store = Memory::default();
        let quota = |per: &str| {
            format!("[consumers.a]\nquota = {{ traffic = \"1000B\", per = \"{per}\" }}\n")
        };
        let accounts = Accounts::with_store("", store.clone());
        apply(&accounts, &quota("total")).await;
        let account = accounts.find("a").unwrap();
        let session = account.open(&web()).unwrap();
        assert_eq!(session.count(Direction::Up, 500), Pass::On);
        account.counter(&to_name("api")).add(Direction::Down, 100);
        let strangers = accounts.strangers(&web());
        strangers.connect();
        strangers.add(Direction::Down, 7);
        accounts.save().await;
        let first = [
            used_by(None, "web", (0, 7, 1)),
            used_by(Some("a"), "api", (0, 100, 0)),
            used_by(Some("a"), "web", (500, 0, 1)),
        ];
        assert_eq!(store.rows(), first);
        accounts.save().await;
        assert_eq!(store.rows(), first, "nothing new");

        // What was not saved is lost.
        assert_eq!(session.count(Direction::Down, 1), Pass::On);
        assert_eq!(account.used(), 601);
        let accounts = Accounts::with_store("", store.clone());
        apply(&accounts, &quota("total")).await;
        let account = accounts.find("a").unwrap();
        assert_eq!(account.used(), 600);
        let session = account.open(&web()).unwrap();
        assert_eq!(session.count(Direction::Down, 400), Pass::On);
        assert_eq!(session.count(Direction::Down, 1), Pass::Stop);
        assert_eq!(account.used(), 1001);

        // Two days ago is another day, but not another time as a whole.
        store.age(Duration::from_secs(2 * 24 * 60 * 60));
        apply(&accounts, &quota("day")).await;
        assert_eq!(account.used(), 401);
        apply(&accounts, &quota("total")).await;
        assert_eq!(account.used(), 1001);
        assert_eq!(account.check(SystemTime::now()), Err(Refusal::QuotaUsedUp));

        // What nobody has saved yet is reset as well.
        account.counter(&web()).add(Direction::Up, 3);
        assert!(accounts.reset_quota(&to_name("a")).await.unwrap());
        assert!(!accounts.reset_quota(&to_name("b")).await.unwrap());
        assert_eq!(account.used(), 0);
        assert_eq!(session.count(Direction::Down, 5), Pass::On);
        accounts.save().await;
        let accounts = Accounts::with_store("", store.clone());
        apply(&accounts, &quota("total")).await;
        assert_eq!(accounts.find("a").unwrap().used(), 5);
    }

    /// A consumer that leaves and comes back while the program runs has used what it has. Nobody
    /// looks that up for those that stay.
    #[tokio::test]
    async fn remembers_consumers_that_come_back() {
        let store = Memory::default();
        let accounts = Accounts::with_store("", store.clone());
        apply(&accounts, "[consumers.a]\n").await;
        let gone = accounts.find("a").unwrap();
        gone.counter(&web()).add(Direction::Up, 3);
        apply(&accounts, "[consumers.b]\n").await;
        gone.counter(&web()).add(Direction::Up, 4);
        apply(&accounts, "[consumers.a]\n").await;
        let back = accounts.find("a").unwrap();
        assert!(!Arc::ptr_eq(&back, &gone));
        assert_eq!(back.used(), 7);
        back.counter(&web()).add(Direction::Up, 5);
        assert_eq!(back.used(), 12);
        apply(&accounts, "[consumers.a]\n[consumers.c]\n").await;
        assert_eq!(back.used(), 12);
        let reads = || store.0.lock().unwrap().reads;
        let before = reads();
        apply(&accounts, "[consumers.a]\nenabled = false\n[consumers.c]\n").await;
        assert_eq!((before, reads()), (4, 4));
    }

    /// What cannot be saved is kept for the next time, and consumers come in while nothing is
    /// known about what they have used.
    #[tokio::test]
    async fn goes_on_without_the_store() {
        let store = Memory::default();
        store.set_state(true, false);
        let accounts = Accounts::with_store("", store.clone());
        apply(&accounts, "[consumers.a]\n").await;
        let account = accounts.find("a").unwrap();
        let counter = account.counter(&web());
        counter.add(Direction::Up, 3);
        accounts.save().await;
        counter.add(Direction::Up, 4);
        assert!(accounts.reset_quota(&to_name("a")).await.is_err());
        assert_eq!(account.used(), 7);
        // What is not in the store yet counts for a quota with another period, too.
        store.set_state(false, true);
        accounts.save().await;
        let by_day = "[consumers.a]\nquota = { traffic = \"1000B\", per = \"day\" }\n";
        for quota in [by_day, "[consumers.a]\n", &by_day.replace("day", "total")] {
            apply(&accounts, quota).await;
            assert_eq!(account.used(), 7, "{quota}");
        }
        store.set_state(false, false);
        accounts.save().await;
        assert_eq!(store.rows(), [used_by(Some("a"), "web", (7, 0, 0))]);
        assert_eq!(account.used(), 7);
    }

    /// The report tells how each consumer is doing.
    #[tokio::test]
    async fn reports_the_consumers() {
        let accounts = Accounts::new("");
        let text = r#"
            [consumers.fine]
            limits = { connections = 2 }
            [consumers.off]
            enabled = false
            quota = { traffic = "5B", per = "day" }
            [consumers.past]
            expires_at = 2020-01-01T00:00:00Z
            [consumers.spent]
            quota = { traffic = "5B", per = "total" }
        "#;
        apply(&accounts, text).await;
        let fine = accounts.find("fine").unwrap().open(&web()).unwrap();
        let spent = accounts.find("spent").unwrap().open(&web()).unwrap();
        fine.count(Direction::Up, 3);
        fine.count(Direction::Down, 4);
        spent.count(Direction::Down, 5);
        let now = SystemTime::now();
        let month = wormway_core::config::QuotaPeriod::Month;
        let day = wormway_core::config::QuotaPeriod::Day;
        let report = |name: &str, state, connections, used| ConsumerReport {
            name: to_name(name),
            state,
            connections,
            total: used,
            used,
            quota: None,
            since: month.start(now),
            until: month.next(now),
        };
        let expected = [
            report("fine", ConsumerState::Active, 1, 7),
            ConsumerReport {
                quota: Some(5),
                since: day.start(now),
                until: day.next(now),
                ..report("off", ConsumerState::TurnedOff, 0, 0)
            },
            report("past", ConsumerState::Expired, 0, 0),
            ConsumerReport {
                quota: Some(5),
                since: UNIX_EPOCH,
                until: None,
                ..report("spent", ConsumerState::UsedUp, 1, 5)
            },
        ];
        assert_eq!(accounts.consumers(), expected);
    }

    /// What was used is saved every minute.
    #[tokio::test(start_paused = true)]
    async fn saves_every_minute() {
        let store = Memory::default();
        let accounts = Accounts::with_store("", store.clone());
        let counter = accounts.strangers(&web());
        tokio::spawn(accounts.run());
        for minute in 1..=2 {
            counter.connect();
            tokio::time::sleep(SAVE_EVERY + Duration::from_secs(1)).await;
            assert_eq!(store.rows().len(), minute);
        }
        let hour = usage::hour(SystemTime::now());
        let kept = store.0.lock().unwrap();
        let hours = [hour, hour - Duration::from_secs(60 * 60)];
        assert!(kept.rows.iter().all(|(of, _)| hours.contains(of)));
    }
}
