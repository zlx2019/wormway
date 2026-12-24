//! The account of a consumer: whether it may come in, its sessions, and what they use.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio_util::sync::CancellationToken;
use wormway_core::config::{Consumer, Name, Quota, QuotaPeriod};
use wormway_runtime::{ConsumerReport, ConsumerState, Direction, Meter, Pass};

use crate::pace::{self, Pace};
use crate::usage::{Counter, Ledger, Usage};

/// A consumer of the configuration, and what it uses.
pub struct Account {
    /// The name of the consumer.
    name: Name,
    /// What the configuration says about it.
    settings: ArcSwap<Settings>,
    /// Tells the open sessions to end.
    end: Mutex<CancellationToken>,
    /// The open sessions.
    connections: AtomicUsize,
    /// Where what everybody uses is counted.
    ledger: Arc<Ledger>,
    /// The places there of the consumer, by listener.
    usages: ArcSwap<HashMap<Name, Arc<Usage>>>,
    /// The bytes both ways since the account exists.
    total: AtomicU64,
    /// The period of the quota, or the month without one.
    period: ArcSwap<Period>,
    /// Spreads what the consumer sends over time.
    pace_up: Pace,
    /// Spreads what it gets.
    pace_down: Pace,
}

/// A period of a quota, and what was used in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Period {
    /// When it started.
    pub(crate) start: SystemTime,
    /// The bytes that were used in it up to some moment.
    pub(crate) used: u64,
    /// The total of the account at that moment.
    pub(crate) total: u64,
}

impl Default for Period {
    /// One that is over.
    fn default() -> Self {
        Self {
            start: UNIX_EPOCH,
            used: 0,
            total: 0,
        }
    }
}

/// What is known about the password of a consumer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Password {
    /// Its bcrypt hash.
    Hash(Arc<str>),
    /// The password itself.
    Text(Arc<str>),
}

/// What the configuration says about a consumer.
#[derive(Default)]
struct Settings {
    /// Its password.
    password: Option<Password>,
    /// Whether it may come in.
    enabled: bool,
    /// When it may no longer.
    expires_at: Option<SystemTime>,
    /// The most sessions at once.
    connections: Option<usize>,
    /// The most bytes per second each way.
    bandwidth: Option<u64>,
    /// How much traffic it may have.
    quota: Option<Quota>,
}

impl Account {
    /// Creates the account of the consumer called `name`, who may not come in yet. What it uses is
    /// counted in `ledger`.
    pub(crate) fn new(name: Name, ledger: Arc<Ledger>) -> Self {
        Self {
            name,
            settings: ArcSwap::default(),
            end: Mutex::default(),
            connections: AtomicUsize::new(0),
            ledger,
            usages: ArcSwap::default(),
            total: AtomicU64::new(0),
            period: ArcSwap::default(),
            pace_up: Pace::default(),
            pace_down: Pace::default(),
        }
    }

    /// Takes the settings of `consumer`, whose password is `password` if it is known, which hold
    /// for open sessions as well, and what is known about the `period` of its quota, if that is
    /// another one than before. The sessions end if the consumer may not come in any longer at
    /// `now`.
    pub(crate) fn update(
        &self,
        consumer: &Consumer,
        password: Option<Arc<str>>,
        period: Option<Period>,
        now: SystemTime,
    ) {
        let limits = &consumer.limits;
        let connections = limits.connections;
        let hash = consumer.password_hash.as_ref();
        let hash = hash.map(|hash| Password::Hash(hash.as_str().into()));
        self.settings.store(Arc::new(Settings {
            password: password.map(Password::Text).or(hash),
            enabled: consumer.enabled(),
            expires_at: consumer.expires_at.map(|at| at.time()),
            connections: connections.map(|most| usize::try_from(most.get()).unwrap_or(usize::MAX)),
            bandwidth: limits.bandwidth.map(|rate| rate.bytes()),
            quota: consumer.quota,
        }));
        if let Some(period) = period {
            self.period.store(Arc::new(period));
        }
        self.look(now);
    }

    /// Lets the consumer in no longer, and ends its sessions.
    pub(crate) fn close(&self) {
        self.settings.store(Arc::default());
        self.end_sessions();
    }

    /// Starts the traffic of the period anew if another one has begun by `now`, and ends the
    /// sessions of a consumer that may not come in any longer.
    pub(crate) fn look(&self, now: SystemTime) {
        let settings = self.settings.load();
        let start = period_of(settings.quota).start(now);
        if self.period.load().start != start {
            self.begin(start);
        }
        if settings.admit(now).is_err() {
            self.end_sessions();
        }
    }

    /// Starts to count the traffic of the period that started at `start` from nothing.
    pub(crate) fn begin(&self, start: SystemTime) {
        self.period.store(Arc::new(Period {
            start,
            used: 0,
            total: self.total(),
        }));
    }

    /// Returns when the period started that the traffic is counted in.
    pub(crate) fn since(&self) -> SystemTime {
        self.period.load().start
    }

    /// Returns the bytes both ways since the account exists.
    pub(crate) fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    /// Tells the open sessions to end.
    fn end_sessions(&self) {
        std::mem::take(&mut *self.end()).cancel();
    }

    /// Returns what tells the open sessions to end.
    fn end(&self) -> MutexGuard<'_, CancellationToken> {
        self.end.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns what is known about the password, if the consumer has one.
    pub(crate) fn password(&self) -> Option<Password> {
        self.settings.load().password.clone()
    }

    /// Returns the name of the consumer.
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Whether the consumer may come in at `now`, and has traffic left.
    pub fn check(&self, now: SystemTime) -> Result<(), Refusal> {
        let settings = self.settings.load();
        settings.admit(now)?;
        if settings.has_used_up(self.used()) {
            return Err(Refusal::QuotaUsedUp);
        }
        Ok(())
    }

    /// Returns when the consumer may come in no longer, if that is known.
    pub fn expires_at(&self) -> Option<SystemTime> {
        self.settings.load().expires_at
    }

    /// Returns what counts the traffic of the consumer on `listener`.
    pub fn counter(self: &Arc<Self>, listener: &Name) -> Counter {
        let known = self.usages.load().get(listener).cloned();
        let usage = known.unwrap_or_else(|| {
            let usage = self.ledger.entry(Some(&self.name), listener);
            self.usages.rcu(|usages| {
                let mut usages = HashMap::clone(usages);
                usages.insert(listener.clone(), usage.clone());
                usages
            });
            usage
        });
        Counter::new(Some(self.clone()), usage)
    }

    /// Opens a session on `listener`, which counts as a connection until it is dropped, if the
    /// consumer may come in and has fewer than it may.
    pub fn open(self: &Arc<Self>, listener: &Name) -> Result<Session, Refusal> {
        self.open_as(listener, true)
    }

    /// Opens a session on `listener` like [`Account::open`] that does not count as a connection:
    /// one for datagrams, whose end nobody tells, stays for a while after the client has
    /// forgotten it.
    pub fn open_uncounted(self: &Arc<Self>, listener: &Name) -> Result<Session, Refusal> {
        self.open_as(listener, false)
    }

    /// Opens a session on `listener`, which counts as a connection if it `counts`.
    fn open_as(self: &Arc<Self>, listener: &Name, counts: bool) -> Result<Session, Refusal> {
        // Taken before the check: whoever is turned away after it is told through this one.
        let end = self.end().clone();
        self.check(SystemTime::now())?;
        if counts {
            let most = self.settings.load().connections.unwrap_or(usize::MAX);
            let enter = |open: usize| (open < most).then(|| open + 1);
            self.connections
                .try_update(Ordering::Relaxed, Ordering::Relaxed, enter)
                .map_err(|_| Refusal::TooManyConnections)?;
        }
        let counter = self.counter(listener);
        counter.connect();
        Ok(Session {
            account: self.clone(),
            counter,
            end,
            counts,
        })
    }

    /// Returns what is cancelled when the consumer may not be connected any longer, if it may be
    /// now: for connections that carry others, each of which has a session of its own.
    pub fn watch(&self) -> Result<CancellationToken, Refusal> {
        // Taken before the check, as with sessions.
        let end = self.end().child_token();
        self.check(SystemTime::now())?;
        Ok(end)
    }

    /// Counts `bytes`, whichever way they went.
    pub(crate) fn add(&self, bytes: u64) {
        self.total.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Returns the number of open sessions.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }

    /// Returns the bytes both ways in the period of the quota, or in the month without one.
    pub fn used(&self) -> u64 {
        let Period { used, total, .. } = **self.period.load();
        used + self.total().saturating_sub(total)
    }

    /// Reports how the consumer is doing at `now`.
    pub fn report(&self, now: SystemTime) -> ConsumerReport {
        let quota = self.settings.load().quota;
        let since = self.since();
        ConsumerReport {
            name: self.name.clone(),
            state: match self.check(now) {
                Err(Refusal::TurnedOff) => ConsumerState::TurnedOff,
                Err(Refusal::Expired) => ConsumerState::Expired,
                Err(Refusal::QuotaUsedUp) => ConsumerState::UsedUp,
                _ => ConsumerState::Active,
            },
            connections: self.connections(),
            total: self.total(),
            used: self.used(),
            quota: quota.map(|quota| quota.traffic.bytes()),
            since,
            until: period_of(quota).next(since),
        }
    }
}

/// Returns the period that traffic is counted by with `quota`. Without one that is the month, for
/// when there is one.
pub(crate) fn period_of(quota: Option<Quota>) -> QuotaPeriod {
    quota.map_or(QuotaPeriod::Month, |quota| quota.per())
}

impl fmt::Debug for Account {
    /// Writes the name only: the settings hold the hash of the password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Settings {
    /// Whether the consumer may come in at `now`.
    fn admit(&self, now: SystemTime) -> Result<(), Refusal> {
        if !self.enabled {
            return Err(Refusal::TurnedOff);
        }
        if self.expires_at.is_some_and(|at| at <= now) {
            return Err(Refusal::Expired);
        }
        Ok(())
    }

    /// Whether `used` bytes are all that the quota allows.
    fn has_used_up(&self, used: u64) -> bool {
        self.quota
            .is_some_and(|quota| used >= quota.traffic.bytes())
    }
}

/// A connection of a consumer, mostly counted until it is dropped. As the [`Meter`] of a relay it counts
/// the bytes, keeps to the bandwidth of the consumer, and stops when its quota is used up.
#[derive(Debug)]
pub struct Session {
    /// The account of the consumer.
    account: Arc<Account>,
    /// Counts what goes through.
    counter: Counter,
    /// Tells the session to end.
    end: CancellationToken,
    /// Whether it counts as a connection.
    counts: bool,
}

impl Session {
    /// Returns the account of the consumer.
    pub fn account(&self) -> &Arc<Account> {
        &self.account
    }

    /// Waits until the consumer may not be connected any longer: it was removed or turned off,
    /// or has expired.
    pub async fn ended(&self) {
        self.end.cancelled().await;
    }

    /// Whether the consumer may not be connected any longer.
    pub fn is_over(&self) -> bool {
        self.end.is_cancelled()
    }

    /// Returns what is cancelled when the consumer may not be connected any longer. It can also be
    /// cancelled on its own, which does nothing to the session.
    pub fn end(&self) -> CancellationToken {
        self.end.child_token()
    }
}

impl Meter for Session {
    /// Counts the bytes for the consumer.
    fn count(&self, direction: Direction, bytes: usize) -> Pass {
        let account = &self.account;
        let settings = account.settings.load();
        // The last bytes that the quota allows may still go.
        let over = settings.has_used_up(account.used());
        self.counter.add(direction, bytes as u64);
        if over {
            return Pass::Stop;
        }
        let Some(rate) = settings.bandwidth else {
            return Pass::On;
        };
        let pace = match direction {
            Direction::Up => &account.pace_up,
            Direction::Down => &account.pace_down,
        };
        let wait = pace.count(bytes, rate, Instant::now());
        wait.map_or(Pass::On, Pass::After)
    }

    /// Reads less at once under a bandwidth limit, so that connections take turns.
    fn piece(&self, _: Direction) -> usize {
        let bandwidth = self.account.settings.load().bandwidth;
        bandwidth.map_or(usize::MAX, pace::piece)
    }
}

impl Drop for Session {
    /// The connection is over.
    fn drop(&mut self) {
        if self.counts {
            self.account.connections.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Why a consumer is not let in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// There is no such consumer, or it has no password.
    UnknownConsumer,
    /// No consumer has this API key.
    UnknownApiKey,
    /// The password is another one.
    WrongPassword,
    /// The password could not be checked.
    NotChecked,
    /// Too many wrong passwords came from the address lately.
    TooManyGuesses,
    /// The consumer is turned off, or no longer in the configuration.
    TurnedOff,
    /// The consumer has expired.
    Expired,
    /// The consumer has used up its traffic for the period.
    QuotaUsedUp,
    /// The consumer has as many connections as it may.
    TooManyConnections,
}

impl Refusal {
    /// Whether the credentials were those of a consumer, who may just not come in now.
    pub fn knows_consumer(self) -> bool {
        match self {
            Self::TurnedOff | Self::Expired | Self::QuotaUsedUp | Self::TooManyConnections => true,
            Self::UnknownConsumer
            | Self::UnknownApiKey
            | Self::WrongPassword
            | Self::NotChecked
            | Self::TooManyGuesses => false,
        }
    }

    /// Returns the reason in a few words, for the logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownConsumer => "unknown consumer",
            Self::UnknownApiKey => "unknown API key",
            Self::WrongPassword => "wrong password",
            Self::NotChecked => "password not checked",
            Self::TooManyGuesses => "too many wrong passwords from this address",
            Self::TurnedOff => "consumer turned off",
            Self::Expired => "consumer expired",
            Self::QuotaUsedUp => "traffic quota used up",
            Self::TooManyConnections => "too many connections of the consumer",
        }
    }
}

impl fmt::Display for Refusal {
    /// Writes the reason, see [`Refusal::as_str`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for Refusal {}
