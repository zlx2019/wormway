//! The account of a consumer: whether it may come in, its sessions, and what they use.

use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use tokio_util::sync::CancellationToken;
use wormway_core::config::{Consumer, Name, Quota, QuotaPeriod};
use wormway_runtime::{Direction, Meter, Pass};

use crate::pace::{self, Pace};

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
    /// The bytes from the consumer since the account exists.
    up: AtomicU64,
    /// The bytes to the consumer, likewise.
    down: AtomicU64,
    /// The bytes both ways in the period of the quota, or in the month without one.
    used: AtomicU64,
    /// When that period started, in seconds since 1970.
    since: AtomicU64,
    /// Spreads what the consumer sends over time.
    pace_up: Pace,
    /// Spreads what it gets.
    pace_down: Pace,
}

/// What the configuration says about a consumer.
#[derive(Default)]
struct Settings {
    /// The bcrypt hash of its password.
    password: Option<Arc<str>>,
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
    /// Creates the account of the consumer called `name`, who may not come in yet.
    pub(crate) fn new(name: Name) -> Self {
        Self {
            name,
            settings: ArcSwap::default(),
            end: Mutex::default(),
            connections: AtomicUsize::new(0),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            used: AtomicU64::new(0),
            since: AtomicU64::new(0),
            pace_up: Pace::default(),
            pace_down: Pace::default(),
        }
    }

    /// Takes the settings of `consumer`, which hold for open sessions as well. They end if the
    /// consumer may not come in any longer at `now`.
    pub(crate) fn update(&self, consumer: &Consumer, now: SystemTime) {
        let limits = &consumer.limits;
        let connections = limits.connections;
        let password = consumer.password_hash.as_ref();
        self.settings.store(Arc::new(Settings {
            password: password.map(|hash| Arc::from(hash.as_str())),
            enabled: consumer.enabled(),
            expires_at: consumer.expires_at.map(|at| at.time()),
            connections: connections.map(|most| usize::try_from(most.get()).unwrap_or(usize::MAX)),
            bandwidth: limits.bandwidth.map(|rate| rate.bytes()),
            quota: consumer.quota,
        }));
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
        // Without a quota as if there were one by month, for when it gets one.
        let period = settings
            .quota
            .map_or(QuotaPeriod::Month, |quota| quota.per());
        let start = period.start(now).duration_since(UNIX_EPOCH);
        let start = start.map_or(0, |since| since.as_secs());
        if self.since.swap(start, Ordering::Relaxed) != start {
            self.used.store(0, Ordering::Relaxed);
        }
        if settings.admit(now).is_err() {
            self.end_sessions();
        }
    }

    /// Tells the open sessions to end.
    fn end_sessions(&self) {
        std::mem::take(&mut *self.end()).cancel();
    }

    /// Returns what tells the open sessions to end.
    fn end(&self) -> MutexGuard<'_, CancellationToken> {
        self.end.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the bcrypt hash of the password, if the consumer has one.
    pub(crate) fn password(&self) -> Option<Arc<str>> {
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

    /// Opens a session, which counts as a connection until it is dropped, if the consumer may come
    /// in and has as many as it may.
    pub fn open(self: &Arc<Self>) -> Result<Session, Refusal> {
        // Taken before the check: whoever is turned away after it is told through this one.
        let end = self.end().clone();
        self.check(SystemTime::now())?;
        let most = self.settings.load().connections.unwrap_or(usize::MAX);
        let enter = |open: usize| (open < most).then(|| open + 1);
        self.connections
            .try_update(Ordering::Relaxed, Ordering::Relaxed, enter)
            .map_err(|_| Refusal::TooManyConnections)?;
        Ok(Session {
            account: self.clone(),
            end,
        })
    }

    /// Counts `bytes` that went `direction`.
    pub fn add(&self, direction: Direction, bytes: u64) {
        let total = match direction {
            Direction::Up => &self.up,
            Direction::Down => &self.down,
        };
        total.fetch_add(bytes, Ordering::Relaxed);
        self.used.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Returns the number of open sessions.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }

    /// Returns the bytes from the consumer and to it since the account exists.
    pub fn traffic(&self) -> (u64, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        )
    }

    /// Returns the bytes both ways in the period of the quota, or in the month without one.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// Makes the period of the quota one that is over.
    #[cfg(test)]
    pub(crate) fn pretend_period_ended(&self) {
        self.since.store(1, Ordering::Relaxed);
    }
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

/// A connection of a consumer, counted until it is dropped. As the [`Meter`] of a relay it counts
/// the bytes, keeps to the bandwidth of the consumer, and stops when its quota is used up.
#[derive(Debug)]
pub struct Session {
    /// The account of the consumer.
    account: Arc<Account>,
    /// Tells the session to end.
    end: CancellationToken,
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
}

impl Meter for Session {
    /// Counts the bytes for the consumer.
    fn count(&self, direction: Direction, bytes: usize) -> Pass {
        let account = &self.account;
        let settings = account.settings.load();
        // The last bytes that the quota allows may still go.
        let over = settings.has_used_up(account.used());
        account.add(direction, bytes as u64);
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
        self.account.connections.fetch_sub(1, Ordering::Relaxed);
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
