//! What goes through the listeners, by consumer: counted as it passes, and saved every minute, so
//! that quotas go on where they were after a restart and there is something to look back at.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wormway_core::config::Name;
use wormway_runtime::{BoxError, BoxFuture, Direction};

use crate::account::Account;

/// Seconds of an hour.
const HOUR: u64 = 60 * 60;

/// Keeps what was used, by the hour.
pub trait UsageStore: Send + Sync + 'static {
    /// Adds `used` to what is kept for the hour that started at `hour`: all of it or, after an
    /// error, nothing.
    fn save<'a>(
        &'a self,
        hour: SystemTime,
        used: &'a [Used],
    ) -> BoxFuture<'a, Result<(), BoxError>>;

    /// Returns the bytes both ways that count towards the quota of each consumer since `since`,
    /// the start of a period.
    fn used_since(&self, since: SystemTime) -> BoxFuture<'_, Result<HashMap<Name, u64>, BoxError>>;

    /// Has what `consumer` has used since `since`, the start of its period, until now no longer
    /// count towards its quota.
    fn reset_quota<'a>(
        &'a self,
        consumer: &'a Name,
        since: SystemTime,
    ) -> BoxFuture<'a, Result<(), BoxError>>;
}

/// What a consumer has used on a listener within some time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Used {
    /// The consumer; `None` for clients that nobody knows.
    pub consumer: Option<Name>,
    /// The listener.
    pub listener: Name,
    /// The bytes from the clients.
    pub up: u64,
    /// The bytes to them.
    pub down: u64,
    /// The connections, or the requests over HTTP.
    pub connections: u64,
}

/// Counts what goes through one listener for one consumer, or for clients that nobody knows.
/// Clones count together.
#[derive(Clone, Debug)]
pub struct Counter {
    /// The account of the consumer.
    account: Option<Arc<Account>>,
    /// What was used and is not saved yet.
    usage: Arc<Usage>,
}

impl Counter {
    /// Counts in `usage`, and for `account` if there is one.
    pub(crate) fn new(account: Option<Arc<Account>>, usage: Arc<Usage>) -> Self {
        Self { account, usage }
    }

    /// Returns the account of the consumer.
    pub fn account(&self) -> Option<&Arc<Account>> {
        self.account.as_ref()
    }

    /// Counts `bytes` that went `direction`.
    pub fn add(&self, direction: Direction, bytes: u64) {
        if bytes == 0 {
            // The counts are shared by all threads, so they are left alone if they can be.
            return;
        }
        let total = match direction {
            Direction::Up => &self.usage.up,
            Direction::Down => &self.usage.down,
        };
        total.fetch_add(bytes, Ordering::Relaxed);
        if let Some(account) = &self.account {
            account.add(bytes);
        }
    }

    /// Counts one more connection or request.
    pub fn connect(&self) {
        self.usage.connections.fetch_add(1, Ordering::Relaxed);
    }
}

/// What was used and is not saved yet.
#[derive(Debug, Default)]
pub(crate) struct Usage {
    /// The bytes from the clients.
    up: AtomicU64,
    /// The bytes to them.
    down: AtomicU64,
    /// The connections and requests.
    connections: AtomicU64,
}

/// What everybody has used and is not saved yet.
#[derive(Default)]
pub(crate) struct Ledger(Mutex<HashMap<Key, Arc<Usage>>>);

/// A consumer, if it is one, and a listener.
type Key = (Option<Name>, Name);

impl Ledger {
    /// Returns the place where what `consumer` uses on `listener` is counted.
    pub(crate) fn entry(&self, consumer: Option<&Name>, listener: &Name) -> Arc<Usage> {
        let key = (consumer.cloned(), listener.clone());
        self.lock().entry(key).or_default().clone()
    }

    /// Returns what was used since the last time, and forgets the places that nobody counts in
    /// any longer.
    pub(crate) fn take(&self) -> Vec<Used> {
        let mut taken = Vec::new();
        self.lock().retain(|(consumer, listener), usage| {
            // Asked first: what somebody still counts who leaves just now is there next time.
            let alone = Arc::get_mut(usage).is_some();
            let take = |count: &AtomicU64| count.swap(0, Ordering::Relaxed);
            let used = Used {
                consumer: consumer.clone(),
                listener: listener.clone(),
                up: take(&usage.up),
                down: take(&usage.down),
                connections: take(&usage.connections),
            };
            if used.up | used.down | used.connections > 0 {
                taken.push(used);
            }
            !alone
        });
        taken
    }

    /// Puts back what could not be saved, for the next time.
    pub(crate) fn put_back(&self, used: &[Used]) {
        for used in used {
            let usage = self.entry(used.consumer.as_ref(), &used.listener);
            usage.up.fetch_add(used.up, Ordering::Relaxed);
            usage.down.fetch_add(used.down, Ordering::Relaxed);
            usage
                .connections
                .fetch_add(used.connections, Ordering::Relaxed);
        }
    }

    /// Locks the places.
    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Arc<Usage>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Returns when the hour that `time` lies in started.
pub(crate) fn hour(time: SystemTime) -> SystemTime {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    UNIX_EPOCH + Duration::from_secs(seconds - seconds % HOUR)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is counted is taken once, comes back if it could not be saved, and places without
    /// anybody are forgotten.
    #[test]
    fn counts_until_it_is_taken() {
        let ledger = Ledger::default();
        let (alice, web): (Name, Name) = ("alice".parse().unwrap(), "web".parse().unwrap());
        let known = Counter::new(None, ledger.entry(Some(&alice), &web));
        let unknown = Counter::new(None, ledger.entry(None, &web));
        known.connect();
        known.clone().add(Direction::Up, 3);
        known.add(Direction::Down, 5);
        unknown.add(Direction::Up, 7);
        let mut taken = ledger.take();
        taken.sort_by_key(|used| used.up);
        let used = |consumer: Option<&Name>, up, down, connections| Used {
            consumer: consumer.cloned(),
            listener: web.clone(),
            up,
            down,
            connections,
        };
        assert_eq!(taken, [used(Some(&alice), 3, 5, 1), used(None, 7, 0, 0)]);
        assert!(ledger.take().is_empty());

        ledger.put_back(&taken);
        known.add(Direction::Up, 1);
        drop((known, unknown));
        let mut again = ledger.take();
        again.sort_by_key(|used| used.up);
        assert_eq!(again, [used(Some(&alice), 4, 5, 1), used(None, 7, 0, 0)]);
        assert!(ledger.lock().is_empty());
    }

    /// Hours start on the hour.
    #[test]
    fn finds_the_hour() {
        let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        assert_eq!(hour(at(7199)), at(3600));
        assert_eq!(hour(at(7200)), at(7200));
    }
}
