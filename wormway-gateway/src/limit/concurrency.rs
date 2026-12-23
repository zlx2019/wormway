//! How many requests of a route may be in progress at once, all together or by key.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, PoisonError};

use wormway_core::config::{ConcurrencyLimit, LimitKey};

use super::Key;
use crate::upstream::Inflight;

/// Parts of the counts by key, so that requests on different threads rarely wait for each other.
const SHARDS: usize = 64;

/// The limit on the requests of a route in progress at once.
pub(crate) struct ConcurrencyLimiter {
    /// The most at once, for each key.
    limit: usize,
    /// What the requests are counted by.
    key: LimitKey,
    /// The requests in progress.
    counts: Counts,
}

/// The requests in progress, shared by the configurations that count them the same way.
#[derive(Clone)]
enum Counts {
    /// Those of the route together.
    Route(Arc<AtomicUsize>),
    /// Those of each key.
    Keyed(Arc<KeyedCounts>),
}

impl ConcurrencyLimiter {
    /// Creates the limit of `settings`, which goes on counting where `running`, the limit in
    /// effect, stands if it counts by the same key.
    pub(crate) fn new(settings: &ConcurrencyLimit, running: Option<&Self>) -> Self {
        let counts = match running.filter(|running| running.key == settings.key) {
            Some(running) => running.counts.clone(),
            None if settings.key == LimitKey::Route => Counts::Route(Arc::default()),
            None => Counts::Keyed(Arc::default()),
        };
        Self {
            limit: settings.requests as usize,
            key: settings.key.clone(),
            counts,
        }
    }

    /// Returns what the requests are counted by.
    pub(crate) fn key(&self) -> &LimitKey {
        &self.key
    }

    /// Counts a request of `key` until the returned guard is dropped, or returns `None` when as
    /// many as allowed are in progress.
    pub(crate) fn enter(&self, key: &Key<'_>) -> Option<Place> {
        match &self.counts {
            Counts::Route(count) => Inflight::within(count, self.limit).map(Place::Route),
            Counts::Keyed(counts) => counts.enter(key, self.limit).map(Place::Keyed),
        }
    }
}

/// A request in progress, counted until the guard is dropped.
#[expect(dead_code, reason = "the guards are only kept to be dropped")]
pub(crate) enum Place {
    /// Counted among those of its route.
    Route(Inflight),
    /// Counted among those of its key.
    Keyed(KeyedPlace),
}

/// The requests in progress by key. Keys without any take no memory.
pub(crate) struct KeyedCounts {
    /// The count of each key, by the hash of the key.
    shards: [Mutex<HashMap<u64, usize>>; SHARDS],
    /// Hashes the keys with a seed of its own, so that clients cannot aim at a count.
    hasher: RandomState,
}

impl Default for KeyedCounts {
    /// No requests.
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::default()),
            hasher: RandomState::new(),
        }
    }
}

impl KeyedCounts {
    /// Counts a request of `key`, unless `limit` are in progress.
    fn enter(self: &Arc<Self>, key: &Key<'_>, limit: usize) -> Option<KeyedPlace> {
        let key = self.hasher.hash_one(key);
        let mut shard = self
            .shard(key)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match shard.entry(key) {
            Entry::Occupied(count) if *count.get() >= limit => return None,
            Entry::Occupied(mut count) => *count.get_mut() += 1,
            Entry::Vacant(_) if limit == 0 => return None,
            Entry::Vacant(count) => {
                count.insert(1);
            }
        }
        Some(KeyedPlace {
            counts: self.clone(),
            key,
        })
    }

    /// Returns the part that holds the count of `key`, a hash.
    fn shard(&self, key: u64) -> &Mutex<HashMap<u64, usize>> {
        &self.shards[key as usize % SHARDS]
    }
}

/// A request counted among those of its key.
pub(crate) struct KeyedPlace {
    /// Where it is counted.
    counts: Arc<KeyedCounts>,
    /// The hash of its key.
    key: u64,
}

impl Drop for KeyedPlace {
    /// The request is over, and its key forgotten if it was the last one.
    fn drop(&mut self) {
        let shard = self.counts.shard(self.key);
        let mut shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
        if let Entry::Occupied(mut count) = shard.entry(self.key) {
            if *count.get() > 1 {
                *count.get_mut() -= 1;
            } else {
                count.remove();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A limit of `requests` by `key` that goes on from `running`.
    fn limiter(
        requests: u32,
        key: LimitKey,
        running: Option<&ConcurrencyLimiter>,
    ) -> ConcurrencyLimiter {
        ConcurrencyLimiter::new(&ConcurrencyLimit { requests, key }, running)
    }

    /// Returns how many keys have requests in progress.
    fn keys(limiter: &ConcurrencyLimiter) -> usize {
        let Counts::Keyed(counts) = &limiter.counts else {
            panic!("expected counts by key");
        };
        counts
            .shards
            .iter()
            .map(|shard| shard.lock().unwrap().len())
            .sum()
    }

    /// Each key has its own count, which goes back when a request ends; keys without requests
    /// are forgotten.
    #[test]
    fn counts_by_key() {
        let limiter = limiter(2, LimitKey::ClientIp, None);
        let (a, b) = (Key::Value(b"a"), Key::Value(b"b"));
        let first = limiter.enter(&a);
        let second = limiter.enter(&a);
        assert!(first.is_some() && second.is_some());
        assert!(limiter.enter(&a).is_none());
        let other = limiter.enter(&b);
        assert!(other.is_some());
        assert_eq!(keys(&limiter), 2);
        drop(first);
        let third = limiter.enter(&a);
        assert!(third.is_some() && limiter.enter(&a).is_none());
        drop((second, third, other));
        assert_eq!(keys(&limiter), 0);
    }

    /// A changed limit goes on with the requests in progress as long as it counts by the same
    /// key, and guards of the old one count for the new one.
    #[test]
    fn goes_on_after_changes() {
        for key in [LimitKey::Route, LimitKey::Consumer] {
            let old = limiter(1, key.clone(), None);
            let place = old.enter(&Key::Route);
            assert!(place.is_some());
            let new = limiter(2, key.clone(), Some(&old));
            let second = new.enter(&Key::Route);
            assert!(second.is_some() && new.enter(&Key::Route).is_none());
            drop(place);
            assert!(new.enter(&Key::Route).is_some());
            let other = limiter(1, LimitKey::ClientIp, Some(&new));
            assert!(other.enter(&Key::Route).is_some());
        }
    }

    /// Requests that come and go on several threads leave no count behind and never pass the
    /// limit.
    #[test]
    fn stays_within_the_limit_on_many_threads() {
        let limiter = limiter(3, LimitKey::ClientIp, None);
        let (inside, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    use std::sync::atomic::Ordering::SeqCst;
                    for _ in 0..2_000 {
                        if let Some(place) = limiter.enter(&Key::Value(b"key")) {
                            most.fetch_max(inside.fetch_add(1, SeqCst) + 1, SeqCst);
                            inside.fetch_sub(1, SeqCst);
                            drop(place);
                        }
                    }
                });
            }
        });
        assert!(most.into_inner() <= 3);
        assert_eq!(keys(&limiter), 0);
    }
}
