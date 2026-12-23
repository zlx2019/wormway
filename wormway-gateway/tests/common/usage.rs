//! A store for usage in memory, for tests that look at what was counted.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use wormway_accounts::{UsageStore, Used};
use wormway_core::config::Name;
use wormway_runtime::{BoxError, BoxFuture};

/// What was used, by the name of the consumer, which is empty for clients that nobody knows, and
/// by that of the listener.
type Sums = BTreeMap<(String, String), [u64; 3]>;

/// Adds up what each consumer has used on each listener. Clones add up together.
#[derive(Clone, Default)]
pub struct Memory(Arc<Mutex<Sums>>);

impl Memory {
    /// Returns the bytes from `consumer` on `listener`, those to it, and its connections.
    pub fn of(&self, consumer: &str, listener: &str) -> [u64; 3] {
        let key = (consumer.to_owned(), listener.to_owned());
        let used = self.0.lock().expect("usage");
        used.get(&key).copied().unwrap_or_default()
    }

    /// Returns whose usage there is, and where.
    pub fn keys(&self) -> Vec<(String, String)> {
        self.0.lock().expect("usage").keys().cloned().collect()
    }
}

impl UsageStore for Memory {
    /// Adds what was used, whatever the hour.
    fn save<'a>(&'a self, _: SystemTime, used: &'a [Used]) -> BoxFuture<'a, Result<(), BoxError>> {
        let mut sums = self.0.lock().expect("usage");
        for used in used {
            let consumer = used.consumer.as_ref().map(Name::to_string);
            let key = (consumer.unwrap_or_default(), used.listener.to_string());
            let sum = sums.entry(key).or_default();
            for (sum, more) in sum.iter_mut().zip([used.up, used.down, used.connections]) {
                *sum += more;
            }
        }
        Box::pin(std::future::ready(Ok(())))
    }

    /// Nobody has used anything before.
    fn used_since(&self, _: SystemTime) -> BoxFuture<'_, Result<HashMap<Name, u64>, BoxError>> {
        Box::pin(std::future::ready(Ok(HashMap::new())))
    }

    /// There is nothing to reset.
    fn reset_quota<'a>(
        &'a self,
        _: &'a Name,
        _: SystemTime,
    ) -> BoxFuture<'a, Result<(), BoxError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}
