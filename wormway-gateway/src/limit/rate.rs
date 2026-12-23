//! Rate limits of routes: a bucket of requests for each key, as the generic cell rate algorithm
//! (GCRA) keeps one, in a bounded cache.
//!
//! A bucket is a single time, the moment it would be full again. A request is allowed while
//! that moment is no further ahead than the bucket holds beyond one request, and moves it one
//! interval further. Each request is counted exactly, and the time to wait comes out of the
//! same arithmetic.

use std::convert::Infallible;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use http::HeaderValue;
use pingora::http::CasedHeaderName;
use quick_cache::sync::Cache;
use wormway_core::config::{LimitKey, RateLimit};

use super::Key;

/// Most keys one rate limit keeps. When it is full, keys seen once go before the others.
const MAX_KEYS: usize = 100_000;

/// The headers that tell clients where they stand.
static X_RATELIMIT_LIMIT: CasedHeaderName =
    CasedHeaderName::from_static("x-ratelimit-limit", "X-RateLimit-Limit");
static X_RATELIMIT_REMAINING: CasedHeaderName =
    CasedHeaderName::from_static("x-ratelimit-remaining", "X-RateLimit-Remaining");
static X_RATELIMIT_RESET: CasedHeaderName =
    CasedHeaderName::from_static("x-ratelimit-reset", "X-RateLimit-Reset");

/// The rate limit of a route: a bucket for each key.
pub(crate) struct RateLimiter {
    /// The settings, so that a configuration with the same ones keeps the buckets.
    settings: RateLimit,
    /// What requests are counted by.
    key: LimitKey,
    /// Nanoseconds in which a bucket gets one request back: `per` divided by `requests`.
    interval: u64,
    /// Nanoseconds that the full moment of a bucket may lie ahead and still allow a request:
    /// `burst - 1` intervals, so that a full bucket allows `burst` at once.
    tolerance: u64,
    /// The time the full moments count from.
    start: Instant,
    /// The full moment of the bucket of each key, in nanoseconds since `start`, by the hash of
    /// the key.
    buckets: Cache<u64, Arc<AtomicU64>>,
    /// Hashes the keys with a seed of its own, so that clients cannot aim at a bucket.
    hasher: RandomState,
}

impl RateLimiter {
    /// Creates the rate limit of `settings`, with every bucket full.
    pub(crate) fn new(settings: &RateLimit) -> Self {
        let per = u64::try_from(settings.per.get().as_nanos()).unwrap_or(u64::MAX);
        let requests = u64::from(settings.requests.max(1));
        let interval = (per / requests).max(1);
        Self {
            settings: settings.clone(),
            key: settings.key(),
            interval,
            tolerance: interval.saturating_mul(u64::from(settings.burst().max(1)) - 1),
            start: Instant::now(),
            buckets: Cache::new(MAX_KEYS),
            hasher: RandomState::new(),
        }
    }

    /// Whether the rate limit counts as `settings` say, so that a configuration with them can
    /// keep its buckets.
    pub(crate) fn serves(&self, settings: &RateLimit) -> bool {
        self.settings == *settings
    }

    /// Returns what requests are counted by.
    pub(crate) fn key(&self) -> &LimitKey {
        &self.key
    }

    /// Counts a request of `key` at `now`, unless its bucket is empty, and returns where the key
    /// stands then.
    pub(crate) fn check(&self, key: &Key<'_>, now: Instant) -> Standing {
        let hash = self.hasher.hash_one(key);
        let Ok(bucket) = self
            .buckets
            .get_or_insert_with(&hash, || Ok::<_, Infallible>(Arc::default()));
        let now =
            u64::try_from(now.saturating_duration_since(self.start).as_nanos()).unwrap_or(u64::MAX);
        let taken = take(&bucket, now, self.interval, self.tolerance);
        let (Ok(ahead) | Err(ahead)) = taken;
        Standing {
            wait: taken
                .err()
                .map(|ahead| Duration::from_nanos(ahead - self.tolerance)),
            remaining: self
                .tolerance
                .checked_sub(ahead)
                .map_or(0, |room| room / self.interval + 1),
            full_in: Duration::from_nanos(ahead),
        }
    }

    /// Returns the headers that tell a client that it stands at `standing`, if the settings
    /// want them: the most requests at once, those that are left, and the seconds until all are
    /// back.
    pub(crate) fn headers(&self, standing: &Standing) -> Vec<(CasedHeaderName, HeaderValue)> {
        if !self.settings.headers() {
            return Vec::new();
        }
        let reset = whole_seconds(standing.full_in);
        vec![
            (
                X_RATELIMIT_LIMIT.clone(),
                HeaderValue::from(self.settings.burst()),
            ),
            (
                X_RATELIMIT_REMAINING.clone(),
                HeaderValue::from(standing.remaining),
            ),
            (X_RATELIMIT_RESET.clone(), HeaderValue::from(reset)),
        ]
    }
}

/// Where a key stands after a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Standing {
    /// How long the key has to wait for its next request, if this one is over the limit.
    pub(crate) wait: Option<Duration>,
    /// How many requests it may still make right now.
    remaining: u64,
    /// How long until its bucket is full again.
    full_in: Duration,
}

/// Takes a request at `now` from the bucket whose full moment is `full`: allowed while that
/// moment lies at most `tolerance` ahead, and then `interval` further ahead. Returns how far
/// ahead it lies in the end, as an error if the request is not allowed. Times are in
/// nanoseconds; a moment in the past means a full bucket.
fn take(full: &AtomicU64, now: u64, interval: u64, tolerance: u64) -> Result<u64, u64> {
    let mut current = full.load(Ordering::Relaxed);
    loop {
        let from = current.max(now);
        let ahead = from - now;
        if ahead > tolerance {
            return Err(ahead);
        }
        let next = from.saturating_add(interval);
        match full.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Ok(next - now),
            Err(seen) => current = seen,
        }
    }
}

/// Returns the seconds of a `Retry-After` header for a wait of `wait`: rounded up, at least 1.
pub(crate) fn retry_after(wait: Duration) -> u64 {
    whole_seconds(wait).max(1)
}

/// Returns the seconds of `duration`, rounded up.
fn whole_seconds(duration: Duration) -> u64 {
    duration.as_secs() + u64::from(duration.subsec_nanos() > 0)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use wormway_core::config::Duration as ConfigDuration;

    use super::*;

    /// A rate limit of `requests` per `per`, counted by client IP address.
    fn limit(requests: u32, per: &str) -> RateLimit {
        RateLimit {
            requests,
            per: per.parse::<ConfigDuration>().unwrap(),
            burst: None,
            key: None,
            headers: None,
        }
    }

    /// How long the key of `standing` has to wait, in seconds; `None` if the request passed.
    fn wait(standing: Standing) -> Option<u64> {
        standing.wait.map(|wait| wait.as_secs())
    }

    /// A full bucket of 3 allows 3 requests at once, then one per interval; the wait is what
    /// is left of the interval.
    #[test]
    fn allows_a_burst_then_one_per_interval() {
        let full = AtomicU64::new(0);
        let (interval, tolerance) = (100, 200);
        let take = |now| take(&full, now, interval, tolerance);
        for ahead in [100, 200, 300] {
            assert_eq!(take(1_000), Ok(ahead));
        }
        assert_eq!(take(1_000), Err(300));
        assert_eq!(take(1_040), Err(260));
        assert_eq!(take(1_100), Ok(300));
        assert_eq!(take(1_100), Err(300));
        // After three intervals without requests, the bucket is full again.
        for ahead in [100, 200, 300] {
            assert_eq!(take(1_400), Ok(ahead));
        }
        assert_eq!(take(1_400), Err(300));
    }

    /// Requests counted at once on several threads add up exactly.
    #[test]
    fn counts_concurrent_requests_exactly() {
        let full = Arc::new(AtomicU64::new(0));
        let allowed: usize = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    let full = full.clone();
                    scope.spawn(move || {
                        (0..1_000)
                            .filter(|_| take(&full, 5, 1, 4_999).is_ok())
                            .count()
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .sum()
        });
        assert_eq!(allowed, 5_000);
    }

    /// Each key has a bucket of its own, holding `requests`; the wait is what is left of an
    /// interval of `per` divided by `requests`.
    #[test]
    fn keeps_a_bucket_for_each_key() {
        let limiter = RateLimiter::new(&limit(2, "1m"));
        let now = Instant::now();
        let a = Key::Value(b"a");
        assert_eq!(wait(limiter.check(&a, now)), None);
        assert_eq!(wait(limiter.check(&a, now)), None);
        assert_eq!(wait(limiter.check(&a, now)), Some(30));
        let later = now + Duration::from_secs(10);
        assert_eq!(wait(limiter.check(&a, later)), Some(20));
        let ip = Key::Ip(IpAddr::from([127, 0, 0, 1]));
        assert_eq!(wait(limiter.check(&ip, later)), None);
        assert_eq!(wait(limiter.check(&Key::Value(b"b"), later)), None);
        let back = now + Duration::from_secs(30);
        assert_eq!(wait(limiter.check(&a, back)), None);
        assert!(limiter.serves(&limit(2, "1m")));
        assert!(!limiter.serves(&limit(2, "1s")));
    }

    /// More requests per period than nanoseconds still allow one request per nanosecond.
    #[test]
    fn takes_at_least_a_nanosecond_per_request() {
        let limiter = RateLimiter::new(&limit(u32::MAX, "1ms"));
        assert_eq!(limiter.interval, 1);
        assert_eq!(limiter.tolerance, u64::from(u32::MAX) - 1);
    }

    /// Waits round up to whole seconds, and are never shorter than one second.
    #[test]
    fn rounds_retry_after_up() {
        assert_eq!(retry_after(Duration::ZERO), 1);
        assert_eq!(retry_after(Duration::from_millis(1)), 1);
        assert_eq!(retry_after(Duration::from_secs(30)), 30);
        assert_eq!(retry_after(Duration::from_millis(29_001)), 30);
    }

    /// A burst sets how many requests may come at once without changing the average, and the
    /// headers tell where the client stands, if they are on.
    #[test]
    fn takes_bursts_and_tells_where_clients_stand() {
        let settings = RateLimit {
            burst: Some(3),
            headers: Some(true),
            ..limit(6, "1m")
        };
        let limiter = RateLimiter::new(&settings);
        let now = Instant::now();
        let headers = |standing: &Standing| -> Vec<String> {
            limiter
                .headers(standing)
                .iter()
                .map(|(_, value)| value.to_str().unwrap().to_owned())
                .collect()
        };
        for (remaining, reset) in [("2", "10"), ("1", "20"), ("0", "30")] {
            let standing = limiter.check(&Key::Route, now);
            assert_eq!(wait(standing), None);
            assert_eq!(headers(&standing), ["3", remaining, reset]);
        }
        let over = limiter.check(&Key::Route, now);
        assert_eq!(wait(over), Some(10));
        assert_eq!(headers(&over), ["3", "0", "30"]);
        let later = limiter.check(&Key::Route, now + Duration::from_secs(25));
        assert_eq!(headers(&later), ["3", "1", "15"]);

        let quiet = RateLimiter::new(&limit(6, "1m"));
        let standing = quiet.check(&Key::Route, now);
        assert!(quiet.headers(&standing).is_empty());
    }
}
