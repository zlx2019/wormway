//! What keeps others from getting anywhere with messages that they have seen and send again.

use std::collections::HashSet;
use std::mem;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::Method;

/// How long the salt of a request is kept at least that tells when it was sent: as long as any
/// clock that is let through can make it look new.
const KEPT_FOR: Duration = Duration::from_secs(60);
/// How many salts are kept at least of requests that do not tell when they were sent.
const KEPT: usize = 1 << 16;
/// How much of a salt tells it apart from every other one.
const PART: usize = 16;

/// The requests that servers have seen of late, by their salts. All servers that have the same
/// users share one, or a request that one has seen could be sent to another.
#[derive(Default)]
pub struct Replays {
    /// Requests that tell when they were sent.
    dated: Mutex<Seen>,
    /// Those that do not.
    undated: Mutex<Seen>,
}

impl Replays {
    /// Whether no request with `salt` was seen of late, with `method`. From now on, one has been.
    pub(super) fn is_new(&self, method: Method, salt: &[u8]) -> bool {
        let seen = if method.is_2022() {
            &self.dated
        } else {
            &self.undated
        };
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        if method.is_2022() {
            seen.forget_old(Instant::now());
        } else if seen.latest.len() >= KEPT {
            seen.before = mem::take(&mut seen.latest);
        }
        seen.add(salt)
    }
}

/// Salts, those that were seen first apart from the others, so that they can be forgotten
/// together.
struct Seen {
    /// The latest ones.
    latest: HashSet<[u8; PART]>,
    /// Those before.
    before: HashSet<[u8; PART]>,
    /// When the first of the latest ones came at the earliest.
    since: Instant,
}

impl Default for Seen {
    /// None so far.
    fn default() -> Self {
        Self {
            latest: HashSet::new(),
            before: HashSet::new(),
            since: Instant::now(),
        }
    }
}

impl Seen {
    /// Adds `salt`. Returns whether it is new.
    fn add(&mut self, salt: &[u8]) -> bool {
        let Some(part) = salt.first_chunk::<PART>() else {
            return false;
        };
        !self.before.contains(part) && self.latest.insert(*part)
    }

    /// Forgets those that have been there for long enough at `now`.
    fn forget_old(&mut self, now: Instant) {
        let age = now.saturating_duration_since(self.since);
        if age < KEPT_FOR {
            return;
        }
        self.before = mem::take(&mut self.latest);
        if age >= 2 * KEPT_FOR {
            self.before = HashSet::new();
        }
        self.since = now;
    }
}

/// Words of a [`Window`].
const WORDS: usize = 32;
/// Numbers in each.
const BITS: u64 = u64::BITS as u64;
/// How far behind the highest number another one may be.
const REACH: u64 = (WORDS as u64 - 1) * BITS;

/// The numbers of the datagrams of a session that were seen, as far as they are not too old to
/// tell. Datagrams may overtake each other.
pub(super) struct Window {
    /// The number after the highest one so far.
    next: u64,
    /// A bit for each number, the last ones over those that are out of reach.
    seen: [u64; WORDS],
}

impl Window {
    /// None so far.
    pub(super) fn new() -> Self {
        Self {
            next: 0,
            seen: [0; WORDS],
        }
    }

    /// Returns the word and the bit of `number`.
    fn place(number: u64) -> (usize, u64) {
        let word = (number / BITS) as usize % WORDS;
        (word, 1 << (number % BITS))
    }

    /// Whether `number` was not seen, as far as that can be told.
    pub(super) fn is_new(&self, number: u64) -> bool {
        if number >= self.next {
            // The last one has none after it.
            return number < u64::MAX;
        }
        let (word, bit) = Self::place(number);
        self.next - 1 - number < REACH && self.seen[word] & bit == 0
    }

    /// Takes note of `number`, which is a new one.
    pub(super) fn add(&mut self, number: u64) {
        if number >= self.next {
            // The words that come into reach are those of numbers that are out of it.
            let before = self.next.checked_sub(1).map_or(0, |last| last / BITS + 1);
            let words = (number / BITS + 1).saturating_sub(before);
            for step in 0..words.min(WORDS as u64) {
                self.seen[(number / BITS - step) as usize % WORDS] = 0;
            }
            self.next = number + 1;
        }
        let (word, bit) = Self::place(number);
        self.seen[word] |= bit;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A salt that is told apart from others by `number`.
    fn salt(number: u64) -> [u8; 32] {
        let mut salt = [0; 32];
        salt[..8].copy_from_slice(&number.to_ne_bytes());
        salt
    }

    /// Requests are new once, whatever kind they are of.
    #[test]
    fn notices_requests_that_come_again() {
        let replays = Replays::default();
        for method in [Method::Blake3Aes128Gcm, Method::Aes256Gcm] {
            assert!(replays.is_new(method, &salt(1)[..method.key_len()]));
            assert!(replays.is_new(method, &salt(2)[..method.key_len()]));
            assert!(!replays.is_new(method, &salt(1)[..method.key_len()]));
        }
        assert!(!replays.is_new(Method::Aes256Gcm, b"short"));
    }

    /// Those that tell their time are kept for a minute at least, and for two at most.
    #[test]
    fn forgets_old_requests() {
        let mut seen = Seen::default();
        let start = seen.since;
        let at = |seconds| start + Duration::from_secs(seconds);
        assert!(seen.add(&salt(1)));
        seen.forget_old(at(59));
        assert!(seen.add(&salt(2)) && !seen.add(&salt(1)));
        seen.forget_old(at(61));
        assert!(!seen.add(&salt(1)) && !seen.add(&salt(2)) && seen.add(&salt(3)));
        seen.forget_old(at(122));
        assert!(seen.add(&salt(1)) && seen.add(&salt(2)) && !seen.add(&salt(3)));
        seen.forget_old(at(500));
        assert!(seen.add(&salt(1)) && seen.before.is_empty());
    }

    /// Of the others, the latest ones are kept.
    #[test]
    fn keeps_the_latest_of_undated_requests() {
        let (replays, method) = (Replays::default(), Method::ChaCha20Poly1305);
        let count = KEPT as u64;
        assert!((0..count + 5).all(|number| replays.is_new(method, &salt(number))));
        assert!((5..count).all(|number| !replays.is_new(method, &salt(number))));
        assert!((0..2 * count).all(|number| replays.is_new(method, &salt(count * 2 + number))));
        assert!(replays.is_new(method, &salt(3)));
    }

    /// Every number is taken once, in any order, as long as it is not too far behind.
    #[test]
    fn takes_numbers_once() {
        let mut window = Window::new();
        let mut take = |number| {
            let new = window.is_new(number);
            if new {
                window.add(number);
            }
            new
        };
        for number in [0, 1, 5, 3, 64, 63, 130] {
            assert!(take(number), "{number}");
        }
        for number in [0, 1, 5, 3, 64, 63, 130] {
            assert!(!take(number), "{number}");
        }
        assert!(take(2) && take(4) && !take(2));
        // Far ahead, so that nothing is left of the first ones.
        assert!(take(100_000) && !take(130) && !take(131));
        assert!(take(100_001 - REACH) && !take(100_000 - REACH));
        assert!(take(99_999) && !take(99_999) && take(100_064) && take(100_063));
        assert!(!take(u64::MAX) && take(u64::MAX - 1) && !take(u64::MAX - 1));
    }

    /// It never takes a number for new that it has seen, nor the other way round, compared with a
    /// set of all numbers.
    #[test]
    fn agrees_with_a_set() {
        let (mut window, mut all) = (Window::new(), HashSet::new());
        let (mut state, mut highest) = (1_u64, 0_u64);
        for _ in 0..200_000 {
            // Numbers that look random, some of them ahead of the others.
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let step = (state >> 40) % 300;
            let number = (highest + 100).saturating_sub(step * 8);
            let expected = !all.contains(&number) && highest.saturating_sub(number) < REACH;
            assert_eq!(window.is_new(number), expected, "{number} after {highest}");
            if expected {
                window.add(number);
                all.insert(number);
                highest = highest.max(number);
            }
        }
    }
}
