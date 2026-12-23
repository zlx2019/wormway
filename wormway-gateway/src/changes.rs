//! Counts the changes after which a flow of datagrams may no longer belong where it goes: a new
//! configuration, other addresses behind a host name, or a target whose health has changed. A
//! flow looks again only once the count has moved on, so a datagram costs one comparison.

use std::sync::atomic::{AtomicU64, Ordering};

/// The changes so far, of every gateway in the process.
static CHANGES: AtomicU64 = AtomicU64::new(0);

/// Notes that something has changed, once the change can be seen.
pub(crate) fn note() {
    CHANGES.fetch_add(1, Ordering::Release);
}

/// Returns the number of changes so far.
pub(crate) fn count() -> u64 {
    CHANGES.load(Ordering::Acquire)
}
