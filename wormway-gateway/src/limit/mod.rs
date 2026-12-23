//! The limits of routes: how many requests may come per period, how many may be in progress at
//! once, and how fast responses are sent.

mod bandwidth;
mod concurrency;
mod rate;

use std::net::IpAddr;

pub(crate) use self::bandwidth::Pace;
pub(crate) use self::concurrency::{ConcurrencyLimiter, Place};
pub(crate) use self::rate::{RateLimiter, retry_after};

/// What a request is counted by.
#[derive(Hash)]
pub(crate) enum Key<'a> {
    /// The IP address of the client.
    Ip(IpAddr),
    /// The value of a request header, or the consumer.
    Value(&'a [u8]),
    /// The route: every request counts together.
    Route,
}
