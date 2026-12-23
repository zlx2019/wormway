//! The consumers: their accounts report how much each has used, and the Admin API shows it, along
//! with what was saved, and resets quotas.

use std::time::SystemTime;

use wormway_core::config::Name;

use crate::service::{BoxError, BoxFuture};

/// Reports the consumers, and resets their quotas on request.
pub trait AccountsReport: Send + Sync + 'static {
    /// Returns every consumer in effect, in name order.
    fn consumers(&self) -> Vec<ConsumerReport>;

    /// Saves what was used until now, so that it can be read. If that fails, it is tried again
    /// later.
    fn save_usage(&self) -> BoxFuture<'_, ()>;

    /// Has what consumer `name` has used in its period no longer count towards its quota. Returns
    /// `false` if there is no such consumer.
    fn reset_quota<'a>(&'a self, name: &'a Name) -> BoxFuture<'a, Result<bool, BoxError>>;
}

/// How a consumer is doing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumerReport {
    /// Name of the consumer.
    pub name: Name,
    /// Whether it may come in.
    pub state: ConsumerState,
    /// Its open connections.
    pub connections: usize,
    /// The bytes both ways since the program has known the consumer.
    pub total: u64,
    /// The bytes both ways in the period of its quota, or in the month without one.
    pub used: u64,
    /// The most bytes that it may use in the period, if it has a quota.
    pub quota: Option<u64>,
    /// When the period started, which is 1970 for a quota that does not come back.
    pub since: SystemTime,
    /// When the next one starts, if there is one.
    pub until: Option<SystemTime>,
}

/// Whether a consumer may come in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsumerState {
    /// It may.
    Active,
    /// It is turned off.
    TurnedOff,
    /// It has expired.
    Expired,
    /// It has used up its traffic for the period.
    UsedUp,
}
