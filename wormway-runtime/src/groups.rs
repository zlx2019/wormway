//! The groups of outbounds: the outbounds report which members work and how fast they are, and the
//! Admin API shows it and has them looked at.

use std::time::{Duration, SystemTime};

use wormway_core::config::Name;

use crate::service::BoxFuture;

/// Reports the groups of outbounds, and has their members looked at on request.
pub trait GroupsReport: Send + Sync + 'static {
    /// Returns every group in effect, in name order, with its members.
    fn groups(&self) -> Vec<GroupReport>;

    /// Has every member of the group called `name` looked at, and returns what has come of it, or
    /// `None` if there is no such group.
    fn look<'a>(&'a self, name: &'a Name) -> BoxFuture<'a, Option<GroupReport>>;
}

/// A group of outbounds and how its members are doing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupReport {
    /// Name of the group.
    pub name: Name,
    /// The members, in the order of the configuration.
    pub members: Vec<MemberReport>,
}

/// An outbound of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberReport {
    /// Name of the outbound.
    pub name: Name,
    /// Whether it works.
    pub state: MemberState,
    /// When somebody last looked at it.
    pub checked: Option<SystemTime>,
    /// Whether everything goes through this one, for groups where one member is better than the
    /// others.
    pub is_picked: bool,
}

/// Whether an outbound works.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemberState {
    /// Nobody has looked yet.
    Unknown,
    /// It does, and an answer takes that long.
    Up(Duration),
    /// It does not, for this reason.
    Down(String),
}
