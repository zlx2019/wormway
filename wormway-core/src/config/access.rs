//! Which addresses may connect to a listener or use a route.

use serde::{Deserialize, Serialize};

use super::IpNet;
use crate::net::AccessList;

/// Rules on addresses, such as
/// `{ allow = ["192.168.0.0/16"], deny = ["192.168.0.13"] }`: an address in `deny` is refused,
/// and with `allow` so is every address that is not in it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AccessRules {
    /// The only addresses let through. Without it, every address that `deny` does not hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<IpNet>,
    /// Addresses that are refused, whatever `allow` says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<IpNet>,
}

impl AccessRules {
    /// Whether there is no rule, so that every address is let through.
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// Returns the rules in the form that checks addresses.
    pub fn list(&self) -> AccessList {
        AccessList::new(&self.allow, &self.deny)
    }
}
