//! What the consumers of Wormway need to use its proxies: links, subscriptions that apps fetch, and
//! QR codes.
//!
//! [`Shares`] is an engine of the runtime: from each configuration it takes the listeners that are
//! proxies, where clients reach them and what clients show there. The consumers come from their
//! [`Accounts`], and each has a token that comes from its password. [`Shares::answer`] answers an
//! app that fetches a [`Subscription`] with such a token in the form that it takes, and the Admin
//! API gets the links of a consumer through the [`SharesReport`] of the runtime.
//!
//! Machines behind tunnels need much the same: a [`TunnelLink`] tells one where to connect, and what
//! to sign in with.
//!
//! [`SharesReport`]: wormway_runtime::SharesReport

mod clash;
mod door;
mod engine;
mod entrance;
mod format;
mod front;
mod links;
mod node;
mod page;
mod qr;
mod report;
mod sing_box;
mod state;
mod subscription;
mod tunnel_link;

use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use wormway_accounts::Accounts;
use wormway_runtime::Services;
use wormway_tls::Certificates;

use crate::state::State;
pub use crate::subscription::{Answer, Asked, Refusal, Subscription};
pub use crate::tunnel_link::{InvalidTunnelLink, TunnelLink};

/// The group that the user chooses a proxy in.
const CHOICE: &str = "Proxy";
/// The group that finds the quickest one.
const AUTO: &str = "Auto";
/// What apps fetch to find out which one is the quickest: it has no content, and is near
/// everywhere.
const PROBE_URL: &str = "https://www.gstatic.com/generate_204";

/// Tells the consumers how to get in. Clones share what is known.
#[derive(Clone)]
pub struct Shares {
    /// What the clones share.
    shared: Arc<Shared>,
}

/// What the clones of [`Shares`] share.
struct Shared {
    /// The directory that the files with secrets are relative to.
    base: PathBuf,
    /// The consumers.
    accounts: Accounts,
    /// The certificates that the listeners present.
    certificates: Certificates,
    /// What the configuration in effect says.
    state: ArcSwap<State>,
}

impl Default for Shares {
    /// Knows nobody.
    fn default() -> Self {
        Self::new(Accounts::default(), Certificates::new(""))
    }
}

impl Shares {
    /// Tells the consumers of `accounts` about listeners that present `certificates`.
    pub fn new(accounts: Accounts, certificates: Certificates) -> Self {
        Self {
            shared: Arc::new(Shared {
                base: certificates.base().to_owned(),
                accounts,
                certificates,
                state: ArcSwap::default(),
            }),
        }
    }

    /// Adds the engine that takes the listeners of each configuration, after that of the accounts,
    /// and what tells the Admin API about them.
    pub fn register(&self, services: &mut Services) {
        services.add_engine(self.clone());
        services.set_shares_report(self.clone());
    }
}
