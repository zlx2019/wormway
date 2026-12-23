//! What the consumers are known by where nobody says a name, made anew from each configuration.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use wormway_accounts::{Account, Accounts};
use wormway_core::config::{Config, Issue, Protocol, Uuid};
use wormway_protocols::trojan::{self, PasswordHash};
use wormway_protocols::vless;
use wormway_runtime::{BoxFuture, Engine, Staged};

/// The consumers by what their clients show. All listeners with a protocol have the same ones: who
/// may use which is another question.
#[derive(Default)]
pub(crate) struct Users {
    /// By the hashes of their passwords, if a listener speaks Trojan or Hysteria 2.
    passwords: HashMap<PasswordHash, Arc<Account>>,
    /// By their UUIDs, or those that stand for their passwords, if a listener speaks VLESS.
    uuids: HashMap<Uuid, Arc<Account>>,
}

impl Users {
    /// Returns the account of the consumer whose password has this `hash`.
    pub(super) fn by_hash(&self, hash: &PasswordHash) -> Option<&Arc<Account>> {
        self.passwords.get(hash)
    }

    /// Returns the account of the consumer with this `password`.
    pub(crate) fn by_password(&self, password: &str) -> Option<&Arc<Account>> {
        // How long it takes to find out says nothing about it.
        self.by_hash(&trojan::hash(password))
    }

    /// Returns the account of the consumer that has this `uuid`.
    pub(super) fn by_uuid(&self, uuid: &Uuid) -> Option<&Arc<Account>> {
        self.uuids.get(uuid)
    }
}

/// The engine that publishes the consumers when a change commits.
pub(crate) struct Registry {
    /// Where those in effect are published.
    pub(crate) target: Arc<ArcSwap<Users>>,
    /// The consumers, whose engine has to be there before this one.
    pub(crate) accounts: Accounts,
}

impl Engine for Registry {
    /// Finds out which protocols the listeners of `config` speak.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        let speaks = |protocol| {
            let mut listeners = config.listeners.values();
            listeners.any(|listener| listener.protocol == protocol)
        };
        let next: Box<dyn Staged> = Box::new(Next {
            target: self.target.clone(),
            accounts: self.accounts.clone(),
            passwords: speaks(Protocol::Trojan) || speaks(Protocol::Hysteria2),
            uuids: speaks(Protocol::Vless),
        });
        Box::pin(async { Ok(next) })
    }
}

/// What the next configuration needs.
struct Next {
    /// Where the consumers go.
    target: Arc<ArcSwap<Users>>,
    /// The consumers, those of the next configuration by the time that this commits.
    accounts: Accounts,
    /// Whether a listener knows them by their passwords.
    passwords: bool,
    /// Whether one knows them by their UUIDs.
    uuids: bool,
}

impl Staged for Next {
    /// Publishes the consumers, for the clients from now on.
    fn commit(self: Box<Self>) {
        let known = self.accounts.known();
        let mut users = Users::default();
        for known in known.iter() {
            let (account, password) = (&known.account, known.password.as_deref());
            if self.passwords
                && let Some(password) = password
            {
                let hash = trojan::hash(password);
                users.passwords.insert(hash, account.clone());
            }
            if self.uuids
                && let Some(uuid) = known.uuid.or_else(|| password.map(vless::uuid_of))
                && let Some(other) = users.uuids.insert(uuid, account.clone())
            {
                // Only somebody can do that who gives one of them the UUID of another as a password.
                tracing::error!(
                    "consumers {} and {} have the same UUID: only the latter can use vless",
                    other.name(),
                    account.name()
                );
            }
        }
        self.target.store(Arc::new(users));
    }
}
