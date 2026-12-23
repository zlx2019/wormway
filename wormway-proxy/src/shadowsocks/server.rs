//! What the listeners that speak Shadowsocks know of their clients, made anew from each
//! configuration.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use wormway_accounts::{Account, Accounts, Known};
use wormway_core::config::{Config, Issue, Listener, Name, Secret};
use wormway_protocols::shadowsocks::{Broken, Key, Keys, Method};
use wormway_runtime::{BoxFuture, Engine, Staged};

/// The servers by the names of their listeners.
pub(crate) type Servers = HashMap<Name, Arc<Server>>;

/// What a listener knows of its clients.
pub(crate) struct Server {
    /// Its key and those of its users.
    pub(super) keys: Keys,
    /// The accounts of the users, in the order that the keys have them in.
    users: Vec<Arc<Account>>,
}

impl Server {
    /// Takes `ring`, with a key for each of the consumers that are `known`, if it is them that have
    /// one.
    fn new(ring: Ring, known: &[Known]) -> Result<Self, Broken> {
        let Ring {
            method,
            key,
            has_users,
        } = ring;
        if !has_users {
            let key = key.ok_or(Broken)?;
            return Ok(Self {
                keys: Keys::shared(key)?,
                users: Vec::new(),
            });
        }
        let known = known.iter();
        let with_key = known.filter_map(|known| {
            let password = known.password.as_ref()?;
            Some((Key::of_user(method, password), known.account.clone()))
        });
        let (keys, users): (Vec<_>, _) = with_key.unzip();
        Ok(Self {
            keys: Keys::of_users(method, key, keys)?,
            users,
        })
    }

    /// Returns the session that `datagram` belongs to, see [`Keys::session_of`].
    pub(crate) fn session_of(&self, datagram: &mut [u8]) -> Option<u64> {
        self.keys.session_of(datagram)
    }

    /// Returns the account of the user at this place.
    pub(super) fn account(&self, user: usize) -> Option<&Arc<Account>> {
        self.users.get(user)
    }
}

/// The engine that reads the keys of the listeners, and publishes the servers when a change
/// commits.
pub(crate) struct KeyRing {
    /// Where the servers in effect are published.
    pub(crate) target: Arc<ArcSwap<Servers>>,
    /// The consumers, whose engine has to be there before this one.
    pub(crate) accounts: Accounts,
    /// The directory that the files of keys are relative to.
    pub(crate) base: PathBuf,
}

/// What the configuration says about the keys of a listener.
struct Ring {
    /// How it encrypts.
    method: Method,
    /// Its own key.
    key: Option<Key>,
    /// Whether consumers have keys, or it is the one that all clients have.
    has_users: bool,
}

impl Engine for KeyRing {
    /// Reads the keys of the listeners in `config`.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            let speak = config.listeners.iter().filter_map(|(name, listener)| {
                let settings = listener.shadowsocks.as_ref()?;
                Some((
                    name.clone(),
                    settings.method(),
                    settings.key.clone(),
                    has_users(listener),
                ))
            });
            let (speak, base) = (speak.collect::<Vec<_>>(), self.base.clone());
            // It reads files.
            let reading = tokio::task::spawn_blocking(move || {
                let mut issues = Vec::new();
                let mut rings = BTreeMap::new();
                for (name, method, key, has_users) in speak {
                    let read = |key: Secret| read_key(method, &key, &base);
                    match key.map(read).transpose() {
                        Ok(key) => {
                            let ring = Ring {
                                method,
                                key,
                                has_users,
                            };
                            rings.insert(name, ring);
                        }
                        Err(problem) => {
                            let at = format!("listeners.{name}.shadowsocks.key");
                            issues.push(Issue::new(at, problem));
                        }
                    }
                }
                if issues.is_empty() {
                    Ok(rings)
                } else {
                    Err(issues)
                }
            });
            let rings = reading.await.map_err(|error| {
                let problem = format!("cannot read the keys of shadowsocks: {error}");
                vec![Issue::new("listeners", problem)]
            })??;
            let next: Box<dyn Staged> = Box::new(Next {
                target: self.target.clone(),
                accounts: self.accounts.clone(),
                rings,
            });
            Ok(next)
        })
    }
}

/// Whether the clients of `listener` have keys of their own.
fn has_users(listener: &Listener) -> bool {
    listener.proxy.auth()
}

/// Reads a key for `method`, from a file relative to `base` if it is in one.
fn read_key(method: Method, key: &Secret, base: &std::path::Path) -> Result<Key, String> {
    let text = key.read(base)?;
    Key::read(method, &text).map_err(|error| error.to_string())
}

/// The keys of the next configuration.
struct Next {
    /// Where the servers go.
    target: Arc<ArcSwap<Servers>>,
    /// The consumers, those of the next configuration by the time that this commits.
    accounts: Accounts,
    /// The keys by listener.
    rings: BTreeMap<Name, Ring>,
}

impl Staged for Next {
    /// Publishes the servers, for the clients from now on.
    fn commit(self: Box<Self>) {
        let known = self.accounts.known();
        let servers = self.rings.into_iter().filter_map(|(name, ring)| {
            match Server::new(ring, &known) {
                Ok(server) => Some((name, Arc::new(server))),
                Err(error) => {
                    // Not expected: the keys were read already.
                    tracing::error!(listener = %name, "no keys for shadowsocks: {error}");
                    None
                }
            }
        });
        self.target.store(Arc::new(servers.collect()));
    }
}
