//! What the configuration in effect has to do with sharing: the listeners, the consumers with their
//! tokens, and the subscriptions.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use wormway_accounts::Known;
use wormway_core::config::{Config, Name, OutboundProtocol, PublicHost};
use wormway_tls::Certificates;

use crate::door::Door;
use crate::entrance::Entrance;
use crate::node::{Node, tell_apart};

/// What tokens are made for.
const TOKEN: &str = "wormway 2026-12-24 subscription token";
/// How many bytes of a hash a token has: more than anybody can guess, and 24 characters.
const TOKEN_LEN: usize = 18;

/// What the configuration says about sharing.
#[derive(Default)]
pub(crate) struct State {
    /// The listeners that are proxies or for tunnels, in name order.
    pub(crate) doors: Vec<Door>,
    /// The routes with a subscription, in name order.
    pub(crate) entrances: Vec<Entrance>,
    /// The consumers of whom something is known that only they and their clients have, in name
    /// order.
    members: Arc<Vec<Known>>,
    /// Where each of them is in the list, by their tokens.
    tokens: HashMap<String, usize>,
    /// The passwords of the outbounds that machines sign in for.
    pub(crate) passwords: BTreeMap<Name, String>,
}

impl State {
    /// Takes the listeners and routes of `config`. Secrets are read from files relative to `base`.
    pub(crate) fn read(config: &Config, base: &Path) -> Self {
        let listeners = config.listeners.iter();
        let doors =
            listeners.filter_map(|(name, listener)| Door::new(config, name, listener, base));
        let routes = config.routes.iter();
        let entrances = routes.filter_map(|(name, route)| Entrance::new(config, name, route));
        let outbounds = config.outbounds.iter();
        let tunnels = outbounds.filter(|(_, to)| to.protocol == OutboundProtocol::Tunnel);
        let passwords = tunnels.filter_map(|(name, outbound)| {
            // The outbounds turn a configuration down whose secrets cannot be read.
            let password = outbound.password.as_ref()?.read(base).ok()?;
            Some((name.clone(), password))
        });
        Self {
            doors: doors.collect(),
            entrances: entrances.collect(),
            passwords: passwords.collect(),
            ..Self::default()
        }
    }

    /// Takes the consumers in as `members`.
    pub(crate) fn with_members(mut self, members: Arc<Vec<Known>>) -> Self {
        let tokens = members.iter().enumerate();
        let tokens = tokens.filter_map(|(at, member)| Some((token(member)?, at)));
        self.tokens = tokens.collect();
        self.members = members;
        self
    }

    /// Returns the consumer that `token` belongs to.
    pub(crate) fn by_token(&self, token: &str) -> Option<&Known> {
        self.members.get(*self.tokens.get(token)?)
    }

    /// Returns the consumer called `name`, if something is known of it that only it has.
    pub(crate) fn by_name(&self, name: &Name) -> Option<&Known> {
        self.members
            .iter()
            .find(|member| member.account.name() == name)
    }

    /// Returns the ways in for `member` to `listeners`, in this order, or to those that encrypt by
    /// themselves if there are none. `host` leads to the listeners whose settings do not tell. No
    /// two have the same name, nor one that is `taken`.
    pub(crate) fn nodes(
        &self,
        member: &Known,
        listeners: &[Name],
        host: Option<&PublicHost>,
        certificates: &Certificates,
        taken: &[&str],
    ) -> Vec<Node> {
        let named = listeners
            .iter()
            .filter_map(|name| self.doors.iter().find(|door| door.name == *name));
        let nodes = |door: &Door| door.nodes(member, host, certificates);
        let mut nodes: Vec<_> = if listeners.is_empty() {
            let every = self.doors.iter().flat_map(nodes);
            every.filter(Node::encrypts).collect()
        } else {
            named.flat_map(nodes).collect()
        };
        tell_apart(&mut nodes, taken);
        nodes
    }

    /// Returns the host that the settings and the `certificates` say leads to the listeners, as far
    /// as they do.
    pub(crate) fn host(&self, certificates: &Certificates) -> Option<PublicHost> {
        let entrances = self.entrances.iter();
        let mut entrances = entrances.filter_map(|entrance| entrance.host(certificates));
        let mut doors = self.doors.iter().filter_map(|door| door.host(certificates));
        entrances.next().or_else(|| doors.next())
    }
}

/// Returns the token of `member`: it comes from the password, or from the UUID without one, and is
/// as hard to guess.
pub(crate) fn token(member: &Known) -> Option<String> {
    let uuid = member.uuid.map(|uuid| uuid.to_string());
    let secret = member.password.as_deref().or(uuid.as_deref())?;
    let hash = blake3::derive_key(TOKEN, secret.as_bytes());
    Some(URL_SAFE_NO_PAD.encode(&hash[..TOKEN_LEN]))
}
