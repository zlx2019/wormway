//! What the first bytes of a client say, for each of the protocols.

use std::sync::Arc;

use wormway_accounts::Account;
use wormway_core::config::Protocol;
use wormway_outbound::Destination;
use wormway_protocols::vless::Problem;
use wormway_protocols::{Framing, trojan, vless};

use super::users::Users;
use crate::refusal::Refusal;

/// What a client starts with.
pub(super) enum Opening {
    /// What the consumer with this account asks for, or why it does not get that whatever it is.
    Request(Arc<Account>, Result<Asked, Refusal>),
    /// It shows something that no consumer has, which is called this.
    Unknown(&'static str),
    /// Something else, or too little to tell.
    Other,
    /// It has left without a word.
    Left,
}

/// What a consumer asks for.
pub(super) enum Asked {
    /// A connection to its destination.
    Connection(Destination),
    /// To send datagrams, which lie on its connection like this.
    Datagrams(Box<dyn Framing>),
}

/// Returns what `bytes` say, the first ones of a client that speaks `protocol`, and how many of them
/// are not for its destination, or `None` if there are too few to tell.
pub(super) fn read(protocol: Protocol, bytes: &[u8], users: &Users) -> Option<(Opening, usize)> {
    match protocol {
        Protocol::Vless => read_vless(bytes, users),
        _ => read_trojan(bytes, users),
    }
}

/// Does the work of [`read`] for Trojan.
fn read_trojan(bytes: &[u8], users: &Users) -> Option<(Opening, usize)> {
    let (hash, rest) = match trojan::Opening::read(bytes) {
        trojan::Opening::Password(hash, rest) => (hash, rest),
        trojan::Opening::Other => return Some((Opening::Other, 0)),
        trojan::Opening::More => return None,
    };
    let Some(account) = users.by_trojan(hash) else {
        return Some((Opening::Unknown("password"), 0));
    };
    let (asked, length) = match trojan::Request::read(rest) {
        Ok(None) => return None,
        Ok(Some((request, length))) => {
            let asked = match request {
                trojan::Request::Connect(destination) => Asked::Connection(destination),
                trojan::Request::Associate => Asked::Datagrams(Box::new(trojan::Frames::default())),
            };
            (Ok(asked), length)
        }
        Err(malformed) => (Err(Refusal::unspoken(400, malformed.to_string())), 0),
    };
    let taken = bytes.len() - rest.len() + length;
    Some((Opening::Request(account.clone(), asked), taken))
}

/// Does the work of [`read`] for VLESS.
fn read_vless(bytes: &[u8], users: &Users) -> Option<(Opening, usize)> {
    let (uuid, rest) = match vless::Opening::read(bytes) {
        vless::Opening::Uuid(uuid, rest) => (uuid, rest),
        vless::Opening::Other => return Some((Opening::Other, 0)),
        vless::Opening::More => return None,
    };
    let Some(account) = users.by_uuid(&uuid) else {
        return Some((Opening::Unknown("UUID"), 0));
    };
    let (asked, length) = match vless::Request::read(rest) {
        Ok(None) => return None,
        Ok(Some((request, length))) => {
            let asked = match request {
                vless::Request::Connect(destination) => Asked::Connection(destination),
                vless::Request::Datagrams(destination) => {
                    Asked::Datagrams(Box::new(vless::Frames::of_one(&destination)))
                }
                vless::Request::Associate => Asked::Datagrams(Box::new(vless::Frames::of_many())),
            };
            (Ok(asked), length)
        }
        Err(problem) => {
            let status = match problem {
                Problem::Malformed => 400,
                Problem::Flow(_) | Problem::Shared => 501,
            };
            (Err(Refusal::unspoken(status, problem.to_string())), 0)
        }
    };
    let taken = bytes.len() - rest.len() + length;
    Some((Opening::Request(account.clone(), asked), taken))
}
