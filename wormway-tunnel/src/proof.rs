//! How both ends of a connection show that they know the same password. What they show is of use on
//! that one connection only, since it depends on secrets of its TLS. Somebody in between would have
//! a connection of its own with each end, and these have other secrets. That is why it does not
//! matter which certificate a server has.

use aws_lc_rs::hmac;
use rustls::{ConnectionCommon, ProtocolVersion};

/// What the secrets of a connection are made for, see <https://www.rfc-editor.org/rfc/rfc9266>.
const LABEL: &[u8] = b"EXPORTER-Channel-Binding";
/// What the ends of a connection show in front of that, so that neither can show what it has got
/// from the other.
const AGENT: &[u8] = b"wormway tunnel: agent\0";
/// The same for the server.
const SERVER: &[u8] = b"wormway tunnel: server\0";

/// An end of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    /// The one that has connected.
    Agent,
    /// The one that it has connected to.
    Server,
}

impl Side {
    /// Returns what it shows first.
    fn label(self) -> &'static [u8] {
        match self {
            Self::Agent => AGENT,
            Self::Server => SERVER,
        }
    }
}

/// What both ends of a connection know, and nobody else, not even who has a connection with each of
/// them.
pub(crate) struct Binding(pub(crate) [u8; 32]);

impl Binding {
    /// Returns that of `tls`, once its handshake is over. Older versions of TLS than 1.3 have none
    /// that is good enough.
    pub(crate) fn of_tls<D>(tls: &ConnectionCommon<D>) -> Option<Self> {
        if tls.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return None;
        }
        let exported = tls.export_keying_material([0; 32], LABEL, None);
        exported.ok().map(Self)
    }

    /// Returns that of a `connection` over QUIC, which has no older version.
    pub(crate) fn of_quic(connection: &quinn::Connection) -> Option<Self> {
        let mut bytes = [0; 32];
        let exported = connection.export_keying_material(&mut bytes, LABEL, &[]);
        exported.ok().map(|()| Self(bytes))
    }
}

/// The password that an agent signs in with.
#[derive(Clone)]
pub struct Key(hmac::Key);

impl Key {
    /// Takes `password`. Somebody who has once stood in between can try passwords on what an agent
    /// has shown, so it should be one that nobody guesses.
    pub fn new(password: &str) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, password.as_bytes()))
    }

    /// Returns what `side` shows on the connection with this `binding`.
    pub(crate) fn prove(&self, side: Side, binding: &Binding) -> Vec<u8> {
        let mut context = hmac::Context::with_key(&self.0);
        context.update(side.label());
        context.update(&binding.0);
        context.sign().as_ref().to_vec()
    }

    /// Whether `proof` is what `side` shows there. It takes as long for any that is not.
    pub(crate) fn admits(&self, side: Side, binding: &Binding, proof: &[u8]) -> bool {
        let shown = [side.label(), &binding.0].concat();
        hmac::verify(&self.0, &shown, proof).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What one end shows is good for that end, that connection and that password only.
    #[test]
    fn shows_what_is_known() {
        let (key, here, there) = (Key::new("open sesame"), Binding([1; 32]), Binding([2; 32]));
        let proof = key.prove(Side::Agent, &here);
        assert!(key.admits(Side::Agent, &here, &proof));
        assert!(!key.admits(Side::Server, &here, &proof));
        assert!(!key.admits(Side::Agent, &there, &proof));
        assert!(!Key::new("open Sesame").admits(Side::Agent, &here, &proof));
        assert!(!key.admits(Side::Agent, &here, &proof[1..]));
        assert!(!key.admits(Side::Agent, &here, &[]));
        assert_ne!(proof, key.prove(Side::Server, &here));
    }
}
