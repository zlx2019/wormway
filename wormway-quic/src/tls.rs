//! The TLS of servers whose clients take datagrams, whether they say so or not.
//!
//! Clients of Hysteria 2 look like a browser of late, and leave out of their first message what
//! would tell them from one: that they take datagrams. Servers know it anyway once a client has
//! signed in, but quinn sends none to a side that has not said that it takes them.

use std::any::Any;
use std::sync::Arc;

use quinn::crypto::rustls::{NoInitialCipherSuite, QuicServerConfig};
use quinn::crypto::{
    ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, ServerConfig, Session,
    UnsupportedVersion,
};
use quinn::{ConnectionId, Side};
use quinn_proto::TransportError;
use quinn_proto::transport_parameters::TransportParameters;

/// What a side says that takes frames with datagrams of up to 1200 bytes: the number of the
/// parameter, the length of its value, and that. It is what servers assume of these clients.
const TAKES_DATAGRAMS: [u8; 4] = [0x20, 2, 0x44, 0xb0];

/// Returns how a server ends the TLS of its clients with the settings in `config`. Clients that do
/// not say whether they take datagrams are taken for some that do.
pub fn server_crypto(
    config: Arc<rustls::ServerConfig>,
) -> Result<Arc<dyn ServerConfig>, NoInitialCipherSuite> {
    let config = QuicServerConfig::try_from(config)?;
    Ok(Arc::new(Assuming(Arc::new(config))))
}

/// The settings of a server that takes clients for some that take datagrams.
struct Assuming(Arc<QuicServerConfig>);

impl ServerConfig for Assuming {
    /// Returns the keys for the first packets.
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.0.initial_keys(version, dst_cid)
    }

    /// Signs a packet that has a client come back.
    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.0.retry_tag(version, orig_dst_cid, packet)
    }

    /// Starts to talk to a client.
    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        Box::new(AssumingSession(
            self.0.clone().start_session(version, params),
        ))
    }
}

/// The TLS with a client.
struct AssumingSession(Box<dyn Session>);

impl Session for AssumingSession {
    /// Returns the keys for the first packets.
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.0.initial_keys(dst_cid, side)
    }

    /// Returns what both sides have agreed on.
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.0.handshake_data()
    }

    /// Returns the certificate of the client.
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.0.peer_identity()
    }

    /// Returns the keys for what comes before the handshake is over.
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.0.early_crypto()
    }

    /// Whether that was taken.
    fn early_data_accepted(&self) -> Option<bool> {
        self.0.early_data_accepted()
    }

    /// Whether the handshake is not over yet.
    fn is_handshaking(&self) -> bool {
        self.0.is_handshaking()
    }

    /// Reads a part of the handshake.
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.0.read_handshake(buf)
    }

    /// Returns what the client says about itself, and that it takes datagrams.
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let parameters = self.0.transport_parameters()?;
        Ok(parameters.map(assume_datagrams))
    }

    /// Writes a part of the handshake.
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.0.write_handshake(buf)
    }

    /// Returns the keys that come after those in use.
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.0.next_1rtt_keys()
    }

    /// Whether a packet that has a client come back is sound, which only those get.
    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.0.is_valid_retry(orig_dst_cid, header, payload)
    }

    /// Makes secrets for others.
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.0.export_keying_material(output, label, context)
    }
}

/// Returns `parameters` of a client, with those of one that takes datagrams if it does not say.
fn assume_datagrams(parameters: TransportParameters) -> TransportParameters {
    let mut written = Vec::new();
    parameters.write(&mut written);
    written.extend(TAKES_DATAGRAMS);
    // Nobody may say it twice, so that those stay what they are who have said it.
    TransportParameters::read(Side::Server, &mut written.as_slice()).unwrap_or(parameters)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clients that say nothing about datagrams get 1200 bytes, and all else stays as it was. What
    /// others say counts.
    #[test]
    fn assumes_what_is_left_out() {
        // The limits of the connection and of its streams.
        let others = [&[4, 4, 0x80, 0, 0x40, 0][..], &[8, 1, 3]].concat();
        for (said, expected) in [
            (&[][..], &TAKES_DATAGRAMS[..]),
            (&[0x20, 1, 0], &[0x20, 1, 0]),
            (&[0x20, 2, 0x45, 0], &[0x20, 2, 0x45, 0]),
        ] {
            let read = |bytes: &[u8]| {
                let mut bytes = bytes;
                TransportParameters::read(Side::Server, &mut bytes).unwrap()
            };
            let assumed = assume_datagrams(read(&[&others, said].concat()));
            assert_eq!(assumed, read(&[&others, expected].concat()), "{said:?}");
        }
    }
}
