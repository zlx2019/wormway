//! Listeners that speak Hysteria 2. A client has one connection over QUIC, on which it signs in with
//! a request over HTTP/3. From then on, the connection carries everything that the client asks for:
//! a stream for each connection to a destination, and datagrams. Whoever does not sign in gets the
//! answers of a web server, the listener that is the `fallback`.

mod front;
mod hidden;
mod sessions;
mod user;
mod visitors;

use std::sync::Arc;
use std::time::Duration;

use quinn::{ServerConfig, TransportConfig, VarInt};
use tokio::time::timeout;
use tokio_rustls::rustls;
use wormway_core::config::{ByteSize, Hysteria2Settings};
use wormway_protocols::hysteria2::Welcome;
use wormway_quic::Speed;
use wormway_runtime::{BoxError, Newcomer, Shutdown};

use crate::passage::Client;
use crate::refusal::Refusal;
use crate::service::ProxyService;

pub(crate) use self::hidden::{Hidden, Salamanders};

/// What the logs call it.
const PROTOCOL: &str = "Hysteria2";
/// The application protocol, which is that of HTTP/3.
pub(crate) const ALPN: [&[u8]; 1] = [b"h3"];
/// How long a client may take until its connection stands.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connection lasts without a sign of its client, which sends one every now and then for
/// as long as it needs the connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// What a connection is closed with when nothing is wrong, as HTTP/3 has it.
const NO_ERROR: VarInt = VarInt::from_u32(0x100);

/// How many streams a visitor of the web server may have open at a time, and a consumer.
const STREAMS: (u32, u32) = (128, 1024);
/// The same for those that go one way only, of which HTTP/3 needs a few.
const ONE_WAY_STREAMS: u32 = 16;
/// How many bytes a stream may be ahead of whoever reads it.
const STREAM_WINDOW: u32 = 8 << 20;
/// The same for all streams of a connection, before somebody has signed in on it, and then.
const WINDOW: (u32, u32) = (1 << 20, 20 << 20);
/// How many bytes are kept for a client until they have arrived, at least and at most.
const SEND_WINDOW: (u64, u64) = (1 << 20, 32 << 20);
/// Room for the datagrams that wait for whoever takes them, and for those that wait to leave.
const DATAGRAMS: (usize, usize) = (1 << 20, 512 << 10);

/// What a listener that speaks Hysteria 2 has to know for all of its clients.
pub(crate) struct Settings {
    /// How they are answered.
    server: ServerConfig,
    /// The most bytes per second to each of them, or 0 for any number.
    max_send: u64,
    /// The most bytes per second from each of them, or 0 for any number.
    max_receive: u64,
    /// Whether both sides find out how fast they can send, whatever the clients say.
    finds_out: bool,
}

impl Settings {
    /// Takes the `settings` of a listener, which ends the TLS of its clients as `tls` says.
    pub(crate) fn new(
        settings: &Hysteria2Settings,
        tls: Arc<rustls::ServerConfig>,
    ) -> Result<Self, BoxError> {
        let bytes = |size: Option<ByteSize>| size.map_or(0, ByteSize::bytes);
        Ok(Self {
            server: ServerConfig::with_crypto(wormway_quic::server_crypto(tls)?),
            max_send: bytes(settings.max_send),
            max_receive: bytes(settings.max_receive),
            finds_out: settings.ignore_client_bandwidth(),
        })
    }

    /// Returns how clients are answered.
    pub(crate) fn server(&self) -> ServerConfig {
        self.server.clone()
    }

    /// Returns how to let a client in that gets everything at `speed`.
    fn for_client(&self, speed: Arc<Speed>) -> Arc<ServerConfig> {
        let mut server = self.server();
        server.transport_config(Arc::new(transport(speed)));
        Arc::new(server)
    }

    /// Returns how many bytes to send in a second to a client that says it `receives` so many, or 0
    /// if that is still to be found out.
    fn speed_for(&self, receives: u64) -> u64 {
        match (self.finds_out, self.max_send) {
            (true, _) => 0,
            (false, 0) => receives,
            (false, most) => receives.min(most),
        }
    }

    /// Returns what clients are told that have signed in, who may send `datagrams` or not.
    fn welcome(&self, datagrams: bool) -> Welcome {
        Welcome {
            datagrams,
            receives: (!self.finds_out).then_some(self.max_receive),
        }
    }
}

/// Returns the limits of a connection whose client gets everything at `speed`. Until it has signed
/// in, they are those of a web server.
fn transport(speed: Arc<Speed>) -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(IDLE_TIMEOUT.try_into().ok())
        .max_concurrent_bidi_streams(STREAMS.0.into())
        .max_concurrent_uni_streams(ONE_WAY_STREAMS.into())
        .stream_receive_window(STREAM_WINDOW.into())
        .receive_window(WINDOW.0.into())
        .send_window(SEND_WINDOW.0)
        .datagram_receive_buffer_size(Some(DATAGRAMS.0))
        .datagram_send_buffer_size(DATAGRAMS.1)
        .congestion_controller_factory(speed);
    transport
}

/// Serves the client of `service` that wants to connect until it is gone, or until the listener has
/// drained.
pub(crate) async fn serve(service: Arc<ProxyService>, newcomer: Newcomer, shutdown: Shutdown) {
    let Some(settings) = &service.hysteria2 else {
        return;
    };
    let mut client = Client::new(newcomer.peer(), None, newcomer.local());
    let speed = Arc::new(Speed::default());
    let accepting = newcomer.accept(settings.for_client(speed.clone()));
    let connection = match timeout(HANDSHAKE_TIMEOUT, accepting).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) => {
            tracing::debug!(listener = %service.listener, client = %client.address, "QUIC: {error}");
            return service.close(&client, Refusal::malformed("QUIC handshake failed"));
        }
        Err(_) => return service.close(&client, Refusal::late()),
    };
    // There is no QUIC with another one.
    client.tls = Some("TLSv1.3");
    let receiving = visitors::receive(&service, &connection, client, &speed, shutdown.clone());
    // Boxed, so that a connection does not hold on to what only its start needs. What HTTP/3 had to
    // do with it is over, but it would close the connection if it were dropped.
    if let Some((user, _http)) = Box::pin(receiving).await {
        user.serve(speed, shutdown).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clients get as much as they say that they can take, within the limit, and are told how much
    /// they may send.
    #[test]
    fn agrees_on_speeds() {
        let config = rustls::ServerConfig::builder_with_provider(wormway_tls::provider());
        let config = config
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        let config = Arc::new(config);
        let mebibytes = |count: u64| Some(ByteSize::from_bytes(count << 20));
        for (max_send, finds_out, says, expected) in [
            (None, false, 0, 0),
            (None, false, 7, 7),
            (mebibytes(1), false, 0, 0),
            (mebibytes(1), false, 7, 7),
            (mebibytes(1), false, 2 << 20, 1 << 20),
            (mebibytes(1), true, 7, 0),
        ] {
            let settings = Hysteria2Settings {
                max_send,
                max_receive: mebibytes(3),
                ignore_client_bandwidth: Some(finds_out),
                ..Hysteria2Settings::default()
            };
            let settings = Settings::new(&settings, config.clone()).unwrap();
            assert_eq!(settings.speed_for(says), expected, "{max_send:?} {says}");
            let welcome = settings.welcome(true);
            assert!(welcome.datagrams);
            assert_eq!(welcome.receives, (!finds_out).then_some(3 << 20));
        }
    }
}
