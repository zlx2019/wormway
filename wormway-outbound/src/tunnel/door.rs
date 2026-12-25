//! The listeners where tunnels come in: over QUIC, over TLS, or over WebSocket through a web
//! server.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use quinn::ServerConfig;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use tokio::io;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::server::NoServerSessionStorage;
use tokio_rustls::rustls::{self, version::TLS13};
use wormway_core::config::{Listener, Name};
use wormway_quic::Speed;
use wormway_runtime::{
    BoxError, BoxFuture, Connection, Newcomer, QuicSettings, Service, ServiceFactory, Shutdown,
    Unwrapped, limit_unsent,
};
use wormway_tls::provider;
use wormway_tunnel::{
    Carrier, Event, Introduction, Keeper, Key, SignInError, admit_quic, admit_tls, transport,
};

use super::crew::{self, Crew};
use crate::Outbounds;

/// How long a machine may take to connect and to sign in.
const LIMIT: Duration = Duration::from_secs(10);
/// The name in the certificate, which nobody goes by.
const HOST: &str = "localhost";
/// The application protocol over QUIC: that of HTTP/3, like most of what goes over it.
pub(super) const OVER_QUIC: &[u8] = b"h3";
/// The one over TLS.
pub(super) const OVER_TLS: &[u8] = b"h2";

/// Builds the service of each listener where tunnels come in.
pub(crate) struct Doors {
    /// Those that the tunnels are for.
    outbounds: Outbounds,
    /// How their TLS is ended, once there is such a listener.
    tls: OnceLock<rustls::ServerConfig>,
}

impl Doors {
    /// Has tunnels come in for `outbounds`.
    pub(crate) fn new(outbounds: Outbounds) -> Self {
        Self {
            outbounds,
            tls: OnceLock::new(),
        }
    }

    /// Returns how the TLS of tunnels is ended that speak `protocol` inside of it.
    fn tls(&self, protocol: &[u8]) -> Result<Arc<rustls::ServerConfig>, BoxError> {
        let tls = match self.tls.get() {
            Some(tls) => tls,
            None => {
                let made = own_tls()?;
                self.tls.get_or_init(|| made)
            }
        };
        let mut tls = tls.clone();
        tls.alpn_protocols = vec![protocol.to_vec()];
        Ok(Arc::new(tls))
    }
}

/// Returns how to end TLS with a certificate made for that. Whoever connects goes by the password
/// that both sides know, so the certificate does not matter.
pub(super) fn own_tls() -> Result<rustls::ServerConfig, BoxError> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::new([HOST.to_owned()])?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, HOST);
    let certificate = params.self_signed(&key)?;
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        // What both sides show depends on it.
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], key)?;
    // Links last for long, so there is nothing to gain from a shorter handshake for the next one.
    tls.session_storage = Arc::new(NoServerSessionStorage {});
    tls.send_tls13_tickets = 0;
    Ok(tls)
}

impl ServiceFactory for Doors {
    /// Builds the service of the listener called `name`.
    fn create(&self, name: &Name, _: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        let crypto = wormway_quic::server_crypto(self.tls(OVER_QUIC)?)?;
        Ok(Arc::new(Door {
            outbounds: self.outbounds.clone(),
            listener: name.clone(),
            acceptor: TlsAcceptor::from(self.tls(OVER_TLS)?),
            quic: ServerConfig::with_crypto(crypto),
        }))
    }
}

/// Lets machines in at one listener, and looks after their links.
struct Door {
    /// Those that they are for.
    outbounds: Outbounds,
    /// The name of the listener.
    listener: Name,
    /// Ends their TLS.
    acceptor: TlsAcceptor,
    /// How they are answered over QUIC.
    quic: ServerConfig,
}

/// What has come of a machine that wanted to sign in.
type Admitted = Result<(Introduction, Keeper), SignInError>;

impl Service for Door {
    /// Serves a machine that has connected over TLS, until its link has ended.
    fn serve(self: Arc<Self>, conn: Connection, shutdown: Shutdown) -> BoxFuture<'static> {
        // It works without that, too.
        let _ = limit_unsent(&conn.stream);
        Box::pin(self.serve_over(conn.stream, conn.peer, false, shutdown))
    }

    /// Serves a machine that has asked a web server for WebSocket.
    fn serve_unwrapped(self: Arc<Self>, conn: Unwrapped, shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(self.serve_over(conn.stream, conn.peer, true, shutdown))
    }

    /// Returns how machines are answered over QUIC.
    fn quic(&self) -> Option<QuicSettings> {
        Some(QuicSettings {
            server: self.quic.clone(),
            salamander: None,
        })
    }

    /// Serves a machine that connects over QUIC, until its link has ended.
    fn serve_quic(self: Arc<Self>, client: Newcomer, shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move {
            let peer = client.peer();
            let mut crew = None;
            // Boxed, so that a link does not hold on to what only its start needs.
            let admitted = Box::pin(self.admit(async {
                let speed = Arc::new(Speed::default());
                let mut config = self.quic.clone();
                config.transport_config(Arc::new(transport(speed.clone(), false)));
                let connection = client.accept(Arc::new(config)).await;
                let connection = connection.map_err(io::Error::from)?;
                admit_quic(connection, speed, |name| self.find(name, &mut crew)).await
            }));
            let admitted = admitted.await;
            self.settle(admitted, crew, peer, false, shutdown).await;
        })
    }
}

impl Door {
    /// Serves the machine at `peer` that has connected with `stream`, which goes over WebSocket or
    /// not.
    async fn serve_over(
        self: Arc<Self>,
        stream: impl Carrier + 'static,
        peer: SocketAddr,
        is_websocket: bool,
        shutdown: Shutdown,
    ) {
        let mut crew = None;
        // Boxed, so that a link does not hold on to what only its start needs.
        let admitted = Box::pin(self.admit(async {
            let tls = self.acceptor.accept(stream).await?;
            admit_tls(tls, |name| self.find(name, &mut crew)).await
        }));
        let admitted = admitted.await;
        self.settle(admitted, crew, peer, is_websocket, shutdown)
            .await;
    }

    /// Returns what has come of `admitting` a machine, for which there is only so much time.
    async fn admit(&self, admitting: impl Future<Output = Admitted>) -> Admitted {
        let late = || io::Error::new(io::ErrorKind::TimedOut, "it took too long to sign in");
        let admitted = timeout(LIMIT, admitting).await;
        admitted.unwrap_or_else(|_| Err(late().into()))
    }

    /// Returns what a machine has to know that signs in for the outbound called `name`, if that is
    /// one for tunnels. Those that have done so already are left in `crew`.
    fn find(&self, name: &str, crew: &mut Option<Arc<Crew>>) -> Option<Key> {
        let found = crew.insert(self.outbounds.crew(name)?);
        Some(found.key().clone())
    }

    /// Has the machine at `peer` join the `crew` that it was `admitted` for, if it was, and looks
    /// after its link, which goes over WebSocket or not, until that has ended.
    async fn settle(
        &self,
        admitted: Admitted,
        crew: Option<Arc<Crew>>,
        peer: SocketAddr,
        is_websocket: bool,
        shutdown: Shutdown,
    ) {
        let listener = &self.listener;
        let (introduction, keeper) = match admitted {
            Ok(admitted) => admitted,
            // Anything may come in from the internet.
            Err(SignInError::Broken(error)) => {
                tracing::debug!(%listener, %peer, "no machine has signed in: {error}");
                return;
            }
            Err(error) => {
                tracing::warn!(%listener, %peer, "a machine cannot sign in: {error}");
                return;
            }
        };
        let (outbound, link) = (introduction.name.clone(), keeper.link().clone());
        let host = introduction.host.clone().unwrap_or_default();
        let carriage = crew::carriage(link.transport(), is_websocket);
        let place = crew.and_then(|crew| crew.join(introduction, link, peer, carriage));
        // The outbound may have gone in this very moment.
        let Some(place) = place else {
            return;
        };
        tracing::info!(%listener, outbound, host, %peer, over = %carriage, "a machine has signed in");
        let reason = attend(keeper, place, shutdown).await;
        tracing::info!(%listener, outbound, host, %peer, "a machine has left: {reason}");
    }
}

/// Looks after the link of `keeper`, whose machine has its `place` in a crew, until it has ended.
/// Returns why it has. Once `shutdown` says so, it ends as soon as nothing goes over it any longer.
async fn attend(mut keeper: Keeper, mut place: crew::Place, mut shutdown: Shutdown) -> String {
    let mut is_draining = false;
    loop {
        let event = tokio::select! {
            event = keeper.next() => event,
            // It is the same if nobody is left who could say so.
            _ = shutdown.wait_for(|shutdown| *shutdown), if !is_draining => {
                is_draining = true;
                keeper.link().leave();
                place.leave();
                continue;
            }
        };
        match event {
            Event::Datagram(datagram) => place.sort(&datagram),
            Event::Leaving => place.leave(),
            Event::Ended(reason) => return reason,
            // Whoever needs the link sees that.
            Event::Silent => {}
            // Machines have none to open.
            Event::Stream(_) => {}
        }
    }
}
