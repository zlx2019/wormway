//! The HTTP listeners: each one gets its own Pingora proxy, so that it can drain on its own, and
//! listeners with TLS their own TLS settings.

use std::any::Any;
use std::panic::{self, AssertUnwindSafe};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::apps::{HttpServerApp, HttpServerOptions, ServerApp};
use pingora::listeners::TlsAccept;
use pingora::listeners::tls::Acceptor;
use pingora::protocols::Stream;
use pingora::protocols::tls::TlsRef;
use pingora::protocols::tls::server::handshake_with_callback;
use pingora::proxy::{HttpProxy, http_proxy};
use pingora::server::configuration::ServerConf;
use tracing::debug;
use wormway_accounts::Accounts;
use wormway_core::config::{Listener, Name};
use wormway_runtime::{
    AccessLog, BoxError, BoxFuture, Connection, Service, ServiceFactory, Shutdown, Unwrapped,
};
use wormway_tls::{Certificates, ClientIdentity};

use crate::accepted::Accepted;
use crate::handed::Handed;
use crate::proxy::Proxy;
use crate::snapshot::GatewaySnapshot;

/// Application protocols that listeners with TLS offer, in order of preference.
const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];
/// How long a client may take to complete the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Length of the bytes that HTTP/2 without TLS starts with, which Pingora reads to tell it from
/// HTTP/1.1 on listeners with h2c.
const PREFACE_LEN: usize = 24;
/// How long a client of a listener with h2c may take to send those bytes: as long as Pingora
/// allows for the headers of an HTTP/1.1 request. Pingora itself waits for them without a limit.
const PREFACE_TIMEOUT: Duration = Duration::from_secs(60);

/// Builds the service of each HTTP listener.
pub(crate) struct HttpListeners {
    /// Routes and upstreams in effect, shared by every listener.
    snapshot: Arc<ArcSwap<GatewaySnapshot>>,
    /// Pingora settings of every proxy.
    conf: Arc<ServerConf>,
    /// Certificates of the listeners with TLS.
    certificates: Certificates,
    /// Count what goes through.
    accounts: Accounts,
    /// Where every listener writes the line of each request, if the access log is on.
    access_log: Option<AccessLog>,
}

impl HttpListeners {
    /// Creates the factory.
    pub(crate) fn new(
        snapshot: Arc<ArcSwap<GatewaySnapshot>>,
        conf: Arc<ServerConf>,
        certificates: Certificates,
        accounts: Accounts,
        access_log: Option<AccessLog>,
    ) -> Self {
        Self {
            snapshot,
            conf,
            certificates,
            accounts,
            access_log,
        }
    }
}

impl ServiceFactory for HttpListeners {
    /// Builds a Pingora proxy with the HTTP settings of the listener, and its TLS settings if it
    /// has TLS.
    fn create(&self, name: &Name, listener: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        let tls = match &listener.tls {
            Some(settings) => {
                let config = self.certificates.server_config(name, settings, &ALPN)?;
                Some(Acceptor::from_server_config(config))
            }
            None => None,
        };
        let keepalive = KeepAlive::new(listener.http.keepalive_timeout().get());
        let app = Proxy::new(
            name.clone(),
            listener,
            keepalive.http1,
            self.accounts.strangers(name),
            self.snapshot.clone(),
            self.access_log.clone(),
            self.certificates.challenges().clone(),
        )?;
        // Pingora loads the system root certificates for its upstream connector here, and
        // panics when that fails, for example when SSL_CERT_FILE names a missing file.
        let mut proxy = panic::catch_unwind(AssertUnwindSafe(|| http_proxy(&self.conf, app)))
            .map_err(|payload| {
                format!(
                    "cannot load the system root certificates for upstream TLS, check \
                     SSL_CERT_FILE and SSL_CERT_DIR: {}",
                    panic_message(&*payload)
                )
            })?;
        let mut options = HttpServerOptions::default();
        // Pingora ignores h2c on TLS connections, which agree on HTTP/2 through ALPN.
        options.h2c = listener.http.h2c();
        // Pingora counts the reuses of a connection, Nginx and Wormway the requests on it.
        options.keepalive_request_limit = Some(listener.http.keepalive_requests().get() - 1);
        options.h2_idle_timeout = Some(keepalive.http2);
        proxy.server_options = Some(options);
        Ok(Arc::new(HttpService {
            proxy: Arc::new(proxy),
            h2c: tls.is_none() && listener.http.h2c(),
            tls,
        }))
    }
}

/// Returns the message of a panic payload.
pub(crate) fn panic_message(payload: &(dyn Any + Send)) -> &str {
    match payload.downcast_ref::<String>() {
        Some(message) => message,
        None => payload
            .downcast_ref::<&str>()
            .copied()
            .unwrap_or("unknown panic"),
    }
}

/// Keep-alive limits of a listener, from its `keepalive_timeout`.
struct KeepAlive {
    /// Seconds an HTTP/1.1 connection waits for its next request; `None` turns keep-alive off.
    http1: Option<u64>,
    /// How long an HTTP/2 connection may stay without requests.
    http2: Duration,
}

impl KeepAlive {
    /// Derives the limits from `timeout`, rounded up to whole seconds as Pingora counts them for
    /// HTTP/1.1. HTTP/2 connections cannot turn keep-alive off, and with no time at all they
    /// would close before their first request, so they get at least a second.
    fn new(timeout: Duration) -> Self {
        let secs = timeout.as_secs() + u64::from(timeout.subsec_nanos() > 0);
        Self {
            http1: (secs > 0).then_some(secs),
            http2: Duration::from_secs(secs.max(1)),
        }
    }
}

/// Serves the connections of one HTTP listener with its own Pingora proxy.
struct HttpService {
    /// The proxy.
    proxy: Arc<HttpProxy<Proxy>>,
    /// The TLS handshake of a listener with TLS.
    tls: Option<Acceptor>,
    /// Whether the listener accepts HTTP/2 without TLS.
    h2c: bool,
}

impl Service for HttpService {
    /// Completes the TLS handshake if the listener has TLS, or waits for the start of the
    /// request if it accepts HTTP/2 without TLS, then serves HTTP/1.1, with keep-alive, or HTTP/2
    /// until the connection ends.
    fn serve(self: Arc<Self>, conn: Connection, shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move {
            let peer = conn.peer;
            let mut conn = Accepted::new(conn);
            if self.h2c {
                let start = conn.read_ahead(PREFACE_LEN);
                if !matches!(
                    tokio::time::timeout(PREFACE_TIMEOUT, start).await,
                    Ok(Ok(()))
                ) {
                    debug!(%peer, "no request started in time");
                    return;
                }
            }
            let stream: Stream = match &self.tls {
                None => Box::new(conn),
                Some(acceptor) => {
                    // Boxed: the handshake needs several KiB, which this future would otherwise
                    // hold for as long as the connection lasts.
                    let handshake =
                        Box::pin(handshake_with_callback(acceptor, conn, &ReadIdentity));
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
                        Ok(Ok(tls)) => Box::new(tls),
                        Ok(Err(error)) => {
                            debug!(%peer, %error, "TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            debug!(%peer, "TLS handshake timed out");
                            return;
                        }
                    }
                }
            };
            // Pingora serves every request of the connection in this call and returns nothing
            // for HTTP.
            let _ = self.proxy.process_new(stream, &shutdown).await;
        })
    }

    /// Serves a connection whose TLS a proxy has ended like those with TLS of its own.
    fn serve_unwrapped(self: Arc<Self>, conn: Unwrapped, shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move {
            let stream: Stream = Box::new(Handed::from(conn));
            let _ = self.proxy.process_new(stream, &shutdown).await;
        })
    }

    /// Wakes the connections that wait for their next request, so that they close now, and has the
    /// responses of the others say that these close, too. The proxy stays closed afterwards, which
    /// is why every listener has its own.
    fn drain(&self) {
        let cleanup = pin!(self.proxy.http_cleanup());
        let done = cleanup.poll(&mut Context::from_waker(Waker::noop()));
        debug_assert!(done.is_ready(), "Pingora waits for something here");
    }
}

/// Reads the certificate of a client once its handshake is complete, so that the requests of the
/// connection find an `Arc<ClientIdentity>` in its TLS digest.
struct ReadIdentity;

#[async_trait]
impl TlsAccept for ReadIdentity {
    /// Returns the identity in the certificate that the client showed, if it showed one.
    async fn handshake_complete_callback(
        &self,
        tls: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        match ClientIdentity::read(tls.peer_certificate_der()?) {
            Ok(identity) => Some(Arc::new(Arc::new(identity))),
            Err(error) => {
                // Not expected: the listener has checked the certificate.
                debug!("cannot read the certificate of a client: {error}");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Timeouts round up to whole seconds; zero turns HTTP/1.1 keep-alive off and leaves
    /// HTTP/2 one second.
    #[test]
    fn derives_keepalive_limits() {
        let limits = |millis| {
            let keepalive = KeepAlive::new(Duration::from_millis(millis));
            (keepalive.http1, keepalive.http2.as_secs())
        };
        assert_eq!(limits(75_000), (Some(75), 75));
        assert_eq!(limits(1_500), (Some(2), 2));
        assert_eq!(limits(1), (Some(1), 1));
        assert_eq!(limits(0), (None, 1));
    }
}
