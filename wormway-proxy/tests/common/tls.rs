//! Certificates of listeners with TLS, and clients that trust them.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

/// How long connecting may take.
const LIMIT: Duration = Duration::from_secs(10);

/// Writes the certificate and the key of `site.test` to `dir`. Returns the settings that use them,
/// as certificate `site`, and what clients trust.
pub fn certificate(dir: &Path) -> (String, RootCertStore) {
    let made = rcgen::generate_simple_self_signed(["site.test".to_owned()]).expect("certificate");
    std::fs::write(dir.join("site.pem"), made.cert.pem()).expect("write");
    std::fs::write(dir.join("site.key"), made.signing_key.serialize_pem()).expect("write");
    let mut roots = RootCertStore::empty();
    roots.add(made.cert.der().clone()).expect("root");
    let settings = "[certificates.site]\ncert = \"site.pem\"\nkey = \"site.key\"\n";
    (settings.to_owned(), roots)
}

/// Connects to `address` with TLS, offering the application protocols `alpn`.
pub async fn connect_tls(
    address: SocketAddr,
    roots: RootCertStore,
    alpn: &[&[u8]],
) -> TlsStream<TcpStream> {
    let config = ClientConfig::builder_with_provider(wormway_tls::provider());
    let config = config.with_safe_default_protocol_versions();
    let config = config.expect("versions").with_root_certificates(roots);
    let mut config = config.with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let name = ServerName::try_from("site.test").expect("name");
    let connecting = async {
        let stream = TcpStream::connect(address).await.expect("connect");
        let connector = TlsConnector::from(Arc::new(config));
        connector.connect(name, stream).await.expect("handshake")
    };
    tokio::time::timeout(LIMIT, connecting)
        .await
        .expect("in time")
}
