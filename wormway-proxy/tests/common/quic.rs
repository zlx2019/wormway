//! Clients over QUIC: they speak HTTP/3 as browsers do, and Hysteria 2.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3::client::SendRequest;
use h3::error::StreamError;
use http::{HeaderMap, Request, Response};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, ConnectionError, Endpoint, TransportConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::{self, RootCertStore};
use wormway_protocols::hysteria2::{self, Answer, SignIn, Welcome};
use wormway_quic::{Salamander, Socket, Stream};

/// How long any exchange may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(20);

/// A client that has connected.
pub struct Visitor {
    /// Where it is.
    #[allow(dead_code, reason = "not every test asks where that is")]
    pub endpoint: Endpoint,
    /// Its connection.
    pub connection: Connection,
    /// Sends requests over HTTP/3.
    requests: SendRequest<h3_quinn::OpenStreams, Bytes>,
}

impl Visitor {
    /// Connects as [`dial`] does, and speaks HTTP/3.
    pub async fn connect(
        address: SocketAddr,
        roots: &RootCertStore,
        password: &str,
    ) -> Result<Self, ConnectionError> {
        Self::on(dial(address, roots, password).await?).await
    }

    /// Connects as somebody who counts as lost after a second of silence.
    #[allow(dead_code, reason = "not every test loses clients")]
    pub async fn connect_briefly(
        address: SocketAddr,
        roots: &RootCertStore,
    ) -> Result<Self, ConnectionError> {
        let mut config = client_config(roots);
        let mut transport = TransportConfig::default();
        let brief = Duration::from_secs(1).try_into().expect("a short time");
        transport.max_idle_timeout(Some(brief));
        config.transport_config(Arc::new(transport));
        Self::on(dial_as(config, address, "").await?).await
    }

    /// Speaks HTTP/3 on `connection`.
    async fn on((endpoint, connection): (Endpoint, Connection)) -> Result<Self, ConnectionError> {
        let carrier = h3_quinn::Connection::new(connection.clone());
        let mut builder = h3::client::builder();
        // One with every request here, which is too many for some tests.
        builder.send_grease(false);
        let (mut driver, requests) = builder.build(carrier).await.expect("HTTP/3");
        tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });
        Ok(Self {
            endpoint,
            connection,
            requests,
        })
    }

    /// Sends `request` with this `body`, and returns the answer with its own.
    pub async fn send(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<(Response<()>, Vec<u8>), StreamError> {
        let answered = self.send_for_trailers(request, body).await;
        answered.map(|(response, answer, _)| (response, answer))
    }

    /// Sends `request` with this `body`, and returns the answer with its own, and with what comes
    /// behind that.
    pub async fn send_for_trailers(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<(Response<()>, Vec<u8>, Option<HeaderMap>), StreamError> {
        let exchange = async {
            let mut stream = self.requests.clone().send_request(request).await?;
            if !body.is_empty() {
                stream.send_data(body).await?;
            }
            stream.finish().await?;
            let response = stream.recv_response().await?;
            let mut answer = Vec::new();
            while let Some(mut data) = stream.recv_data().await? {
                answer.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            }
            Ok((response, answer, stream.recv_trailers().await?))
        };
        tokio::time::timeout(LIMIT, exchange)
            .await
            .expect("in time")
    }

    /// Signs in with `credentials`, and says that it can receive so many bytes in a second. Returns
    /// what the server says, or the status of its answer if that is none for a client.
    pub async fn sign_in(&self, credentials: &str, receives: u64) -> Result<Welcome, u16> {
        let sign_in = SignIn {
            credentials: credentials.to_owned(),
            receives,
        };
        let mut request = Request::post("https://hysteria/auth");
        let headers = sign_in.write().expect("headers");
        *request.headers_mut().expect("a request") = headers;
        let request = request.body(()).expect("a request");
        let (response, _) = self.send(request, Bytes::new()).await.expect("an answer");
        match response.status().as_u16() {
            hysteria2::SIGNED_IN => Ok(Welcome::read(response.headers())),
            other => Err(other),
        }
    }

    /// Asks for a connection to `destination`, such as `site.test:80`, sends `first` along, and
    /// returns the answer with the connection.
    #[allow(dead_code, reason = "not every test asks for one")]
    pub async fn ask(&self, destination: &str, first: &[u8]) -> (Answer, Stream) {
        let destination = wormway_protocols::Destination::parse(destination).expect("destination");
        let request = hysteria2::Request(destination).write();
        let mut stream = self.open(&[&request, first].concat()).await;
        let mut read = Vec::new();
        let answer = async {
            loop {
                if let Some((answer, taken)) = Answer::read(&read).expect("sound") {
                    assert_eq!(taken, read.len());
                    return answer;
                }
                // Not more than that, or it would be missing in what comes back.
                read.push(stream.read_u8().await.expect("more"));
            }
        };
        let answer = tokio::time::timeout(LIMIT, answer).await;
        (answer.expect("in time"), stream)
    }

    /// Opens a stream that starts with `bytes`.
    #[allow(dead_code, reason = "not every test asks for something")]
    pub async fn open(&self, bytes: &[u8]) -> Stream {
        let opened = tokio::time::timeout(LIMIT, self.connection.open_bi()).await;
        let (send, receive) = opened.expect("in time").expect("a stream");
        let mut stream = Stream::new(send, receive);
        stream.write_all(bytes).await.expect("send");
        stream
    }
}

/// Connects to `site.test` at `address`, whose certificate is one of `roots`, hidden by `password` if
/// that is not empty. Nothing is said on the connection.
pub async fn dial(
    address: SocketAddr,
    roots: &RootCertStore,
    password: &str,
) -> Result<(Endpoint, Connection), ConnectionError> {
    dial_as(client_config(roots), address, password).await
}

/// Does the work of [`dial`], with this `config`.
async fn dial_as(
    config: ClientConfig,
    address: SocketAddr,
    password: &str,
) -> Result<(Endpoint, Connection), ConnectionError> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let socket = Socket::new(socket).expect("socket");
    if !password.is_empty() {
        socket.hide(Some(Salamander::new(password.as_bytes())));
    }
    let endpoint = Arc::new(socket).endpoint().expect("endpoint");
    let connecting = endpoint.connect_with(config, address, "site.test");
    let connecting = tokio::time::timeout(LIMIT, connecting.expect("connect"));
    let connection = connecting.await.expect("in time")?;
    Ok((endpoint, connection))
}

/// How clients connect that trust `roots`.
fn client_config(roots: &RootCertStore) -> ClientConfig {
    let config = rustls::ClientConfig::builder_with_provider(wormway_tls::provider());
    let config = config.with_safe_default_protocol_versions();
    let config = config
        .expect("versions")
        .with_root_certificates(roots.clone());
    let mut config = config.with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(config).expect("a suite"),
    ))
}
