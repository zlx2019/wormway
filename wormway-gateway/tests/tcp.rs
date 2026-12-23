//! Integration tests of the listeners that pass connections on: routes by client and by the host
//! name of TLS, TLS that ends here or not, the PROXY protocol, upstreams, limits and the access
//! log.

#[allow(dead_code, reason = "these tests need no HTTP upstreams")]
mod common;
#[path = "common/log_file.rs"]
mod log_file;

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{AlertDescription, ClientConfig, RootCertStore, ServerConfig};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wormway_runtime::Server;

use crate::common::addr;
use crate::log_file::LogFile;

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);

/// Starts a server with `text` and no certificates.
async fn start(text: &str) -> Server {
    common::start(text, Path::new(".")).await
}

/// Runs `work`, which must not take longer than [`LIMIT`].
async fn in_time<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, work).await.expect("in time")
}

/// Starts an upstream that greets every connection with `name`, then sends back what it gets,
/// and finishes when the client does.
async fn echo(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(greet_and_echo(stream, name));
        }
    });
    addr
}

/// Greets with `name`, then sends back what comes in until it ends.
async fn greet_and_echo(mut stream: impl AsyncRead + AsyncWrite + Unpin, name: &str) {
    let greeting = format!("{name} ");
    if stream.write_all(greeting.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return;
    }
    let (mut reader, mut writer) = tokio::io::split(stream);
    let _ = tokio::io::copy(&mut reader, &mut writer).await;
    let _ = writer.shutdown().await;
}

/// Sends `text` over `stream`, finishes, and returns everything that comes back.
async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, text: &str) -> String {
    in_time(async {
        stream.write_all(text.as_bytes()).await.expect("send");
        stream.shutdown().await.expect("finish");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.expect("answer");
        answer
    })
    .await
}

/// Connects to `addr`, sends `text` and returns everything that comes back.
async fn ask(addr: SocketAddr, text: &str) -> String {
    let stream = TcpStream::connect(addr).await.expect("connect");
    exchange(stream, text).await
}

/// Whether `addr` closes a new connection without a word.
async fn turns_away(addr: SocketAddr) -> bool {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut read = [0; 16];
    in_time(stream.read(&mut read)).await.unwrap_or(0) == 0
}

/// An address where nothing listens: connecting to it is refused.
async fn closed_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    listener.local_addr().expect("local address")
}

/// A certificate authority and the directory of the files that the gateway reads.
struct Pki {
    /// The directory, with the certificate of the authority as `ca.crt`.
    dir: TempDir,
    /// The authority.
    ca: CertifiedIssuer<'static, KeyPair>,
}

impl Pki {
    /// Creates the authority.
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().expect("CA key");
        let pki = Self {
            dir: TempDir::new().expect("directory"),
            ca: CertifiedIssuer::self_signed(params, key).expect("CA certificate"),
        };
        std::fs::write(pki.dir.path().join("ca.crt"), pki.ca.pem()).expect("write");
        pki
    }

    /// Issues a certificate for `name`, writes it and its key as `<name>.crt` and `<name>.key`,
    /// and returns the settings of a server with it, which agrees on `h2` if asked, and asks for
    /// certificates of this authority if `client_auth`.
    fn server(&self, name: &str, client_auth: bool) -> TlsAcceptor {
        let key = KeyPair::generate().expect("key");
        let cert = CertificateParams::new([name.to_owned()])
            .expect("parameters")
            .signed_by(&key, &*self.ca)
            .expect("certificate");
        let write = |extension: &str, text: String| {
            std::fs::write(self.dir.path().join(format!("{name}.{extension}")), text)
        };
        write("crt", cert.pem()).expect("write the certificate");
        write("key", key.serialize_pem()).expect("write the key");
        let builder = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions");
        let builder = if client_auth {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(self.roots()), provider());
            builder.with_client_cert_verifier(verifier.build().expect("verifier"))
        } else {
            builder.with_no_client_auth()
        };
        let key = PrivatePkcs8KeyDer::from(key.serialize_der()).into();
        let config = builder.with_single_cert(vec![cert.der().clone()], key);
        TlsAcceptor::from(Arc::new(config.expect("server certificate")))
    }

    /// The authority as the only one to trust.
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.der().clone()).expect("root certificate");
        roots
    }

    /// Connects to `addr` with TLS, asking for `name`, and offering `alpn`.
    async fn connect(
        &self,
        addr: SocketAddr,
        name: &'static str,
        alpn: &[&[u8]],
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(self.roots())
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        let stream = TcpStream::connect(addr).await.expect("connect");
        let name = ServerName::try_from(name).expect("name");
        in_time(TlsConnector::from(Arc::new(config)).connect(name, stream)).await
    }
}

/// The crypto provider of the test clients and upstreams.
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Starts an upstream with TLS that greets with the host name it is asked for, and sends back
/// what it gets. If `proxied`, the connections start with a PROXY header, which comes after the
/// name in the greeting.
async fn tls_echo(acceptor: TlsAcceptor, proxied: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut header = String::new();
                while proxied && !header.ends_with("\r\n") {
                    header.push(char::from(stream.read_u8().await.expect("header")));
                }
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let name = stream.get_ref().1.server_name().unwrap_or("-").to_owned();
                greet_and_echo(stream, &format!("{name} {}", header.trim_end())).await;
            });
        }
    });
    addr
}

/// The alert that ended a TLS handshake, or `None` if it ended otherwise.
fn alert(error: &std::io::Error) -> Option<AlertDescription> {
    match error.get_ref()?.downcast_ref()? {
        rustls::Error::AlertReceived(alert) => Some(*alert),
        _ => None,
    }
}

/// Bytes go both ways, whoever starts, until each side has finished; the route goes by the
/// client, and another target is tried when one refuses the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passes_connections_on() {
    let (local, other) = (echo("local").await, echo("other").await);
    let closed = closed_port().await;
    let server = start(&format!(
        r#"
        [listeners.db]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.far]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.nowhere]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [routes.all]
        listeners = ["db", "far"]
        upstream = "other"
        [routes.local]
        listeners = ["db"]
        match = {{ client_ips = ["127.0.0.0/8"] }}
        upstream = "local"
        [routes.nobody]
        listeners = ["nowhere"]
        match = {{ client_ips = ["192.0.2.0/24"] }}
        upstream = "local"
        # On every HTTP listener, and on no other.
        [routes.web]
        upstream = "local"
        [upstreams.local]
        targets = ["{closed}", "{local}"]
        [upstreams.other]
        targets = ["{other}"]
        "#
    ))
    .await;
    let db = addr(&server, "db").await;
    for _ in 0..4 {
        assert_eq!(ask(db, "hello").await, "local hello");
    }
    assert_eq!(ask(addr(&server, "far").await, "").await, "other ");
    assert!(turns_away(addr(&server, "nowhere").await).await);

    // More than any buffer holds.
    let large = "0123456789".repeat(300_000);
    let answer = {
        let stream = TcpStream::connect(db).await.expect("connect");
        let (mut reader, mut writer) = stream.into_split();
        let sent = large.clone();
        let send = tokio::spawn(async move {
            writer.write_all(sent.as_bytes()).await.expect("send");
            writer.shutdown().await.expect("finish");
        });
        let mut answer = String::new();
        in_time(reader.read_to_string(&mut answer))
            .await
            .expect("answer");
        in_time(send).await.expect("sender");
        answer
    };
    assert!(answer.strip_prefix("local ") == Some(&large));

    // Connections go on when their route goes elsewhere, and when their listener is gone.
    let mut open = TcpStream::connect(db).await.expect("connect");
    let mut greeting = [0; 6];
    in_time(open.read_exact(&mut greeting))
        .await
        .expect("greeting");
    let next = common::parse(&format!(
        "[upstreams.other]\ntargets = [\"{other}\"]\n[listeners.db]\nlisten = [\"127.0.0.1:0\"]\n\
         protocol = \"tcp\"\n[routes.all]\nlisteners = [\"db\"]\nupstream = \"other\"\n"
    ));
    server.apply(next).await.expect("apply");
    assert_eq!(ask(db, "next").await, "other next");
    server
        .apply(common::parse(""))
        .await
        .expect("apply nothing");
    assert_eq!(exchange(open, "still here").await, "still here");
}

/// The upstream sees whether a client has finished or broken off, which means that what it sent
/// is not all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tells_upstreams_when_clients_break_off() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let target = upstream.local_addr().expect("address");
    let server = start(&format!(
        r#"
        [listeners.files]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [routes.files]
        listeners = ["files"]
        upstream = "files"
        [upstreams.files]
        targets = ["{target}"]
        "#
    ))
    .await;
    let files = addr(&server, "files").await;
    for breaks_off in [false, true] {
        let mut client = TcpStream::connect(files).await.expect("connect");
        client.write_all(b"half of it").await.expect("send");
        let (mut stream, _) = in_time(upstream.accept()).await.expect("accept");
        let mut read = [0; 10];
        in_time(stream.read_exact(&mut read)).await.expect("data");
        if breaks_off {
            client.set_zero_linger().expect("linger");
        }
        drop(client);
        let end = in_time(stream.read(&mut read)).await;
        let end = end.map_err(|error| error.kind());
        let expected = if breaks_off {
            Err(ErrorKind::ConnectionReset)
        } else {
            Ok(0)
        };
        assert_eq!(end, expected);
    }
}

/// TLS that is passed on goes to the upstream that the host name belongs to, which answers with
/// its own certificate; clients that ask for unknown names, or that no upstream answers, get an
/// alert, and those that do not speak TLS are let go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passes_tls_on_by_host_name() {
    let pki = Pki::new();
    let a = tls_echo(pki.server("a.test", false), false).await;
    let b = tls_echo(pki.server("*.b.test", false), false).await;
    let closed = closed_port().await;
    let server = start(&format!(
        r#"
        [listeners.sni]
        listen = ["127.0.0.1:0"]
        protocol = "tls"
        [routes.a]
        listeners = ["sni"]
        match = {{ hosts = ["a.test"] }}
        upstream = "a"
        [routes.b]
        listeners = ["sni"]
        match = {{ hosts = ["*.b.test"] }}
        upstream = "b"
        [routes.down]
        listeners = ["sni"]
        match = {{ hosts = ["down.test"] }}
        upstream = "down"
        [routes.denied]
        listeners = ["sni"]
        match = {{ hosts = ["denied.test"] }}
        upstream = "a"
        access = {{ deny = ["127.0.0.1"] }}
        [upstreams.a]
        targets = ["{a}"]
        [upstreams.b]
        targets = ["{b}"]
        [upstreams.down]
        targets = ["{closed}"]
        "#
    ))
    .await;
    let sni = addr(&server, "sni").await;
    for name in ["a.test", "one.b.test", "A.test"] {
        let stream = pki.connect(sni, name, &[]).await.expect(name);
        let expected = format!("{}  hi", name.to_lowercase());
        assert_eq!(exchange(stream, "hi").await.to_lowercase(), expected);
    }
    for (name, expected) in [
        ("c.test", AlertDescription::UnrecognisedName),
        ("two.one.b.test", AlertDescription::UnrecognisedName),
        ("127.0.0.1", AlertDescription::UnrecognisedName),
        ("down.test", AlertDescription::InternalError),
        ("denied.test", AlertDescription::AccessDenied),
    ] {
        let error = pki.connect(sni, name, &[]).await.expect_err(name);
        assert_eq!(alert(&error), Some(expected), "{name}: {error}");
    }
    assert_eq!(ask(sni, "GET / HTTP/1.1\r\n\r\n").await, "");
}

/// TLS can end at the listener: the upstream gets what it carries, by the host name too, and
/// the listener agrees on the application protocols that it is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ends_tls_in_front_of_upstreams() {
    let pki = Pki::new();
    pki.server("a.test", false);
    pki.server("b.test", false);
    let (a, b) = (echo("a").await, echo("b").await);
    let text = format!(
        r#"
        [certificates.a]
        cert = "a.test.crt"
        key = "a.test.key"
        [certificates.b]
        cert = "b.test.crt"
        key = "b.test.key"
        [listeners.db]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        tls = {{ certificates = ["a", "b"], alpn = ["postgresql"] }}
        [routes.a]
        listeners = ["db"]
        match = {{ hosts = ["a.test"] }}
        upstream = "a"
        [routes.b]
        listeners = ["db"]
        upstream = "b"
        [upstreams.a]
        targets = ["{a}"]
        [upstreams.b]
        targets = ["{b}"]
        "#
    );
    let server = common::start(&text, pki.dir.path()).await;
    let db = addr(&server, "db").await;
    let stream = pki.connect(db, "a.test", &[b"postgresql"]).await;
    let stream = stream.expect("a.test");
    assert_eq!(
        stream.get_ref().1.alpn_protocol(),
        Some(b"postgresql".as_slice())
    );
    assert_eq!(exchange(stream, "select").await, "a select");
    let stream = pki.connect(db, "b.test", &[]).await.expect("b.test");
    assert_eq!(exchange(stream, "select").await, "b select");
    let error = pki.connect(db, "a.test", &[b"h2"]).await;
    let error = error.expect_err("another protocol");
    assert_eq!(
        alert(&error),
        Some(AlertDescription::NoApplicationProtocol),
        "{error}"
    );
}

/// The upstream learns the address of the client from the PROXY protocol, also the one that a
/// trusted proxy in front told, before anything else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tells_upstreams_about_clients() {
    let echo = echo("up").await;
    let config = |version: &str| {
        format!(
            r#"
            [listeners.db]
            listen = ["127.0.0.1:0"]
            protocol = "tcp"
            trusted_proxies = ["127.0.0.0/8"]
            proxy_protocol = true
            [routes.db]
            listeners = ["db"]
            upstream = "up"
            proxy_protocol = "{version}"
            [upstreams.up]
            targets = ["{echo}"]
            "#
        )
    };
    let server = start(&config("v1")).await;
    let db = addr(&server, "db").await;
    let port = db.port();
    let front = "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n";
    assert_eq!(
        ask(db, &format!("{front}hello")).await,
        format!("up PROXY TCP4 192.0.2.1 127.0.0.1 56324 {port}\r\nhello")
    );

    server
        .apply(common::parse(&config("v2")))
        .await
        .expect("apply");
    let mut stream = TcpStream::connect(db).await.expect("connect");
    let mut answer = Vec::new();
    let result = in_time(async {
        stream.write_all(format!("{front}hello").as_bytes()).await?;
        stream.shutdown().await?;
        stream.read_to_end(&mut answer).await
    });
    result.await.expect("answer");
    let mut expected = b"up \r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c".to_vec();
    expected.extend([192, 0, 2, 1, 127, 0, 0, 1]);
    expected.extend(56324_u16.to_be_bytes());
    expected.extend(port.to_be_bytes());
    expected.extend(b"hello");
    assert_eq!(answer, expected);
}

/// Upstreams are reached over TLS if they have it, with their certificate checked, by who issued it
/// or by its fingerprint, and one of the gateway shown, after the PROXY header; and over Unix
/// sockets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reaches_upstreams_over_tls_and_unix_sockets() {
    let pki = Pki::new();
    let secure = tls_echo(pki.server("db.test", true), true).await;
    let own = CertificateDer::from_pem_file(pki.dir.path().join("db.test.crt"));
    let pin = wormway_tls::fingerprint(&own.expect("the certificate"));
    let path = pki.dir.path().join("db.sock");
    let unix = UnixListener::bind(&path).expect("bind");
    tokio::spawn(async move {
        while let Ok((stream, _)) = unix.accept().await {
            tokio::spawn(greet_and_echo(stream, "unix"));
        }
    });
    let text = format!(
        r#"
        [listeners.secure]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.pinned]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.wrong]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.unix]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [routes.secure]
        listeners = ["secure"]
        upstream = "secure"
        proxy_protocol = "v1"
        [routes.pinned]
        listeners = ["pinned"]
        upstream = "pinned"
        proxy_protocol = "v1"
        [routes.wrong]
        listeners = ["wrong"]
        upstream = "wrong"
        proxy_protocol = "v1"
        [routes.unix]
        listeners = ["unix"]
        upstream = "unix"
        [upstreams.secure]
        targets = ["{secure}"]
        tls = {{ sni = "db.test", ca = "ca.crt", cert = "db.test.crt", key = "db.test.key" }}
        [upstreams.pinned]
        targets = ["{secure}"]
        tls = {{ sni = "other.test", pins = ["{pin}"], cert = "db.test.crt", key = "db.test.key" }}
        [upstreams.wrong]
        targets = ["{secure}"]
        tls = {{ sni = "other.test", ca = "ca.crt", cert = "db.test.crt", key = "db.test.key" }}
        [upstreams.unix]
        targets = ["unix:{}"]
        "#,
        path.display()
    );
    let server = common::start(&text, pki.dir.path()).await;
    let secure = addr(&server, "secure").await;
    let answer = ask(secure, "hello").await;
    assert!(
        answer.starts_with("db.test PROXY TCP4 127.0.0.1 127.0.0.1 "),
        "{answer}"
    );
    assert!(
        answer.ends_with(&format!(" {} hello", secure.port())),
        "{answer}"
    );
    let answer = ask(addr(&server, "pinned").await, "hello").await;
    assert!(answer.ends_with(" hello"), "{answer}");
    assert!(turns_away(addr(&server, "wrong").await).await);
    assert_eq!(
        ask(addr(&server, "unix").await, "hello").await,
        "unix hello"
    );
}

/// Routes limit how many connections they have at once and how many come, how long both sides
/// may be silent, and how fast the client gets what the upstream sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_to_the_limits_of_routes() {
    let up = echo("up").await;
    let server = start(&format!(
        r#"
        [listeners.places]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.rate]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.idle]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.slow]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.full]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [routes.places]
        listeners = ["places"]
        upstream = "up"
        concurrency_limit = {{ requests = 1, key = "client_ip" }}
        [routes.rate]
        listeners = ["rate"]
        upstream = "up"
        rate_limit = {{ requests = 1, per = "1m", burst = 2 }}
        [routes.idle]
        listeners = ["idle"]
        upstream = "up"
        timeouts = {{ idle = "200ms" }}
        [routes.slow]
        listeners = ["slow"]
        upstream = "up"
        bandwidth_limit = {{ rate = "100KiB" }}
        [routes.full]
        listeners = ["full"]
        upstream = "small"
        [upstreams.up]
        targets = ["{up}"]
        [upstreams.small]
        targets = [{{ address = "{up}", concurrency_limit = 1 }}]
        "#
    ))
    .await;
    // The route has one place for each client, and the target of the other one place at all.
    for listener in ["places", "full"] {
        let addr = addr(&server, listener).await;
        let mut first = TcpStream::connect(addr).await.expect("connect");
        let mut greeting = [0; 3];
        in_time(first.read_exact(&mut greeting))
            .await
            .expect("greeting");
        assert!(turns_away(addr).await, "{listener}");
        assert_eq!(exchange(first, "").await, "");
        // The place is free once the relay has ended, which the client does not see.
        in_time(async {
            while turns_away(addr).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    let rate = addr(&server, "rate").await;
    assert_eq!(ask(rate, "1").await, "up 1");
    assert_eq!(ask(rate, "2").await, "up 2");
    assert!(turns_away(rate).await);

    let mut silent = TcpStream::connect(addr(&server, "idle").await)
        .await
        .expect("connect");
    let started = Instant::now();
    let mut read = String::new();
    in_time(silent.read_to_string(&mut read))
        .await
        .expect("closed");
    assert_eq!(read, "up ");
    assert!(started.elapsed() >= Duration::from_millis(190));

    let started = Instant::now();
    let text = "x".repeat(50 * 1024);
    let answer = ask(addr(&server, "slow").await, &text).await;
    assert_eq!(answer.len(), 3 + text.len());
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(480), "{elapsed:?}");
}

/// Every connection gets a line in the access log with where it went, how it ended and how much
/// it carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writes_a_line_per_connection() {
    let pki = Pki::new();
    let a = tls_echo(pki.server("a.test", false), false).await;
    let (up, closed) = (echo("up").await, closed_port().await);
    let text = format!(
        r#"
        [certificates.a]
        cert = "a.test.crt"
        key = "a.test.key"
        [listeners.db]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [listeners.ended]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        tls = {{ certificates = ["a"] }}
        [listeners.sni]
        listen = ["127.0.0.1:0"]
        protocol = "tls"
        [routes.db]
        listeners = ["db"]
        upstream = "up"
        [routes.ended]
        listeners = ["ended"]
        upstream = "down"
        [routes.quiet]
        listeners = ["sni"]
        match = {{ hosts = ["quiet.test"] }}
        upstream = "down"
        access_log = false
        [routes.sni]
        listeners = ["sni"]
        match = {{ hosts = ["a.test"] }}
        upstream = "a"
        [upstreams.up]
        targets = ["{up}"]
        [upstreams.down]
        targets = ["{closed}"]
        [upstreams.a]
        targets = ["{a}"]
        "#
    );
    let file = LogFile::open(pki.dir.path());
    let server = common::start_logged(&text, pki.dir.path(), Some(file.log.clone())).await;

    assert_eq!(ask(addr(&server, "db").await, "12345").await, "up 12345");
    let ended = pki
        .connect(addr(&server, "ended").await, "a.test", &[])
        .await;
    assert_eq!(exchange(ended.expect("a.test"), "").await, "");
    let sni = addr(&server, "sni").await;
    pki.connect(sni, "quiet.test", &[])
        .await
        .expect_err("quiet.test");
    pki.connect(sni, "none.test", &[])
        .await
        .expect_err("none.test");
    let stream = pki.connect(sni, "a.test", &[]).await.expect("a.test");
    assert_eq!(exchange(stream, "hi").await, "a.test  hi");

    let lines = file.lines(4).await;
    let of = |listener: &str, host: Option<&str>| {
        lines
            .iter()
            .find(|line| line["listener"] == listener && line["host"].as_str() == host)
            .unwrap_or_else(|| panic!("no line for {listener} {host:?}: {lines:?}"))
    };
    assert_eq!(lines.len(), 4, "{lines:?}");
    let db = of("db", None);
    assert_eq!(db["protocol"], "TCP");
    assert_eq!(db["status"], 200);
    assert_eq!(db["route"], "db");
    assert_eq!(db["upstream"], "up");
    assert_eq!(db["target"], up.to_string());
    assert_eq!(db["client_ip"], "127.0.0.1");
    assert_eq!(db["request_bytes"], 5);
    assert_eq!(db["response_bytes"], 8);
    assert!(db["upstream_duration"].is_number(), "{db}");
    assert!(db["error"].is_null() && db["method"].is_null(), "{db}");
    let ended = of("ended", Some("a.test"));
    assert_eq!(ended["status"], 502);
    assert_eq!(ended["tls"], "TLSv1.3");
    assert_eq!(ended["error"], "connection refused");
    let none = of("sni", Some("none.test"));
    assert_eq!(none["status"], 404);
    assert_eq!(none["error"], "no route matches");
    assert!(none["route"].is_null(), "{none}");
    let sni = of("sni", Some("a.test"));
    assert_eq!(sni["protocol"], "TLS");
    assert_eq!(sni["status"], 200);
}

/// Connections that outlast the shutdown timeout are cut, and get their line as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_connections_that_are_cut() {
    let up = echo("up").await;
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let text = format!(
        r#"
        [server]
        shutdown_timeout = "100ms"
        [listeners.db]
        listen = ["127.0.0.1:0"]
        protocol = "tcp"
        [routes.db]
        listeners = ["db"]
        upstream = "up"
        [upstreams.up]
        targets = ["{up}"]
        "#
    );
    let server = common::start_logged(&text, dir.path(), Some(file.log.clone())).await;
    let db = addr(&server, "db").await;
    let mut stream = TcpStream::connect(db).await.expect("connect");
    stream.write_all(b"12345").await.expect("send");
    let mut answer = [0; 8];
    in_time(stream.read_exact(&mut answer)).await.expect("read");
    assert_eq!(&answer, b"up 12345");
    in_time(server.shutdown()).await;
    let lines = file.lines(1).await;
    assert_eq!(lines[0]["status"], 200);
    assert_eq!(lines[0]["error"], "cut at the shutdown timeout");
    assert_eq!(lines[0]["request_bytes"], 5);
    assert_eq!(lines[0]["response_bytes"], 8);
    assert_eq!(lines[0]["target"], up.to_string());
}
