//! Helpers shared by the integration tests: destinations, configurations, servers and clients.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use wormway_accounts::Accounts;
use wormway_core::config::Config;
use wormway_dns::Resolver;
use wormway_outbound::Outbounds;
use wormway_proxy::Proxy;
use wormway_runtime::{AccessLog, Server, Services};
use wormway_tls::Certificates;

/// How long any exchange of a test may take, so that a test that hangs fails instead.
pub const LIMIT: Duration = Duration::from_secs(10);
/// The names that the tests know. `site.test` is this machine.
const HOSTS: &str = r#"
    [dns.hosts]
    "site.test" = ["127.0.0.1"]
    "other.test" = ["127.0.0.1"]
    "nowhere.test" = []
"#;

/// Starts a destination that sends back whatever it gets.
#[allow(dead_code, reason = "not every test needs one")]
pub async fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    address
}

/// Serves `app` on a free loopback port and returns the address.
#[allow(dead_code, reason = "not every test needs a web server")]
pub async fn serve(app: axum::Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    address
}

/// Returns an address of this machine where nobody listens.
#[allow(dead_code, reason = "not every test needs one")]
pub async fn closed() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    listener.local_addr().expect("local address")
}

/// The configuration of consumer `name` with password `secret` and the settings `more`.
#[allow(dead_code, reason = "not every test needs one with a hash")]
pub fn consumer(name: &str, more: &str) -> String {
    let hash = bcrypt::hash("secret", 4).expect("hash");
    format!("[consumers.{name}]\npassword_hash = \"{hash}\"\n{more}\n")
}

/// Parses a configuration, with the names of the tests unless it has `[dns]` settings itself.
pub fn parse(text: &str) -> Config {
    let hosts = if text.starts_with("[dns]") { "" } else { HOSTS };
    let config = Config::from_toml(&format!("version = 1\n{hosts}\n{text}"));
    config.unwrap_or_else(|error| panic!("invalid: {error}"))
}

/// Starts a server with proxies, whose certificates are in `dir` and which write to `access_log`.
pub async fn start(text: &str, dir: &Path, access_log: Option<AccessLog>) -> Server {
    let config = parse(text);
    let mut services = Services::new();
    let certificates = Certificates::new(dir);
    certificates.register(&mut services);
    let accounts = Accounts::new(dir);
    accounts.register(&mut services);
    let resolver = Resolver::new(config.dns.clone());
    let outbounds = Outbounds::new(resolver.clone(), certificates.clone());
    outbounds.register(&mut services);
    let proxy = Proxy::new(accounts, certificates, resolver, outbounds);
    match access_log {
        Some(access_log) => proxy.with_access_log(access_log),
        None => proxy,
    }
    .register(&mut services);
    match Server::start(Handle::current(), services, config).await {
        Ok(server) => server,
        Err(error) => panic!("cannot start: {error:?}"),
    }
}

/// Puts the configuration `text` in effect.
#[allow(dead_code, reason = "not every test changes the configuration")]
pub async fn apply(server: &Server, text: &str) {
    if let Err(error) = server.apply(parse(text)).await {
        panic!("cannot apply: {error:?}");
    }
}

/// The first bound address of `listener`.
pub async fn addr(server: &Server, listener: &str) -> SocketAddr {
    server.listeners().await[listener][0]
}

/// Connects to `address`.
pub async fn connect(address: SocketAddr) -> TcpStream {
    let connecting = tokio::time::timeout(LIMIT, TcpStream::connect(address));
    connecting.await.expect("in time").expect("connect")
}

/// Sends `bytes` and returns what comes back, `length` bytes.
pub async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    bytes: &[u8],
    length: usize,
) -> Vec<u8> {
    let mut answer = vec![0; length];
    let exchange = async {
        stream.write_all(bytes).await.expect("send");
        stream.flush().await.expect("flush");
        stream.read_exact(&mut answer).await.expect("answer");
    };
    tokio::time::timeout(LIMIT, exchange)
        .await
        .expect("in time");
    answer
}

/// Returns everything that comes until the other side is done.
#[allow(dead_code, reason = "not every test waits for the end")]
pub async fn rest(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(LIMIT, stream.read_to_end(&mut rest));
    // It does not matter how the connection ends.
    let _ = read.await.expect("in time");
    rest
}
