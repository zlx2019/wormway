//! Helpers shared by the integration tests: upstreams, configurations and servers.

use std::net::SocketAddr;
use std::path::Path;

use axum::extract::Request;
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use wormway_accounts::Accounts;
use wormway_core::config::Config;
use wormway_dns::Resolver;
use wormway_gateway::Gateway;
use wormway_outbound::Outbounds;
use wormway_proxy::Proxy;
use wormway_runtime::{AccessLog, Server, Services};
use wormway_share::Shares;
use wormway_tls::Certificates;

/// Starts an upstream that answers `<name> <host> <path>` to every request.
#[allow(dead_code, reason = "not every test needs one")]
pub async fn upstream(name: &'static str) -> SocketAddr {
    serve(
        axum::Router::new().fallback(move |request: Request| async move {
            let host = request
                .headers()
                .get("host")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("-");
            format!("{name} {host} {}", request.uri().path())
        }),
    )
    .await
}

/// Serves `app` on a free loopback port and returns the address.
#[allow(dead_code, reason = "not every test needs a web server")]
pub async fn serve(app: axum::Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local address");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    addr
}

/// Parses a configuration, adding `version = 1` in front.
pub fn parse(text: &str) -> Config {
    Config::from_toml(&format!("version = 1\n{text}")).expect("valid configuration")
}

/// Starts a server with the certificates, the gateway and the proxies on the test runtime.
/// Relative certificate paths are resolved against `certificates_dir`.
#[allow(dead_code, reason = "some tests want an access log every time")]
pub async fn start(text: &str, certificates_dir: &Path) -> Server {
    start_logged(text, certificates_dir, None).await
}

/// Like [`start`], with everything written to `access_log` if set.
pub async fn start_logged(
    text: &str,
    certificates_dir: &Path,
    access_log: Option<AccessLog>,
) -> Server {
    start_with(text, Certificates::new(certificates_dir), access_log).await
}

/// Like [`start`], with `certificates` for the listeners with TLS and the answers to HTTP-01
/// challenges, and with everything written to `access_log` if set. The pool of idle upstream
/// connections takes its size from the configuration, as in the binary.
pub async fn start_with(
    text: &str,
    certificates: Certificates,
    access_log: Option<AccessLog>,
) -> Server {
    start_counting(text, certificates, Accounts::new(""), access_log).await
}

/// Like [`start_with`], with `accounts` for the consumers.
pub async fn start_counting(
    text: &str,
    certificates: Certificates,
    accounts: Accounts,
    access_log: Option<AccessLog>,
) -> Server {
    let config = parse(text);
    let mut services = Services::new();
    certificates.register(&mut services);
    accounts.register(&mut services);
    let shares = Shares::new(accounts.clone(), certificates.clone());
    shares.register(&mut services);
    let resolver = Resolver::new(config.dns.clone());
    let outbounds = Outbounds::new(resolver.clone(), certificates.clone());
    outbounds.register(&mut services);
    let mut proxy = Proxy::new(
        accounts.clone(),
        certificates.clone(),
        resolver,
        outbounds.clone(),
    );
    let mut gateway = Gateway::new(2, certificates, accounts, shares, outbounds)
        .with_upstream_keepalive_pool_size(config.server.upstream_keepalive_pool_size);
    if let Some(access_log) = access_log {
        proxy = proxy.with_access_log(access_log.clone());
        gateway = gateway.with_access_log(access_log);
    }
    proxy.register(&mut services);
    gateway.register(&mut services);
    match Server::start(Handle::current(), services, config).await {
        Ok(server) => server,
        Err(error) => panic!("cannot start: {error:?}"),
    }
}

/// The first bound address of `listener`.
pub async fn addr(server: &Server, listener: &str) -> SocketAddr {
    server.listeners().await[listener][0]
}
