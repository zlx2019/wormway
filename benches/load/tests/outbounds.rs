//! Tests of the load that gets to encrypted proxies through the outbounds of Wormway.

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command};

use serde_json::Value;
use tokio::runtime::Handle;
use wormway_accounts::Accounts;
use wormway_core::config::{Config, DnsSettings};
use wormway_dns::Resolver;
use wormway_outbound::Outbounds;
use wormway_proxy::Proxy;
use wormway_runtime::{Server, Services};
use wormway_tls::Certificates;

/// The password of the clients.
const PASSWORD: &str = "correct horse";
/// The key of the listener for Shadowsocks, and the one that comes from the password of a client.
const KEY: &str = "AAECAwQFBgcICQoLDA0ODw==";

/// The program while it runs, which ends when it is dropped.
struct Serving(Child);

impl Drop for Serving {
    /// Ends it.
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts a server with the proxies of `text`, whose files are in `dir`.
async fn start(text: &str, dir: &Path) -> Server {
    let config = Config::from_toml(&format!("version = 1\n{text}")).expect("a configuration");
    let mut services = Services::new();
    let certificates = Certificates::new(dir);
    certificates.register(&mut services);
    let accounts = Accounts::new(dir);
    accounts.register(&mut services);
    let resolver = Resolver::new(DnsSettings::default());
    let outbounds = Outbounds::new(resolver.clone(), certificates.clone());
    outbounds.register(&mut services);
    Proxy::new(accounts, certificates, resolver, outbounds).register(&mut services);
    let started = Server::start(Handle::current(), services, config).await;
    started.unwrap_or_else(|error| panic!("cannot start: {error:?}"))
}

/// Runs the program with `arguments`.
fn program(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wormway-load"));
    command.args(arguments);
    command
}

/// Starts the server at the other end, and returns once it answers.
fn serve() -> (Serving, SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("local address");
    drop(listener);
    let child = program(&["serve", &address.to_string()]).spawn();
    let serving = Serving(child.expect("start the server"));
    while std::net::TcpStream::connect(address).is_err() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    (serving, address)
}

/// Every exchange that is due happens through each of the encrypted proxies: over kept connections
/// and new ones, and with datagrams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loads_encrypted_proxies() {
    let dir = tempfile::tempdir().expect("directory");
    let made = rcgen::generate_simple_self_signed(["site.test".to_owned()]).expect("certificate");
    std::fs::write(dir.path().join("site.pem"), made.cert.pem()).expect("write");
    std::fs::write(
        dir.path().join("site.key"),
        made.signing_key.serialize_pem(),
    )
    .expect("write");
    let mut text = format!(
        "[certificates.site]\ncert = \"site.pem\"\nkey = \"site.key\"\n\
         [consumers.bench]\npassword = \"{PASSWORD}\"\n\
         [listeners.shadowsocks]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"shadowsocks\"\n\
         shadowsocks = {{ key = \"{KEY}\" }}\nproxy = {{ private_networks = true, auth = false }}\n"
    );
    for protocol in ["trojan", "vless", "hysteria2"] {
        text.push_str(&format!(
            "[listeners.{protocol}]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"{protocol}\"\n\
             tls = {{ certificates = [\"site\"] }}\nproxy = {{ private_networks = true }}\n"
        ));
    }
    let proxy = start(&text, dir.path()).await;
    let (_serving, server) = serve();
    for protocol in ["shadowsocks", "trojan", "vless", "hysteria2"] {
        let address = proxy.listeners().await[protocol][0].to_string();
        let tls = "tls = { verify = false, sni = \"site.test\" }";
        let (password, more) = match protocol {
            "shadowsocks" => (KEY, ""),
            _ => (PASSWORD, tls),
        };
        let settings = format!("protocol = \"{protocol}\"\n{more}");
        for (way, more) in [
            ("outbound", &["--keep", "--bytes", "100000"][..]),
            ("outbound", &[]),
            ("outbound-udp", &["--keep"]),
        ] {
            let (server, address) = (server.to_string(), address.clone());
            let mut command = program(&["run", way, &address, "--target", &server]);
            command.args(["--password", password, "--settings", &settings]);
            command.args(["--rate", "200", "--seconds", "0.5", "--clients", "4"]);
            command.args(more);
            // The proxy runs here as well.
            let output = tokio::task::spawn_blocking(move || command.output()).await;
            let output = output.expect("no panic").expect("run the load");
            let said = String::from_utf8_lossy(&output.stderr);
            let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
            let answers = &report["statusCodeDistribution"]["200"];
            assert_eq!(answers, 100, "{protocol} {way} {more:?}: {report} {said}");
        }
    }
}
