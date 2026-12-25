//! Integration tests of listeners for QUIC: clients get to the current service of their listener,
//! are limited like others, and hear about it when their connection ends.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use quinn::{ClientConfig, Connection, ConnectionError, Endpoint, ServerConfig, TransportConfig};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::time::timeout;
use wormway_core::config::{Config, Listener, Name, Protocol, Secret};
use wormway_quic::{Salamander, Socket};
use wormway_runtime::{
    ApplyError, BoxError, BoxFuture, Newcomer, QuicSettings, Server, Service, ServiceFactory,
    Services, Shutdown,
};

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);
/// How long to wait for an answer that must not come.
const SILENCE: Duration = Duration::from_millis(300);
/// The name that the certificate is for.
const HOST: &str = "site.test";

/// The certificate of the services, and its key.
fn certificate() -> &'static (CertificateDer<'static>, Vec<u8>) {
    static MADE: OnceLock<(CertificateDer<'static>, Vec<u8>)> = OnceLock::new();
    MADE.get_or_init(|| {
        let made = rcgen::generate_simple_self_signed([HOST.to_owned()]).expect("certificate");
        (made.cert.der().clone(), made.signing_key.serialize_der())
    })
}

/// Answers each stream with `<service> <peer> <local>`.
struct Greeter {
    /// Number of the service in creation order, starting at 1.
    service: usize,
    /// How it takes clients.
    config: ServerConfig,
    /// What hides everything.
    salamander: Option<Salamander>,
}

impl Service for Greeter {
    /// Returns what it was made with.
    fn quic(&self) -> Option<QuicSettings> {
        Some(QuicSettings {
            server: self.config.clone(),
            salamander: self.salamander.clone(),
        })
    }

    /// Answers until the client is gone, unless the service is over before it has connected.
    fn serve_quic(self: Arc<Self>, client: Newcomer, mut shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move {
            let greeting = format!("{} {} {}", self.service, client.peer(), client.local());
            let connected = tokio::select! {
                connected = client.accept(Arc::new(self.config.clone())) => connected,
                _ = shutdown.wait_for(|over| *over) => return,
            };
            let Ok(connection) = connected else {
                return;
            };
            while let Ok((mut send, _)) = connection.accept_bi().await {
                if send.write_all(greeting.as_bytes()).await.is_err() || send.finish().is_err() {
                    return;
                }
            }
        })
    }
}

/// Builds a [`Greeter`] for each listener, with the password in its settings.
#[derive(Default)]
struct Greeters(AtomicUsize);

impl ServiceFactory for Greeters {
    /// Builds the next service.
    fn create(&self, _: &Name, listener: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        let (certificate, key) = certificate();
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.clone()));
        let salamander = match &listener.hysteria2.salamander {
            Some(Secret::Text(password)) => Some(Salamander::new(password.as_bytes())),
            _ => None,
        };
        let mut config = ServerConfig::with_single_cert(vec![certificate.clone()], key)?;
        // Whoever says nothing more is waited for all the longer.
        let mut transport = TransportConfig::default();
        transport.initial_rtt(Duration::from_secs(2));
        config.transport_config(Arc::new(transport));
        Ok(Arc::new(Greeter {
            service: self.0.fetch_add(1, Ordering::SeqCst) + 1,
            config,
            salamander,
        }))
    }
}

/// Returns a configuration whose listener `quic` is at `listen` with `settings`.
fn config(listen: &str, settings: &str) -> Config {
    let text = format!(
        r#"
        version = 1
        [server]
        shutdown_timeout = "300ms"
        [certificates.site]
        cert = "a.pem"
        key = "a.key"
        [listeners.quic]
        listen = ["{listen}"]
        protocol = "hysteria2"
        tls = {{ certificates = ["site"] }}
        {settings}
        "#
    );
    Config::from_toml(&text).expect("configuration")
}

/// Starts a server with listener `quic` at `listen` with `settings`, and returns it with the address
/// of the listener.
async fn start(listen: &str, settings: &str) -> (Server, SocketAddr) {
    start_as(config(listen, settings)).await
}

/// Starts a server as `config` says, as [`start`] does.
async fn start_as(config: Config) -> (Server, SocketAddr) {
    let mut services = Services::new();
    services.register(Protocol::Hysteria2, Greeters::default());
    let server = Server::start(Handle::current(), services, config);
    let server = server.await.expect("start");
    let address = server.listeners().await["quic"][0];
    (server, address)
}

/// Returns an address that nothing listens at, for tests that change what does.
fn free() -> String {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.local_addr().expect("address").to_string()
}

/// A client of its own, which `password` hides if there is one, and that connects to `address`.
async fn connect(address: SocketAddr, password: &str) -> Result<Client, ConnectionError> {
    let any = if address.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let endpoint = endpoint(any, password);
    let connecting = endpoint.connect_with(client_config(), address, HOST);
    let connection = connecting.expect("connect").await?;
    Ok(Client {
        endpoint,
        connection,
    })
}

/// Returns the endpoint of clients at `any` address, which `password` hides if there is one.
fn endpoint(any: &str, password: &str) -> Endpoint {
    let socket = std::net::UdpSocket::bind(any).expect("bind");
    let socket = Socket::new(socket).expect("socket");
    if !password.is_empty() {
        socket.hide(Some(Salamander::new(password.as_bytes())));
    }
    Arc::new(socket).endpoint().expect("endpoint")
}

/// Returns a socket that only hears what comes from `address`: whoever had its port before may still
/// be sent something.
fn hears(address: SocketAddr) -> UdpSocket {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.connect(address).expect("connect");
    socket.set_nonblocking(true).expect("nonblocking");
    // By now, some of that may have arrived already.
    while socket.recv(&mut [0; 2000]).is_ok() {}
    UdpSocket::from_std(socket).expect("socket")
}

/// Returns what a client begins with that hears nothing: two packets.
async fn beginning() -> [Vec<u8>; 2] {
    let client = endpoint("127.0.0.1:0", "");
    let nowhere = hears(client.local_addr().expect("address"));
    let lost = nowhere.local_addr().expect("address");
    let connecting = client.connect_with(client_config(), lost, HOST);
    let receiving = async {
        let mut packets = [(); 2].map(|()| vec![0; 2000]);
        for packet in &mut packets {
            let length = nowhere.recv(packet).await.expect("a packet");
            packet.truncate(length);
        }
        packets
    };
    tokio::select! {
        packets = receiving => packets,
        _ = connecting.expect("connect") => unreachable!("nobody answers"),
    }
}

/// How clients connect: they know the certificate.
fn client_config() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(certificate().0.clone()).expect("root");
    ClientConfig::with_root_certificates(Arc::new(roots)).expect("client")
}

/// A client that has connected.
struct Client {
    /// Where it is.
    endpoint: Endpoint,
    /// Its connection.
    connection: Connection,
}

impl Client {
    /// Returns the number of the service that answers, after checking which addresses it sees, of
    /// which `local` is its own.
    async fn greeting(&self, local: SocketAddr) -> Result<usize, ConnectionError> {
        let (mut send, mut receive) = self.connection.open_bi().await?;
        send.write_all(b"hello").await.expect("send");
        let greeting = receive.read_to_end(1000).await.expect("read");
        let greeting = String::from_utf8(greeting).expect("text");
        let peer = self.endpoint.local_addr().expect("address");
        let (service, addresses) = greeting.split_once(' ').expect("greeting");
        assert_eq!(addresses, format!("{peer} {local}"));
        Ok(service.parse().expect("number"))
    }
}

/// Returns what comes of `exchange`, which must not take long.
async fn soon<T>(exchange: impl Future<Output = T>) -> T {
    timeout(LIMIT, exchange).await.expect("in time")
}

/// Clients get to the service of the listener, which knows where they are and which address they
/// have connected to, also where the listener is at every address.
#[tokio::test]
async fn serves_clients() {
    for (listen, asked) in [
        ("127.0.0.1:0", "127.0.0.1"),
        ("0.0.0.0:0", "127.0.0.1"),
        ("[::1]:0", "::1"),
        ("[::]:0", "::1"),
    ] {
        let (_server, address) = start(listen, "").await;
        let address = SocketAddr::new(asked.parse().unwrap(), address.port());
        let client = soon(connect(address, "")).await.unwrap();
        assert_eq!(soon(client.greeting(address)).await.unwrap(), 1, "{listen}");
        let other = soon(connect(address, "")).await.unwrap();
        assert_eq!(soon(other.greeting(address)).await.unwrap(), 1, "{listen}");
    }
}

/// When the settings change, new clients get to a new service at the same address, and those that
/// are there stay with the old one. Without a listener, there are no new ones, and the address can be
/// had again once the last one is gone.
#[tokio::test]
async fn switches_services() {
    let listen = free();
    let (server, address) = start(&listen, "").await;
    let first = soon(connect(address, "")).await.unwrap();
    assert_eq!(soon(first.greeting(address)).await.unwrap(), 1);

    let changed = config(&listen, "max_connections = 10");
    server.apply(changed.clone()).await.unwrap();
    assert_eq!(soon(first.greeting(address)).await.unwrap(), 1);
    let second = soon(connect(address, "")).await.unwrap();
    assert_eq!(soon(second.greeting(address)).await.unwrap(), 2);

    let mut none = changed.clone();
    none.listeners.clear();
    server.apply(none).await.unwrap();
    assert_eq!(soon(second.greeting(address)).await.unwrap(), 2);
    assert!(timeout(SILENCE / 3, connect(address, "")).await.is_err());
    let Err(ApplyError::Bind { source, .. }) = server.apply(changed.clone()).await else {
        panic!("somebody has the address");
    };
    assert!(source.to_string().contains("keep it until they are done"));

    // By then, the shutdown timeout has ended.
    let ended = soon(second.connection.closed()).await;
    assert!(
        matches!(ended, ConnectionError::ApplicationClosed(_)),
        "{ended}"
    );
    let again = async {
        while server.apply(changed.clone()).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    soon(again).await;
    let third = soon(connect(address, "")).await.unwrap();
    soon(third.greeting(address)).await.unwrap();
}

/// A listener that hides what it is gives no answer to clients that do not know how, and changes the
/// password at once.
#[tokio::test]
async fn hides() {
    let settings = |password: &str| format!("hysteria2 = {{ salamander = \"{password}\" }}");
    let listen = free();
    let (server, address) = start(&listen, &settings("one")).await;
    for wrong in ["", "two"] {
        assert!(timeout(SILENCE, connect(address, wrong)).await.is_err());
    }
    let client = soon(connect(address, "one")).await.unwrap();
    assert_eq!(soon(client.greeting(address)).await.unwrap(), 1);

    let changed = config(&listen, &settings("two"));
    server.apply(changed).await.unwrap();
    assert!(timeout(SILENCE, client.greeting(address)).await.is_err());
    let client = soon(connect(address, "two")).await.unwrap();
    assert_eq!(soon(client.greeting(address)).await.unwrap(), 2);

    let plain = config(&listen, "");
    server.apply(plain).await.unwrap();
    let client = soon(connect(address, "")).await.unwrap();
    assert_eq!(soon(client.greeting(address)).await.unwrap(), 3);
}

/// Clients beyond the limit are turned away until there is room, and those that the access rules
/// leave out hear nothing.
#[tokio::test]
async fn limits_clients() {
    let (_server, address) = start("127.0.0.1:0", "max_connections = 1").await;
    let first = soon(connect(address, "")).await.unwrap();
    let refused = soon(connect(address, "")).await.map(drop).unwrap_err();
    assert!(
        matches!(refused, ConnectionError::ConnectionClosed(_)),
        "{refused}"
    );
    first.connection.close(0_u32.into(), b"");
    let another = async {
        loop {
            if let Ok(client) = connect(address, "").await {
                break client;
            }
        }
    };
    let another = soon(another).await;
    assert_eq!(soon(another.greeting(address)).await.unwrap(), 1);

    let access = "access = { deny = [\"127.0.0.0/8\"] }";
    let (_server, address) = start("127.0.0.1:0", access).await;
    assert!(timeout(SILENCE, connect(address, "")).await.is_err());
}

/// What comes late from a client that was turned away does not look like another one, which would
/// have a place and never say anything.
#[tokio::test]
async fn turns_clients_away_once() {
    let (_server, address) = start("127.0.0.1:0", "max_connections = 1").await;
    let first = soon(connect(address, "")).await.unwrap();
    let [begins, goes_on] = soon(beginning()).await;
    let refused = hears(address);
    refused.send(&begins).await.unwrap();
    soon(refused.recv(&mut [0; 2000])).await.unwrap();

    first.connection.close(0_u32.into(), b"");
    // The server has heard of it by then.
    soon(first.endpoint.wait_idle()).await;
    refused.send(&goes_on).await.unwrap();
    let next = soon(connect(address, "")).await.unwrap();
    assert_eq!(soon(next.greeting(address)).await.unwrap(), 1);
}

/// Clients hear at once that the server ends, rather than find out after a while.
#[tokio::test]
async fn says_farewell() {
    let (server, address) = start("127.0.0.1:0", "").await;
    let client = soon(connect(address, "")).await.unwrap();
    soon(client.greeting(address)).await.unwrap();
    let ((), ended) =
        soon(async { tokio::join!(server.shutdown(), client.connection.closed()) }).await;
    assert!(
        matches!(ended, ConnectionError::ApplicationClosed(_)),
        "{ended}"
    );
    // Nothing has the address any longer.
    std::net::UdpSocket::bind(address).unwrap();
}

/// The server does not wait for clients that have left without a word once it serves nothing any
/// longer, however long connections may take to end.
#[tokio::test]
async fn does_not_wait_for_the_silent() {
    let mut patient = config("127.0.0.1:0", "");
    patient.server.shutdown_timeout = "1m".parse().unwrap();
    let (server, address) = start_as(patient).await;
    let client = hears(address);
    for packet in soon(beginning()).await {
        client.send(&packet).await.unwrap();
    }
    // By now, it waits for more.
    soon(client.recv(&mut [0; 2000])).await.unwrap();
    soon(server.shutdown()).await;
}

/// Once many clients are about to connect that may not be where they say, others have to show that
/// they are. Those that have connected do not count.
#[tokio::test]
async fn asks_a_crowd_for_proof() {
    /// As many as get in without.
    const CROWD: usize = 100;
    /// What the first byte says of a packet that asks for proof, other than of the one that begins
    /// a connection.
    const KINDS: [(u8, bool); 2] = [(0xc0, false), (0xf0, true)];

    let (_server, address) = start("127.0.0.1:0", "").await;
    for _ in 0..CROWD {
        drop(soon(connect(address, "")).await.unwrap());
    }
    let (mut clients, mut buffer) = (Vec::new(), [0; 2000]);
    for number in 0..=CROWD {
        let [begins, goes_on] = soon(beginning()).await;
        let client = hears(address);
        client.send(&begins).await.unwrap();
        soon(client.recv(&mut buffer)).await.unwrap();
        let asks = KINDS.iter().find(|(kind, _)| buffer[0] & 0xf0 == *kind);
        assert_eq!(asks.unwrap().1, number == CROWD, "{number}");
        if number == CROWD {
            // Once is enough.
            client.send(&goes_on).await.unwrap();
            let again = timeout(SILENCE, client.recv(&mut buffer)).await;
            assert!(again.is_err());
        }
        // So that nobody else gets its port.
        clients.push(client);
    }
    let client = soon(connect(address, "")).await.unwrap();
    assert_eq!(soon(client.greeting(address)).await.unwrap(), 1);
}
