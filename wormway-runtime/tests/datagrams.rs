//! Integration tests of UDP listeners: flows by client, started by the current service of their
//! listener, and limited like connections.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};
use tokio::runtime::Handle;
use tokio::sync::Notify;
use wormway_core::config::{Config, Listener, Name, Protocol};
use wormway_runtime::{
    ApplyError, BoxError, DatagramClient, Flow, Server, Service, ServiceFactory, Services,
    Shutdown, StartedFlow,
};
use wormway_testing::free_port;

/// How long any exchange of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(5);
/// How long to wait for an answer that must not come.
const SILENCE: Duration = Duration::from_millis(200);

/// Answers every datagram with `<service> <flow> <datagram>`, and ends the flow after `end`.
struct Echo {
    /// Number of the service in creation order, starting at 1.
    service: usize,
    /// Flows started by all services so far.
    flows: Arc<AtomicUsize>,
}

impl Service for Echo {
    /// Finds the session `7` in `#7: text`, and turns the `#` into `=`.
    fn session_of(&self, datagram: &mut [u8]) -> Option<u64> {
        let [mark @ b'#', number, b':', ..] = datagram else {
            return None;
        };
        *mark = b'=';
        Some(u64::from(*number - b'0'))
    }

    /// Starts a flow that lasts until its client sends `end`, unless the datagram is `no`.
    fn start_flow(
        self: Arc<Self>,
        client: DatagramClient,
        first: &mut [u8],
        _: Shutdown,
    ) -> Option<StartedFlow> {
        if first == b"no" {
            return None;
        }
        let number = self.flows.fetch_add(1, Ordering::SeqCst) + 1;
        let ended = Arc::new(Notify::new());
        let flow = EchoFlow {
            greeting: format!("{} {number}", self.service),
            answered: AtomicBool::new(false),
            ended: ended.clone(),
        };
        flow.take(&client, first);
        Some(StartedFlow {
            flow: Arc::new(flow),
            until: Box::pin(async move { ended.notified().await }),
        })
    }
}

/// A flow of [`Echo`].
struct EchoFlow {
    /// What comes before the datagram in an answer.
    greeting: String,
    /// Whether it has answered anything.
    answered: AtomicBool,
    /// Ends the flow.
    ended: Arc<Notify>,
}

impl Flow for EchoFlow {
    /// Answers the datagram, and ends the flow if it says so. Refuses `next`, unless it is the
    /// first one, and ends a while later.
    fn take(&self, client: &DatagramClient, datagram: &mut [u8]) -> bool {
        let first = !self.answered.swap(true, Ordering::SeqCst);
        if datagram == b"next" && !first {
            let ended = self.ended.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                ended.notify_one();
            });
            return false;
        }
        let text = String::from_utf8_lossy(datagram);
        let answer = format!("{} {text}", self.greeting);
        client.send(answer.as_bytes()).expect("answer");
        if datagram == b"end" {
            self.ended.notify_one();
        }
        true
    }
}

/// Builds [`Echo`] services.
#[derive(Default)]
struct EchoFactory {
    /// Services created so far.
    created: AtomicUsize,
    /// Flows started by all of them.
    flows: Arc<AtomicUsize>,
}

impl ServiceFactory for EchoFactory {
    /// Creates the next service.
    fn create(&self, _: &Name, _: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        Ok(Arc::new(Echo {
            service: self.created.fetch_add(1, Ordering::SeqCst) + 1,
            flows: self.flows.clone(),
        }))
    }
}

/// Parses a configuration, adding `version = 1` in front.
fn parse(text: &str) -> Config {
    Config::from_toml(&format!("version = 1\n{text}")).expect("valid configuration")
}

/// Starts a server on the test runtime with echo services for UDP and TCP listeners.
async fn start(text: &str) -> Server {
    let mut services = Services::new();
    services.register(Protocol::Udp, EchoFactory::default());
    services.register(Protocol::Tcp, EchoFactory::default());
    services.register(Protocol::Shadowsocks, EchoFactory::default());
    let server = Server::start(Handle::current(), services, parse(text)).await;
    server.unwrap_or_else(|error| panic!("cannot start: {error}"))
}

/// The first bound address of `listener`.
async fn addr(server: &Server, listener: &str) -> SocketAddr {
    server.listeners().await[listener][0]
}

/// A client that sends to `addr`.
async fn client(addr: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    socket.connect(addr).await.expect("connect");
    socket
}

/// Sends `text` and returns the answer, or `None` if there is none within `limit`.
async fn ask_within(client: &UdpSocket, text: &str, limit: Duration) -> Option<String> {
    client.send(text.as_bytes()).await.ok()?;
    let mut answer = [0; 100];
    let read = tokio::time::timeout(limit, client.recv(&mut answer)).await;
    let len = read.ok()?.ok()?;
    Some(String::from_utf8_lossy(&answer[..len]).into_owned())
}

/// Sends `text` and returns the answer.
async fn ask(client: &UdpSocket, text: &str) -> String {
    ask_within(client, text, LIMIT).await.expect("an answer")
}

/// Has `attempt` try until it gives something, which takes a moment after a change.
async fn soon<T>(mut attempt: impl AsyncFnMut() -> Option<T>) -> T {
    let trying = async {
        loop {
            if let Some(found) = attempt().await {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(LIMIT, trying).await.expect("in time")
}

/// Sends `text` until the answer is another one than `old`, that of a flow which is about to end.
async fn ask_the_next(client: &UdpSocket, text: &str, old: &str) -> String {
    soon(async || Some(ask(client, text).await).filter(|answer| answer != old)).await
}

/// Each client has a flow of its own, which gets all of its datagrams until it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gives_each_client_a_flow() {
    let server = start("[listeners.dns]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"udp\"\n").await;
    let dns = addr(&server, "dns").await;
    let (one, two) = (client(dns).await, client(dns).await);
    assert_eq!(ask(&one, "a").await, "1 1 a");
    assert_eq!(ask(&two, "b").await, "1 2 b");
    assert_eq!(ask(&one, "c").await, "1 1 c");
    assert_eq!(ask(&one, "end").await, "1 1 end");
    // The flow is gone once its task has ended, right after the answer.
    assert_eq!(ask_the_next(&one, "", "1 1 ").await, "1 3 ");
    assert_eq!(ask(&two, "d").await, "1 2 d");
}

/// A flow that takes nothing more gives way to another one, which stays when the first one ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replaces_flows_that_take_nothing_more() {
    let server = start("[listeners.dns]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"udp\"\n").await;
    let one = client(addr(&server, "dns").await).await;
    assert_eq!(ask(&one, "a").await, "1 1 a");
    assert_eq!(ask(&one, "next").await, "1 2 next");
    assert_eq!(ask(&one, "b").await, "1 2 b");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(ask(&one, "c").await, "1 2 c");
}

/// Datagrams of a session have one flow wherever they come from, and get their answers there.
/// What the service made of a datagram when it looked for the session is what the flow gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_sessions_together() {
    let server = start("[listeners.dns]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"udp\"\n").await;
    let dns = addr(&server, "dns").await;
    let (one, two) = (client(dns).await, client(dns).await);
    assert_eq!(ask(&one, "#1: a").await, "1 1 =1: a");
    assert_eq!(ask(&two, "#1: b").await, "1 1 =1: b");
    assert_eq!(ask(&one, "#2: c").await, "1 2 =2: c");
    assert_eq!(ask(&one, "d").await, "1 3 d");
    assert_eq!(ask(&one, "#1: e").await, "1 1 =1: e");
}

/// A datagram that the service has no flow for is lost, and nothing keeps the client from trying
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drops_what_services_do_not_take() {
    let server = start("[listeners.dns]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"udp\"\n").await;
    let one = client(addr(&server, "dns").await).await;
    assert_eq!(ask_within(&one, "no", SILENCE).await, None);
    assert_eq!(ask(&one, "yes").await, "1 1 yes");
}

/// When the settings of a listener change, its socket stays, and so do the flows until the
/// shutdown timeout; new ones start at the new service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_flows_while_listeners_change() {
    let port = free_port();
    let config = |more: &str| {
        format!(
            "[server]\nshutdown_timeout = \"1s\"\n[listeners.dns]\nprotocol = \"udp\"\n\
             listen = [\"127.0.0.1:{port}\"]\n{more}"
        )
    };
    let server = start(&config("")).await;
    let dns = addr(&server, "dns").await;
    let (one, two) = (client(dns).await, client(dns).await);
    assert_eq!(ask(&one, "a").await, "1 1 a");
    let next = parse(&config("max_connections = 5\n"));
    server.apply(next).await.expect("apply");
    assert_eq!(ask(&two, "b").await, "2 2 b");
    assert_eq!(ask(&one, "c").await, "1 1 c");
    assert_eq!(ask_the_next(&one, "d", "1 1 d").await, "2 3 d");

    server.apply(parse("")).await.expect("apply nothing");
    assert_eq!(ask_within(&two, "e", SILENCE).await, None);
}

/// Listeners take only so many flows at once, and only those that the access rules allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_flows() {
    let server = start(
        r#"
        [listeners.one]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        max_connections = 1
        [listeners.none]
        listen = ["127.0.0.1:0"]
        protocol = "udp"
        access = { deny = ["127.0.0.0/8"] }
        "#,
    )
    .await;
    let addr_one = addr(&server, "one").await;
    let (one, two) = (client(addr_one).await, client(addr_one).await);
    assert!(ask(&one, "a").await.ends_with(" 1 a"));
    assert_eq!(ask_within(&two, "b", SILENCE).await, None);
    assert!(ask(&one, "end").await.ends_with(" 1 end"));
    let answer = soon(async || ask_within(&two, "c", SILENCE).await).await;
    assert!(answer.ends_with(" 2 c"), "{answer}");

    let none = client(addr(&server, "none").await).await;
    assert_eq!(ask_within(&none, "d", SILENCE).await, None);
}

/// A listener that takes both connections and datagrams has one service for them, at one address
/// that is told once, also when any free port will do. It can give one of them up and take it
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn takes_both_transports() {
    let config = |listen: &str, udp: bool| {
        parse(&format!(
            r#"
            [listeners.ss]
            listen = ["{listen}"]
            protocol = "shadowsocks"
            shadowsocks = {{ method = "aes-128-gcm", key = "secret" }}
            proxy = {{ auth = false, udp = {udp} }}
            "#
        ))
    };
    let server = start("").await;
    server
        .apply(config("127.0.0.1:0", true))
        .await
        .expect("apply");
    assert_eq!(server.listeners().await["ss"].len(), 1);
    let any = addr(&server, "ss").await;
    TcpStream::connect(any).await.expect("connect");
    assert_eq!(ask(&client(any).await, "a").await, "1 1 a");

    // Now the port is a fixed one, which the old sockets have to give up first.
    server.apply(parse("")).await.expect("apply nothing");
    let fixed = any.to_string();
    soon(async || server.apply(config(&fixed, true)).await.ok()).await;
    let one = client(any).await;
    assert!(ask(&one, "b").await.ends_with(" 2 b"));
    server
        .apply(config(&fixed, false))
        .await
        .expect("apply without UDP");
    soon(async || match ask_within(&one, "c", SILENCE).await {
        None => Some(()),
        Some(_) => None,
    })
    .await;
    TcpStream::connect(any).await.expect("connect without UDP");
    soon(async || server.apply(config(&fixed, true)).await.ok()).await;
    assert!(ask(&client(any).await, "d").await.ends_with(" 3 d"));
}

/// TCP and UDP listeners can have the same port, and one address is taken once by each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shares_ports_with_tcp() {
    let port = free_port();
    let taken = UdpSocket::bind(("127.0.0.1", port)).await.expect("bind");
    let both = format!(
        "[listeners.tcp]\nlisten = [\"127.0.0.1:{port}\"]\nprotocol = \"tcp\"\n\
         [listeners.udp]\nlisten = [\"127.0.0.1:{port}\"]\nprotocol = \"udp\"\n"
    );
    let server = start("").await;
    match server.apply(parse(&both)).await {
        Err(ApplyError::Bind { listener, .. }) => assert_eq!(listener.as_str(), "udp"),
        other => panic!("bound twice: {:?}", other.map(|_| ())),
    }
    drop(taken);
    server.apply(parse(&both)).await.expect("apply");
    let udp = addr(&server, "udp").await;
    assert_eq!(udp.port(), port);
    TcpStream::connect(udp).await.expect("connect");
    assert!(ask(&client(udp).await, "a").await.ends_with(" 1 a"));

    // A listener that takes the other kind from now on gets a socket of its own.
    let swapped = format!(
        "[listeners.tcp]\nlisten = [\"127.0.0.1:{port}\"]\nprotocol = \"udp\"\n\
         [listeners.udp]\nlisten = [\"127.0.0.1:{port}\"]\nprotocol = \"tcp\"\n"
    );
    server.apply(parse(&swapped)).await.expect("apply swapped");
    assert!(ask(&client(udp).await, "b").await.ends_with(" 2 b"));
    TcpStream::connect(udp).await.expect("connect");
}
