//! Integration tests of `Server` with a line echo service and an engine that records its calls.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use socket2::SockRef;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::runtime::Handle;
use wormway_core::config::{Config, ConfigError, Issue, Listener, Name, Protocol};
use wormway_runtime::{
    ApplyError, BoxError, BoxFuture, Connection, Duplex, Engine, Handover, Server, Service,
    ServiceFactory, Services, Shutdown, Staged, Unwrapped,
};
use wormway_testing::free_port;

/// Answers every line with `<generation> <draining> <line>`, and the line `who` with the address
/// of the client and that of the proxy that told it. It ignores the shutdown signal, so
/// connections only end when the client leaves or the shutdown timeout closes them.
struct Echo {
    /// Number of the service in creation order, starting at 1.
    generation: usize,
}

impl Service for Echo {
    /// Echoes lines until the client closes the connection.
    fn serve(self: Arc<Self>, conn: Connection, shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(self.echo(conn.stream, conn.peer, conn.proxy, shutdown))
    }

    /// Does the same for the connections of others.
    fn serve_unwrapped(self: Arc<Self>, conn: Unwrapped, shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move {
            let proxy = conn.proxy.map(|proxy| SocketAddr::new(proxy, 0));
            self.echo(conn.stream, conn.peer, proxy, shutdown).await;
        })
    }
}

impl Echo {
    /// Echoes the lines of the client at `peer`, which `proxy` has told, over `stream`.
    async fn echo(
        self: Arc<Self>,
        stream: impl Duplex,
        peer: SocketAddr,
        proxy: Option<SocketAddr>,
        shutdown: Shutdown,
    ) {
        let proxy = proxy.map_or("-".to_owned(), |proxy| proxy.ip().to_string());
        let who = format!("{peer} {proxy}\n");
        let (read, mut write) = tokio::io::split(stream);
        let mut lines = BufReader::new(read).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let reply = match line.as_str() {
                "who" => who.clone(),
                line => format!("{} {} {line}\n", self.generation, *shutdown.borrow()),
            };
            if write.write_all(reply.as_bytes()).await.is_err() {
                break;
            }
        }
    }
}

/// Has listener `web` serve its connections. It builds itself.
#[derive(Clone)]
struct Passer {
    /// Reaches the other listener.
    handover: Handover,
    /// Connections that nobody took.
    lost: Arc<AtomicUsize>,
}

impl Service for Passer {
    /// Passes the connection on.
    fn serve(self: Arc<Self>, conn: Connection, _: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move {
            let unwrapped = Unwrapped {
                peer: conn.peer,
                proxy: conn.proxy.map(|proxy| proxy.ip()),
                local: conn.stream.local_addr().expect("local address"),
                tls: None,
                stream: Box::new(conn.stream),
            };
            if !self.handover.pass(&name("web"), unwrapped) {
                self.lost.fetch_add(1, Ordering::SeqCst);
            }
        })
    }
}

impl ServiceFactory for Passer {
    /// All of them are the same.
    fn create(&self, _: &Name, _: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        Ok(Arc::new(self.clone()))
    }
}

/// Tells what the system does for its connections. It builds itself.
#[derive(Clone)]
struct Inspector;

impl Service for Inspector {
    /// Tells whether small writes leave right away, whether the system looks after the connection,
    /// and after how long.
    fn serve(self: Arc<Self>, mut conn: Connection, _: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move {
            let socket = SockRef::from(&conn.stream);
            let facts = (
                socket.tcp_nodelay().expect("nodelay"),
                socket.keepalive().expect("keepalive"),
                socket.tcp_keepalive_time().expect("time"),
            );
            let facts = format!("{facts:?}\n");
            conn.stream.write_all(facts.as_bytes()).await.expect("send");
        })
    }
}

impl ServiceFactory for Inspector {
    /// All of them are the same.
    fn create(&self, _: &Name, _: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        Ok(Arc::new(self.clone()))
    }
}

/// Counts how often it is told to drain. It builds itself.
#[derive(Clone, Default)]
struct Drained(Arc<AtomicUsize>);

impl Service for Drained {
    /// Ends the connection.
    fn serve(self: Arc<Self>, _: Connection, _: Shutdown) -> BoxFuture<'static> {
        Box::pin(async {})
    }

    /// Counts the call.
    fn drain(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl ServiceFactory for Drained {
    /// All of them are the same.
    fn create(&self, _: &Name, _: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        Ok(Arc::new(self.clone()))
    }
}

/// Builds `Echo` services and counts them.
#[derive(Default)]
struct EchoFactory {
    /// Services created so far.
    created: Arc<AtomicUsize>,
}

impl ServiceFactory for EchoFactory {
    /// Creates the next generation.
    fn create(&self, _: &Name, _: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        let generation = self.created.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Arc::new(Echo { generation }))
    }
}

/// Logs the listener names of every configuration it prepares and commits. It refuses
/// configurations with a listener named `refused`.
#[derive(Clone, Default)]
struct Recorder {
    /// `prepare <names>` and `commit <names>` lines, in call order.
    log: Arc<Mutex<Vec<String>>>,
}

impl Recorder {
    /// Returns the lines logged so far.
    fn lines(&self) -> Vec<String> {
        self.log.lock().expect("log").clone()
    }

    /// Appends a line.
    fn record(&self, line: String) {
        self.log.lock().expect("log").push(line);
    }
}

impl Engine for Recorder {
    /// Logs the listener names, or refuses the configuration.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            if config.listeners.contains_key("refused") {
                return Err(vec![Issue {
                    path: "listeners.refused".to_owned(),
                    message: "refused by the recorder".to_owned(),
                }]);
            }
            let names: Vec<&str> = config.listeners.keys().map(Name::as_str).collect();
            let names = names.join(",");
            self.record(format!("prepare {names}"));
            let staged: Box<dyn Staged> = Box::new(Recorded {
                recorder: self.clone(),
                names,
            });
            Ok(staged)
        })
    }
}

/// What the recorder prepared.
struct Recorded {
    /// Where to log the commit.
    recorder: Recorder,
    /// Listener names of the configuration.
    names: String,
}

impl Staged for Recorded {
    /// Logs the commit.
    fn commit(self: Box<Self>) {
        self.recorder.record(format!("commit {}", self.names));
    }
}

/// A listener on any free loopback port.
const WEB: &str = "[listeners.web]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n";
/// A second listener on any free loopback port.
const API: &str = "[listeners.api]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n";

/// Makes a name of `text`.
fn name(text: &str) -> Name {
    text.parse().expect("a name")
}

/// Parses a configuration, adding `version = 1` in front.
fn parse(text: &str) -> Config {
    Config::from_toml(&format!("version = 1\n{text}")).expect("valid configuration")
}

/// Starts a server on the test runtime with echo services for `http` listeners, and returns it
/// with the number of services created.
async fn start(text: &str) -> (Server, Arc<AtomicUsize>) {
    let factory = EchoFactory::default();
    let created = factory.created.clone();
    let mut services = Services::new();
    services.register(Protocol::Http, factory);
    match Server::start(Handle::current(), services, parse(text)).await {
        Ok(server) => (server, created),
        Err(error) => panic!("cannot start: {error}"),
    }
}

/// Starts a server like [`start`], with `recorder` as its engine.
async fn start_recorded(text: &str, recorder: &Recorder) -> Server {
    let mut services = Services::new();
    services.register(Protocol::Http, EchoFactory::default());
    services.add_engine(recorder.clone());
    match Server::start(Handle::current(), services, parse(text)).await {
        Ok(server) => server,
        Err(error) => panic!("cannot start: {error}"),
    }
}

/// The first bound address of `listener`.
async fn addr(server: &Server, listener: &str) -> SocketAddr {
    server.listeners().await[listener][0]
}

/// Whether connecting to `addr` is refused within two seconds. Closing a socket happens in its
/// accept loop, shortly after the server asked for it.
async fn refused(addr: SocketAddr) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if TcpStream::connect(addr).await.is_err() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// A test client that sends lines and reads the replies.
struct Client {
    /// Replies from the server.
    lines: Lines<BufReader<OwnedReadHalf>>,
    /// Requests to the server.
    write: OwnedWriteHalf,
}

impl Client {
    /// Connects to `addr`.
    async fn connect(addr: SocketAddr) -> Self {
        let (read, write) = TcpStream::connect(addr)
            .await
            .expect("connect")
            .into_split();
        Self {
            lines: BufReader::new(read).lines(),
            write,
        }
    }

    /// Sends `bytes` as they are.
    async fn send(&mut self, bytes: &[u8]) {
        self.write.write_all(bytes).await.expect("write");
    }

    /// Sends `line` and returns the reply, or `None` if the server closed the connection.
    async fn ask(&mut self, line: &str) -> Option<String> {
        self.write
            .write_all(format!("{line}\n").as_bytes())
            .await
            .ok()?;
        let reply = tokio::time::timeout(Duration::from_secs(5), self.lines.next_line());
        reply.await.expect("reply in time").ok().flatten()
    }
}

/// Connections reach the service of their listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_connections() {
    let (server, _) = start(WEB).await;
    let mut client = Client::connect(addr(&server, "web").await).await;
    assert_eq!(client.ask("ping").await.as_deref(), Some("1 false ping"));
    assert_eq!(server.snapshot().version, 1);
}

/// One port listens on IPv4 and IPv6 at once: IPv6 sockets take IPv6 connections only, so they
/// do not collide with the IPv4 socket. Linux only, as it listens on every address.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listens_on_ipv4_and_ipv6_at_once() {
    let port = free_port();
    let (_server, _) = start(&format!(
        "[listeners.web]\nlisten = [\"0.0.0.0:{port}\", \"[::]:{port}\"]\nprotocol = \"http\"\n"
    ))
    .await;
    for host in ["127.0.0.1", "[::1]"] {
        let addr = format!("{host}:{port}").parse().expect("address");
        let mut client = Client::connect(addr).await;
        assert_eq!(client.ask("ping").await.as_deref(), Some("1 false ping"));
    }
}

/// With reuseport every worker thread gets a socket on each address, port 0 included, and
/// connections reach the service through any of them.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opens_a_socket_per_worker_with_reuseport() {
    let (server, _) = start(&format!("[server]\nreuseport = true\n{WEB}")).await;
    let web = addr(&server, "web").await;
    assert_eq!(listening_sockets(web.port()), 2);
    for _ in 0..8 {
        let mut client = Client::connect(web).await;
        assert_eq!(client.ask("ping").await.as_deref(), Some("1 false ping"));
    }
}

/// Listening sockets get the backlog of the settings, as the system reports it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listens_with_the_configured_backlog() {
    let (server, _) = start(&format!("[server]\nbacklog = 77\n{WEB}")).await;
    let port = addr(&server, "web").await.port();
    assert_eq!(listen_backlog(port), Some(77));
}

/// The backlog of the loopback socket that listens on `port`: the third column of `ss` on
/// Linux, the last number of the first column of `netstat -L` on macOS.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn listen_backlog(port: u16) -> Option<u32> {
    use std::process::Command;
    if cfg!(target_os = "linux") {
        let filter = format!("sport = :{port}");
        let output = Command::new("ss").args(["-Hlnt", &filter]).output().ok()?;
        let text = String::from_utf8(output.stdout).ok()?;
        text.split_whitespace().nth(2)?.parse().ok()
    } else {
        let output = Command::new("netstat")
            .args(["-Lan", "-p", "tcp"])
            .output()
            .ok()?;
        let text = String::from_utf8(output.stdout).ok()?;
        let suffix = format!(".{port}");
        let line = text
            .lines()
            .find(|line| line.trim_end().ends_with(&suffix))?;
        line.split_whitespace()
            .next()?
            .rsplit('/')
            .next()?
            .parse()
            .ok()
    }
}

/// Counts the IPv4 sockets that listen on `port`, from `/proc/net/tcp`.
#[cfg(target_os = "linux")]
fn listening_sockets(port: u16) -> usize {
    let table = std::fs::read_to_string("/proc/net/tcp").expect("/proc/net/tcp");
    let local = format!(":{port:04X}");
    table
        .lines()
        .skip(1)
        .filter(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // The local address, then the remote one, then the state; 0A is LISTEN.
            fields.get(1).is_some_and(|addr| addr.ends_with(&local)) && fields.get(3) == Some(&"0A")
        })
        .count()
}

/// Unchanged listeners keep their service and their connections are not told to drain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaves_unchanged_listeners_alone() {
    let (server, created) = start(WEB).await;
    let web_addr = addr(&server, "web").await;
    let mut web = Client::connect(web_addr).await;

    let snapshot = server
        .apply(parse(&format!("{WEB}{API}")))
        .await
        .expect("apply");
    assert_eq!(snapshot.version, 2);
    // Even on port 0 the socket stays, so the address does not change.
    assert_eq!(addr(&server, "web").await, web_addr);
    assert_eq!(web.ask("ping").await.as_deref(), Some("1 false ping"));
    let mut api = Client::connect(addr(&server, "api").await).await;
    assert_eq!(api.ask("ping").await.as_deref(), Some("2 false ping"));
    assert_eq!(created.load(Ordering::SeqCst), 2);
}

/// A changed listener gets a new service; its old connections stay with the draining one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rebuilds_changed_listeners() {
    let (server, _) = start(WEB).await;
    let old_addr = addr(&server, "web").await;
    let mut old = Client::connect(old_addr).await;
    assert_eq!(old.ask("ping").await.as_deref(), Some("1 false ping"));

    // Adding TLS changes the listener. Port 0 then binds a new port and closes the old one.
    let with_tls = format!(
        "{WEB}tls = {{ certificates = [\"test\"] }}\n[certificates.test]\ncert = \"t.crt\"\nkey = \"t.key\"\n"
    );
    server.apply(parse(&with_tls)).await.expect("apply");
    assert_eq!(old.ask("ping").await.as_deref(), Some("1 true ping"));
    let mut new = Client::connect(addr(&server, "web").await).await;
    assert_eq!(new.ask("ping").await.as_deref(), Some("2 false ping"));
    assert!(refused(old_addr).await);
}

/// A fixed port moves to a renamed listener without closing its socket. A new bind would fail
/// while the old socket is still open, so success shows that the socket was handed over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hands_sockets_over_to_renamed_listeners() {
    let port = free_port();
    let listener = |name: &str| {
        format!("[listeners.{name}]\nlisten = [\"127.0.0.1:{port}\"]\nprotocol = \"http\"\n")
    };
    let (server, _) = start(&listener("web")).await;
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut old = Client::connect(addr).await;
    assert_eq!(old.ask("ping").await.as_deref(), Some("1 false ping"));

    server.apply(parse(&listener("site"))).await.expect("apply");
    let mut new = Client::connect(addr).await;
    assert_eq!(new.ask("ping").await.as_deref(), Some("2 false ping"));
    assert_eq!(old.ask("ping").await.as_deref(), Some("1 true ping"));
    assert_eq!(
        server.listeners().await.into_iter().collect::<Vec<_>>(),
        [("site".parse().unwrap(), vec![addr])]
    );
}

/// A removed listener closes its socket and drains its connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closes_removed_listeners() {
    let (server, _) = start(WEB).await;
    let web = addr(&server, "web").await;
    let mut old = Client::connect(web).await;
    // Make sure the connection was accepted: closing a socket resets the ones still queued.
    assert_eq!(old.ask("ping").await.as_deref(), Some("1 false ping"));

    server.apply(parse("")).await.expect("apply");
    assert!(server.listeners().await.is_empty());
    assert!(refused(web).await);
    assert_eq!(old.ask("ping").await.as_deref(), Some("1 true ping"));
}

/// Services know that they drain once a change is made, rather than when a thread gets to it.
#[tokio::test]
async fn tells_services_at_once_that_they_drain() {
    let mut services = Services::new();
    let drained = Drained::default();
    services.register(Protocol::Http, drained.clone());
    let server = Server::start(Handle::current(), services, parse(WEB)).await;
    let server = server.expect("a server");
    let nothing = server.prepare(parse("")).await.expect("prepare");
    // No other task runs on this thread between these two.
    nothing.commit();
    assert_eq!(drained.0.load(Ordering::SeqCst), 1);
}

/// When an address cannot be bound, the configuration in effect stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keeps_running_configuration_on_bind_error() {
    let (server, _) = start(WEB).await;
    let mut web = Client::connect(addr(&server, "web").await).await;
    let blocker = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let taken = blocker.local_addr().expect("local address");

    let api = format!("[listeners.api]\nlisten = [\"{taken}\"]\nprotocol = \"http\"\n");
    let error = server
        .apply(parse(&format!("{WEB}{api}")))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, ApplyError::Bind { listener, addr, .. } if listener.as_str() == "api" && *addr == taken),
        "{error:?}"
    );
    assert_eq!(server.snapshot().version, 1);
    assert_eq!(server.listeners().await.len(), 1);
    assert_eq!(web.ask("ping").await.as_deref(), Some("1 false ping"));
}

/// Invalid configurations are rejected before anything changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_invalid_configurations() {
    let (server, _) = start(WEB).await;
    let mut invalid = parse(WEB);
    invalid.listeners.get_mut("web").unwrap().listen.clear();
    assert!(matches!(
        server.apply(invalid).await,
        Err(ApplyError::Config(_))
    ));
    assert_eq!(server.snapshot().version, 1);
}

/// A listener whose protocol has no service factory is rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_protocols_without_a_service() {
    let Err(error) = Server::start(Handle::current(), Services::new(), parse(WEB)).await else {
        panic!("a listener without a service must be rejected");
    };
    assert_eq!(
        error.to_string(),
        "listener web: protocol http is not available in this build"
    );
}

/// A prepared change that is dropped instead of committed leaves everything as it was, and
/// other changes wait while a prepared one is pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discards_dropped_preparations() {
    let (server, created) = start(WEB).await;
    let prepared = server
        .prepare(parse(&format!("{WEB}{API}")))
        .await
        .expect("prepare");
    let waiting = tokio::time::timeout(
        Duration::from_millis(100),
        server.apply(parse(&format!("{WEB}{API}"))),
    );
    assert!(
        waiting.await.is_err(),
        "a second change ran while one was pending"
    );

    drop(prepared);
    assert_eq!(server.snapshot().version, 1);
    assert_eq!(server.listeners().await.len(), 1);
    // The service built for `api` was dropped with the preparation.
    assert_eq!(created.load(Ordering::SeqCst), 2);
    server
        .apply(parse(&format!("{WEB}{API}")))
        .await
        .expect("apply");
    assert_eq!(server.snapshot().version, 2);
}

/// After a shutdown no change is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_changes_after_shutdown() {
    let (server, _) = start(WEB).await;
    server.shutdown().await;
    let error = server.apply(parse(WEB)).await.unwrap_err();
    assert!(matches!(error, ApplyError::ShuttingDown), "{error:?}");
}

/// Dropping the server without a shutdown still closes its sockets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_server_closes_its_sockets() {
    let (server, _) = start(WEB).await;
    let web = addr(&server, "web").await;
    drop(server);
    assert!(refused(web).await);
}

/// Shutdown waits for open connections until the timeout, then closes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_connections_after_the_timeout() {
    let (server, _) = start(&format!("[server]\nshutdown_timeout = \"300ms\"\n{WEB}")).await;
    let web = addr(&server, "web").await;
    let mut client = Client::connect(web).await;
    assert!(client.ask("ping").await.is_some());

    let started = Instant::now();
    server.shutdown().await;
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(300), "took {took:?}");
    assert!(took < Duration::from_secs(2), "took {took:?}");
    assert_eq!(client.ask("ping").await, None);
    assert!(refused(web).await);
}

/// Shutdown ends as soon as the last connection does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_ends_with_the_last_connection() {
    let (server, _) = start(&format!("[server]\nshutdown_timeout = \"10s\"\n{WEB}")).await;
    let mut client = Client::connect(addr(&server, "web").await).await;
    assert!(client.ask("ping").await.is_some());

    let started = Instant::now();
    let leave = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(client);
    };
    tokio::join!(server.shutdown(), leave);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

/// Engines prepare and commit with the start and with every change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commits_engines_with_each_change() {
    let recorder = Recorder::default();
    let server = start_recorded(WEB, &recorder).await;
    server
        .apply(parse(&format!("{WEB}{API}")))
        .await
        .expect("apply");
    assert_eq!(
        recorder.lines(),
        [
            "prepare web",
            "commit web",
            "prepare api,web",
            "commit api,web"
        ]
    );
}

/// A problem found by an engine rejects the change with the path of its setting, and a dropped
/// preparation is never committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engines_can_reject_changes() {
    let recorder = Recorder::default();
    let server = start_recorded(WEB, &recorder).await;
    let refused = "[listeners.refused]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n";
    match server.apply(parse(&format!("{WEB}{refused}"))).await {
        Err(ApplyError::Config(ConfigError::Invalid(issues))) => {
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].path, "listeners.refused");
        }
        other => panic!("expected the engine to refuse, got {other:?}"),
    }
    assert_eq!(server.listeners().await.len(), 1);
    assert_eq!(server.snapshot().version, 1);

    let prepared = server
        .prepare(parse(&format!("{WEB}{API}")))
        .await
        .expect("prepare");
    drop(prepared);
    assert_eq!(
        recorder.lines(),
        ["prepare web", "commit web", "prepare api,web"]
    );
}

/// A dry run prepares the engines and binds new addresses like a change, reports the problems
/// of both, and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_runs_change_nothing() {
    let recorder = Recorder::default();
    let server = start_recorded(WEB, &recorder).await;
    let web = addr(&server, "web").await;
    server
        .dry_run(parse(&format!("{WEB}{API}")))
        .await
        .expect("dry run");
    assert_eq!(server.snapshot().version, 1);
    assert_eq!(server.listeners().await.len(), 1);
    assert_eq!(addr(&server, "web").await, web);
    assert_eq!(
        recorder.lines(),
        ["prepare web", "commit web", "prepare api,web"]
    );

    let refused = "[listeners.refused]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"http\"\n";
    let error = server.dry_run(parse(&format!("{WEB}{refused}"))).await;
    assert!(
        matches!(&error, Err(ApplyError::Config(ConfigError::Invalid(issues))) if issues[0].path == "listeners.refused"),
        "{error:?}"
    );
    let blocker = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let taken = blocker.local_addr().expect("local address");
    let api = format!("[listeners.api]\nlisten = [\"{taken}\"]\nprotocol = \"http\"\n");
    let error = server.dry_run(parse(&format!("{WEB}{api}"))).await;
    assert!(
        matches!(&error, Err(ApplyError::Bind { addr, .. }) if *addr == taken),
        "{error:?}"
    );
    assert_eq!(server.snapshot().version, 1);
    assert_eq!(recorder.lines().len(), 4);
}

/// Applying the configuration in effect again prepares the engines again and leaves unchanged
/// listeners alone. A change committed while it waits is what it applies, not the older one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reapplies_the_newest_configuration() {
    let recorder = Recorder::default();
    let server = Arc::new(start_recorded(WEB, &recorder).await);
    let web = addr(&server, "web").await;
    let snapshot = server.reapply().await.expect("reapply");
    assert_eq!(snapshot.version, 2);
    assert_eq!(addr(&server, "web").await, web);

    let prepared = server
        .prepare(parse(&format!("{WEB}{API}")))
        .await
        .expect("prepare");
    let waiting = tokio::spawn({
        let server = server.clone();
        async move { server.reapply().await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    prepared.commit();
    let snapshot = waiting.await.expect("join").expect("reapply");
    assert_eq!(snapshot.config.listeners.len(), 2);
    assert_eq!(
        recorder.lines(),
        [
            "prepare web",
            "commit web",
            "prepare web",
            "commit web",
            "prepare api,web",
            "commit api,web",
            "prepare api,web",
            "commit api,web",
        ]
    );
}

/// The connections of trusted proxies tell the client in a PROXY protocol header, of either
/// version, or speak for the proxy itself; without a header they are closed. The access rules
/// go by the client that is told.
#[tokio::test]
async fn reads_client_addresses_from_trusted_proxies() {
    let (server, _) = start(
        r#"
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        trusted_proxies = ["127.0.0.1"]
        proxy_protocol = true
        access = { deny = ["192.0.2.66"] }
        "#,
    )
    .await;
    let web = addr(&server, "web").await;
    let mut client = Client::connect(web).await;
    client
        .send(b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n")
        .await;
    assert_eq!(
        client.ask("who").await.as_deref(),
        Some("192.0.2.1:56324 127.0.0.1")
    );
    assert_eq!(client.ask("hi").await.as_deref(), Some("1 false hi"));

    let mut client = Client::connect(web).await;
    let mut header = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c".to_vec();
    header.extend([192, 0, 2, 2, 198, 51, 100, 1, 0x10, 0x00, 0x01, 0xBB]);
    client.send(&header).await;
    assert_eq!(
        client.ask("who").await.as_deref(),
        Some("192.0.2.2:4096 127.0.0.1")
    );

    // A health check of the proxy itself.
    let mut client = Client::connect(web).await;
    client.send(b"\r\n\r\n\0\r\nQUIT\n\x20\x00\0\0").await;
    let who = client.ask("who").await.expect("answer");
    assert!(
        who.starts_with("127.0.0.1:") && who.ends_with(" -"),
        "{who}"
    );

    let mut client = Client::connect(web).await;
    assert_eq!(client.ask("no header").await, None);
    let mut client = Client::connect(web).await;
    client
        .send(b"PROXY TCP4 192.0.2.66 198.51.100.1 56324 443\r\n")
        .await;
    assert_eq!(client.ask("refused").await, None);
}

/// Addresses that are not trusted go without a header, and one they send is part of the
/// connection: it changes nothing about who they are.
#[tokio::test]
async fn takes_other_addresses_for_the_client() {
    let (server, _) = start(
        r#"
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        trusted_proxies = ["10.0.0.0/8"]
        proxy_protocol = true
        "#,
    )
    .await;
    let mut client = Client::connect(addr(&server, "web").await).await;
    let answer = client
        .ask("PROXY TCP4 192.0.2.1 198.51.100.1 56324 443")
        .await;
    assert_eq!(
        answer.as_deref(),
        Some("1 false PROXY TCP4 192.0.2.1 198.51.100.1 56324 443")
    );
    let who = client.ask("who").await.expect("answer");
    assert!(
        who.starts_with("127.0.0.1:") && who.ends_with(" -"),
        "{who}"
    );
}

/// Connections from addresses that the rules refuse are closed, and a change of the rules takes
/// effect on the next connection.
#[tokio::test]
async fn refuses_addresses_by_the_access_rules() {
    let port = free_port();
    let listener = |rules: &str| {
        format!(
            "[listeners.web]\nlisten = [\"127.0.0.1:{port}\"]\nprotocol = \"http\"\naccess = {rules}\n"
        )
    };
    let (server, _) = start(&listener("{ deny = [\"127.0.0.0/8\"] }")).await;
    let web = addr(&server, "web").await;
    assert_eq!(Client::connect(web).await.ask("hi").await, None);
    server
        .apply(parse(&listener("{ allow = [\"10.0.0.0/8\"] }")))
        .await
        .expect("apply");
    assert_eq!(Client::connect(web).await.ask("hi").await, None);
    server
        .apply(parse(&listener("{ allow = [\"127.0.0.1\"] }")))
        .await
        .expect("apply");
    let mut client = Client::connect(web).await;
    assert_eq!(client.ask("hi").await.as_deref(), Some("3 false hi"));
}

/// Listeners have only so many connections at once; the ones beyond are closed right away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closes_connections_beyond_the_limit() {
    let (server, _) = start(&format!("{WEB}max_connections = 1\n")).await;
    let web = addr(&server, "web").await;
    let mut first = Client::connect(web).await;
    assert_eq!(first.ask("one").await.as_deref(), Some("1 false one"));
    assert_eq!(Client::connect(web).await.ask("two").await, None);
    drop(first);
    // The place is free once the server has seen the client leave.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Client::connect(web).await.ask("three").await.is_none() {
        assert!(Instant::now() < deadline, "the place is not given back");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Whatever a listener speaks, small writes do not wait on its connections, and the system notices
/// when a client is gone without a word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn looks_after_connections() {
    let mut services = Services::new();
    services.register(Protocol::Http, Inspector);
    let server = Server::start(Handle::current(), services, parse(WEB)).await;
    let server = server.expect("start");
    let web = addr(&server, "web").await;
    let facts = Client::connect(web).await.lines.next_line().await;
    assert_eq!(facts.expect("read").as_deref(), Some("(true, true, 60s)"));
}

/// Listeners serve connections that others have accepted like their own: by their own rules and
/// limits, with the service that they have at the time, and until that ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_connections_of_other_listeners() {
    let port = free_port();
    let front = format!(
        "[listeners.front]\nlisten = [\"127.0.0.1:{port}\"]\nprotocol = \"socks5\"\nproxy = {{ auth = false }}\n"
    );
    let with = |web: &str| parse(&format!("{front}{web}"));
    let mut services = Services::new();
    services.register(Protocol::Http, EchoFactory::default());
    let passer = Passer {
        handover: services.handover().clone(),
        lost: Arc::default(),
    };
    services.register(Protocol::Socks5, passer.clone());
    let limited = format!("{WEB}max_connections = 1\n");
    let server = Server::start(Handle::current(), services, with(&limited)).await;
    let server = server.expect("start");
    let front = addr(&server, "front").await;

    let mut first = Client::connect(front).await;
    let who = first.ask("who").await.expect("an answer");
    assert!(
        who.starts_with("127.0.0.1:") && who.ends_with(" -"),
        "{who}"
    );
    assert_eq!(first.ask("one").await.as_deref(), Some("1 false one"));
    assert_eq!(Client::connect(front).await.ask("two").await, None);

    // The service has changed, and the one before keeps what it has.
    server.apply(with(WEB)).await.expect("apply");
    assert_eq!(first.ask("three").await.as_deref(), Some("1 true three"));
    let mut second = Client::connect(front).await;
    assert_eq!(second.ask("four").await.as_deref(), Some("2 false four"));
    let closed = format!("{WEB}access = {{ deny = [\"127.0.0.1\"] }}\n");
    server.apply(with(&closed)).await.expect("apply");
    assert_eq!(Client::connect(front).await.ask("five").await, None);
    assert_eq!(passer.lost.load(Ordering::SeqCst), 0);

    server.apply(with("")).await.expect("apply");
    assert_eq!(Client::connect(front).await.ask("six").await, None);
    // The client may know a moment before.
    let deadline = Instant::now() + Duration::from_secs(5);
    while passer.lost.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "nobody says that it is lost");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(second.ask("seven").await.as_deref(), Some("2 true seven"));
}
