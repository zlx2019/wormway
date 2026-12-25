//! Integration tests of groups of outbounds: which of several other proxies connections and
//! datagrams go through, and what happens when one of them does not work any longer.

mod common;
#[path = "common/datagrams.rs"]
mod datagrams;
#[path = "../../wormway-gateway/tests/common/log_file.rs"]
mod log_file;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use wormway_protocols::address::{read, split_datagram};
use wormway_runtime::{MemberReport, MemberState, Server};
use wormway_testing::closed_port;

use crate::common::{LIMIT, addr, apply, connect, echo, exchange, serve, start};
use crate::datagrams::{Client, mirror, named, written};
use crate::log_file::LogFile;

/// How long [`SLOW`] takes to answer, longer than a member has to itself.
const LONG: Duration = Duration::from_millis(2500);
/// The name of destinations that take long to answer, whoever asks.
const SLOW: &str = "slow.test";

/// Another proxy, which speaks SOCKS5 and behaves as it is told.
struct Far {
    /// Where it is.
    address: SocketAddr,
    /// How it behaves.
    state: Arc<State>,
}

/// How a [`Far`] behaves.
#[derive(Default)]
struct State {
    /// Whether nothing comes from it any longer.
    is_silent: AtomicBool,
    /// Whether it closes every connection.
    hangs_up: AtomicBool,
    /// Whether it takes connections only.
    refuses_datagrams: AtomicBool,
    /// How often it was asked to pass datagrams on.
    associations: AtomicUsize,
    /// How long it takes to connect, in milliseconds.
    delay: AtomicU64,
}

impl State {
    /// Waits for ever if nothing comes from the proxy any longer.
    async fn speak(&self) {
        if self.is_silent.load(Ordering::Relaxed) {
            std::future::pending().await
        }
    }

    /// Does what a client asks for on `stream`, until it is gone.
    async fn serve(&self, mut stream: TcpStream) -> io::Result<()> {
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await?;
        if self.hangs_up.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.speak().await;
        stream.write_all(&[5, 0]).await?;
        let mut request = vec![0; 512];
        let count = stream.read(&mut request).await?;
        self.speak().await;
        let refuse = async |mut stream: TcpStream, reply| {
            stream.write_all(&[5, reply, 0, 1, 0, 0, 0, 0, 0, 0]).await
        };
        if request[1] == 3 {
            self.associations.fetch_add(1, Ordering::Relaxed);
            if self.refuses_datagrams.load(Ordering::Relaxed) {
                return refuse(stream, 7).await;
            }
            let port = UdpSocket::bind("127.0.0.1:0").await?;
            let address = written(port.local_addr()?);
            stream
                .write_all(&[&[5, 0, 0], &address[..]].concat())
                .await?;
            return tokio::select! {
                passed = self.pass(port) => passed,
                gone = stream.read_u8() => gone.map(drop),
            };
        }
        let to = read(&request[3..count]).expect("a destination");
        let is_slow = to.to_string().starts_with(SLOW);
        let delay = Duration::from_millis(self.delay.load(Ordering::Relaxed));
        tokio::time::sleep(if is_slow { LONG } else { delay }).await;
        // All names are those of this machine.
        let Ok(mut there) = TcpStream::connect(("127.0.0.1", to.port)).await else {
            return refuse(stream, 5).await;
        };
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        copy_bidirectional(&mut stream, &mut there).await.map(drop)
    }

    /// Passes the datagrams on that a client sends to `port`, and the answers back.
    async fn pass(&self, port: UdpSocket) -> io::Result<()> {
        let out = UdpSocket::bind("127.0.0.1:0").await?;
        let (mut there, mut back) = (vec![0; 2048], vec![0; 2048]);
        let mut client = None;
        loop {
            tokio::select! {
                received = port.recv_from(&mut there) => {
                    let (count, from) = received?;
                    client = Some(from);
                    self.speak().await;
                    let (to, payload) = split_datagram(&there[..count]).expect("a destination");
                    let to = read(to).expect("a destination").port;
                    out.send_to(payload, ("127.0.0.1", to)).await?;
                }
                received = out.recv_from(&mut back) => {
                    let (count, from) = received?;
                    self.speak().await;
                    let answer = [&[0; 3][..], &written(from), &back[..count]].concat();
                    port.send_to(&answer, client.expect("a client")).await?;
                }
            }
        }
    }
}

impl Far {
    /// Starts one that takes `delay` milliseconds to connect.
    async fn new(delay: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("local address");
        let state = Arc::new(State::default());
        state.delay.store(delay, Ordering::Relaxed);
        let far = Self {
            address,
            state: state.clone(),
        };
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = state.clone();
                tokio::spawn(async move { state.serve(stream).await });
            }
        });
        far
    }

    /// Has nothing come from it any longer, or has it work again.
    fn silence(&self, is_silent: bool) {
        self.state.is_silent.store(is_silent, Ordering::Relaxed);
    }
}

/// A proxy that sends everything through the group `auto`, which goes by `pick` and has `members`:
/// SOCKS5 proxies with their name and address, and `direct` if it has none.
async fn listener(pick: &str, members: &[(&str, Option<SocketAddr>)]) -> String {
    let url = serve(axum::Router::new().fallback(|| async { StatusCode::NO_CONTENT })).await;
    let names: Vec<_> = members
        .iter()
        .map(|(name, _)| format!("\"{name}\""))
        .collect();
    let outbounds = members.iter().filter_map(|(name, address)| {
        let address = address.as_ref()?;
        Some(format!(
            "[outbounds.{name}]\nprotocol = \"socks5\"\naddress = \"{address}\"\n"
        ))
    });
    format!(
        "[listeners.near]\nlisten = [\"127.0.0.1:0\"]\nprotocol = \"socks5\"\n\
         proxy = {{ auth = false, idle_timeout = \"1s\" }}\n\
         [rules.away]\noutbound = \"auto\"\n{}[outbounds.auto]\nprotocol = \"group\"\n\
         group = {{ members = [{}], pick = \"{pick}\", url = \"http://site.test:{}/\", \
         interval = \"1s\", timeout = \"1s\" }}\n",
        outbounds.collect::<String>(),
        names.join(", "),
        url.port()
    )
}

/// Asks the proxy of `server` for a connection to `to`, and returns it with the reply.
async fn ask(server: &Server, to: &[u8]) -> (TcpStream, u8) {
    let mut stream = connect(addr(server, "near").await).await;
    assert_eq!(exchange(&mut stream, &[5, 1, 0], 2).await, [5, 0]);
    let request = [&[5, 1, 0], to].concat();
    let reply = exchange(&mut stream, &request, 10).await;
    (stream, reply[1])
}

/// Connects to `to`, which sends back what it gets, and returns how long that took.
async fn visit(server: &Server, to: SocketAddr) -> Duration {
    let began = Instant::now();
    let (mut stream, reply) = ask(server, &written(to)).await;
    assert_eq!(reply, 0);
    assert_eq!(exchange(&mut stream, b"ping", 4).await, b"ping");
    began.elapsed()
}

/// Returns the members of the group as they are doing, once `are_there` says that they are where
/// they should be.
async fn wait(server: &Server, are_there: impl Fn(&[MemberReport]) -> bool) -> Vec<MemberReport> {
    let deadline = Instant::now() + LIMIT;
    loop {
        let mut groups = server.groups();
        assert_eq!(groups.len(), 1);
        let members = groups.remove(0).members;
        if are_there(&members) {
            return members;
        }
        assert!(Instant::now() < deadline, "{members:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Whether every one of `members` has answered the last time.
fn are_up(members: &[MemberReport]) -> bool {
    let mut members = members.iter();
    members.all(|member| matches!(member.state, MemberState::Up(_)))
}

/// Returns what the `lines` of the access log have for `field`.
fn field(lines: &[Value], field: &str) -> Vec<Value> {
    lines.iter().map(|line| line[field].clone()).collect()
}

/// Everything goes through the fastest member. When it falls silent, the next connection takes a
/// moment longer, and those after it know better, until it is back.
#[tokio::test]
async fn takes_the_fastest_that_works() {
    let (slow, fast) = (Far::new(300).await, Far::new(0).await);
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let members = [("slow", Some(slow.address)), ("fast", Some(fast.address))];
    let text = listener("fastest", &members).await;
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let echo = echo().await;
    let members = wait(&server, are_up).await;
    let picked: Vec<_> = members.iter().map(|member| member.is_picked).collect();
    assert_eq!(picked, [false, true]);
    assert!(matches!(members[0].state, MemberState::Up(time) if time.as_millis() >= 300));
    assert!(members.iter().all(|member| member.checked.is_some()));
    visit(&server, echo).await;

    fast.silence(true);
    let waited = visit(&server, echo).await;
    assert!(waited > Duration::from_millis(2200), "{waited:?}");
    let next = visit(&server, echo).await;
    assert!(next < Duration::from_millis(1500), "{next:?}");
    let members = wait(&server, |members| !are_up(members)).await;
    assert!(members[0].is_picked && matches!(members[1].state, MemberState::Down(_)));

    fast.silence(false);
    let deadline = Instant::now() + LIMIT;
    let mut visits = 0;
    while !server.groups()[0].members[1].is_picked {
        assert!(Instant::now() < deadline);
        visit(&server, echo).await;
        visits += 1;
    }
    visit(&server, echo).await;
    let lines = file.lines(visits + 4).await;
    let through = field(&lines, "upstream");
    assert_eq!(through[..3], ["fast", "slow", "slow"]);
    assert_eq!(through.last(), Some(&"fast".into()));
    assert!(
        lines.iter().all(|line| line["error"].is_null()),
        "{lines:?}"
    );
    assert!(field(&lines, "route").iter().all(|route| *route == "away"));
}

/// Members that have failed or were too late are left alone at once, long before the next look is
/// due. Somebody looks at them soon after that, so that they are not left alone for longer than it
/// takes.
#[tokio::test]
async fn remembers_who_has_failed() {
    let fars = [Far::new(0).await, Far::new(0).await, Far::new(0).await];
    let dir = tempfile::tempdir().expect("directory");
    let names = ["one", "two", "three"].into_iter();
    let members: Vec<_> = names
        .zip(fars.iter().map(|far| Some(far.address)))
        .collect();
    let text = listener("first", &members).await;
    let text = text.replace("interval = \"1s\"", "interval = \"1h\"");
    let server = start(&text, dir.path(), None).await;
    wait(&server, are_up).await;
    let echo = echo().await;
    let [one, two, _] = &fars;
    one.state.hangs_up.store(true, Ordering::Relaxed);
    let waited = visit(&server, echo).await;
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    let failed = "a connection has failed since the last look".to_owned();
    let members = wait(&server, |_| true).await;
    assert_eq!(members[0].state, MemberState::Down(failed.clone()));
    assert!(members[1].is_picked);

    two.silence(true);
    let waited = visit(&server, echo).await;
    assert!(waited >= Duration::from_secs(2), "{waited:?}");
    let next = visit(&server, echo).await;
    assert!(next < Duration::from_secs(1), "{next:?}");
    let members = wait(&server, |_| true).await;
    assert_eq!(members[1].state, MemberState::Down(failed));
    assert!(members[2].is_picked);

    one.state.hangs_up.store(false, Ordering::Relaxed);
    two.silence(false);
    let deadline = Instant::now() + LIMIT;
    while !are_up(&server.groups()[0].members) {
        assert!(Instant::now() < deadline);
        visit(&server, echo).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A member that is not there costs nobody anything as long as there is another one. When there is
/// none, the logs know about each of them.
#[tokio::test]
async fn goes_on_to_the_next() {
    let (far, nobody) = (Far::new(0).await, closed_port());
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let members = [("gone", Some(nobody)), ("far", Some(far.address))];
    let text = listener("first", &members).await;
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let echo = echo().await;
    let waited = visit(&server, echo).await;
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    let members = [("gone", Some(nobody)), ("lost", Some(nobody))];
    let text = listener("first", &members).await;
    apply(&server, &text).await;
    let (_, reply) = ask(&server, &written(echo)).await;
    assert_eq!(reply, 1, "general failure");
    let lines = file.lines(2).await;
    assert_eq!(field(&lines, "upstream"), ["far", "auto"]);
    assert_eq!(field(&lines, "status"), [200, 502]);
    let error = lines[1]["error"].as_str().expect("why").to_owned();
    let (start, rest) = error.split_once("; ").expect("two problems");
    assert!(start.starts_with(&format!(
        "outbound \"auto\": outbound \"gone\": cannot reach the proxy {nobody}: "
    )));
    assert!(
        rest.starts_with("outbound \"lost\": cannot reach the proxy "),
        "{error}"
    );
}

/// What is up to the destination is not held against the members: neither that it does not take the
/// connection, nor that it takes its time.
#[tokio::test]
async fn knows_whose_fault_it_is() {
    let (one, two) = (Far::new(0).await, Far::new(0).await);
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let members = [("one", Some(one.address)), ("two", Some(two.address))];
    let text = listener("first", &members).await;
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    wait(&server, are_up).await;
    let nobody = closed_port();
    let (_, reply) = ask(&server, &written(nobody)).await;
    assert_eq!(reply, 5, "connection refused");
    let began = Instant::now();
    let (_, reply) = ask(&server, &named(SLOW, echo().await.port())).await;
    assert_eq!(reply, 0);
    assert!((LONG..LONG * 3 / 2).contains(&began.elapsed()));
    let members = wait(&server, |_| true).await;
    assert!(are_up(&members) && members[0].is_picked, "{members:?}");
    let lines = file.lines(2).await;
    assert_eq!(field(&lines, "upstream"), ["auto", "one"]);
    let refused = "outbound \"auto\": outbound \"one\": the proxy says: connection refused";
    assert_eq!(field(&lines, "error"), [refused.into(), Value::Null]);
}

/// A group may go straight to destinations too, but only where its clients may go by themselves.
#[tokio::test]
async fn keeps_clients_on_the_internet() {
    let nobody = closed_port();
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let members = [("gone", Some(nobody)), ("direct", None)];
    let text = listener("first", &members).await;
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let echo = echo().await;
    for to in [written(echo), named("site.test", echo.port())] {
        let (_, reply) = ask(&server, &to).await;
        assert_eq!(reply, 2, "not allowed");
    }
    let open = text.replace("auth = false", "auth = false, private_networks = true");
    apply(&server, &open).await;
    let (mut stream, reply) = ask(&server, &named("site.test", echo.port())).await;
    assert_eq!(reply, 0);
    assert_eq!(exchange(&mut stream, b"ping", 4).await, b"ping");
    drop(stream);
    let (_, reply) = ask(&server, &named("nowhere.test", echo.port())).await;
    assert_eq!(reply, 4, "host unreachable");
    let lines = file.lines(4).await;
    assert_eq!(field(&lines, "status"), [403, 403, 200, 502]);
    assert_eq!(
        field(&lines, "upstream"),
        ["auto", "auto", "direct", "auto"]
    );
    assert_eq!(lines[0]["error"], "the destination is not on the internet");
    assert_eq!(lines[2]["target"], echo.to_string());
}

/// Datagrams go through a member that takes them. If it does not do so after all, another one is
/// chosen before they get lost.
#[tokio::test]
async fn sends_datagrams_through_members_that_take_them() {
    let (one, two) = (Far::new(0).await, Far::new(0).await);
    one.state.refuses_datagrams.store(true, Ordering::Relaxed);
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let members = [
        ("gone", Some(closed_port())),
        ("one", Some(one.address)),
        ("two", Some(two.address)),
    ];
    let text = listener("first", &members).await;
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    let mirror = mirror("127.0.0.1:0").await;
    for _ in 0..2 {
        let client = Client::open(addr(&server, "near").await).await;
        client.ask(&written(mirror), mirror, b"hello").await;
    }
    let asked = one.state.associations.load(Ordering::Relaxed);
    assert_eq!(asked, 1, "it is known by now");
    // Connections are another matter.
    visit(&server, echo().await).await;
    let lines = file.lines(3).await;
    assert_eq!(field(&lines, "upstream"), ["two", "two", "one"]);
    assert_eq!(field(&lines, "status"), [200, 200, 200]);
}

/// Datagrams leave a member that has fallen silent once somebody has noticed, although the client
/// goes on with what it was doing.
#[tokio::test]
async fn moves_datagrams_to_another_member() {
    let (one, two) = (Far::new(0).await, Far::new(0).await);
    let dir = tempfile::tempdir().expect("directory");
    let file = LogFile::open(dir.path());
    let members = [("one", Some(one.address)), ("two", Some(two.address))];
    let text = listener("first", &members).await;
    let server = start(&text, dir.path(), Some(file.log.clone())).await;
    wait(&server, are_up).await;
    let mirror = mirror("127.0.0.1:0").await;
    let client = Client::open(addr(&server, "near").await).await;
    let to = written(mirror);
    let before = client.ask(&to, mirror, b"hello").await;
    // The client is all that keeps the looks going, for several of them.
    for _ in 0..25 {
        assert_eq!(client.ask(&to, mirror, b"hello").await, before);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    one.silence(true);
    let deadline = Instant::now() + LIMIT;
    let answer = loop {
        assert!(Instant::now() < deadline);
        client.send(&to, b"hello").await;
        if let Some(answer) = client.receive(Duration::from_millis(100)).await {
            break answer;
        }
    };
    let port = before.to_string();
    assert!(!answer[to.len()..].starts_with(port.as_bytes()));
    drop(client);
    let lines = file.lines(2).await;
    assert_eq!(field(&lines, "upstream"), ["one", "two"]);
    let left = "the next proxy does not work any longer, but another one does";
    assert_eq!(field(&lines, "error"), [left.into(), Value::Null]);
    // A client that comes now knows better from the start.
    let client = Client::open(addr(&server, "near").await).await;
    let began = Instant::now();
    client.ask(&to, mirror, b"hello").await;
    assert!(began.elapsed() < Duration::from_secs(1));
}

/// Somebody may have the members looked at whenever they want to know.
#[tokio::test]
async fn looks_on_request() {
    let far = Far::new(0).await;
    let dir = tempfile::tempdir().expect("directory");
    let members = [("far", Some(far.address)), ("direct", None)];
    let text = listener("round_robin", &members).await;
    let server = start(&text, dir.path(), None).await;
    wait(&server, are_up).await;
    far.silence(true);
    let name = "auto".parse().expect("a name");
    let looking = server.look_at_group(&name);
    let looked = tokio::time::timeout(LIMIT, looking).await.expect("in time");
    let looked = looked.expect("a group");
    assert_eq!(looked.name, name);
    let down = MemberState::Down("no answer in time".to_owned());
    assert_eq!(looked.members[0].state, down);
    assert!(matches!(looked.members[1].state, MemberState::Up(_)));
    let far = "far".parse().expect("a name");
    assert_eq!(server.look_at_group(&far).await, None);
}
