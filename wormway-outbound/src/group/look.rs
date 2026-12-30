//! Looks at the members of a group: whether something can be fetched through them, and how long
//! that takes.

use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use wormway_core::config::CheckUrl;
use wormway_dns::Resolver;
use wormway_protocols::Destination;
use wormway_runtime::Stream;

use super::{Group, Member};
use crate::Outbound;
use crate::addresses::Addresses;
use crate::trail::Trail;

/// How many members are looked at at a time.
const AT_ONCE: usize = 32;
/// How long members that do not work are left alone, unless all of them are looked at before.
const AGAIN: Duration = Duration::from_secs(30);
/// How long there is between two looks at least, however much goes wrong, unless they are to be
/// more frequent.
const PAUSE: Duration = Duration::from_secs(5);
/// The most bytes that the first line of an answer may have.
const MAX_LINE: usize = 1024;

/// What was found out about a member.
pub(super) struct Look {
    /// When that was.
    pub(super) at: SystemTime,
    /// How long it took to get an answer, or why there was none.
    pub(super) result: Result<Duration, String>,
}

/// What is fetched through the members of a group.
pub(crate) struct Fetch {
    /// Its address.
    pub(crate) url: CheckUrl,
    /// Whether nobody has asked for that in particular. The machines at the other end of a tunnel
    /// need not get there.
    pub(crate) is_usual: bool,
    /// The server that has it.
    pub(crate) server: Destination,
    /// Makes the TLS handshake with it, for the name that its certificate has to have.
    pub(crate) tls: Option<(TlsConnector, ServerName<'static>)>,
    /// How often that is done.
    pub(crate) interval: Duration,
    /// How long it may take.
    pub(crate) limit: Duration,
    /// Looks up names for members that go straight there.
    pub(crate) resolver: Resolver,
}

impl Fetch {
    /// Whether what has come of the `other` one means the same.
    pub(super) fn is_like(&self, other: &Self) -> bool {
        (&self.url, self.limit) == (&other.url, other.limit)
    }

    /// Returns how long it takes to get an answer through `outbound`, from when it is asked for a
    /// connection on, or why there is none that will do.
    async fn through(&self, outbound: &Outbound) -> Result<Duration, String> {
        let began = Instant::now();
        let status = timeout(self.limit, self.ask(outbound)).await;
        let status = status.map_err(|_| "no answer in time".to_owned())??;
        match status {
            200..400 => Ok(began.elapsed()),
            _ => Err(format!("the answer has status {status}")),
        }
    }

    /// Returns the status of the answer that there is through `outbound`.
    async fn ask(&self, outbound: &Outbound) -> Result<u16, String> {
        let addresses = Addresses::new(&self.resolver, &self.server.host);
        let trail = Trail::default();
        let connecting = outbound.connect(&self.server, &addresses, &trail);
        let connected = connecting.await.map_err(|error| error.detail)?;
        let exchange = async {
            let mut stream = match &self.tls {
                Some((connector, name)) => {
                    let connecting = connector.connect(name.clone(), connected.stream);
                    Stream::boxed(connecting.await?)
                }
                None => connected.stream,
            };
            let request = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                self.url.target,
                self.url.authority()
            );
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;
            let mut line = Vec::new();
            let mut ahead = [0; 256];
            while line.len() < MAX_LINE && !line.contains(&b'\n') {
                match stream.read(&mut ahead).await? {
                    0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                    count => line.extend_from_slice(&ahead[..count]),
                }
            }
            Ok::<_, std::io::Error>(status(&line))
        };
        let status = exchange.await.map_err(|error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof => {
                "the connection ended without an answer".to_owned()
            }
            _ => error.to_string(),
        })?;
        status.ok_or_else(|| "the answer is not HTTP/1.1".to_owned())
    }
}

/// Returns the status in the first `line` of an answer, if it has one.
fn status(line: &[u8]) -> Option<u16> {
    let status = line.strip_prefix(b"HTTP/1.")?.get(2..5)?;
    str::from_utf8(status).ok()?.parse().ok()
}

/// What has the members of a group looked at, for as long as this is there.
pub(super) struct Watch(Arc<Signals>);

/// What there is to know between two looks.
#[derive(Default)]
struct Signals {
    /// Something goes through the group.
    used: Notify,
    /// A member does not work after all.
    failed: Notify,
    /// The group is gone.
    gone: Notify,
}

impl Watch {
    /// Takes note that somebody needs to know how the members are doing.
    pub(super) fn note_use(&self) {
        self.0.used.notify_one();
    }

    /// Takes note that one of them does not work, which nobody knew.
    pub(super) fn note_failure(&self) {
        self.0.failed.notify_one();
    }
}

impl Drop for Watch {
    /// Ends the looks.
    fn drop(&mut self) {
        self.0.gone.notify_one();
    }
}

impl Group {
    /// Has the members looked at from now on: at once, and then for as long as something goes
    /// through the group.
    pub(crate) fn start(self: &Arc<Self>) {
        self.watch.get_or_init(|| {
            let signals = Arc::new(Signals::default());
            tokio::spawn(watch(Arc::downgrade(self), signals.clone()));
            Watch(signals)
        });
    }

    /// Looks at the members, all of them at the same time if they are not too many: at every one,
    /// or only at those that do not seem to work.
    pub(crate) async fn look(&self, every: bool) {
        let places = Arc::new(Semaphore::new(AT_ONCE));
        let mut looks = JoinSet::new();
        let members = self.members.iter().enumerate();
        let members = members.filter(|(_, member)| member.presence().is_none());
        for (index, member) in members.filter(|(_, member)| every || !member.works()) {
            let (places, fetch) = (places.clone(), self.fetch.clone());
            let outbound = member.outbound.clone();
            looks.spawn(async move {
                let _place = places.acquire().await;
                (index, fetch.through(&outbound).await)
            });
        }
        while let Some(looked) = looks.join_next().await {
            let Ok((index, result)) = looked else {
                continue;
            };
            let member = &self.members[index];
            if result.is_ok() {
                member.outbound.recover();
            }
            let at = SystemTime::now();
            member.look.store(Some(Arc::new(Look { at, result })));
            // The first one to answer is the fastest for now.
            self.settle();
        }
        self.settle();
    }
}

/// Looks at the members of `group` until it is gone, as `signals` tell.
async fn watch(group: Weak<Group>, signals: Arc<Signals>) {
    let mut next = Instant::now();
    loop {
        let began = Instant::now();
        let Some(current) = group.upgrade() else {
            return;
        };
        let every = began >= next;
        if every {
            next = began + current.fetch.interval;
        }
        current.look(every).await;
        let least = PAUSE.min(current.fetch.interval);
        let left = next.saturating_duration_since(Instant::now());
        let is_well = current.members.iter().all(Member::works);
        let pause = if is_well { left } else { left.min(AGAIN) };
        drop(current);
        let used = async {
            sleep(pause).await;
            signals.used.notified().await;
        };
        let failed = async {
            signals.failed.notified().await;
            sleep_until(began + least).await;
        };
        tokio::select! {
            () = used => {}
            () = failed => {}
            () = signals.gone.notified() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use rcgen::CertifiedKey;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use wormway_core::config::{DnsSettings, GroupPick};
    use wormway_runtime::MemberState;
    use wormway_tls::{ClientSettings, client_config, provider};

    use super::*;
    use crate::Way;

    /// How often groups are looked at here.
    const INTERVAL: Duration = Duration::from_millis(200);

    /// A web server for groups to fetch something from.
    struct Site {
        /// Where it is.
        address: String,
        /// How many requests there were.
        requests: Arc<AtomicUsize>,
        /// Whether it has something for them.
        is_well: Arc<AtomicBool>,
    }

    impl Site {
        /// Starts one that gives `answer` to requests, or nothing at all to those that it does not
        /// expect, and speaks TLS with `acceptor` if there is one.
        async fn new(answer: &'static str, acceptor: Option<TlsAcceptor>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let site = Self {
                address: listener.local_addr().unwrap().to_string(),
                requests: Arc::default(),
                is_well: Arc::new(AtomicBool::new(true)),
            };
            let (requests, is_well) = (site.requests.clone(), site.is_well.clone());
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let mut stream = match &acceptor {
                        Some(acceptor) => Stream::boxed(acceptor.accept(stream).await.unwrap()),
                        None => stream.into(),
                    };
                    requests.fetch_add(1, Ordering::Relaxed);
                    if !is_well.load(Ordering::Relaxed) {
                        continue;
                    }
                    let mut request = vec![0; 256];
                    let count = stream.read(&mut request).await.unwrap();
                    let request = String::from_utf8(request[..count].to_vec()).unwrap();
                    assert!(
                        request.starts_with("GET /up?x HTTP/1.1\r\nHost: "),
                        "{request}"
                    );
                    assert!(
                        request.ends_with("\r\nConnection: close\r\n\r\n"),
                        "{request}"
                    );
                    if answer.is_empty() {
                        // Until the other side has had enough.
                        let _ = stream.read(&mut [0]).await;
                    }
                    // In pieces, as they may come.
                    for piece in answer.as_bytes().chunks(5) {
                        let _ = stream.write_all(piece).await;
                        let _ = stream.flush().await;
                    }
                }
            });
            site
        }

        /// Returns how many requests there were.
        fn requests(&self) -> usize {
            self.requests.load(Ordering::Relaxed)
        }

        /// Fetches something from it over HTTP, or over HTTPS with `tls`.
        fn fetch(&self, tls: Option<(TlsConnector, ServerName<'static>)>) -> Fetch {
            let scheme = if tls.is_some() { "https" } else { "http" };
            let url = format!("{scheme}://{}/up?x", self.address);
            Fetch {
                url: url.parse().unwrap(),
                is_usual: false,
                server: Destination::parse(&self.address).unwrap(),
                tls,
                interval: INTERVAL,
                limit: INTERVAL,
                resolver: Resolver::new(DnsSettings::default()),
            }
        }
    }

    /// The outbound that goes straight to destinations.
    fn straight() -> Arc<Outbound> {
        let way = Way::Direct(Arc::default());
        Arc::new(Outbound::new("own".parse().unwrap(), way))
    }

    /// Only an answer that says that all is well will do, over TLS too.
    #[tokio::test]
    async fn wants_a_good_answer() {
        for (answer, expected) in [
            ("HTTP/1.1 204 No Content\r\n\r\n", ""),
            ("HTTP/1.0 302 Found\r\nLocation: /\r\n\r\n", ""),
            ("HTTP/1.1 200\n", ""),
            (
                "HTTP/1.1 404 Not Found\r\n\r\n",
                "the answer has status 404",
            ),
            ("HTTP/1.1 503 No\r\n\r\n", "the answer has status 503"),
            ("SSH-2.0-Server\r\n", "the answer is not HTTP/1.1"),
            ("HTTP/1.1", "the connection ended without an answer"),
            ("", "no answer in time"),
        ] {
            let site = Site::new(answer, None).await;
            let began = Instant::now();
            let result = site.fetch(None).through(&straight()).await;
            assert!(began.elapsed() < INTERVAL * 10, "{answer}");
            assert_eq!(
                result.clone().err().unwrap_or_default(),
                expected,
                "{answer}"
            );
            assert!(result.is_err() || result.unwrap() < INTERVAL);
        }
        let CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(["site.test".to_owned()]).unwrap();
        let server = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                signing_key.serialize_der().try_into().unwrap(),
            );
        let acceptor = TlsAcceptor::from(Arc::new(server.unwrap()));
        let site = Site::new("HTTP/1.1 200 OK\r\n\r\n", Some(acceptor)).await;
        let client = client_config(&ClientSettings {
            authorities: Some(vec![cert.der().clone()]),
            ..ClientSettings::default()
        });
        let connector = TlsConnector::from(client.unwrap());
        let name = ServerName::try_from("site.test").unwrap();
        let result = site
            .fetch(Some((connector, name)))
            .through(&straight())
            .await;
        assert!(result.is_ok(), "{result:?}");
    }

    /// Members are looked at when the group takes effect, then as often as it is told, for as long
    /// as something goes through the group, and soon after one has failed.
    #[tokio::test]
    async fn looks_as_long_as_there_is_use() {
        let site = Site::new("HTTP/1.1 204 No Content\r\n\r\n", None).await;
        let member = straight();
        let fetch = Arc::new(site.fetch(None));
        let group = Group::new(vec![member.clone()], GroupPick::First, fetch, None);
        let group = Arc::new(group);
        let state = || group.report()[0].state.clone();
        assert_eq!(state(), MemberState::Unknown);
        // Nobody has asked for it yet.
        group.note_use();
        group.start();
        group.start();
        let long = INTERVAL * 5 / 2;
        sleep(long).await;
        assert_eq!(site.requests(), 1);
        assert!(matches!(state(), MemberState::Up(_)));

        group.note_use();
        sleep(INTERVAL / 2).await;
        assert_eq!(site.requests(), 2, "it was due");
        let began = Instant::now();
        for _ in 0..10 {
            group.note_use();
            sleep(INTERVAL / 4).await;
        }
        let some = site.requests();
        // One for each time that it was due since then, which is twice unless this took longer.
        let due = began.elapsed().as_millis() / INTERVAL.as_millis();
        assert!(some >= 3 && some as u128 <= 3 + due, "{some}, {due}");
        sleep(INTERVAL * 3 / 2).await;

        // It does not work for somebody, but it does for the group.
        let before = site.requests();
        member.fail();
        assert!(matches!(state(), MemberState::Down(_)));
        group.note_use();
        sleep(INTERVAL * 3 / 2).await;
        assert!(matches!(state(), MemberState::Up(_)));
        assert!(site.requests() > before);

        site.is_well.store(false, Ordering::Relaxed);
        for _ in 0..8 {
            group.note_use();
            sleep(INTERVAL / 4).await;
        }
        assert!(matches!(state(), MemberState::Down(_)));
        site.is_well.store(true, Ordering::Relaxed);
        group.look(false).await;
        assert!(matches!(state(), MemberState::Up(_)));

        // Nobody looks for a group that is gone, or waits for it to be used.
        sleep(long).await;
        let last = site.requests();
        let signals = Arc::downgrade(&group.watch.get().unwrap().0);
        drop(group);
        sleep(INTERVAL / 2).await;
        assert!(signals.upgrade().is_none());
        assert_eq!(site.requests(), last);
    }
}
