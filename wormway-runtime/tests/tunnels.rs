//! Integration tests of how `Server` runs the tunnels of a configuration, with services that only
//! write down what happens to them.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use wormway_core::config::{Config, Name, Tunnel};
use wormway_runtime::{
    ApplyError, BoxError, BoxFuture, Server, Services, Shutdown, TunnelFactory, TunnelService,
    TunnelState,
};

/// What has happened so far, in the order in which it did.
#[derive(Clone, Default)]
struct Diary(Arc<Mutex<Vec<String>>>);

impl Diary {
    /// Writes something down.
    fn note(&self, line: String) {
        self.0.lock().expect("a diary").push(line);
    }

    /// Returns what was written since the last time.
    fn read(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().expect("a diary"))
    }

    /// Waits until there are `count` lines, and returns them.
    async fn wait(&self, count: usize) -> Vec<String> {
        let waiting = async {
            while self.0.lock().expect("a diary").len() < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(10), waiting).await;
        waited.expect("in time");
        self.read()
    }
}

/// A tunnel that goes by its settings: with the name `stubborn` at the other end, it does not end
/// when it should, and there is none with the name `broken`.
struct Pretended {
    /// Its name, and where it leads.
    what: String,
    /// Whether it stays.
    is_stubborn: bool,
    /// Where it writes to.
    diary: Diary,
}

/// Writes down that a tunnel is gone, whatever has ended it.
struct Gone(String, Diary);

impl Drop for Gone {
    /// Does so.
    fn drop(&mut self) {
        self.1.note(format!("{} is gone", self.0));
    }
}

impl TunnelService for Pretended {
    /// Runs until it is told to end, or for ever.
    fn run(self: Arc<Self>, mut shutdown: Shutdown) -> BoxFuture<'static> {
        Box::pin(async move {
            self.diary.note(format!("{} runs", self.what));
            let _gone = Gone(self.what.clone(), self.diary.clone());
            let _ = shutdown.wait_for(|shutdown| *shutdown).await;
            if self.is_stubborn {
                std::future::pending::<()>().await;
            }
        })
    }

    /// Tells where it leads.
    fn state(&self) -> TunnelState {
        TunnelState::Down {
            since: std::time::UNIX_EPOCH,
            problem: self.what.clone(),
        }
    }
}

/// Builds them.
struct Pretends(Diary);

impl TunnelFactory for Pretends {
    /// Builds the one with this name and these settings.
    fn create(&self, name: &Name, tunnel: &Tunnel) -> Result<Arc<dyn TunnelService>, BoxError> {
        if tunnel.name.as_str() == "broken" {
            return Err("it is broken".into());
        }
        Ok(Arc::new(Pretended {
            what: format!("{name} to {}", tunnel.address),
            is_stubborn: tunnel.name.as_str() == "stubborn",
            diary: self.0.clone(),
        }))
    }
}

/// Returns the settings of a tunnel called `name` to `port`, with the name `there` at the other
/// end.
fn tunnel(name: &str, port: u16, there: &str) -> String {
    format!(
        "[tunnels.{name}]\naddress = \"site.test:{port}\"\nname = \"{there}\"\n\
         password = \"0123456789abcdef\"\nallow = [\"127.0.0.1\"]\n"
    )
}

/// Parses `text` after what every configuration here has.
fn parse(text: &str) -> Config {
    let text = format!("version = 1\n[server]\nshutdown_timeout = \"300ms\"\n{text}");
    Config::from_toml(&text).expect("a sound configuration")
}

/// Starts a server with the tunnels of `text`, which write to the diary.
async fn start(text: &str) -> (Server, Diary) {
    let (diary, mut services) = (Diary::default(), Services::new());
    services.set_tunnels(Pretends(diary.clone()));
    let server = Server::start(Handle::current(), services, parse(text)).await;
    (server.expect("a server"), diary)
}

/// Tunnels run as long as their settings stay the same. The next one is there before the last one
/// has to go, and those that do not go are ended after a while.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runs_what_is_configured() {
    let both = |port| format!("{}{}", tunnel("a", port, "home"), tunnel("b", 2, "home"));
    let (server, diary) = start(&both(1)).await;
    let mut lines = diary.wait(2).await;
    lines.sort();
    assert_eq!(lines, ["a to site.test:1 runs", "b to site.test:2 runs"]);
    let reports = server.tunnels().await;
    let names = reports.iter().map(|report| report.name.as_str());
    assert_eq!(names.collect::<Vec<_>>(), ["a", "b"]);
    assert!(
        matches!(&reports[0].state, TunnelState::Down { problem, .. } if problem == "a to site.test:1")
    );

    server.apply(parse(&both(3))).await.expect("a sound change");
    let mut lines = diary.wait(2).await;
    lines.sort();
    assert_eq!(lines, ["a to site.test:1 is gone", "a to site.test:3 runs"]);
    server.reapply().await.expect("the same again");
    server
        .apply(parse(&tunnel("b", 2, "home")))
        .await
        .expect("a sound change");
    assert_eq!(diary.wait(1).await, ["a to site.test:3 is gone"]);
    assert_eq!(server.tunnels().await.len(), 1);

    server
        .apply(parse(&tunnel("b", 2, "stubborn")))
        .await
        .expect("a sound change");
    diary.wait(2).await;
    let began = Instant::now();
    server.shutdown().await;
    let took = began.elapsed();
    assert_eq!(diary.read(), ["b to site.test:2 is gone"]);
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_secs(5),
        "{took:?}"
    );
    assert!(server.tunnels().await.is_empty());
}

/// A change that cannot be made changes nothing about the tunnels that run.
#[tokio::test]
async fn keeps_tunnels_when_a_change_fails() {
    let (server, diary) = start(&tunnel("a", 1, "home")).await;
    assert_eq!(diary.wait(1).await, ["a to site.test:1 runs"]);
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let taken = taken.local_addr().expect("local address");
    let broken = format!("{}{}", tunnel("a", 2, "home"), tunnel("b", 2, "broken"));
    let error = server
        .apply(parse(&broken))
        .await
        .expect_err("one is broken");
    assert!(matches!(&error, ApplyError::Tunnel { tunnel, .. } if tunnel.as_str() == "b"));
    let listener = format!("[listeners.web]\nlisten = [\"{taken}\"]\nprotocol = \"http\"\n");
    let error = server
        .apply(parse(&format!("{listener}{}", tunnel("a", 2, "home"))))
        .await;
    assert!(error.is_err());
    server
        .dry_run(parse(&tunnel("a", 2, "home")))
        .await
        .expect("it could be made");
    assert!(diary.read().is_empty());
    drop(server);
    assert_eq!(diary.wait(1).await, ["a to site.test:1 is gone"]);
}

/// A server that cannot run any says so before it starts.
#[tokio::test]
async fn says_that_there_are_none() {
    let config = parse(&tunnel("a", 1, "home"));
    let error = Server::start(Handle::current(), Services::new(), config).await;
    let error = error.err().expect("nothing runs tunnels");
    assert_eq!(
        error.to_string(),
        "tunnel a: tunnels are not available in this build"
    );
}
