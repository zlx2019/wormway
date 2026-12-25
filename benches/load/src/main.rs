//! Load for what oha cannot load: listeners for datagrams, and proxies. It sends at a fixed rate,
//! whatever the proxy does, and measures each answer from when it was due, as oha does with
//! `--latency-correction`; the report has the shape of the one of oha.
//!
//! ```sh
//! wormway-load serve 127.0.0.1:18100 &
//! wormway-load run udp 127.0.0.1:8082 --rate 20000 --seconds 10 --keep
//! wormway-load run socks5 127.0.0.1:1080 --target 127.0.0.1:18100 --rate 1000 --seconds 10
//! wormway-load run outbound 127.0.0.1:443 --settings 'protocol = "trojan"' --password secret \
//!     --target 127.0.0.1:18100 --rate 1000 --seconds 10
//! ```

mod client;
mod server;

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail, ensure};
use clap::{Args, Parser, ValueEnum};
use serde_json::json;
use tokio::sync::mpsc;
use wormway_core::config::{Config, DnsSettings, Issue};
use wormway_dns::Resolver;
use wormway_outbound::{Outbound, Outbounds};
use wormway_runtime::Engine;
use wormway_tls::Certificates;

use crate::client::Line;

/// How often what is due is handed out.
const TICK: Duration = Duration::from_micros(100);
/// How long an answer may take, and how long the clients get at the end for their last ones.
const PATIENCE: Duration = Duration::from_secs(1);
/// How many connections that are to be kept are opened at once.
const OPENED_AT_ONCE: usize = 100;

/// What to do.
#[derive(Parser)]
#[command(version, about)]
enum Command {
    /// Run the server at the other end: over TCP it sends as many bytes as it is asked for, over
    /// UDP whatever it gets.
    Serve {
        /// The address of the server, the same for TCP and UDP.
        address: SocketAddr,
    },
    /// Load a proxy, and print how it went as JSON.
    Run(Load),
    /// Open connections through a proxy that have nothing to do after a first exchange, say how many
    /// there are, and keep them until the standard input ends.
    Hold(Road),
}

/// The load.
#[derive(Args, Clone)]
struct Load {
    /// How it gets to the server.
    #[command(flatten)]
    road: Road,
    /// How many exchanges to start a second.
    #[arg(long)]
    rate: f64,
    /// For how long.
    #[arg(long)]
    seconds: f64,
    /// Keep one connection, or one UDP socket, for all exchanges of a client, rather than one for
    /// each. They are there before the time starts.
    #[arg(long)]
    keep: bool,
    /// Where the report goes instead of the standard output.
    #[arg(long, short)]
    output: Option<PathBuf>,
}

/// The way to the server, and how much goes over it.
#[derive(Args, Clone)]
struct Road {
    /// The way to the server.
    way: Way,
    /// The address of the proxy.
    address: SocketAddr,
    /// The address of the server, for proxies that have to be told.
    #[arg(long)]
    target: Option<SocketAddr>,
    /// How many connections there can be at once, each with one exchange at a time.
    #[arg(long, default_value_t = 64)]
    clients: u32,
    /// How many bytes come back in each exchange: over UDP, as many as go out.
    #[arg(long, default_value_t = 64)]
    bytes: usize,
    /// The user of the proxy.
    #[arg(long, default_value = "bench")]
    user: String,
    /// The password.
    #[arg(long, default_value = "secret")]
    password: String,
    /// The settings of the outbound besides its address and its password, as in the configuration of
    /// Wormway: `protocol = "trojan"` and so on, a line for each.
    #[arg(long, default_value = "")]
    settings: String,
}

/// How the load gets to the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Way {
    /// Through something that passes connections on.
    Tcp,
    /// Through a SOCKS5 proxy.
    Socks5,
    /// Through an HTTP proxy, with CONNECT.
    Http,
    /// Through something that passes datagrams on.
    Udp,
    /// Through a SOCKS5 proxy, as datagrams.
    Socks5Udp,
    /// Through a proxy that an outbound of Wormway gets to, whatever it speaks.
    Outbound,
    /// The same, as datagrams.
    OutboundUdp,
}

impl Way {
    /// Whether the proxy has to be told where the server is.
    fn needs_target(self) -> bool {
        !matches!(self, Self::Tcp | Self::Udp)
    }

    /// Whether an outbound gets to the proxy.
    fn is_outbound(self) -> bool {
        matches!(self, Self::Outbound | Self::OutboundUdp)
    }
}

/// How the exchanges of a client went.
#[derive(Default)]
struct Tally {
    /// How long each answer took from when it was due, in microseconds.
    took: Vec<u32>,
    /// How many failed, by why.
    failures: BTreeMap<String, u64>,
}

fn main() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    match Command::parse() {
        Command::Serve { address } => runtime.block_on(server::serve(address)),
        Command::Hold(road) => runtime.block_on(hold(road)),
        Command::Run(load) => {
            let report = runtime.block_on(run(&load))?;
            match &load.output {
                Some(path) => std::fs::write(path, report)
                    .with_context(|| format!("cannot write {}", path.display())),
                None => {
                    println!("{report}");
                    Ok(())
                }
            }
        }
    }
}

/// Runs `load` and returns the report.
async fn run(load: &Load) -> anyhow::Result<String> {
    ensure!(
        load.rate > 0.0 && load.road.clients > 0,
        "there has to be some load"
    );
    let outbound = outbound(&load.road).await?;
    // What is kept is there before anything is due, for the load is not about how long that takes.
    let kept = if load.keep {
        open_all(&load.road, outbound.as_ref()).await?
    } else {
        Vec::new()
    };
    // Whoever has none tries again, and says why there is none.
    let mut kept = kept.into_iter().map(io::Result::ok);
    let (mut tickets, mut clients) = (Vec::new(), Vec::new());
    for client in 0..load.road.clients {
        let (ticket, due) = mpsc::unbounded_channel();
        tickets.push(ticket);
        let line = kept.next().flatten();
        let client = client::run(load.clone(), outbound.clone(), client, line, due);
        clients.push(tokio::spawn(client));
    }
    let started = Instant::now();
    let (rate, seconds) = (load.rate, load.seconds);
    tokio::task::spawn_blocking(move || hand_out(&tickets, started, rate, seconds)).await?;
    let mut total = Tally::default();
    for client in clients {
        let tally = client.await?;
        total.took.extend(tally.took);
        for (reason, count) in tally.failures {
            *total.failures.entry(reason).or_default() += count;
        }
    }
    Ok(report(total, started.elapsed()))
}

/// Gets every client of `road` a connection, or a socket for datagrams, through `outbound` if there
/// is one, and returns them in the order of the clients.
async fn open_all(
    road: &Road,
    outbound: Option<&Arc<Outbound>>,
) -> anyhow::Result<Vec<io::Result<Line>>> {
    let mut lines = Vec::new();
    // Not all at once, which would be about something else.
    let clients: Vec<_> = (0..road.clients).collect();
    for clients in clients.chunks(OPENED_AT_ONCE) {
        let opening = clients.iter().map(|client| {
            let (road, outbound, client) = (road.clone(), outbound.cloned(), *client);
            tokio::spawn(async move { client::open(&road, outbound.as_ref(), client).await })
        });
        for opened in opening.collect::<Vec<_>>() {
            lines.push(opened.await?);
        }
    }
    Ok(lines)
}

/// Opens connections over `road` and keeps them until the standard input ends.
async fn hold(road: Road) -> anyhow::Result<()> {
    let outbound = outbound(&road).await?;
    let mut lines = Vec::new();
    for opened in open_all(&road, outbound.as_ref()).await? {
        match opened {
            Ok(line) => lines.push(line),
            Err(error) => eprintln!("a connection failed: {error}"),
        }
    }
    println!("ready {}", lines.len());
    let wait = || io::copy(&mut io::stdin(), &mut io::sink());
    tokio::task::spawn_blocking(wait).await??;
    Ok(())
}

/// Makes the outbound that gets to the proxy on `road`, if one does, which all clients share.
async fn outbound(road: &Road) -> anyhow::Result<Option<Arc<Outbound>>> {
    if road.way.needs_target() && road.target.is_none() {
        bail!("the proxy has to be told the --target");
    }
    if !road.way.is_outbound() {
        return Ok(None);
    }
    let (address, password, settings) = (road.address, &road.password, &road.settings);
    let text = format!(
        "version = 1\n[outbounds.proxy]\naddress = \"{address}\"\npassword = \"{password}\"\n{settings}\n"
    );
    let config = Config::from_toml(&text).context("the --settings are wrong")?;
    let resolver = Resolver::new(DnsSettings::default());
    let outbounds = Outbounds::new(resolver, Certificates::new("."));
    let staged = outbounds.prepare(&config).await.map_err(|issues| {
        let issues: Vec<_> = issues.iter().map(Issue::to_string).collect();
        anyhow!("the --settings are wrong: {}", issues.join("; "))
    })?;
    staged.commit();
    outbounds.find("proxy").context("no outbound").map(Some)
}

/// Hands out what is due to the clients in turn, by `tickets` with the time that each was due at:
/// `rate` a second for `seconds` from `started` on. On a thread of its own, as the timers of tokio
/// are too coarse for that.
fn hand_out(tickets: &[mpsc::UnboundedSender<Instant>], started: Instant, rate: f64, seconds: f64) {
    let mut turns = tickets.iter().cycle();
    let mut handed_out = 0.0;
    loop {
        let elapsed = started.elapsed().as_secs_f64().min(seconds);
        while handed_out < elapsed * rate {
            if let Some(ticket) = turns.next() {
                let due = started + Duration::from_secs_f64(handed_out / rate);
                // Whoever does not take it has failed, and says so.
                let _ = ticket.send(due);
            }
            handed_out += 1.0;
        }
        if elapsed >= seconds {
            return;
        }
        std::thread::sleep(TICK);
    }
}

/// Reports how it went in `elapsed` in all, with the names that oha has for it and with times in
/// seconds.
fn report(mut total: Tally, elapsed: Duration) -> String {
    total.took.sort_unstable();
    let seconds = |micros: u32| f64::from(micros) / 1e6;
    let at = |share: f64| {
        let index = (total.took.len() as f64 * share) as usize;
        let last = total.took.len().saturating_sub(1);
        total.took.get(index.min(last)).copied().map(seconds)
    };
    let report = json!({
        "summary": {
            "total": elapsed.as_secs_f64(),
            "slowest": total.took.last().copied().map(seconds),
            "requestsPerSec": total.took.len() as f64 / elapsed.as_secs_f64(),
        },
        "latencyPercentiles": { "p50": at(0.5), "p90": at(0.9), "p99": at(0.99), "p99.9": at(0.999) },
        "statusCodeDistribution": { "200": total.took.len() },
        "errorDistribution": total.failures,
    });
    format!("{report:#}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loads the server itself by `way` for a moment, and returns the report.
    async fn load(way: Way, keep: bool, bytes: usize) -> serde_json::Value {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let server = tokio::spawn(server::serve(address));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let load = Load {
            road: Road {
                way,
                address,
                target: None,
                clients: 4,
                bytes,
                user: String::new(),
                password: String::new(),
                settings: String::new(),
            },
            rate: 200.0,
            seconds: 0.5,
            keep,
            output: None,
        };
        let report = run(&load).await.unwrap();
        server.abort();
        serde_json::from_str(&report).unwrap()
    }

    /// Every exchange that is due happens, over TCP and UDP, with connections that stay or not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sends_what_is_due() {
        for (way, keep, bytes) in [
            (Way::Tcp, true, 100_000),
            (Way::Tcp, false, 64),
            (Way::Udp, true, 64),
            (Way::Udp, false, 1200),
        ] {
            let report = load(way, keep, bytes).await;
            let answers = &report["statusCodeDistribution"]["200"];
            assert_eq!(answers, 100, "{way:?} {keep}: {report}");
            assert_eq!(report["errorDistribution"], json!({}), "{way:?}");
            let slowest = report["summary"]["slowest"].as_f64().unwrap();
            let median = report["latencyPercentiles"]["p50"].as_f64().unwrap();
            assert!(0.0 < median && median <= slowest, "{report}");
        }
    }
}
