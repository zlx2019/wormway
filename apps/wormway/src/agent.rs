//! `wormway agent`: keeps one tunnel up, for a machine that only has to let another Wormway get to
//! something near it. There is no configuration file, no Admin API and no database.

use std::process::ExitCode;

use clap::Args;
use tokio::runtime::Handle;
use tracing::{info, warn};
use wormway_accounts::Accounts;
use wormway_core::config::{Allowed, Config, Duration};
use wormway_dns::Resolver;
use wormway_outbound::Outbounds;
use wormway_proxy::Proxy;
use wormway_runtime::{Server, Services};
use wormway_share::TunnelLink;
use wormway_tls::Certificates;

use crate::signals::{Signal, Signals};
use crate::{limits, logging, run};

/// Environment variable with the link of the tunnel.
const TUNNEL_ENV: &str = "WORMWAY_TUNNEL";
/// Environment variable with the destinations.
const ALLOW_ENV: &str = "WORMWAY_ALLOW";
/// Environment variable that sets what is logged.
const LOG_ENV: &str = "WORMWAY_LOG";
/// The configuration that the tunnel is added to.
const EMPTY: &str = "version = 1\nconfig = { source = \"file\" }\n";

/// Arguments of `wormway agent`.
#[derive(Args)]
pub struct AgentArgs {
    /// Where to connect and what to sign in with: wormway://NAME:PASSWORD@HOST:PORT, with the name
    /// and the password of an outbound with protocol "tunnel" over there. Others on this machine
    /// can see what is on the command line, but not the environment variable.
    #[arg(long, value_name = "LINK", env = TUNNEL_ENV, hide_env_values = true)]
    tunnel: String,
    /// Where the other side gets to, and nowhere else: addresses, networks and names, each with
    /// ports or without, such as 192.168.1.10:5000, 10.0.0.0/24:80,443, nas.lan or *.home.lan.
    /// Spaces go in between several.
    #[arg(
        long,
        value_name = "DESTINATION",
        env = ALLOW_ENV,
        required = true,
        num_args = 1..,
        value_delimiter = ' '
    )]
    allow: Vec<Allowed>,
    /// Pass connections on only, and no datagrams.
    #[arg(long)]
    no_udp: bool,
    /// How much to log: error, warn, info, debug or trace.
    #[arg(long, value_name = "LEVEL", env = LOG_ENV, default_value = "info")]
    log: String,
    /// How long whatever goes through the tunnel may go on once this has to stop.
    #[arg(long, value_name = "DURATION", default_value = "5s")]
    shutdown_timeout: Duration,
}

/// Keeps the tunnel up until a shutdown signal.
pub fn run(args: AgentArgs) -> anyhow::Result<ExitCode> {
    let config = match config(args) {
        Ok(config) => config,
        Err(problems) => {
            for problem in problems {
                eprintln!("error: {problem}");
            }
            return Ok(ExitCode::FAILURE);
        }
    };
    logging::init(&config.log)?;
    info!("Wormway {} starting", env!("CARGO_PKG_VERSION"));
    limits::raise_open_files();
    let runtime = run::data_plane(config.server.threads)?;
    let exit = runtime.block_on(serve(config));
    // Whatever goes on now is of no use to anybody.
    runtime.shutdown_background();
    exit
}

/// Returns the configuration that `args` stand for, or what is wrong with them. That does not have
/// the password in it.
fn config(args: AgentArgs) -> Result<Config, Vec<String>> {
    let only = |problem: String| vec![problem];
    let link: Result<TunnelLink, _> = args.tunnel.parse();
    let link = link.map_err(|error| only(format!("the link of the tunnel: {error}")))?;
    let mut tunnel = link.into_tunnel(args.allow);
    tunnel.udp = args.no_udp.then_some(false);
    let config = Config::from_toml(EMPTY);
    let mut config = config.map_err(|error| only(error.to_string()))?;
    config.log.level = args.log;
    config.server.shutdown_timeout = args.shutdown_timeout;
    let filter = logging::filter(&config.log);
    filter.map_err(|error| only(format!("what to log: {error}")))?;
    let at = format!("tunnels.{}.", tunnel.name);
    config.tunnels.insert(tunnel.name.clone(), tunnel);
    let checked = config.validate();
    checked.map_err(|issues| {
        let issues = issues.iter().map(ToString::to_string);
        issues
            .map(|issue| issue.replacen(&at, "", 1))
            .collect::<Vec<_>>()
    })?;
    Ok(config)
}

/// Serves what comes in over the tunnel of `config` until a shutdown signal. A second one ends what
/// still goes on at once.
async fn serve(config: Config) -> anyhow::Result<ExitCode> {
    let mut signals = Signals::new()?;
    let mut services = Services::new();
    // Nothing here refers to files.
    let certificates = Certificates::new("");
    let accounts = Accounts::new("");
    let resolver = Resolver::new(config.dns.clone());
    let outbounds = Outbounds::new(resolver.clone(), certificates.clone());
    outbounds.register(&mut services);
    Proxy::new(accounts, certificates, resolver, outbounds).register(&mut services);
    let server = Server::start(Handle::current(), services, config).await?;
    shutdown(&mut signals).await;
    info!("shutting down, waiting for what goes through the tunnel");
    tokio::select! {
        () = server.shutdown() => {
            info!("stopped");
            Ok(ExitCode::SUCCESS)
        }
        () = shutdown(&mut signals) => {
            warn!("second shutdown signal, breaking off what goes through the tunnel");
            Ok(ExitCode::FAILURE)
        }
    }
}

/// Waits for a shutdown signal. There is nothing to read again for the others.
async fn shutdown(signals: &mut Signals) {
    while signals.next().await != Signal::Shutdown {}
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    /// A program that is nothing but an agent.
    #[derive(Parser)]
    struct Cli {
        /// Its arguments.
        #[command(flatten)]
        args: AgentArgs,
    }

    /// Returns what the arguments `more` come to, after a sound link.
    fn read(more: &[&str]) -> Result<Config, Vec<String>> {
        let link = "wormway://home:correct%20horse%20battery@www.example.com:443?websocket=/agents";
        let args = [&["agent", "--tunnel", link], more].concat();
        config(Cli::try_parse_from(args).ok().unwrap().args)
    }

    /// The arguments become the settings of a tunnel, which is called as it is over there.
    #[test]
    fn takes_arguments() {
        let config = read(&[
            "--allow",
            "nas.lan:80,443 10.0.0.0/24",
            "--allow",
            "fd00::10",
        ]);
        let config = config.unwrap();
        let (name, tunnel) = config.tunnels.first_key_value().unwrap();
        assert_eq!((name.as_str(), tunnel.name.as_str()), ("home", "home"));
        assert_eq!(tunnel.address.to_string(), "www.example.com:443");
        assert_eq!(tunnel.websocket.as_ref().unwrap().path(), "/agents");
        let allowed = tunnel.allow.iter().map(ToString::to_string);
        let expected = ["nas.lan:80,443", "10.0.0.0/24", "fd00::10"];
        assert_eq!(allowed.collect::<Vec<_>>(), expected);
        assert!(tunnel.udp());
        assert_eq!(config.log.level, "info");
        assert_eq!(config.server.shutdown_timeout.to_string(), "5s");
        assert!(config.listeners.is_empty());

        let more = "--allow nas --no-udp --log debug --shutdown-timeout 1m";
        let config = read(&more.split(' ').collect::<Vec<_>>()).unwrap();
        assert!(!config.tunnels["home"].udp());
        assert_eq!(config.log.level, "debug");
        assert_eq!(config.server.shutdown_timeout.to_string(), "1m");
    }
}
