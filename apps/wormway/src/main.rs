//! The `wormway` program: gateway, proxy protocols, reverse tunnels and dashboard in one binary.

mod acme;
mod admin;
mod agent;
mod config;
mod limits;
mod load;
mod logging;
mod run;
mod signals;
mod usage;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

// jemalloc by default, see benches/; without default features the system's allocator, or
// mimalloc with its feature. With both features on, as with --all-features, jemalloc is the one.
#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
// Built but not used when jemalloc is on too.
#[cfg(all(feature = "mimalloc", feature = "jemalloc"))]
use mimalloc as _;

/// The allocator built in, for the log.
const ALLOCATOR: &str = if cfg!(feature = "jemalloc") {
    "jemalloc"
} else if cfg!(feature = "mimalloc") {
    "mimalloc"
} else {
    "system"
};

/// Environment variable that sets the configuration file path.
const CONFIG_ENV: &str = "WORMWAY_CONFIG";
/// Environment variable that sets the Admin API token instead of the token file.
const ADMIN_TOKEN_ENV: &str = "WORMWAY_ADMIN_TOKEN";
/// Configuration file used when neither `--config` nor the environment variable is set.
const DEFAULT_CONFIG: &str = "wormway.toml";

/// Gateway, proxy protocols, reverse tunnels and dashboard in one binary.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// What to do.
    #[command(subcommand)]
    command: Command,
}

/// Subcommands.
#[derive(Subcommand)]
enum Command {
    /// Run until SIGINT or SIGTERM. SIGHUP reloads the configuration and certificate files.
    Run(ConfigArgs),
    /// Let another Wormway get to something near this machine, which nobody can connect to.
    ///
    /// This connects to a listener with protocol "tunnel" over there and stays connected, without a
    /// configuration file, an Admin API or a database. For anything more, such as several tunnels,
    /// the configuration of wormway run has the table tunnels.
    Agent(agent::AgentArgs),
    /// Validate a configuration file and report every problem found.
    Check(ConfigArgs),
    /// Print the JSON Schema of the configuration file.
    Schema,
    /// Export or apply the dynamic settings of a running Wormway through its Admin API.
    ///
    /// The address of the Admin API and the token file come from the configuration file of the
    /// running Wormway. WORMWAY_ADMIN_TOKEN replaces the token file.
    #[command(subcommand)]
    Config(ConfigCommand),
}

/// Subcommands of `wormway config`.
#[derive(Subcommand)]
enum ConfigCommand {
    /// Print the dynamic settings in effect, in the format of the configuration file.
    Export(ConfigArgs),
    /// Apply the dynamic settings of a file as a new version. Settings missing from the file are
    /// removed; static settings in the file are ignored.
    Apply(ApplyArgs),
}

/// Selects the configuration file.
#[derive(Args)]
struct ConfigArgs {
    /// Configuration file.
    #[arg(short, long, env = CONFIG_ENV, default_value = DEFAULT_CONFIG)]
    config: PathBuf,
}

/// Arguments of `wormway config apply`.
#[derive(Args)]
struct ApplyArgs {
    /// Configuration file of the running Wormway.
    #[command(flatten)]
    target: ConfigArgs,
    /// File with the dynamic settings, in the format of the configuration file.
    #[arg(short, long)]
    file: PathBuf,
    /// Note saved with the new version.
    #[arg(short = 'm', long)]
    comment: Option<String>,
}

/// Runs the chosen subcommand.
fn main() -> anyhow::Result<ExitCode> {
    install_crypto_provider()?;
    match Cli::parse().command {
        Command::Run(args) => run::run(&args.config),
        Command::Agent(args) => agent::run(args),
        Command::Check(args) => check(&args.config),
        Command::Schema => {
            println!("{}", wormway_core::config::json_schema());
            Ok(ExitCode::SUCCESS)
        }
        Command::Config(ConfigCommand::Export(args)) => config::export(&args.config),
        Command::Config(ConfigCommand::Apply(args)) => {
            let comment = args.comment.as_deref().unwrap_or_default();
            config::apply(&args.target.config, &args.file, comment)
        }
    }
}

/// Makes aws-lc-rs, with post-quantum key exchange first, the TLS crypto provider of the
/// process. It has to come first: with ring also compiled in for Pingora, rustls has no default
/// of its own, and Pingora would install ring the first time it needs TLS.
fn install_crypto_provider() -> anyhow::Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("a TLS crypto provider is already installed"))
}

/// `wormway check`: prints the problems in the file. The exit code is 0 only if the file is valid.
fn check(path: &Path) -> anyhow::Result<ExitCode> {
    let config = match load::load(path)? {
        Ok(config) => config,
        Err(error) => {
            load::print_errors(path, &error);
            return Ok(ExitCode::FAILURE);
        }
    };
    let file = path.display();
    for warning in config.warnings() {
        eprintln!("{file}: warning: {warning}");
    }
    println!("{file}: ok");
    Ok(ExitCode::SUCCESS)
}
