//! `wormway run`: serves until a shutdown signal, reloads the configuration and certificate
//! files on SIGHUP, and opens the access log file again on SIGUSR1.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::net::TcpListener;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use wormway_accounts::Accounts;
use wormway_acme::Acme;
use wormway_control::{Admin, AdminToken, Metrics, Store};
use wormway_core::config::{AdminSettings, Config, ConfigError, ConfigSource, DynamicConfig};
use wormway_core::time::LogTime;
use wormway_dns::Resolver;
use wormway_gateway::Gateway;
use wormway_outbound::Outbounds;
use wormway_proxy::Proxy;
use wormway_runtime::{AccessLog, ApplyError, Server, Services, Snapshot};
use wormway_share::Shares;
use wormway_tls::Certificates;

use crate::acme::AcmeStore;
use crate::signals::{Signal, Signals};
use crate::usage::{self, UsageDatabase};
use crate::{ADMIN_TOKEN_ENV, limits, load, logging};

/// Name of the database file in the data directory.
const DATABASE_FILE: &str = "wormway.db";
/// How long the Admin API may take to finish its requests on shutdown.
const ADMIN_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long saving what was used may take after a second shutdown signal.
const LAST_SAVE_TIMEOUT: Duration = Duration::from_secs(1);

/// What the control plane starts from.
struct Setup {
    /// Configuration file, reread on SIGHUP.
    path: PathBuf,
    /// The configuration read at startup.
    config: Config,
    /// Directory of the database.
    data_dir: PathBuf,
    /// Token of the Admin API.
    token: AdminToken,
    /// Prometheus output of the metrics.
    metrics: Metrics,
    /// The access log, if it is on.
    access_log: Option<AccessLog>,
}

/// Runs Wormway with the configuration file at `path`.
pub fn run(path: &Path) -> anyhow::Result<ExitCode> {
    let config = match load::load(path)? {
        Ok(config) => config,
        Err(error) => {
            load::print_errors(path, &error);
            return Ok(ExitCode::FAILURE);
        }
    };
    logging::init(&config.log)?;
    info!(
        allocator = crate::ALLOCATOR,
        "Wormway {} starting",
        env!("CARGO_PKG_VERSION")
    );
    limits::raise_open_files();
    let data_dir = load::data_dir(path, &config);
    std::fs::create_dir_all(&data_dir)
        .with_context(|| format!("cannot create the data directory {}", data_dir.display()))?;
    let setup = Setup {
        path: path.to_owned(),
        token: admin_token(&data_dir, &config.admin)?,
        metrics: Metrics::install()?,
        access_log: config
            .log
            .access
            .as_ref()
            .map(|settings| {
                AccessLog::open(settings, LogTime::new(&config.log), load::config_dir(path))
            })
            .transpose()?,
        config,
        data_dir,
    };

    let data_plane = data_plane(setup.config.server.threads)?;
    let access_log = setup.access_log.clone();
    // Signals, reloads and the Admin API run on their own small runtime, away from the
    // connections.
    let control_plane = Builder::new_current_thread().enable_all().build()?;
    let exit = control_plane.block_on(serve(setup, data_plane.handle().clone()));
    // Connections have finished or were closed by now; do not wait for anything left over.
    data_plane.shutdown_timeout(Duration::from_secs(1));
    // The lines of the last requests may still wait for the writer of the access log.
    if let Some(access_log) = access_log {
        access_log.close();
    }
    exit
}

/// Returns the Admin API token: from the environment if set, otherwise from the token file,
/// which is created on first start. A relative token file is relative to the data directory.
fn admin_token(data_dir: &Path, settings: &AdminSettings) -> anyhow::Result<AdminToken> {
    if let Ok(token) = std::env::var(ADMIN_TOKEN_ENV) {
        info!("Admin API token taken from {ADMIN_TOKEN_ENV}");
        return AdminToken::new(&token).with_context(|| format!("{ADMIN_TOKEN_ENV} is not usable"));
    }
    let file = data_dir.join(&settings.token_file);
    let (token, created) = AdminToken::load_or_create(&file)
        .with_context(|| format!("cannot use the token file {}", file.display()))?;
    if created {
        info!(file = %file.display(), "created a new Admin API token");
    } else {
        info!(file = %file.display(), "Admin API token loaded");
    }
    Ok(token)
}

/// Builds the runtime that serves connections, with one worker per CPU core unless `threads`
/// is set.
pub fn data_plane(threads: usize) -> std::io::Result<Runtime> {
    let mut builder = Builder::new_multi_thread();
    builder.enable_all().thread_name("wormway-worker");
    if threads > 0 {
        builder.worker_threads(threads);
    }
    builder.build()
}

/// Service factories and engines of the protocols built into this binary, with the static settings
/// of `config`: the certificates, ACME, which keeps its accounts and certificates in `store`, the
/// consumers, whose usage is kept there as well, what tells them how to get in, the outbounds, and
/// the proxies and the gateway, which send connections through them and write to `access_log` if
/// set. `threads` is the number of data-plane workers; relative paths are resolved against
/// `config_dir`. Returns ACME and the accounts of the consumers as well, to run them.
fn services(
    threads: usize,
    config: &Config,
    config_dir: &Path,
    access_log: Option<AccessLog>,
    store: Store,
) -> (Services, Acme, Accounts) {
    let mut services = Services::new();
    let certificates = Certificates::new(config_dir);
    certificates.register(&mut services);
    let acme_store = AcmeStore(store.clone());
    let acme = Acme::new(&config.acme, certificates.clone(), acme_store, config_dir);
    acme.register(&mut services);
    let accounts = Accounts::with_store(config_dir, UsageDatabase(store));
    accounts.register(&mut services);
    let shares = Shares::new(accounts.clone(), certificates.clone());
    shares.register(&mut services);
    let resolver = Resolver::new(config.dns.clone());
    let outbounds = Outbounds::new(resolver.clone(), certificates.clone());
    outbounds.register(&mut services);
    let mut proxy = Proxy::new(
        accounts.clone(),
        certificates.clone(),
        resolver,
        outbounds.clone(),
    );
    let mut gateway = Gateway::new(threads, certificates, accounts.clone(), shares, outbounds)
        .with_upstream_keepalive_pool_size(config.server.upstream_keepalive_pool_size);
    if let Some(access_log) = access_log {
        proxy = proxy.with_access_log(access_log.clone());
        gateway = gateway.with_access_log(access_log);
    }
    proxy.register(&mut services);
    gateway.register(&mut services);
    (services, acme, accounts)
}

/// Serves until a shutdown signal. A second shutdown signal closes open connections at once.
async fn serve(setup: Setup, data_plane: Handle) -> anyhow::Result<ExitCode> {
    // Install the handlers first: until then SIGHUP would end the process.
    let mut signals = Signals::new()?;
    let Setup {
        path,
        mut config,
        data_dir,
        token,
        metrics,
        access_log,
    } = setup;
    for warning in config.warnings() {
        warn!("{warning}");
    }
    let admin_addr = config.admin.listen;
    let store = Store::open(&data_dir.join(DATABASE_FILE)).await?;
    if config.config.source == ConfigSource::Db {
        config.set_dynamic(saved_dynamic(&store).await?);
    }
    let workers = data_plane.metrics().num_workers();
    let config_dir = load::config_dir(&path);
    let (services, acme, accounts) = services(
        workers,
        &config,
        config_dir,
        access_log.clone(),
        store.clone(),
    );
    let server = Arc::new(Server::start(data_plane, services, config).await?);
    tokio::spawn(metrics.clone().keep_up());
    tokio::spawn(acme.run());
    tokio::spawn(accounts.clone().run());
    tokio::spawn(usage::sum_up(store.clone()));
    let admin = Admin::new(server.clone(), store.clone(), token, metrics).await?;
    let listener = TcpListener::bind(admin_addr)
        .await
        .with_context(|| format!("cannot listen on {admin_addr} for the Admin API"))?;
    let local = listener.local_addr()?;
    info!(addr = %local, "Admin API listening");
    info!("dashboard at http://{local}/ui/");
    if !admin_addr.ip().is_loopback() {
        warn!(
            addr = %admin_addr,
            "the Admin API is reachable from the network without TLS, so its token travels in clear text"
        );
    }
    let (stop_admin, admin_stopped) = oneshot::channel::<()>();
    let admin_task = tokio::spawn(wormway_control::serve(listener, admin, async {
        let _ = admin_stopped.await;
    }));
    info!(
        config_version = server.snapshot().version,
        listeners = server.listeners().await.len(),
        "Wormway is ready"
    );

    loop {
        match signals.next().await {
            Signal::Reload => reload(&server, &path).await,
            Signal::ReopenLogs => {
                if let Some(access_log) = &access_log {
                    info!("opening the access log again");
                    access_log.reopen();
                }
            }
            Signal::Shutdown => break,
        }
    }
    info!("shutting down, waiting for open connections to finish");
    let stopped = async {
        // The Admin API stops first, so that no change arrives during the drain.
        let _ = stop_admin.send(());
        stop_admin_api(admin_task).await;
        server.shutdown().await;
        // Every connection is counted by now.
        accounts.save().await;
        store.close().await;
    };
    tokio::select! {
        () = stopped => {
            info!("stopped");
            Ok(ExitCode::SUCCESS)
        }
        () = next_shutdown(&mut signals) => {
            warn!("second shutdown signal, closing open connections now");
            let saved = tokio::time::timeout(LAST_SAVE_TIMEOUT, accounts.save()).await;
            if saved.is_err() {
                warn!("the usage since the last minute could not be saved in time");
            }
            Ok(ExitCode::FAILURE)
        }
    }
}

/// Waits for the Admin API to finish its requests, and closes the rest after
/// `ADMIN_SHUTDOWN_TIMEOUT`, so a slow client cannot hold up the shutdown.
async fn stop_admin_api(mut task: JoinHandle<std::io::Result<()>>) {
    match tokio::time::timeout(ADMIN_SHUTDOWN_TIMEOUT, &mut task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => warn!(%error, "the Admin API stopped with an error"),
        Ok(Err(error)) => warn!(%error, "the Admin API task failed"),
        Err(_) => {
            warn!("the Admin API did not finish its requests in time, closing them");
            task.abort();
        }
    }
}

/// Returns the dynamic settings of the newest saved version, or none before the first change.
async fn saved_dynamic(store: &Store) -> anyhow::Result<DynamicConfig> {
    Ok(match store.latest_version().await? {
        Some((version, dynamic)) => {
            info!(
                version = version.id,
                "using the saved configuration version"
            );
            dynamic
        }
        None => {
            info!("no configuration saved yet, starting without dynamic settings");
            DynamicConfig::default()
        }
    })
}

/// Waits for a shutdown signal, ignoring reloads.
async fn next_shutdown(signals: &mut Signals) {
    while signals.next().await != Signal::Shutdown {}
}

/// Rereads the configuration file and applies its dynamic settings, or with dynamic settings
/// from the database applies the settings in effect again. Either way the certificate files are
/// read again. On any problem the configuration in effect stays and the problem is logged.
async fn reload(server: &Server, path: &Path) {
    let running = server.snapshot();
    if running.config.config.source != ConfigSource::File {
        info!(
            "reloading the certificate files; dynamic settings come from the database (config.source = \"db\")"
        );
        report_reload(server, server.reapply().await).await;
        return;
    }
    info!(file = %path.display(), "reloading");
    let file = match read_in_background(path.to_owned()).await {
        Ok(Ok(file)) => file,
        Ok(Err(error)) => {
            error!("reload failed, keeping the running configuration: {error}");
            return;
        }
        Err(error) => {
            error!("reload failed, keeping the running configuration: {error:#}");
            return;
        }
    };
    if !running.config.same_static(&file) {
        warn!("static settings changed in the file, they take effect after a restart");
    }
    let mut next = running.config.clone();
    next.set_dynamic(file.into_dynamic());
    report_reload(server, server.apply(next).await).await;
}

/// Logs the outcome of a reload.
async fn report_reload(server: &Server, result: Result<Arc<Snapshot>, ApplyError>) {
    match result {
        Ok(snapshot) => info!(
            config_version = snapshot.version,
            listeners = server.listeners().await.len(),
            "configuration reloaded"
        ),
        Err(error) => error!(
            "reload failed, keeping the running configuration: {:#}",
            anyhow::Error::from(error)
        ),
    }
}

/// Loads the configuration file on the blocking thread pool, so file I/O does not stall the
/// runtime.
async fn read_in_background(path: PathBuf) -> anyhow::Result<Result<Config, ConfigError>> {
    tokio::task::spawn_blocking(move || load::load(&path)).await?
}
