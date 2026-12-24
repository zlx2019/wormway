//! Snapshots of the routes and upstreams, and the engine that compiles one from each
//! configuration.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use wormway_accounts::Accounts;
use wormway_core::config::{Config, HealthCheckKind, Issue, Name, Route, Rule, Upstream};
use wormway_core::routing::{Request, Router};
use wormway_outbound::Outbounds;
use wormway_runtime::{BoxFuture, Engine, Handover, HealthReport, Staged, UpstreamReport};
use wormway_share::{Shares, Subscription};
use wormway_tls::Certificates;

use crate::auth::Consumers;
use crate::changes;
use crate::errors::{self, ErrorPages};
use crate::files;
use crate::health::UpstreamHealth;
use crate::probe::Prober;
use crate::route::{CompiledRoute, Loaded, Shared};
use crate::stats::Window;
use crate::upstream::{self, CompiledUpstream, Connect, Exit, UpstreamRuntime};
use crate::upstream_tls::PeerTls;

/// Most targets of one upstream: Pingora's load balancer indexes them with 16 bits.
const MAX_TARGETS: usize = u16::MAX as usize;

/// The routes and upstreams of one configuration, ready to serve requests. It never changes: a
/// new configuration compiles a new snapshot.
#[derive(Default)]
pub(crate) struct GatewaySnapshot {
    /// The router of each listener.
    routers: HashMap<Name, Router<Arc<CompiledRoute>>>,
    /// The error pages of each HTTP listener.
    error_pages: HashMap<Name, ErrorPages>,
    /// Routes by name. The next compilation keeps the traffic windows and the counts of
    /// requests in progress of those it still has, and their rate limits whose settings stay
    /// the same.
    routes: BTreeMap<Name, Arc<CompiledRoute>>,
    /// Upstreams by name. The next compilation reuses the runtimes whose targets, balancing and
    /// health checks stay the same, and keeps the traffic windows of those it still has.
    upstreams: BTreeMap<Name, Arc<CompiledUpstream>>,
    /// The traffic of all requests, kept by every next snapshot.
    pub(crate) all: Arc<Window>,
    /// The accounts of the consumers, the same for every next snapshot.
    accounts: Accounts,
    /// What tells them how to use the proxies, the same as well.
    shares: Shares,
    /// Passes connections to those, always the same way.
    handover: Handover,
}

impl GatewaySnapshot {
    /// Creates a snapshot without routes and upstreams, whose next ones let the consumers of
    /// `accounts` in, have `shares` tell them how to use the proxies, and pass connections to those
    /// with `handover`.
    pub(crate) fn new(accounts: Accounts, shares: Shares, handover: Handover) -> Self {
        Self {
            accounts,
            shares,
            handover,
            ..Self::default()
        }
    }

    /// Returns the route of `request` on `listener`.
    pub(crate) fn route(
        &self,
        listener: &str,
        request: &Request<'_>,
    ) -> Option<&Arc<CompiledRoute>> {
        self.routers.get(listener)?.find(request)
    }

    /// Returns the error pages of `listener`.
    pub(crate) fn error_pages(&self, listener: &str) -> Option<&ErrorPages> {
        self.error_pages.get(listener)
    }

    /// Returns the routes in name order.
    pub(crate) fn routes(&self) -> impl Iterator<Item = &CompiledRoute> {
        self.routes.values().map(|route| &**route)
    }

    /// Returns the upstreams in name order.
    pub(crate) fn upstreams(&self) -> impl Iterator<Item = &CompiledUpstream> {
        self.upstreams.values().map(|upstream| &**upstream)
    }

    /// Returns the upstreams in name order, with the health of their targets.
    fn report(&self) -> Vec<UpstreamReport> {
        self.upstreams
            .values()
            .map(|upstream| upstream.runtime.report())
            .collect()
    }

    /// Compiles `config`, reusing the upstream runtimes of `self` whose targets, balancing and
    /// health checks did not change, and the traffic windows of the routes and upstreams that
    /// keep their names. The TLS files of upstreams and the keys of the JWT settings are read
    /// again, relative to the configuration file of `certificates`; upstreams are reached through
    /// the outbounds of `outbounds` that they name; `prober` makes the probes of the health
    /// checks, and what connects them asks the authentication services of routes.
    async fn compile(
        &self,
        config: &Config,
        certificates: &Certificates,
        outbounds: &Outbounds,
        prober: &Arc<Prober>,
    ) -> Result<Self, Vec<Issue>> {
        let mut issues = Vec::new();
        let consumers = Consumers::load(config, certificates.base(), self.accounts.clone()).await;
        // The upstreams of routes that pass connections on, which go there without Pingora.
        let passed_on: HashSet<&Name> = config
            .routes
            .values()
            .filter(|route| route.passes_on(config))
            .flat_map(Route::upstreams)
            .collect();
        let mut upstreams = BTreeMap::new();
        for (name, settings) in &config.upstreams {
            let exit = match exit(name, settings, outbounds) {
                Ok(exit) => exit,
                Err(problem) => {
                    issues.push(problem);
                    continue;
                }
            };
            let tls = match &settings.tls {
                Some(tls) => {
                    let passes_on = passed_on.contains(name);
                    let loaded = PeerTls::load(name, tls, certificates, passes_on).await;
                    loaded.map(Some)
                }
                None => Ok(None),
            };
            let connect = match tls {
                Ok(tls) => {
                    let (protocol, bind) = (settings.protocol(), &settings.bind);
                    Arc::new(Connect::new(protocol, tls, bind, exit))
                }
                Err(problems) => {
                    // Report the targets that do not resolve as well.
                    let remote = exit.is_some_and(|exit| exit.takes_names());
                    if let Err(targets) = upstream::resolve(&settings.targets, remote).await {
                        issues.extend(target_issues(name, targets));
                    }
                    issues.extend(problems);
                    continue;
                }
            };
            match self.upstream(name, settings, &connect, prober).await {
                Ok(runtime) => {
                    let stats = self
                        .upstreams
                        .get(name)
                        .map_or_else(Arc::default, |running| running.stats.clone());
                    let compiled = CompiledUpstream::new(runtime, settings, connect, stats);
                    upstreams.insert(name.clone(), Arc::new(compiled));
                }
                Err(problems) => issues.extend(problems),
            }
        }
        let consumers = match consumers {
            Ok(consumers) if issues.is_empty() => Arc::new(consumers),
            Ok(_) => return Err(issues),
            Err(problems) => {
                issues.extend(problems);
                return Err(issues);
            }
        };

        let mut files = files::load(config, certificates.base()).await;
        let (error_pages, mut route_pages) = match error_pages(config, certificates).await {
            Ok(pages) => pages,
            Err(problems) => {
                issues.extend(problems);
                Default::default()
            }
        };
        let shared = Shared {
            upstreams: &upstreams,
            consumers: &consumers,
            fetcher: prober.fetcher(),
            shares: &self.shares,
            handover: &self.handover,
        };
        let mut routes = Vec::new();
        for (name, route) in &config.routes {
            // Created now, so that a problem with it turns the configuration down.
            let asks = route
                .auth
                .as_ref()
                .is_some_and(|auth| auth.forward.is_some());
            if asks && let Err(problem) = shared.fetcher.connector().await {
                let at = format!("routes.{name}.auth.forward");
                issues.push(Issue::new(at, problem));
                continue;
            }
            let files = match files.remove(name).transpose() {
                Ok(files) => files,
                Err(issue) => {
                    issues.push(issue);
                    continue;
                }
            };
            let subscription = match &route.subscription {
                Some(settings) => {
                    match Subscription::load(name, settings, certificates.base()).await {
                        Ok(subscription) => Some(subscription),
                        Err(problems) => {
                            issues.extend(problems);
                            continue;
                        }
                    }
                }
                None => None,
            };
            let loaded = Loaded {
                files,
                error_pages: route_pages.remove(name).unwrap_or_default(),
                subscription,
            };
            let running = self.routes.get(name).map(|running| &**running);
            let listeners: Vec<&Name> = config
                .listeners
                .iter()
                .filter(|(name, listener)| route.is_on(name, listener))
                .map(|(name, _)| name)
                .collect();
            let listeners = (listeners.as_slice(), route.passes_on(config));
            let compiled = CompiledRoute::new(name, route, listeners, &shared, running, loaded);
            match compiled {
                Ok(compiled) => routes.push((route, Arc::new(compiled))),
                Err(issue) => issues.push(issue),
            }
        }
        if !issues.is_empty() {
            return Err(issues);
        }
        let routers = config
            .listeners
            .iter()
            .map(|(name, listener)| {
                let own = routes
                    .iter()
                    .filter(|(route, _)| route.is_on(name, listener));
                let router = Router::new(own.map(|(route, compiled)| (*route, compiled.clone())));
                (name.clone(), router)
            })
            .collect();
        let routes = routes
            .into_iter()
            .map(|(_, compiled)| (compiled.name.clone(), compiled))
            .collect();
        Ok(Self {
            routers,
            error_pages,
            routes,
            upstreams,
            all: self.all.clone(),
            accounts: self.accounts.clone(),
            shares: self.shares.clone(),
            handover: self.handover.clone(),
        })
    }

    /// Returns the runtime of upstream `name`: the running one if its targets, balancing and
    /// health checks are the same, otherwise a new one, with its host names resolved. A new
    /// runtime keeps the health of the running one while the health checks stay the same, and
    /// probes its targets that were never probed through `connect`.
    async fn upstream(
        &self,
        name: &Name,
        settings: &Upstream,
        connect: &Arc<Connect>,
        prober: &Arc<Prober>,
    ) -> Result<Arc<UpstreamRuntime>, Vec<Issue>> {
        let running = self.upstreams.get(name).map(|running| &running.runtime);
        if let Some(running) = running
            && running.serves(settings, connect)
        {
            return Ok(running.clone());
        }
        if settings.targets.len() > MAX_TARGETS {
            return Err(vec![Issue::new(
                format!("upstreams.{name}.targets"),
                format!("at most {MAX_TARGETS} targets are supported"),
            )]);
        }
        let health = match running.and_then(|running| running.health()) {
            Some(health) if health.checks_as(settings) => Some(health.clone()),
            _ => {
                let http = settings
                    .health_check
                    .as_ref()
                    .is_some_and(|check| check.kind == HealthCheckKind::Http);
                if http && let Err(problem) = prober.fetcher().connector().await {
                    let at = format!("upstreams.{name}.health_check");
                    return Err(vec![Issue::new(at, problem)]);
                }
                UpstreamHealth::new(name, settings, prober.clone(), connect.clone())
            }
        };
        UpstreamRuntime::new(name, settings, health, connect)
            .await
            .map_err(|problems| target_issues(name, problems))
    }
}

/// Returns the outbound among `outbounds` that upstream `name` with `settings` is reached through,
/// or `None` if it is reached straight.
fn exit(name: &Name, settings: &Upstream, outbounds: &Outbounds) -> Result<Option<Exit>, Issue> {
    let named = settings.outbound.as_ref().map(Name::as_str);
    let Some(named) = named.filter(|named| *named != Rule::DIRECT) else {
        return Ok(None);
    };
    let unknown = || {
        // Validation rules it out.
        let at = format!("upstreams.{name}.outbound");
        Issue::new(at, format!("unknown outbound \"{named}\""))
    };
    Ok(Some(Exit {
        outbound: outbounds.find(named).ok_or_else(unknown)?,
        resolver: outbounds.resolver().clone(),
    }))
}

/// Error pages by the name of their listener or route.
type PagesByName = HashMap<Name, ErrorPages>;

/// Reads the error pages of the listeners and of the routes of `config`, relative to the
/// configuration file of `certificates`.
async fn error_pages(
    config: &Config,
    certificates: &Certificates,
) -> Result<(PagesByName, PagesByName), Vec<Issue>> {
    let listeners = config.listeners.iter().map(|(name, listener)| {
        let at = format!("listeners.{name}.http.error_pages");
        (name, at, &listener.http.error_pages)
    });
    let routes = config.routes.iter().map(|(name, route)| {
        let at = format!("routes.{name}.error_pages");
        (name, at, &route.error_pages)
    });
    let set: Vec<_> = listeners
        .chain(routes)
        .filter(|(_, _, pages)| !pages.is_empty())
        .collect();
    if set.is_empty() {
        return Ok(Default::default());
    }
    let settings = set
        .iter()
        .map(|(_, at, pages)| (at.clone(), (*pages).clone()))
        .collect();
    let read = errors::load(settings, certificates.base().to_owned()).await;
    let mut issues = Vec::new();
    let (mut of_listeners, mut of_routes) = (PagesByName::new(), PagesByName::new());
    for ((name, at, _), pages) in set.into_iter().zip(read) {
        let names = if at.starts_with("listeners.") {
            &mut of_listeners
        } else {
            &mut of_routes
        };
        match pages {
            Ok(pages) => {
                names.insert(name.clone(), pages);
            }
            Err(problems) => issues.extend(problems),
        }
    }
    if issues.is_empty() {
        Ok((of_listeners, of_routes))
    } else {
        Err(issues)
    }
}

/// Returns the problems with the targets of upstream `name`, which come with the index of
/// their target.
fn target_issues(name: &Name, problems: Vec<(usize, String)>) -> Vec<Issue> {
    problems
        .into_iter()
        .map(|(index, problem)| Issue::new(format!("upstreams.{name}.targets[{index}]"), problem))
        .collect()
}

/// The engine of the gateway: compiles the routes and upstreams of each configuration into a
/// snapshot, and publishes it when the change commits.
pub(crate) struct Routing {
    /// Where the snapshot in effect is published.
    snapshot: Arc<ArcSwap<GatewaySnapshot>>,
    /// Reads the TLS files of upstreams, relative to the configuration file.
    certificates: Certificates,
    /// The outbounds that upstreams name.
    outbounds: Outbounds,
    /// Makes the probes of the health checks of every upstream.
    prober: Arc<Prober>,
}

impl Routing {
    /// Creates the engine that publishes to `snapshot`, reads TLS files with `certificates`, and
    /// reaches upstreams through `outbounds`.
    pub(crate) fn new(
        snapshot: Arc<ArcSwap<GatewaySnapshot>>,
        certificates: Certificates,
        outbounds: Outbounds,
    ) -> Self {
        Self {
            snapshot,
            certificates,
            outbounds,
            prober: Arc::default(),
        }
    }
}

impl Engine for Routing {
    /// Compiles `config` against the snapshot in effect.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            let next = self
                .snapshot
                .load_full()
                .compile(config, &self.certificates, &self.outbounds, &self.prober)
                .await?;
            let staged: Box<dyn Staged> = Box::new(Compiled {
                target: self.snapshot.clone(),
                next: Arc::new(next),
            });
            Ok(staged)
        })
    }
}

/// Reports the health of the upstreams of the snapshot in effect.
pub(crate) struct Report(pub(crate) Arc<ArcSwap<GatewaySnapshot>>);

impl HealthReport for Report {
    /// Returns the upstreams of the snapshot in effect.
    fn upstreams(&self) -> Vec<UpstreamReport> {
        self.0.load().report()
    }
}

/// A compiled snapshot waiting to be published.
struct Compiled {
    /// Where to publish it.
    target: Arc<ArcSwap<GatewaySnapshot>>,
    /// The snapshot.
    next: Arc<GatewaySnapshot>,
}

impl Staged for Compiled {
    /// Publishes the snapshot, and hands the TLS settings it read to the health checks.
    /// Requests in flight keep the snapshot they started with; flows of datagrams see whether
    /// they still belong where they go.
    fn commit(self: Box<Self>) {
        for upstream in self.next.upstreams.values() {
            upstream.publish();
        }
        self.target.store(self.next);
        changes::note();
    }
}

#[cfg(test)]
mod tests {
    use wormway_core::config::DnsSettings;
    use wormway_core::routing::RequestHeaders;
    use wormway_dns::Resolver;

    use super::*;
    use crate::limit::Key;

    /// A request without headers.
    struct NoHeaders;

    impl RequestHeaders for NoHeaders {
        /// No header has a value.
        fn any(&self, _name: &str, _test: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
    }

    /// Reads TLS files relative to the working directory.
    fn files() -> Certificates {
        Certificates::new(".")
    }

    /// No outbounds but those that every configuration has.
    fn outbounds() -> Outbounds {
        Outbounds::new(Resolver::new(DnsSettings::default()), files())
    }

    /// Makes no probes until a test asks for health checks.
    fn prober() -> Arc<Prober> {
        Arc::default()
    }

    /// Parses a configuration, adding `version = 1` in front.
    fn parse(text: &str) -> Config {
        Config::from_toml(&format!("version = 1\n{text}")).unwrap()
    }

    /// The route of `GET /` for `host` on `listener`.
    fn route<'a>(
        snapshot: &'a GatewaySnapshot,
        listener: &str,
        host: Option<&str>,
    ) -> Option<&'a Arc<CompiledRoute>> {
        let request = Request {
            host,
            path: b"/",
            method: "GET",
            headers: &NoHeaders,
            query: b"",
            client: None,
        };
        snapshot.route(listener, &request)
    }

    /// Two listeners and an upstream that a route of one listener uses.
    const BASE: &str = r#"
        [listeners.web]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        [listeners.api]
        listen = ["127.0.0.1:0"]
        protocol = "http"
        [routes.app]
        listeners = ["web"]
        upstream = "app"
        [upstreams.app]
        targets = ["127.0.0.1:9001"]
        [upstreams.other]
        targets = ["127.0.0.1:9002"]
    "#;

    /// Each listener gets the routes meant for it, and routes without listeners go to all.
    #[tokio::test]
    async fn gives_each_listener_its_routes() {
        let snapshot = GatewaySnapshot::default()
            .compile(&parse(BASE), &files(), &outbounds(), &prober())
            .await
            .unwrap();
        assert!(route(&snapshot, "web", Some("example.com")).is_some());
        assert!(route(&snapshot, "api", Some("example.com")).is_none());
        assert!(route(&snapshot, "missing", None).is_none());

        let everywhere = BASE.replace("listeners = [\"web\"]\n", "");
        let snapshot = GatewaySnapshot::default()
            .compile(&parse(&everywhere), &files(), &outbounds(), &prober())
            .await
            .unwrap();
        assert!(route(&snapshot, "api", None).is_some());
    }

    /// Upstreams whose targets and balancing stay the same keep their runtime, whatever else
    /// changes; changed ones get a new runtime.
    #[tokio::test]
    async fn reuses_unchanged_upstreams() {
        let first = GatewaySnapshot::default()
            .compile(&parse(BASE), &files(), &outbounds(), &prober())
            .await
            .unwrap();
        let changed = BASE.replace("127.0.0.1:9002", "127.0.0.1:9003").replace(
            "targets = [\"127.0.0.1:9001\"]",
            "targets = [\"127.0.0.1:9001\"]\nretries = 0",
        );
        let second = first
            .compile(&parse(&changed), &files(), &outbounds(), &prober())
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &first.upstreams["app"].runtime,
            &second.upstreams["app"].runtime
        ));
        assert_eq!(second.upstreams["app"].retries(), 0);
        assert!(!Arc::ptr_eq(
            &first.upstreams["other"].runtime,
            &second.upstreams["other"].runtime
        ));
        let balanced = changed.replace("retries = 0", "balance = \"least_conn\"");
        let third = second
            .compile(&parse(&balanced), &files(), &outbounds(), &prober())
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(
            &second.upstreams["app"].runtime,
            &third.upstreams["app"].runtime
        ));
        let found = route(&second, "web", None).unwrap();
        assert!(Arc::ptr_eq(
            found.upstream(|_| 0).unwrap(),
            &second.upstreams["app"]
        ));
    }

    /// A route keeps its count of requests in progress, and its rate limit while the settings
    /// of the rate limit stay the same.
    #[tokio::test]
    async fn keeps_route_limits_across_changes() {
        let limited = BASE.replace(
            "upstream = \"app\"\n",
            "upstream = \"app\"\nrate_limit = { requests = 2, per = \"1m\" }\nconcurrency_limit = 5\n",
        );
        let first = GatewaySnapshot::default()
            .compile(&parse(&limited), &files(), &outbounds(), &prober())
            .await
            .unwrap();
        let unrelated = limited.replace("concurrency_limit = 5", "concurrency_limit = 6");
        let second = first
            .compile(&parse(&unrelated), &files(), &outbounds(), &prober())
            .await
            .unwrap();
        let (one, two) = (&first.routes["app"], &second.routes["app"]);
        assert!(Arc::ptr_eq(
            one.rate_limit.as_ref().unwrap(),
            two.rate_limit.as_ref().unwrap()
        ));
        let enter = |route: &CompiledRoute| {
            let limit = route.concurrency_limit.as_ref().unwrap();
            limit.enter(&Key::Route)
        };
        let places: Vec<_> = (0..5).map(|_| enter(one)).collect();
        assert!(places.iter().all(Option::is_some) && enter(one).is_none());
        let sixth = enter(two);
        assert!(sixth.is_some() && enter(two).is_none());

        let changed = unrelated.replace("requests = 2", "requests = 3");
        let third = second
            .compile(&parse(&changed), &files(), &outbounds(), &prober())
            .await
            .unwrap();
        let three = &third.routes["app"];
        assert!(!Arc::ptr_eq(
            two.rate_limit.as_ref().unwrap(),
            three.rate_limit.as_ref().unwrap()
        ));
        assert!(enter(three).is_none());
        drop(sixth);
        assert!(enter(three).is_some());

        let fourth = third
            .compile(&parse(BASE), &files(), &outbounds(), &prober())
            .await
            .unwrap();
        let four = &fourth.routes["app"];
        assert!(four.rate_limit.is_none() && four.concurrency_limit.is_none());
    }

    /// A host name that does not resolve rejects the configuration, at its target.
    #[tokio::test]
    async fn rejects_names_that_do_not_resolve() {
        let unknown = BASE.replace("127.0.0.1:9002", "unknown.invalid:9002");
        let issues = GatewaySnapshot::default()
            .compile(&parse(&unknown), &files(), &outbounds(), &prober())
            .await
            .err()
            .unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].path, "upstreams.other.targets[0]");
        assert!(issues[0].message.contains("unknown.invalid"), "{issues:?}");
    }

    /// TLS files that cannot be read reject the configuration at their setting, together with
    /// the other problems of the upstream.
    #[tokio::test]
    async fn rejects_unreadable_tls_files() {
        let broken = BASE.replace(
            "targets = [\"127.0.0.1:9002\"]",
            "targets = [\"unknown.invalid:9002\"]\n\
             tls = { ca = \"missing-ca.pem\", cert = \"missing.crt\", key = \"missing.key\" }",
        );
        let issues = GatewaySnapshot::default()
            .compile(&parse(&broken), &files(), &outbounds(), &prober())
            .await
            .err()
            .unwrap();
        let paths: Vec<&str> = issues.iter().map(|issue| issue.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "upstreams.other.targets[0]",
                "upstreams.other.tls.ca",
                "upstreams.other.tls.cert",
            ]
        );
        assert!(issues[1].message.contains("missing-ca.pem"), "{issues:?}");
    }
}
