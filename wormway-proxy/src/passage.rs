//! What clients ask for on its way through a proxy: who asked, how far it got, and how much went
//! each way.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use http::Method;
use tokio_util::sync::CancellationToken;
use wormway_accounts::{Account, Session};
use wormway_core::config::{Name, Transport};
use wormway_outbound::{Destination, Host, Noted, Outbound, Trail, Trails};
use wormway_runtime::{
    CLOSED, Counted, Direction, Endpoint, Listing, Meter, OpenConnection, Pass, Record, Way,
};

use crate::refusal::Refusal;
use crate::rules::Asked;
use crate::service::ProxyService;
use crate::tunnel::CONSUMER_GONE;

/// A client of a proxy.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Client {
    /// Its address, or the one that a trusted proxy told.
    pub(crate) address: SocketAddr,
    /// The trusted proxy that told it.
    pub(crate) proxy: Option<IpAddr>,
    /// The address of this machine that it has connected to.
    pub(crate) local: SocketAddr,
    /// The version of the TLS that it speaks with this proxy.
    pub(crate) tls: Option<&'static str>,
}

impl Client {
    /// The client at `address`, which `proxy` has told if it is not the one that connected, and
    /// which has connected to `local`.
    pub(crate) fn new(address: SocketAddr, proxy: Option<SocketAddr>, local: SocketAddr) -> Self {
        Self {
            address: SocketAddr::new(address.ip().to_canonical(), address.port()),
            proxy: proxy.map(|proxy| proxy.ip().to_canonical()),
            local,
            tls: None,
        }
    }

    /// Returns which outbounds what comes in from it over `transport` has gone through, as `trails`
    /// has it: none, unless it is this very process.
    pub(crate) fn trail(&self, trails: &Trails, transport: Transport) -> Trail {
        trails.of(transport, self.address, self.local)
    }
}

/// What a client asked for.
#[derive(Clone, Debug)]
pub(crate) enum Wish {
    /// A connection to its destination.
    Connection,
    /// To send datagrams there.
    Datagrams,
    /// A plain HTTP request with this method.
    Request(Method),
}

impl Wish {
    /// Returns what the access log has for it in place of a method.
    fn as_str(&self) -> &str {
        match self {
            Self::Connection => "CONNECT",
            Self::Datagrams => "UDP",
            Self::Request(method) => method.as_str(),
        }
    }
}

/// One thing that a client asked for: a connection to a destination, to send datagrams there, or a
/// plain HTTP request. It is counted and gets its line in the access log when it is dropped, which
/// is also how the runtime cuts it at the shutdown timeout.
pub(crate) struct Passage {
    /// The proxy.
    service: Arc<ProxyService>,
    /// Who asked.
    pub(crate) client: Client,
    /// When.
    started: Instant,
    /// The protocol that it asked with.
    protocol: &'static str,
    /// What it asked for.
    pub(crate) wish: Wish,
    /// The URL of a request.
    pub(crate) uri: Option<String>,
    /// Where it wants to go.
    destination: Option<String>,
    /// The host of the destination, for the access log.
    host: Option<String>,
    /// What the access log keeps of the headers.
    pub(crate) headers: LoggedHeaders,
    /// The consumer that it is from.
    pub(crate) consumer: Option<Name>,
    /// The rule that decided where it goes.
    pub(crate) rule: Option<Name>,
    /// Where it went.
    pub(crate) outbound: Option<Arc<Outbound>>,
    /// The address that it went to.
    pub(crate) target: Option<SocketAddr>,
    /// Keeps the note about the connection there.
    pub(crate) noted: Option<Noted>,
    /// How long it took to get there.
    pub(crate) connecting: Option<Duration>,
    /// Counts what goes through.
    pub(crate) tally: Option<Arc<Tally>>,
    /// What had gone through before, on a connection that takes several requests.
    pub(crate) before: (u64, u64),
    /// How it went, as a status of HTTP.
    pub(crate) status: u16,
    /// Why it failed or ended early.
    pub(crate) error: Option<Cow<'static, str>>,
    /// Whether it counts for nothing, because others stand for it.
    withdrawn: bool,
}

/// What the access log keeps of the headers of a request and of its answer.
#[derive(Default)]
pub(crate) struct LoggedHeaders {
    /// `User-Agent`.
    pub(crate) user_agent: Option<String>,
    /// `Referer`.
    pub(crate) referer: Option<String>,
    /// Those of the request that the lines hold besides.
    pub(crate) request: Option<Box<[Option<String>]>>,
    /// Those of the answer.
    pub(crate) response: Option<Box<[Option<String>]>>,
}

impl Passage {
    /// Something that `client` asks `service` for with `protocol`. Until there is an answer, it
    /// counts as given up by the client.
    pub(crate) fn new(service: Arc<ProxyService>, client: Client, protocol: &'static str) -> Self {
        let left = Refusal::left();
        Self {
            service,
            client,
            started: Instant::now(),
            protocol,
            wish: Wish::Connection,
            uri: None,
            destination: None,
            host: None,
            headers: LoggedHeaders::default(),
            consumer: None,
            rule: None,
            outbound: None,
            target: None,
            noted: None,
            connecting: None,
            tally: None,
            before: (0, 0),
            status: left.status,
            error: Some(left.into_error()),
            withdrawn: false,
        }
    }

    /// Ends it without counting it or writing a line: others stand for it.
    pub(crate) fn withdraw(mut self) {
        self.withdrawn = true;
    }

    /// Returns how long it may be silent.
    pub(crate) fn idle_timeout(&self) -> Duration {
        self.service.idle_timeout
    }

    /// Notes that it is to go to `destination`.
    pub(crate) fn heads_for(&mut self, destination: &Destination) {
        self.destination = Some(destination.to_string());
        if self.service.shared.access_log.is_some() {
            self.host = Some(match &destination.host {
                Host::Name(name) => name.to_string(),
                Host::Ip(ip) => ip.to_string(),
            });
        }
    }

    /// Returns what the rules go by for a connection to `destination` that came in on
    /// `listener`.
    pub(crate) fn asks<'a>(
        &'a self,
        listener: &'a Name,
        destination: &'a Destination,
    ) -> Asked<'a> {
        Asked {
            listener,
            consumer: self.consumer.as_ref(),
            client: self.client.address.ip(),
            destination,
            transport: Transport::Tcp,
        }
    }

    /// Notes that it was refused.
    pub(crate) fn refuse(&mut self, refusal: Refusal) {
        self.status = refusal.status;
        self.error = Some(refusal.into_error());
    }

    /// Starts to count what goes through, as a connection of the consumer with `account` if
    /// clients have to say who they are.
    pub(crate) fn count(&mut self, account: Option<&Arc<Account>>) -> Result<Arc<Tally>, Refusal> {
        let listener = &self.service.listener;
        let session = account.map(|account| account.open(listener)).transpose()?;
        Ok(self.count_with(Tally::new(self.service.clone(), session)))
    }

    /// Has `tally` count what goes through.
    pub(crate) fn count_with(&mut self, tally: Tally) -> Arc<Tally> {
        self.before = (0, 0);
        self.tally.insert(Arc::new(tally)).clone()
    }

    /// Adds it to the list of open connections for as long as the result is kept, now that it is
    /// there.
    pub(crate) fn list(&self) -> Option<Listing> {
        let (tally, outbound) = (self.tally.as_ref()?, self.outbound.as_ref()?);
        Some(self.service.shared.connections.list(OpenConnection {
            listener: self.service.listener.clone(),
            protocol: self.protocol,
            transport: match self.wish {
                Wish::Connection | Wish::Request(_) => Transport::Tcp,
                Wish::Datagrams => Transport::Udp,
            },
            client: self.client.address,
            consumer: self.consumer.clone(),
            destination: self.destination.clone(),
            way: Way::Proxy {
                rule: self.rule.clone(),
                outbound: outbound.name().clone(),
            },
            target: self.target.map(Endpoint::Ip),
            counted: tally.counted.clone(),
            end: tally.end.clone(),
        }))
    }
}

impl Drop for Passage {
    /// Counts it and writes its line.
    fn drop(&mut self) {
        if self.withdrawn {
            return;
        }
        let outbound = self.outbound.as_ref().map(|outbound| outbound.name());
        self.service.metrics.record(outbound, self.status);
        let Some(access_log) = &self.service.shared.access_log else {
            return;
        };
        let (up, down) = self.tally.as_ref().map_or((0, 0), |tally| tally.passed());
        let headers = std::mem::take(&mut self.headers);
        access_log.write(Record {
            time: SystemTime::now(),
            client_ip: Some(self.client.address.ip()),
            // Web servers in front mostly leave it out.
            client_port: Some(self.client.address.port()).filter(|port| *port != 0),
            proxy_ip: self.client.proxy,
            method: Some(self.wish.as_str().to_owned()),
            host: self.host.take(),
            uri: self.uri.take().or(self.destination.take()),
            protocol: self.protocol,
            status: self.status,
            request_bytes: up.saturating_sub(self.before.0),
            response_bytes: down.saturating_sub(self.before.1),
            duration: self.started.elapsed(),
            listener: self.service.listener.clone(),
            route: self.rule.take(),
            upstream: outbound.cloned(),
            target: self.target.map(Endpoint::Ip),
            upstream_duration: self.connecting,
            consumer: self.consumer.as_ref().map(Name::to_string),
            request_id: None,
            user_agent: headers.user_agent,
            referer: headers.referer,
            tls: self.client.tls.map(str::to_owned),
            request_headers: headers
                .request
                .unwrap_or_else(|| access_log.request_headers(|_| None)),
            response_headers: headers
                .response
                .unwrap_or_else(|| access_log.response_headers(|_| None)),
            error: self.error.take().map(Cow::into_owned),
        });
    }
}

/// Counts the bytes of a connection to a destination, or of the datagrams that go there: for the
/// access log, for the metrics of the listener, and for the consumer, whose limits hold for it.
pub(crate) struct Tally {
    /// The proxy.
    service: Arc<ProxyService>,
    /// The connection of the consumer.
    session: Option<Arc<Session>>,
    /// The bytes that went each way.
    counted: Arc<Counted>,
    /// Tells it to end.
    end: CancellationToken,
}

impl Tally {
    /// Counts for `service`, and for the consumer with `session`, or for those that do not say who
    /// they are.
    pub(crate) fn new(service: Arc<ProxyService>, session: Option<Session>) -> Self {
        let end = session.as_ref().map(Session::end);
        if session.is_none() {
            service.strangers.connect();
        }
        Self {
            service,
            session: session.map(Arc::new),
            counted: Arc::default(),
            end: end.unwrap_or_default(),
        }
    }

    /// Returns one that counts a part of this, which ends together with it.
    pub(crate) fn part(&self) -> Self {
        Self {
            service: self.service.clone(),
            session: self.session.clone(),
            counted: Arc::default(),
            end: self.end.clone(),
        }
    }

    /// Returns the bytes from the client and those to it so far.
    pub(crate) fn passed(&self) -> (u64, u64) {
        (self.counted.up(), self.counted.down())
    }

    /// Returns the name of the consumer.
    pub(crate) fn consumer(&self) -> Option<&Name> {
        self.session
            .as_ref()
            .map(|session| session.account().name())
    }

    /// Waits until it has to end, and returns why.
    pub(crate) async fn ended(&self) -> &'static str {
        self.end.cancelled().await;
        self.end_reason().unwrap_or(CLOSED)
    }

    /// Returns why it has to end, if it has to: somebody has asked for it, or the consumer may not
    /// be connected any longer.
    pub(crate) fn end_reason(&self) -> Option<&'static str> {
        let is_over = self
            .session
            .as_ref()
            .is_some_and(|session| session.is_over());
        let reason = if is_over { CONSUMER_GONE } else { CLOSED };
        self.end.is_cancelled().then_some(reason)
    }
}

impl Meter for Tally {
    /// Counts the bytes, and has them wait or stop as the limits of the consumer say.
    fn count(&self, direction: Direction, bytes: usize) -> Pass {
        self.counted.add(direction, bytes);
        self.service.metrics.pass(direction, bytes);
        match &self.session {
            Some(session) => session.count(direction, bytes),
            None => {
                self.service.strangers.add(direction, bytes as u64);
                Pass::On
            }
        }
    }

    /// Reads as much at once as the limits of the consumer leave.
    fn piece(&self, direction: Direction) -> usize {
        let session = self.session.as_ref();
        session.map_or(usize::MAX, |session| session.piece(direction))
    }
}
