//! What clients ask for on its way through a proxy: who asked, how far it got, and how much went
//! each way.

use std::borrow::Cow;
use std::future::pending;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use http::Method;
use wormway_accounts::{Account, Session};
use wormway_core::config::{Name, Transport};
use wormway_outbound::{Destination, Host, Outbound};
use wormway_runtime::{Counted, Direction, Endpoint, Meter, Pass, Record};

use crate::refusal::Refusal;
use crate::rules::Asked;
use crate::service::ProxyService;

/// A client of a proxy.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Client {
    /// Its address, or the one that a trusted proxy told.
    pub(crate) address: SocketAddr,
    /// The trusted proxy that told it.
    pub(crate) proxy: Option<IpAddr>,
    /// The address of this machine that it has connected to.
    pub(crate) local: IpAddr,
    /// The version of the TLS that it speaks with this proxy.
    pub(crate) tls: Option<&'static str>,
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
    /// Where it wants to go: the destination of a connection, the URL of a request.
    pub(crate) uri: Option<String>,
    /// The host of the destination.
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
            host: None,
            headers: LoggedHeaders::default(),
            consumer: None,
            rule: None,
            outbound: None,
            target: None,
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

    /// Notes for the access log that it is to go to `destination`.
    pub(crate) fn heads_for(&mut self, destination: &Destination) {
        if self.service.shared.access_log.is_none() {
            return;
        }
        self.host = Some(match &destination.host {
            Host::Name(name) => name.to_string(),
            Host::Ip(ip) => ip.to_string(),
        });
        self.uri.get_or_insert_with(|| destination.to_string());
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
        let session = match account {
            Some(account) => Some(Arc::new(account.open(&self.service.listener)?)),
            None => {
                self.service.strangers.connect();
                None
            }
        };
        Ok(self.count_for(session))
    }

    /// Starts to count what goes through as part of `session`.
    pub(crate) fn count_for(&mut self, session: Option<Arc<Session>>) -> Arc<Tally> {
        let tally = Arc::new(Tally::new(self.service.clone(), session));
        self.before = (0, 0);
        self.tally.insert(tally).clone()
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
            client_port: Some(self.client.address.port()),
            proxy_ip: self.client.proxy,
            method: Some(self.wish.as_str().to_owned()),
            host: self.host.take(),
            uri: self.uri.take(),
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
    counted: Counted,
}

impl Tally {
    /// Counts for `service`, and for the consumer with `session`.
    pub(crate) fn new(service: Arc<ProxyService>, session: Option<Arc<Session>>) -> Self {
        Self {
            service,
            session,
            counted: Counted::default(),
        }
    }

    /// Returns the connection of the consumer, for others that belong to it.
    pub(crate) fn session(&self) -> Option<Arc<Session>> {
        self.session.clone()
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

    /// Waits until the consumer may not be connected any longer, which is never without one.
    pub(crate) async fn ended(&self) {
        match &self.session {
            Some(session) => session.ended().await,
            None => pending().await,
        }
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
