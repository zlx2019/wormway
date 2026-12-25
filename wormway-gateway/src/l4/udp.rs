//! The UDP listeners. The datagrams of each client go to a target of the upstream of its route,
//! through a socket of their own or a way of their own through an outbound, so that the target sees
//! a flow for each client and its answers find the way back. A flow ends once both sides have been
//! silent for a while, or as soon as every answer has come if the route tells how many there are.
//!
//! Nothing says that a target is there before it answers. When the system learns that nobody
//! listens, another target gets what the client has just sent. A flow can go on for days, so its
//! client moves to another target when its own is taken out of the upstream, when its health
//! checks fail, or when it owes answers for too long while the client goes on asking: the flow
//! takes nothing more then, stays a moment for the answers on their way, and what the client
//! sends next starts another one.

use std::cell::RefCell;
use std::future::{pending, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use arc_swap::ArcSwap;
use pingora::lb::Backend;
use pingora::{Error, ErrorType};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::{Instant, Sleep};
use tokio_util::sync::CancellationToken;
use wormway_core::config::{Listener, Name, Transport};
use wormway_runtime::{
    BoxError, CLOSED, Counted, DatagramClient, Direction, Flow, Listing, Service, ServiceFactory,
    Shutdown, StartedFlow, datagram_error, datagram_header,
};

use super::detour::Step;
use super::way::{Answers, Way, is_too_long, refused};
use super::{CUT, Common, Ends, Outcome, Recorders, Refusal, Trip, count_traffic, pick};
use crate::changes;
use crate::limit::Pace;
use crate::probe::describe;
use crate::proxy::{attempt_result, error_status};
use crate::route::CompiledRoute;
use crate::snapshot::GatewaySnapshot;
use crate::telemetry::ConnectionMetrics;
use crate::upstream::CompiledUpstream;

/// How long a flow that takes nothing more waits for the answers on their way, and the longest
/// silence of one whose listener drains.
const LINGER: Duration = Duration::from_secs(1);
/// How many datagrams of a client are kept for another target.
const KEPT: u64 = 4;
/// The most bytes that they may have. Anyone can start flows from addresses that are not theirs,
/// so each must not hold much.
const KEPT_BYTES: usize = 4096;
/// How long after the start of a flow they are worth sending again.
const KEPT_FOR: Duration = Duration::from_secs(1);
/// Room for the largest datagram.
const MAX_LEN: usize = 64 * 1024;

thread_local! {
    /// What the flows of this thread receive answers into, so that none holds room of its own.
    static SCRATCH: RefCell<Box<[u8]>> = RefCell::new(vec![0; MAX_LEN].into());
}

/// Builds the service of each listener with protocol `udp`.
pub(crate) struct UdpListeners {
    /// Routes and upstreams in effect, shared by every listener.
    snapshot: Arc<ArcSwap<GatewaySnapshot>>,
    /// Keep track of the flows.
    recorders: Recorders,
}

impl UdpListeners {
    /// Creates the factory.
    pub(crate) fn new(snapshot: Arc<ArcSwap<GatewaySnapshot>>, recorders: Recorders) -> Self {
        Self {
            snapshot,
            recorders,
        }
    }
}

impl ServiceFactory for UdpListeners {
    /// Builds the service.
    fn create(&self, name: &Name, _: &Listener) -> Result<Arc<dyn Service>, BoxError> {
        Ok(Arc::new(UdpService {
            common: Common::new(name.clone(), Transport::Udp, &self.recorders),
            snapshot: self.snapshot.clone(),
        }))
    }
}

/// Passes the flows of one listener on.
struct UdpService {
    /// The listener, the access log and the metrics.
    common: Common,
    /// Routes and upstreams in effect.
    snapshot: Arc<ArcSwap<GatewaySnapshot>>,
}

impl Service for UdpService {
    /// Finds the route of a client and opens the way to a target of its upstream, unless the route
    /// turns the client away: its datagrams are dropped then, one by one, without a line in the
    /// access log for each.
    fn start_flow(
        self: Arc<Self>,
        client: DatagramClient,
        first: &mut [u8],
        shutdown: Shutdown,
    ) -> Option<StartedFlow> {
        let peer = client.peer();
        let ends = Ends {
            client: SocketAddr::new(peer.ip().to_canonical(), peer.port()),
            proxy: None,
            server: client.local(),
        };
        let (mut trip, mut tried) = (Trip::default(), Vec::new());
        match self.open(ends, &mut trip, &mut tried) {
            Ok((passage, answers)) => {
                self.common.strangers.connect();
                passage.take(&client, first);
                let passage = Arc::new(passage);
                let outcome = Outcome {
                    status: 200,
                    protocol: "UDP",
                    host: None,
                    tls: None,
                    error: Some(CUT.into()),
                };
                let mut run = Run {
                    passage: passage.clone(),
                    answers,
                    trip,
                    tried,
                    client,
                    outcome,
                    listing: None,
                    end: CancellationToken::new(),
                };
                run.list();
                Some(StartedFlow {
                    flow: passage,
                    until: Box::pin(run.until_over(shutdown)),
                })
            }
            Err(refusal) => {
                tracing::debug!(
                    listener = %self.common.listener, client = %peer,
                    status = refusal.status, "datagram dropped: {}", refusal.reason
                );
                self.common.metrics(&trip).record(refusal.status);
                None
            }
        }
    }
}

impl UdpService {
    /// Finds the route of a client and opens the way to a target of its upstream, unless the route
    /// turns the client away. Notes in `trip` how far it got, and in `tried` the targets.
    fn open(
        self: &Arc<Self>,
        ends: Ends,
        trip: &mut Trip,
        tried: &mut Vec<Backend>,
    ) -> Result<(Passage, Answers), Refusal> {
        // Counted first: after a change in between, the flow looks again.
        let checked = changes::count();
        let snapshot = self.snapshot.load();
        let (route, upstream) = self.common.route(&snapshot, None, ends.client.ip(), trip)?;
        let told = route
            .passed_on
            .as_ref()
            .is_some_and(|passed_on| passed_on.proxy_protocol.is_some());
        let header = if told {
            datagram_header(ends.client, ends.server)
        } else {
            Vec::new()
        };
        let mut failure = None;
        let way = next_way(upstream, &ends, trip, tried, &mut failure);
        let (way, answers) = way.ok_or_else(|| Refusal::no_target(failure.as_deref()))?;
        let (Some(route), Some(upstream)) = (trip.route.clone(), trip.upstream.clone()) else {
            // Not expected: both were just found.
            return Err(Refusal::new(500, "route without upstream"));
        };
        let kept = (upstream.retries() > 0).then(Vec::new);
        let passage = Passage {
            service: self.clone(),
            ends,
            route,
            upstream,
            way: ArcSwap::from_pointee(way),
            checked: AtomicU64::new(checked),
            header,
            started: Instant::now(),
            asked: Asked::default(),
            asked_at: AtomicU64::new(0),
            answered_at: AtomicU64::new(0),
            counted: Arc::default(),
            kept: Mutex::new(kept),
            failure: Mutex::default(),
            wake: Notify::new(),
        };
        Ok((passage, answers))
    }
}

/// Opens the way to the next target of `upstream` that is not among `tried`, to which it adds
/// the targets that it tries. Returns `None` when there is none left, or when as many were tried
/// as the upstream allows; `failure` is the error of the last one then.
fn next_way(
    upstream: &CompiledUpstream,
    ends: &Ends,
    trip: &mut Trip,
    tried: &mut Vec<Backend>,
    failure: &mut Option<Box<Error>>,
) -> Option<(Way, Answers)> {
    while tried.len() <= upstream.retries() as usize {
        let picked = pick(upstream, ends.client.ip(), tried)?;
        trip.inflight = picked.inflight;
        tried.push(picked.target.clone());
        let target = trip.target.insert(picked.target);
        match Way::open(upstream, target) {
            Ok(opened) => return Some(opened),
            Err(error) => {
                upstream.runtime.failed(target, &error);
                upstream.attempts.record(attempt_result(Some(&error)));
                *failure = Some(error);
            }
        }
    }
    None
}

/// Counts the datagrams from a client, for as long as its flow takes them.
#[derive(Default)]
struct Asked(AtomicU64);

impl Asked {
    /// Set in the count once the flow takes nothing more.
    const CLOSED: u64 = 1 << 63;

    /// Counts another one and returns how many came before it, or `None` if the flow takes nothing
    /// more. Whatever the caller stored before can be seen along with the count.
    fn add(&self) -> Option<u64> {
        let before = self.0.fetch_add(1, Ordering::Release);
        if before & Self::CLOSED != 0 {
            self.0.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(before)
    }

    /// Returns how many the flow has taken.
    fn count(&self) -> u64 {
        self.0.load(Ordering::Acquire) & !Self::CLOSED
    }

    /// Makes the flow take nothing more.
    fn close(&self) {
        self.0.fetch_or(Self::CLOSED, Ordering::Relaxed);
    }

    /// Makes the flow take nothing more, unless it has taken another one since there were `seen`.
    /// Returns whether it takes nothing more.
    fn close_after(&self, seen: u64) -> bool {
        let closed = seen | Self::CLOSED;
        let (new, old) = (Ordering::Relaxed, Ordering::Relaxed);
        match self.0.compare_exchange(seen, closed, new, old) {
            Ok(_) => true,
            Err(found) => found & Self::CLOSED != 0,
        }
    }
}

/// A flow, as the loop that receives from its client sees it.
struct Passage {
    /// The service.
    service: Arc<UdpService>,
    /// The client, and what it sends to.
    ends: Ends,
    /// The route.
    route: Arc<CompiledRoute>,
    /// The upstream.
    upstream: Arc<CompiledUpstream>,
    /// The way to the target in use.
    way: ArcSwap<Way>,
    /// The number of changes when the client was last found to belong there.
    checked: AtomicU64,
    /// The PROXY protocol header in front of every datagram, empty unless the route asks for it.
    header: Vec<u8>,
    /// When the flow started.
    started: Instant,
    /// Datagrams from the client so far.
    asked: Asked,
    /// When the last one came, in milliseconds since the start.
    asked_at: AtomicU64,
    /// When the last answer came, likewise.
    answered_at: AtomicU64,
    /// The bytes that went each way.
    counted: Arc<Counted>,
    /// What the client has sent, for another target if this one is not there. `None` once an
    /// answer has come, or more than is kept.
    kept: Mutex<Option<Vec<Box<[u8]>>>>,
    /// Why the target cannot be reached, if sending to it showed that.
    failure: Mutex<Option<io::Error>>,
    /// Tells the task of the flow about that, or that the flow takes nothing more.
    wake: Notify,
}

impl Flow for Passage {
    /// Sends the datagram on to the target, unless the flow takes nothing more or the client
    /// belongs somewhere else by now.
    fn take(&self, _: &DatagramClient, datagram: &mut [u8]) -> bool {
        if !self.belongs() {
            self.asked.close();
            self.wake.notify_one();
            return false;
        }
        // Before it is counted, so that whoever sees the count sees the time as well.
        self.asked_at.store(self.now(), Ordering::Relaxed);
        let Some(before) = self.asked.add() else {
            return false;
        };
        self.count(Direction::Up, datagram.len());
        // Locked while it is sent: another target gets it either from here or from what is kept.
        let mut kept = (before <= KEPT).then(|| lock(&self.kept));
        if let Some(kept) = &mut kept {
            keep(kept, datagram);
        }
        self.send(datagram);
        true
    }
}

/// Adds `datagram` to what is `kept` of a flow, or keeps nothing more if that is too much.
fn keep(kept: &mut Option<Vec<Box<[u8]>>>, datagram: &[u8]) {
    let Some(before) = kept else {
        return;
    };
    let bytes: usize = before.iter().map(|datagram| datagram.len()).sum();
    if before.len() as u64 == KEPT || bytes + datagram.len() > KEPT_BYTES {
        *kept = None;
    } else {
        before.push(datagram.into());
    }
}

impl Passage {
    /// Whether the client still belongs at the target, where the route sends it. It looks only
    /// after something has changed.
    fn belongs(&self) -> bool {
        let changes = changes::count();
        if self.checked.load(Ordering::Relaxed) == changes {
            return true;
        }
        let ip = self.ends.client.ip();
        let snapshot = self.service.snapshot.load();
        let belongs = self
            .service
            .common
            .find_route(&snapshot, None, ip)
            .filter(|route| route.access.admits(ip))
            .and_then(|route| route.upstream_named(self.upstream.name()))
            .filter(|upstream| upstream.is_reached_like(&self.upstream))
            .is_some_and(|upstream| upstream.runtime.keeps(&self.way.load().target));
        if belongs {
            self.checked.store(changes, Ordering::Relaxed);
        }
        belongs
    }

    /// Sends `datagram` to the target, behind the header if there is one. It is lost if the system
    /// has no room for it, or cannot send one as long.
    fn send(&self, datagram: &[u8]) {
        let Err(error) = self.way.load().send(&self.header, datagram) else {
            return;
        };
        use io::ErrorKind::{ConnectionRefused, HostUnreachable, NetworkUnreachable};
        if matches!(
            error.kind(),
            ConnectionRefused | HostUnreachable | NetworkUnreachable
        ) {
            *lock(&self.failure) = Some(error);
            self.wake.notify_one();
        } else {
            self.lose(Direction::Up);
        }
    }

    /// Goes on over `way`, where what is kept goes first.
    fn go_over(&self, way: Way) {
        let kept = lock(&self.kept);
        self.way.store(Arc::new(way));
        if self.started.elapsed() < KEPT_FOR {
            for datagram in kept.iter().flatten() {
                self.send(datagram);
            }
        }
    }

    /// Counts a datagram of `bytes` that goes `direction`.
    fn count(&self, direction: Direction, bytes: usize) {
        self.counted.add(direction, bytes);
        self.service.common.strangers.add(direction, bytes as u64);
        if let Some(metrics) = self.metrics() {
            metrics.pass(direction, bytes);
        }
    }

    /// Counts a datagram that got lost here on its way in `direction`.
    fn lose(&self, direction: Direction) {
        if let Some(metrics) = self.metrics() {
            metrics.lose(direction);
        }
    }

    /// Returns the metrics of the route on this listener.
    fn metrics(&self) -> Option<&ConnectionMetrics> {
        let listener = &self.service.common.listener;
        self.route.passed_on.as_ref()?.metrics(listener)
    }

    /// Returns the time since the start in milliseconds.
    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Returns how many answers `asked` datagrams of the client get, if the route tells.
    fn expected(&self, asked: u64) -> Option<u64> {
        let each = self.route.passed_on.as_ref()?.responses?;
        Some(asked.saturating_mul(each.get().into()))
    }

    /// Whether the target owes answers, of which `answers` have come.
    fn owes(&self, answers: u64) -> bool {
        let expected = self.expected(self.asked.count());
        expected.is_some_and(|expected| answers < expected)
    }

    /// Returns how long both sides may be silent, less if the listener is `draining`.
    fn idle(&self, draining: bool) -> Duration {
        let idle = self.route.timeouts.idle(true).get();
        if draining { idle.min(LINGER) } else { idle }
    }

    /// Returns what the time has come for, or else when to look again.
    fn look(&self, progress: &Progress) -> Result<Instant, Event> {
        let idle = self.idle(progress.draining);
        let after = |at: &AtomicU64| {
            self.started + Duration::from_millis(at.load(Ordering::Relaxed)) + idle
        };
        loop {
            let now = Instant::now();
            if let Some(end) = progress.end {
                return if end <= now {
                    Err(Event::Silent)
                } else {
                    Ok(end)
                };
            }
            let asked = self.asked.count();
            let answers_due = after(&self.answered_at);
            let silent = answers_due.max(after(&self.asked_at));
            if silent <= now {
                if self.asked.close_after(asked) {
                    return Err(Event::Silent);
                }
                continue;
            }
            // The client goes on, but the target may be gone.
            if self.owes(progress.answers) {
                if answers_due <= now {
                    self.asked.close();
                    return Err(Event::Overdue);
                }
                return Ok(answers_due);
            }
            return Ok(silent);
        }
    }

    /// Passes `answers` on to `client`, until something else is to be done, or `end` is cancelled.
    /// `timer` goes off when it may be time for something.
    async fn next_event(
        &self,
        answers: &mut Answers,
        client: &DatagramClient,
        progress: &mut Progress,
        mut timer: Pin<&mut Sleep>,
        shutdown: &mut Shutdown,
        end: &CancellationToken,
    ) -> Event {
        if let Some(until) = progress.paused.take() {
            tokio::select! {
                () = tokio::time::sleep_until(until) => {}
                () = poll_fn(|cx| answers.poll_pass_on(cx)) => {}
            }
        }
        let mut failing = pin!(self.fails(answers.socket()));
        loop {
            tokio::select! {
                biased;
                () = self.wake.notified() => {
                    if let Some(error) = lock(&self.failure).take() {
                        return Event::Failed(refused(error));
                    }
                    return Event::Moved;
                }
                () = end.cancelled() => return Event::Closed,
                event = poll_fn(|cx| self.poll_answers(cx, answers, client, progress)) => {
                    return event;
                }
                error = &mut failing => return Event::Failed(error),
                () = timer.as_mut() => match self.look(progress) {
                    Ok(at) => {
                        timer.as_mut().reset(at);
                        answers.rest();
                    }
                    Err(event) => return event,
                },
                _ = shutdown.changed(), if !progress.draining => {
                    progress.draining = true;
                    timer.as_mut().reset(Instant::now());
                }
            }
        }
    }

    /// Waits until the system knows that what goes through `socket` does not get to the target. On
    /// Linux, those who wait for answers do not hear of that.
    async fn fails(&self, socket: Option<Arc<UdpSocket>>) -> Box<Error> {
        let Some(socket) = socket else {
            return pending().await;
        };
        loop {
            let error = datagram_error(&socket).await;
            if !is_too_long(&error) {
                return refused(error);
            }
            self.lose(Direction::Up);
        }
    }

    /// Sends `client` this `answer`, and counts it.
    fn answer(&self, client: &DatagramClient, answer: &[u8]) {
        self.answered_at.store(self.now(), Ordering::Relaxed);
        self.count(Direction::Down, answer.len());
        if client.send(answer).is_err() {
            self.lose(Direction::Down);
        }
    }

    /// Does the part of [`Passage::next_event`] that receives and sends, for as long as there is
    /// something to receive.
    fn poll_answers(
        &self,
        cx: &mut Context<'_>,
        answers: &mut Answers,
        client: &DatagramClient,
        progress: &mut Progress,
    ) -> Poll<Event> {
        SCRATCH.with_borrow_mut(|scratch| {
            loop {
                let asked = self.asked.count();
                let all = self.expected(asked);
                if progress.answers > 0
                    && all.is_some_and(|all| progress.answers >= all)
                    && self.asked.close_after(asked)
                {
                    return Poll::Ready(Event::Complete);
                }
                let mut length = 0;
                let polled = answers.poll_next(cx, scratch, |step| match step {
                    Step::Answer(answer) => {
                        length = answer.len();
                        self.answer(client, answer);
                    }
                    Step::Lost => self.lose(Direction::Up),
                });
                match ready!(polled) {
                    Ok(true) => {}
                    Ok(false) => return Poll::Ready(Event::Left),
                    Err(error) => return Poll::Ready(Event::Failed(error)),
                }
                progress.answers += 1;
                let now = Instant::now();
                let pause = progress
                    .pace
                    .as_mut()
                    .and_then(|pace| pace.pause(length, now.into_std()));
                progress.paused = pause.map(|pause| now + pause);
                if progress.answers == 1 {
                    return Poll::Ready(Event::Answered);
                }
                if progress.paused.is_some() {
                    return Poll::Ready(Event::Paused);
                }
            }
        })
    }
}

/// How far the answers of a flow have got.
struct Progress {
    /// Datagrams from the target so far.
    answers: u64,
    /// Spreads what goes to the client over time.
    pace: Option<Pace>,
    /// When to go on with the answers, after a piece of them.
    paused: Option<Instant>,
    /// Whether the listener drains.
    draining: bool,
    /// When the flow ends whatever comes, once it takes nothing more.
    end: Option<Instant>,
}

impl Progress {
    /// Notes that the flow takes nothing more, and returns when it ends at the latest.
    fn linger(&mut self) -> Instant {
        *self.end.get_or_insert_with(|| Instant::now() + LINGER)
    }
}

/// What the task of a flow has to see to.
enum Event {
    /// The first answer has come.
    Answered,
    /// More answers have to wait for a moment.
    Paused,
    /// Every answer has come.
    Complete,
    /// Neither side has sent anything for too long.
    Silent,
    /// The target owes answers for too long, while the client has gone on.
    Overdue,
    /// The client belongs somewhere else by now.
    Moved,
    /// The way through the outbound is of no use any longer.
    Left,
    /// Somebody has asked for the end of the flow.
    Closed,
    /// The target cannot be reached.
    Failed(Box<Error>),
}

/// A flow, as its task sees it. It is counted and gets its line in the access log when it is
/// dropped, which is also how the runtime cuts it at the shutdown timeout.
struct Run {
    /// What the loop that receives from the client has.
    passage: Arc<Passage>,
    /// Where the answers of the target come from.
    answers: Answers,
    /// The route, the upstream and the target.
    trip: Trip,
    /// The targets tried so far.
    tried: Vec<Backend>,
    /// The way to answer the client.
    client: DatagramClient,
    /// How it went.
    outcome: Outcome,
    /// Keeps the flow in the list of open connections.
    listing: Option<Listing>,
    /// Ends it.
    end: CancellationToken,
}

impl Drop for Run {
    /// Counts the flow and writes its line.
    fn drop(&mut self) {
        let passage = &self.passage;
        passage.service.common.finish(
            &passage.ends,
            &self.trip,
            &passage.counted,
            passage.started.into_std(),
            &mut self.outcome,
        );
    }
}

impl Run {
    /// Has the list of open connections show the flow as it is now.
    fn list(&mut self) {
        let Self {
            passage,
            trip,
            outcome,
            end,
            ..
        } = self;
        let common = &passage.service.common;
        self.listing = common.list(&passage.ends, trip, outcome, &passage.counted, end);
    }

    /// Passes the answers of the target on until the flow is over, and tries another target when
    /// one turns out not to be there before it has answered.
    async fn until_over(mut self, mut shutdown: Shutdown) {
        let passage = self.passage.clone();
        let upstream = &passage.upstream;
        let mut progress = Progress {
            answers: 0,
            pace: passage.route.bandwidth_limit.as_ref().map(Pace::new),
            paused: None,
            draining: *shutdown.borrow(),
            end: None,
        };
        let idle = passage.idle(progress.draining);
        let mut timer = pin!(tokio::time::sleep_until(passage.started + idle));
        let mut sent = Instant::now();
        let failure = loop {
            let event = passage
                .next_event(
                    &mut self.answers,
                    &self.client,
                    &mut progress,
                    timer.as_mut(),
                    &mut shutdown,
                    &self.end,
                )
                .await;
            let (overdue, gone) = (
                matches!(event, Event::Overdue),
                matches!(event, Event::Failed(_) | Event::Left),
            );
            let error = match event {
                Event::Answered => {
                    *lock(&passage.kept) = None;
                    self.answered(sent);
                    continue;
                }
                Event::Paused => continue,
                Event::Moved => {
                    timer.as_mut().reset(progress.linger());
                    continue;
                }
                Event::Closed => {
                    self.end(progress.answers > 0, None);
                    self.outcome.error = Some(CLOSED.into());
                    return;
                }
                Event::Complete => break None,
                // What the client sends next takes another way.
                Event::Silent | Event::Left if !passage.owes(progress.answers) => break None,
                Event::Silent | Event::Overdue => Error::new_up(ErrorType::ReadTimedout),
                Event::Left => {
                    let problem = "the way through the outbound was closed";
                    Error::explain(ErrorType::ConnectionClosed, problem).into_up()
                }
                Event::Failed(error) => error,
            };
            if progress.end.is_none()
                && let Some(target) = &self.trip.target
            {
                upstream.runtime.failed(target, &error);
            }
            if overdue {
                timer.as_mut().reset(progress.linger());
                continue;
            }
            if progress.answers > 0 {
                break Some(error);
            }
            upstream.attempts.record(attempt_result(Some(&error)));
            let mut failure = Some(error);
            // A target that is there but does not answer has got what the client sent.
            if !gone || progress.end.is_some() {
                break failure;
            }
            let (ends, trip) = (&passage.ends, &mut self.trip);
            let next = next_way(upstream, ends, trip, &mut self.tried, &mut failure);
            let Some((way, answers)) = next else {
                break failure;
            };
            sent = Instant::now();
            passage.go_over(way);
            self.answers = answers;
            self.list();
        };
        self.end(progress.answers > 0, failure.as_deref());
    }

    /// Notes that the target has answered what was `sent` to it.
    fn answered(&mut self, sent: Instant) {
        let upstream = &self.passage.upstream;
        self.trip.upstream_duration = Some(sent.elapsed());
        if let Some(target) = &self.trip.target {
            upstream.runtime.passed(target, sent.into_std());
        }
        upstream.attempts.record("ok");
        self.count_traffic(false, sent.elapsed());
    }

    /// Counts the flow in the traffic of the last minute, as an error if `error`, with how long
    /// it took to reach the upstream.
    fn count_traffic(&self, error: bool, duration: Duration) {
        let all = &self.passage.service.snapshot.load().all;
        count_traffic(all, &self.trip, error, duration);
    }

    /// Notes how the flow went: it was `answered` or not, and ended with `failure`, if it failed.
    fn end(&mut self, answered: bool, failure: Option<&Error>) {
        let passage = &self.passage;
        // Whatever ended it, the flow takes nothing more.
        passage.asked.close();
        self.outcome.error = failure.map(|error| describe(error).into());
        if answered {
            return;
        }
        if let Some(error) = failure {
            self.outcome.status = error_status(error);
            let refusal = Refusal::no_target(Some(error));
            let common = &passage.service.common;
            common.log_refusal(&refusal, &passage.ends, &self.trip);
        } else {
            passage.upstream.attempts.record("ok");
        }
        self.count_traffic(failure.is_some(), passage.started.elapsed());
    }
}

/// Locks `mutex`.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A flow is closed only if nothing has come since it was found to be over, and counts nothing
    /// after that.
    #[test]
    fn closes_after_the_last_datagram() {
        let asked = Asked::default();
        assert_eq!((asked.add(), asked.add()), (Some(0), Some(1)));
        assert!(!asked.close_after(1));
        assert_eq!((asked.add(), asked.count()), (Some(2), 3));
        assert!(asked.close_after(3));
        assert_eq!((asked.add(), asked.count()), (None, 3));
        // Once it is closed, it stays so whatever was seen.
        assert!(asked.close_after(3) && asked.close_after(2));
        assert_eq!(asked.count(), 3);

        let asked = Asked::default();
        asked.close();
        assert_eq!((asked.add(), asked.count()), (None, 0));
    }

    /// Only a few short datagrams are kept for another target.
    #[test]
    fn keeps_a_few_datagrams() {
        let mut kept = Some(Vec::new());
        for _ in 0..KEPT {
            keep(&mut kept, &[0; 100]);
        }
        assert_eq!(kept.as_ref().map(Vec::len), Some(4));
        keep(&mut kept, b"one more");
        assert_eq!(kept, None);
        keep(&mut kept, b"and another");
        assert_eq!(kept, None);

        let mut kept = Some(Vec::new());
        keep(&mut kept, &[0; 3000]);
        assert_eq!(kept.as_ref().map(Vec::len), Some(1));
        keep(&mut kept, &[0; 3000]);
        assert_eq!(kept, None);
    }
}
