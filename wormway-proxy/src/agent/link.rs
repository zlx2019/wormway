//! A link to another Wormway, and what comes in over it.

use std::net::{Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::timeout;
use wormway_outbound::{Destination, Failure};
use wormway_protocols::Carrier;
use wormway_runtime::Shutdown;
use wormway_tunnel::{Answer, Event, Frames, Keeper, Problem, Request, Stream};

use super::ways::Ways;
use crate::association::{Association, Caller, drained};
use crate::datagrams::Datagrams;
use crate::hysteria2::Open;
use crate::passage::{Client, Passage, Tally};
use crate::refusal::Refusal;
use crate::service::{FOREVER, Opened, ProxyService, run};
use crate::tunnel::Tunnel;

/// What the logs call it.
const PROTOCOL: &str = "Tunnel";
/// How long the other side may take until it has said on a stream what that is for.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long what is open may take to notice that the link is over.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Serves what comes in over the link of `keeper`, which goes to `address`, until it is over.
/// `lost` gets to know as soon as nothing new will come in over it, and why. Once `shutdown` says
/// so, it ends when nothing is left of what goes through it.
pub(super) async fn serve(
    service: Arc<ProxyService>,
    mut keeper: Keeper,
    address: SocketAddr,
    lost: oneshot::Sender<String>,
    shutdown: Shutdown,
) {
    let nowhere = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    let client = Client::new(address, None, nowhere);
    let ways = Arc::new(Ways::default());
    let mut streams = JoinSet::new();
    let mut drains = pin!(drained(Some(shutdown)));
    let (mut is_draining, mut lost) = (false, Some(lost));
    let mut lose = |problem: &str| {
        if let Some(lost) = lost.take() {
            // Nobody may care any longer.
            let _ = lost.send(problem.to_owned());
        }
    };
    let problem = loop {
        let event = tokio::select! {
            event = keeper.next() => event,
            Some(_) = streams.join_next() => continue,
            () = &mut drains, if !is_draining => {
                is_draining = true;
                keeper.link().leave();
                continue;
            }
        };
        match event {
            Event::Stream(stream) => {
                let opening = open(service.clone(), client, stream, ways.clone());
                // Boxed, so that a tunnel does not hold on to what only its start needs.
                streams.spawn(run(Box::pin(opening)));
            }
            Event::Datagram(datagram) => ways.sort(&datagram),
            Event::Leaving => lose("the other side leaves"),
            Event::Silent => lose("no sign of the other side"),
            Event::Ended(problem) => break problem,
        }
    };
    lose(&problem);
    tracing::debug!(tunnel = %service.listener, %address, "the link has ended: {problem}");
    drop(keeper);
    // Whatever is open notices by itself, and the access log gets to know why it has ended.
    let ended = async { while streams.join_next().await.is_some() {} };
    let _ = timeout(CLOSE_TIMEOUT, ended).await;
}

/// Does what the other side asks for on `stream`, and tells it how that went. Datagrams that come
/// in beside the streams are in `ways`.
async fn open(
    service: Arc<ProxyService>,
    client: Client,
    mut stream: Stream,
    ways: Arc<Ways>,
) -> Option<Opened> {
    let request = timeout(REQUEST_TIMEOUT, Request::read(&mut stream)).await;
    match request.ok()?.ok()? {
        Request::Connect(to) => connect(service, client, stream, &to)
            .await
            .map(Opened::Tunnel),
        Request::Datagrams(number) => pass(service, client, stream, &ways, number)
            .await
            .map(Opened::Association),
    }
}

/// Connects the other side, which is the `client` here, to the destination `to` for `stream`.
async fn connect(
    service: Arc<ProxyService>,
    client: Client,
    mut stream: Stream,
    to: &Destination,
) -> Option<Tunnel> {
    let mut passage = Passage::new(service.clone(), client, PROTOCOL);
    match service.lead(None, to, &mut passage).await {
        Ok(upstream) => {
            // An error means that the other side has given up.
            stream.write_all(&Answer::Granted.write()).await.ok()?;
            Some(Tunnel {
                client: wormway_runtime::Stream::boxed(stream),
                first: Bytes::new(),
                upstream,
                passage,
            })
        }
        Err(refusal) => {
            let problem = problem(&refusal);
            let detail = refusal.clone().into_error().into_owned();
            passage.refuse(refusal);
            deny(stream, problem, detail).await;
            None
        }
    }
}

/// Passes the datagrams on that the other side, the `client` here, sends for as long as `stream` is
/// open: over that, or beside it, where they have this `number` in `ways`.
async fn pass(
    service: Arc<ProxyService>,
    client: Client,
    mut stream: Stream,
    ways: &Arc<Ways>,
    number: u32,
) -> Option<Association> {
    if !service.udp {
        let problem = "the tunnel takes no datagrams";
        deny(stream, Problem::NotAllowed, problem.to_owned()).await;
        return None;
    }
    // Before the answer, so that none gets lost that comes in now.
    let quic = stream.link().quic().cloned();
    let quic = quic.map(|connection| (connection, ways.open(number)));
    stream.write_all(&Answer::Granted.write()).await.ok()?;
    let caller: Box<dyn Caller> = match quic {
        Some((connection, (inbox, way))) => {
            let ended = async move {
                // Nothing else comes there.
                let mut nothing = [0; 64];
                while matches!(stream.read(&mut nothing).await, Ok(1..)) {}
                drop(way);
            };
            Box::new(Open::new(connection, inbox, number, ended))
        }
        None => {
            let stream = wormway_runtime::Stream::boxed(stream);
            let frames = Box::new(Frames::default());
            Box::new(Carrier::new(stream, BytesMut::new(), frames))
        }
    };
    let tally = Arc::new(Tally::new(service.clone(), None));
    let datagrams = Datagrams::new(service, client, PROTOCOL, tally).ok()?;
    Some(Association {
        caller,
        datagrams,
        // The other side closes the stream when it is done.
        idle: FOREVER,
        shutdown: None,
    })
}

/// Tells the other side on `stream` that it does not get what it wants because of `problem`.
async fn deny(mut stream: Stream, problem: Problem, detail: String) {
    // An error means that it has given up.
    let answer = Answer::Denied(problem, detail).write();
    let _ = stream.write_all(&answer).await;
    let _ = stream.shutdown().await;
}

/// Returns what the other side gets to know of `refusal`.
fn problem(refusal: &Refusal) -> Problem {
    match refusal.failure {
        Some(Failure::NoSuchHost) => Problem::NoSuchHost,
        Some(Failure::NotLookedUp) => Problem::NotLookedUp,
        Some(Failure::Refused) => Problem::Refused,
        Some(Failure::NetworkUnreachable) => Problem::NetworkUnreachable,
        Some(Failure::HostUnreachable) => Problem::HostUnreachable,
        Some(Failure::TimedOut) => Problem::TimedOut,
        Some(Failure::NotPublic | Failure::NotAllowed | Failure::Blocked) => Problem::NotAllowed,
        Some(Failure::NoDatagrams | Failure::Outbound | Failure::Other) | None => Problem::Other,
    }
}
