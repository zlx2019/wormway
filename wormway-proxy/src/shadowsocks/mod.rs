//! Listeners that speak Shadowsocks. Their clients say who they are by what they encrypt with, and
//! where they want to go in the first bytes, so there is nothing to tell them, not even why they
//! do not get there.

mod inbox;
mod server;
mod session;

use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use wormway_protocols::shadowsocks::{Accepted, Method, Problem, Refused, accept};
use wormway_runtime::Stream;

use crate::passage::{Client, Passage};
use crate::refusal::Refusal;
use crate::service::{Opened, ProxyService};
use crate::tunnel::Tunnel;

pub(crate) use self::server::{KeyRing, Server, Servers};
pub(crate) use self::session::start_session;

/// What the logs call it.
const PROTOCOL: &str = "Shadowsocks";
/// How long a client may take until it has said where it wants to go. For as long, those that
/// cannot be understood are listened to.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Serves a client until it has a connection to its destination, which is returned with its own,
/// or gets none.
pub(crate) async fn serve(
    service: Arc<ProxyService>,
    mut stream: TcpStream,
    client: Client,
) -> Option<Opened> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    // Whoever only looks whether somebody listens leaves without a word.
    timeout_at(deadline, stream.readable()).await.ok()?.ok()?;
    let server = service.shadowsocks()?;
    let (keys, replays) = (&server.keys, &service.shared.replays);
    let accepting = accept(&mut stream, keys, replays, client.address.ip());
    let (user, refusal) = match timeout_at(deadline, accepting).await {
        Ok(Ok(request)) => return connect(service, &server, stream, client, request).await,
        Ok(Err(Refused {
            problem: Problem::Silent,
            ..
        })) => return None,
        Ok(Err(Refused { user, problem })) => (user, problem.into()),
        Err(_) => (None, Refusal::late()),
    };
    let mut passage = Passage::new(service.clone(), client, PROTOCOL);
    let account = user.and_then(|user| server.account(user));
    passage.consumer = account.map(|account| account.name().clone());
    passage.refuse(refusal);
    // The rest is not for the access log, which has its line now.
    drop(passage);
    turn_away(stream, keys.method(), deadline).await;
    None
}

/// Ends the connection of a client that has shown no key, in the way that tells it least, see
/// [`accept`].
async fn turn_away(mut stream: TcpStream, method: Method, deadline: Instant) {
    if !method.is_2022() {
        let mut room = [0; 1024];
        let listen = async { while matches!(stream.read(&mut room).await, Ok(1..)) {} };
        // It is over either way.
        let _ = timeout_at(deadline, listen).await;
    }
    // One that is gone already needs nothing.
    let _ = stream.set_zero_linger();
}

/// Connects a client whose `request` was read over `stream` to its destination.
async fn connect(
    service: Arc<ProxyService>,
    server: &Server,
    stream: TcpStream,
    client: Client,
    request: Accepted,
) -> Option<Opened> {
    let mut passage = Passage::new(service.clone(), client, PROTOCOL);
    passage.heads_for(&request.destination);
    let connecting = async {
        let account = request.user.and_then(|user| server.account(user));
        if let Some(account) = account {
            passage.consumer = Some(account.name().clone());
            service.admit(account)?;
        }
        passage.count(account)?;
        service.reach(&request.destination, &mut passage).await
    };
    match connecting.await {
        Ok(upstream) => Some(Opened::Tunnel(Tunnel {
            client: Stream::boxed(request.speech.over(stream)),
            first: request.first,
            upstream,
            passage,
        })),
        Err(refusal) => {
            passage.refuse(refusal);
            None
        }
    }
}

impl From<Problem> for Refusal {
    /// Only the logs get to know it.
    fn from(problem: Problem) -> Self {
        let status = match problem {
            Problem::Silent | Problem::Left => return Self::left(),
            Problem::Unknown => 407,
            Problem::Replayed => 403,
            Problem::Clock(_) | Problem::Malformed => 400,
        };
        Self::unspoken(status, problem.to_string())
    }
}
