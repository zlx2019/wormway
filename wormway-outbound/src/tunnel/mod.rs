//! Tunnels. Machines that nobody can connect to connect to a listener here, and sign in with the
//! name and the password of an outbound. From then on, that outbound leads to what they can reach:
//! each connection is a stream of the link that a machine has made. If this is such a machine, a
//! [`Dialer`] gets it to the other end.

mod crew;
mod dial;
mod door;

use std::sync::Arc;
use std::time::Duration;

use wormway_protocols::Destination;
use wormway_runtime::AgentReport;
use wormway_tunnel::{Answer, Problem, Request};

pub(crate) use self::crew::Crew;
pub use self::dial::{DialError, Dialed, Dialer, Dialers};
pub(crate) use self::door::Doors;
use crate::Connected;
use crate::datagrams::Exit;
use crate::error::{ConnectError, Failure};

/// How many links are tried. One may end, or turn out to be dead, once somebody has got it.
const CHANCES: usize = 3;

/// Where an outbound leads whose machines connect to this one.
pub(crate) struct Tunnel {
    /// Those that have signed in.
    crew: Arc<Crew>,
    /// Whether datagrams may go through them.
    datagrams: bool,
}

impl Tunnel {
    /// Leads through the members of `crew`, for `datagrams` too or not.
    pub(crate) fn new(crew: Arc<Crew>, datagrams: bool) -> Self {
        Self { crew, datagrams }
    }

    /// Returns those that it leads through.
    pub(crate) fn crew(&self) -> &Arc<Crew> {
        &self.crew
    }

    /// Whether datagrams may go through it.
    pub(crate) fn takes_datagrams(&self) -> bool {
        self.datagrams
    }

    /// Whether datagrams get out through it, for all that anybody knows.
    pub(crate) fn passes_datagrams(&self) -> bool {
        self.datagrams && self.crew.takes_datagrams()
    }

    /// Returns how long it takes to get to the machine at the other end and back, or why there is
    /// none.
    pub(crate) fn presence(&self) -> Result<Duration, &'static str> {
        self.crew.presence()
    }

    /// Returns the machines at the other end.
    pub(crate) fn report(&self) -> Vec<AgentReport> {
        self.crew.report()
    }

    /// Connects to `destination` through one of the machines, which looks its name up.
    pub(crate) async fn connect(
        &self,
        destination: &Destination,
    ) -> Result<Connected, ConnectError> {
        let request = Request::Connect(destination.clone());
        for _ in 0..CHANCES {
            let member = self.crew.choose(false).await?;
            match member.ask(&request).await {
                Some((stream, Answer::Granted)) => {
                    return Ok(Connected {
                        stream,
                        peer: member.peer(),
                        noted: None,
                        member: None,
                        leaving: Some(Box::pin(async move { member.leaves().await })),
                    });
                }
                Some((_, Answer::Denied(problem, detail))) => {
                    let failure = failure(problem);
                    return Err(ConnectError { failure, detail });
                }
                None => {}
            }
        }
        Err(broke())
    }

    /// Opens the way for the datagrams of one client through one of the machines.
    pub(crate) async fn open_datagrams(&self) -> Result<Exit, ConnectError> {
        if !self.datagrams {
            return Err(ConnectError::no_datagrams("takes no datagrams"));
        }
        for _ in 0..CHANCES {
            let member = self.crew.choose(true).await?;
            if let Some(relayed) = member.open_datagrams().await {
                return Ok(Exit::through(relayed, None));
            }
        }
        Err(broke())
    }
}

/// What the logs have when one link after the other has ended.
fn broke() -> ConnectError {
    ConnectError::outbound("the connection to the machine broke")
}

/// Returns what those have to know who wanted something that a machine had this `problem` with.
fn failure(problem: Problem) -> Failure {
    match problem {
        Problem::NoSuchHost => Failure::NoSuchHost,
        Problem::NotLookedUp => Failure::NotLookedUp,
        Problem::Refused => Failure::Refused,
        Problem::NetworkUnreachable => Failure::NetworkUnreachable,
        Problem::HostUnreachable => Failure::HostUnreachable,
        Problem::TimedOut => Failure::TimedOut,
        Problem::NotAllowed => Failure::NotAllowed,
        Problem::Other => Failure::Other,
    }
}
