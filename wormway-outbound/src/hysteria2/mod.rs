//! Servers that speak Hysteria 2. Everything that goes to one shares a connection over QUIC, which
//! is made when somebody needs it, and made anew once it is of no use any longer.

mod link;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use wormway_protocols::Destination;
use wormway_protocols::hysteria2::{Answered, Request};
use wormway_runtime::Stream;

use self::link::Link;
pub(crate) use self::link::Settings;
use crate::Connected;
use crate::error::ConnectError;
use crate::server::Server;
use crate::shared::Session;
use crate::trail::Trail;

/// How long everyone hears the same after an attempt to connect has failed. A server that does not
/// know the password need not be asked again for each connection that somebody wants.
const PAUSE: Duration = Duration::from_secs(1);
/// How many links are tried. One may end in the very moment that somebody gets it, or have no room
/// for more, which another one has.
const CHANCES: usize = 2;

/// What has come of an attempt to connect: a link, or why there is none, and since when that is
/// known.
type Outcome = Result<Arc<Link>, (ConnectError, Instant)>;
/// Where that shows up, sooner or later.
type Attempt = watch::Receiver<Option<Outcome>>;

/// A server that speaks Hysteria 2, and the connections to it.
pub(crate) struct Hysteria2 {
    /// What it takes to connect.
    settings: Arc<Settings>,
    /// The connections, by the outbounds that everything on one has gone through: if they lead back
    /// to this process, that is how it knows what has been where.
    attempts: Mutex<HashMap<Trail, Attempt>>,
}

impl Hysteria2 {
    /// Connects as `settings` say, once somebody needs that.
    pub(crate) fn new(settings: Settings) -> Self {
        Self {
            settings: Arc::new(settings),
            attempts: Mutex::default(),
        }
    }

    /// Connects to `destination` through `server`, which speaks this, for something that goes through
    /// `trail`. It does not wait for the answer of the server, so that a client that has something to
    /// say does not have to either, unless the server has fallen silent. If there is no connection,
    /// reading from this one fails.
    pub(crate) async fn connect(
        &self,
        server: &Arc<Server>,
        destination: &Destination,
        trail: &Trail,
    ) -> Result<Connected, ConnectError> {
        let request = Request(destination.clone()).write();
        for _ in 0..CHANCES {
            let link = self.link(server, trail).await?;
            if let Some(stream) = link.open(&request).await
                && link.is_there().await
            {
                return Ok(Connected {
                    stream: Stream::boxed(Answered::new(stream)),
                    peer: link.peer(),
                    // The link has it.
                    noted: None,
                    member: None,
                    leaving: None,
                });
            }
        }
        Err(broke(server))
    }

    /// Opens the way for the datagrams of one client through `server`, which speaks this, with
    /// `trail` as for [`Hysteria2::connect`].
    pub(crate) async fn open_datagrams(
        &self,
        server: &Arc<Server>,
        trail: &Trail,
    ) -> Result<Session, ConnectError> {
        for _ in 0..CHANCES {
            let link = self.link(server, trail).await?;
            if !link.takes_datagrams() {
                let problem = format!("the proxy {} takes no datagrams", server.at);
                return Err(ConnectError::no_datagrams(problem));
            }
            if let Some(session) = link.open_datagrams() {
                return Ok(session);
            }
        }
        Err(broke(server))
    }

    /// Returns the link to `server` for what goes through `trail`. If there is none of use, everyone
    /// who asks waits for the same attempt to make one, which goes on when some of them give up.
    async fn link(&self, server: &Arc<Server>, trail: &Trail) -> Result<Arc<Link>, ConnectError> {
        let mut attempt = {
            let attempts = self.attempts.lock();
            let mut attempts = attempts.unwrap_or_else(PoisonError::into_inner);
            match attempts.get(trail) {
                Some(attempt) if is_of_use(attempt) => attempt.clone(),
                last => {
                    let last = last.and_then(|last| last.borrow().clone()?.ok());
                    let settings = self.settings.clone();
                    let attempt = link::start(server.clone(), settings, trail.clone(), last);
                    attempts.retain(|_, attempt| is_of_use(attempt));
                    attempts.insert(trail.clone(), attempt.clone());
                    attempt
                }
            }
        };
        let outcome = attempt.wait_for(Option::is_some).await;
        match outcome.ok().and_then(|outcome| outcome.clone()) {
            Some(Ok(link)) => Ok(link),
            Some(Err((error, _))) => Err(error),
            None => Err(broke(server)),
        }
    }
}

/// Whether there is something to expect of an `attempt`: it goes on, it has led to a link that
/// takes more, or it has failed just now.
fn is_of_use(attempt: &Attempt) -> bool {
    match &*attempt.borrow() {
        None => attempt.has_changed().is_ok(),
        Some(Ok(link)) => link.takes_more(),
        Some(Err((_, since))) => since.elapsed() < PAUSE,
    }
}

/// What the logs have when one link after the other to `server` has ended.
fn broke(server: &Server) -> ConnectError {
    ConnectError::outbound(format!("the connection to the proxy {} broke", server.at))
}
