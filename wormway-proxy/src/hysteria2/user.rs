//! A consumer that has signed in, and the streams of its connection: each of them is for a
//! connection to a destination.

use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::{Buf, BytesMut};
use quinn::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, timeout};
use wormway_accounts::{Account, Known};
use wormway_outbound::Destination;
use wormway_protocols::hysteria2::{Answer, Request};
use wormway_quic::{Speed, Stream};
use wormway_runtime::Shutdown;

use super::sessions::Sessions;
use super::{NO_ERROR, PROTOCOL, SEND_WINDOW, STREAMS, WINDOW};
use crate::association::drained;
use crate::passage::{Client, Passage};
use crate::refusal::Refusal;
use crate::service::ProxyService;
use crate::tunnel::Tunnel;

/// How long a client may take until it has said on a stream where it wants to go.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Room for the first bytes of a stream, which mostly have some for the destination behind them.
const ROOM: usize = 4096;
/// How often the bytes that are kept for a client are counted anew.
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// A consumer that has signed in.
#[derive(Clone)]
pub(super) struct User {
    /// The proxy.
    pub(super) service: Arc<ProxyService>,
    /// The connection, which carries all that the consumer asks for.
    pub(super) connection: Connection,
    /// Where it comes from.
    pub(super) client: Client,
    /// The account of the consumer.
    pub(super) account: Arc<Account>,
    /// What it has shown.
    credentials: Arc<str>,
    /// The consumers that there were then.
    known: Arc<Vec<Known>>,
}

impl User {
    /// Returns the consumer that shows its `credentials` on the `connection` of `client`, if it may
    /// use the proxy. Otherwise, only the logs get to know why.
    pub(super) async fn sign_in(
        service: &Arc<ProxyService>,
        connection: &Connection,
        client: Client,
        credentials: String,
    ) -> Option<Self> {
        let known = service.shared.accounts.known();
        let account = find(service, client, &credentials).await?;
        Some(Self {
            service: service.clone(),
            connection: connection.clone(),
            client,
            account,
            credentials: credentials.into(),
            known,
        })
    }

    /// Lets the client have more under way than a visitor of the web server.
    pub(super) fn settle(&self) {
        self.connection.set_receive_window(WINDOW.1.into());
        self.connection
            .set_max_concurrent_bi_streams(STREAMS.1.into());
    }

    /// Whether the consumer would still be let in with what it has shown. The connection may last
    /// for days, and others may have got to know a password that was changed since.
    async fn may_stay(&mut self) -> bool {
        let known = self.service.shared.accounts.known();
        if Arc::ptr_eq(&known, &self.known) {
            return true;
        }
        self.known = known;
        match find(&self.service, self.client, &self.credentials).await {
            Some(account) => {
                self.account = account;
                true
            }
            None => false,
        }
    }

    /// Serves everything that comes in on the connection, which gets its bytes at `speed`, until the
    /// client is gone, the consumer may not stay, or nothing is left once the listener drains.
    pub(super) async fn serve(mut self, speed: Arc<Speed>, shutdown: Shutdown) {
        let Ok(gone) = self.account.watch() else {
            return;
        };
        let (mut streams, mut datagrams) = (JoinSet::new(), JoinSet::new());
        if self.service.udp {
            datagrams.spawn(Sessions::new(self.clone(), shutdown.clone()).run());
        }
        let mut drains = pin!(drained(Some(shutdown)));
        let mut is_draining = false;
        let mut looks = tokio::time::interval(LOOK_EVERY);
        looks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut kept = SEND_WINDOW.0;
        loop {
            tokio::select! {
                () = gone.cancelled() => break,
                accepted = self.connection.accept_bi() => {
                    let Ok((send, receive)) = accepted else { break };
                    if !self.may_stay().await {
                        break;
                    }
                    let stream = Stream::new(send, receive);
                    let (service, account) = (self.service.clone(), self.account.clone());
                    streams.spawn(serve_stream(service, self.client, account, stream));
                }
                Some(_) = streams.join_next() => {}
                // It ends once the connection does, or once nothing is left.
                Some(_) = datagrams.join_next() => {}
                () = &mut drains, if !is_draining => is_draining = true,
                _ = looks.tick(), if !streams.is_empty() => {
                    // As much as TCP does: enough to go on with while the first half of it is on
                    // its way.
                    let room = (2 * speed.room()).clamp(SEND_WINDOW.0, SEND_WINDOW.1);
                    if room != kept {
                        self.connection.set_send_window(room);
                        kept = room;
                    }
                }
            }
            if is_draining && streams.is_empty() && datagrams.is_empty() {
                break;
            }
        }
        self.connection.close(NO_ERROR, b"");
    }
}

/// Returns the account of the consumer that the `credentials` of `client` belong to, if it may use
/// `service`. They are its name and its password with a colon in between, or the password alone. If
/// they do not help, there is a line about it in the access log.
async fn find(
    service: &Arc<ProxyService>,
    client: Client,
    credentials: &str,
) -> Option<Arc<Account>> {
    let mut passage = Passage::new(service.clone(), client, PROTOCOL);
    match look_for(service, credentials, &mut passage).await {
        Ok(account) => {
            // Each thing that it asks for has a line of its own.
            passage.withdraw();
            Some(account)
        }
        Err(refusal) => {
            passage.refuse(refusal);
            None
        }
    }
}

/// Does the work of [`find`], and notes in `passage` who that is.
async fn look_for(
    service: &ProxyService,
    credentials: &str,
    passage: &mut Passage,
) -> Result<Arc<Account>, Refusal> {
    let users = service.shared.users.load_full();
    if let Some(account) = users.by_password(credentials) {
        passage.consumer = Some(account.name().clone());
        service.admit(account)?;
        account.check(SystemTime::now())?;
        return Ok(account.clone());
    }
    match credentials.split_once(':') {
        Some((name, password)) => {
            let signing_in = service.sign_in(name, password.as_bytes(), passage);
            signing_in.await
        }
        None => Err(Refusal::unspoken(407, "unknown password".to_owned())),
    }
}

/// Serves the `stream` of a `client` that has signed in as the consumer with `account`, until
/// everything has arrived that is for the client.
async fn serve_stream(
    service: Arc<ProxyService>,
    client: Client,
    account: Arc<Account>,
    stream: Stream,
) {
    let delivered = stream.delivered();
    // Boxed, so that a tunnel does not hold on to what only its start needs.
    if let Some(tunnel) = Box::pin(connect(service, client, account, stream)).await {
        tunnel.run().await;
    }
    delivered.await;
}

/// Connects a `client` to the destination that it names on its `stream`, and tells it how that
/// went.
async fn connect(
    service: Arc<ProxyService>,
    client: Client,
    account: Arc<Account>,
    mut stream: Stream,
) -> Option<Tunnel> {
    let mut passage = Passage::new(service.clone(), client, PROTOCOL);
    passage.consumer = Some(account.name().clone());
    let mut read = BytesMut::with_capacity(ROOM);
    let request = timeout(REQUEST_TIMEOUT, receive(&mut stream, &mut read)).await;
    let destination = match request.unwrap_or_else(|_| Err(Refusal::late())) {
        Ok(Some(destination)) => destination,
        Ok(None) => {
            passage.withdraw();
            return None;
        }
        Err(refusal) => {
            passage.refuse(refusal);
            return None;
        }
    };
    let leading = service.lead(Some(&account), &destination, &mut passage);
    let (answer, upstream) = match leading.await {
        Ok(upstream) => (Answer::Connected, Some(upstream)),
        Err(refusal) => {
            let reason = refusal.reason.to_owned();
            passage.refuse(refusal);
            (Answer::Refused(reason), None)
        }
    };
    // An error means that the client is gone.
    stream.write_all(&answer.write()).await.ok()?;
    let Some(upstream) = upstream else {
        let _ = stream.shutdown().await;
        return None;
    };
    Some(Tunnel {
        client: wormway_runtime::Stream::boxed(stream),
        first: read.freeze(),
        upstream,
        passage,
    })
}

/// Reads the request of a client from its `stream`, and returns the destination, with the bytes for
/// that left in `read`. It is `None` if the client has left without a word.
async fn receive(stream: &mut Stream, read: &mut BytesMut) -> Result<Option<Destination>, Refusal> {
    loop {
        match Request::read(read) {
            Ok(Some((Request(destination), taken))) => {
                read.advance(taken);
                return Ok(Some(destination));
            }
            Ok(None) => {}
            Err(_) => return Err(Refusal::malformed("malformed request")),
        }
        match stream.read_buf(read).await {
            Ok(1..) => {}
            _ if read.is_empty() => return Ok(None),
            _ => return Err(Refusal::left()),
        }
    }
}
