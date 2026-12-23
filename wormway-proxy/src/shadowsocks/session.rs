//! The datagrams of clients that speak Shadowsocks. All of them come in at the address of the
//! listener. With the methods of 2022, they tell which session they belong to, wherever the
//! client is; with the others, whatever comes from one address belongs together. Nobody tells when
//! a session is over, so it ends once it has been silent for a while.

use std::cell::RefCell;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use wormway_accounts::Account;
use wormway_protocols::shadowsocks::ServerSession;
use wormway_runtime::{DatagramClient, Shutdown, StartedFlow};

use super::PROTOCOL;
use super::inbox::{Batch, Inbox, Reader};
use crate::association::{Association, Caller, Sent};
use crate::datagrams::Datagrams;
use crate::passage::{Client, Tally};
use crate::refusal::Refusal;
use crate::service::ProxyService;

/// The longest silence of a session. The protocol asks for a minute at least, during which a
/// datagram that is sent again is noticed.
const IDLE: (Duration, Duration) = (Duration::from_secs(60), Duration::from_secs(120));

thread_local! {
    /// What the sessions of this thread seal answers into.
    static SEALED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Starts a session for the client at `sender`, if `first` is from a user of `service`. It runs in
/// the loop that receives for all clients, so it does not do more than find out who that is.
pub(crate) fn start_session(
    service: Arc<ProxyService>,
    sender: &DatagramClient,
    first: &mut [u8],
    shutdown: Shutdown,
) -> Option<StartedFlow> {
    let client = Client::new(sender.peer(), None, sender.local());
    match open(service.clone(), sender, client, first, shutdown) {
        Ok(started) => Some(started),
        Err(refusal) => {
            // Anyone can send anything here, so there is no line in the access log for it.
            tracing::debug!(
                listener = %service.listener, client = %client.address,
                "datagram dropped: {}", refusal.into_error()
            );
            None
        }
    }
}

/// Does the work of [`start_session`] for `client`.
fn open(
    service: Arc<ProxyService>,
    sender: &DatagramClient,
    client: Client,
    first: &mut [u8],
    shutdown: Shutdown,
) -> Result<StartedFlow, Refusal> {
    let server = service.shadowsocks().ok_or_else(Refusal::left)?;
    let started = server.keys.start_session(first, client.address.ip());
    let started = started.map_err(|refused| Refusal::from(refused.problem))?;
    let account = started.user.and_then(|user| server.account(user));
    let open = |account: &Arc<Account>| {
        service.admit(account)?;
        Ok::<_, Refusal>(account.open_uncounted(&service.listener)?)
    };
    let opened = account.map(open).transpose()?;
    let tally = Arc::new(Tally::new(service.clone(), opened));
    let idle = service.idle_timeout.clamp(IDLE.0, IDLE.1);
    let datagrams = Datagrams::new(service, client, PROTOCOL, tally)?;
    let inbox = Arc::new(Inbox::default());
    let (destination, payload) = started.parts.of(first);
    let association = Association {
        caller: Box::new(User {
            first: Some(destination.len()),
            batch: Batch::of_parts([destination, payload]),
            session: started.session,
            client: sender.clone(),
            inbox: Reader::new(inbox.clone()),
        }),
        datagrams,
        idle,
        shutdown: Some(shutdown),
    };
    Ok(StartedFlow {
        flow: inbox,
        until: Box::pin(association.run()),
    })
}

/// A user that sends datagrams.
struct User {
    /// The length of the destination of the first datagram, which is open already. The parts of it
    /// are all that there is in the batch.
    first: Option<usize>,
    /// Opens the others, and seals the answers.
    session: ServerSession,
    /// Where the last one that was sound came from, which is where the answers go.
    client: DatagramClient,
    /// Where they come in.
    inbox: Reader<DatagramClient>,
    /// Those that are being looked at.
    batch: Batch<DatagramClient>,
}

impl Caller for User {
    /// Opens the next datagram that is sound. The others count for nothing: whoever has seen one
    /// can send it again, or something else that looks like one.
    fn poll_next<'a>(
        &'a mut self,
        cx: &mut Context<'_>,
        _: &'a mut [u8],
    ) -> Poll<Option<Sent<'a>>> {
        if let Some(length) = self.first.take() {
            let (destination, payload) = self.batch.part(..).split_at(length);
            return Poll::Ready(Some(Sent {
                destination,
                payload,
            }));
        }
        let (start, parts) = loop {
            let Some((start, datagram, sender)) = self.batch.next() else {
                ready!(self.inbox.poll_batch(cx, &mut self.batch));
                continue;
            };
            if let Ok(parts) = self.session.open(datagram) {
                if self.client != *sender {
                    self.client = sender.clone();
                }
                break (start, parts);
            }
        };
        let (destination, payload) = parts.of(self.batch.part(start..));
        Poll::Ready(Some(Sent {
            destination,
            payload,
        }))
    }

    /// Seals the datagram, and sends it to where the client is now.
    fn answer(&mut self, from: &[u8], payload: &[u8]) {
        SEALED.with_borrow_mut(|sealed| {
            if self.session.seal(from, payload, sealed).is_ok() {
                // Maybe the client does not listen any longer.
                let _ = self.client.send(sealed);
            }
        });
    }

    /// Gives back what the last burst has needed.
    fn rest(&mut self) {
        self.inbox.shrink(&mut self.batch);
    }
}
