//! The way of a flow through an outbound, such as a tunnel or another proxy. It takes a moment to
//! open, and only one task can use it: that of the flow, for which whatever the client sends waits
//! in an inbox.

use std::net::IpAddr;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use pingora::{Error, ErrorType};
use tokio::time::{Instant, timeout};
use wormway_outbound::{Addresses, ConnectError, Exit, Kind, Outbound, Target, Trail};
use wormway_protocols::address;
use wormway_runtime::{Batch, BoxFuture, Inbox, Reader};

use crate::upstream::{Through, no_way};

/// How long a way through an outbound of a group may take to open before another one is chosen.
const NEXT_OUTBOUND: Duration = Duration::from_secs(4);
/// How long datagrams go on through that one until the group is asked again.
const ASK_AGAIN: Duration = Duration::from_secs(1);

/// The way of a flow to a target through an outbound.
pub(super) struct Detour {
    /// The target, and the outbound.
    through: Arc<Through>,
    /// Where what the client sends comes in.
    inbox: Reader<()>,
    /// What was taken out of there.
    batch: Batch<()>,
    /// Whether it is open.
    state: State,
}

/// Whether a way is open.
enum State {
    /// Not yet.
    Opening(BoxFuture<'static, pingora::Result<Open>>),
    /// It is.
    Open(Box<Open>),
}

/// A way that is open.
struct Open {
    /// The way.
    exit: Exit,
    /// The addresses of the target, if it goes straight there.
    addresses: Vec<IpAddr>,
    /// Where datagrams go, once there was one.
    target: Option<Target>,
    /// The ID of the outbound, and when the group was asked last that has chosen it, if one has.
    chosen: Option<(u64, Instant)>,
}

/// What happens on a detour.
pub(super) enum Step<'a> {
    /// The target has sent this.
    Answer(&'a [u8]),
    /// A datagram for the target got lost here.
    Lost,
}

impl Detour {
    /// The way `through` an outbound, which may take as long as `limit` to open. Returns where
    /// datagrams for the target are to be left as well.
    pub(super) fn new(through: Through, limit: Duration) -> (Arc<Inbox<()>>, Self) {
        let (through, inbox) = (Arc::new(through), Arc::<Inbox<()>>::default());
        let opening = open(through.clone(), limit);
        let detour = Self {
            through,
            inbox: Reader::new(inbox.clone()),
            batch: Batch::default(),
            state: State::Opening(Box::pin(opening)),
        };
        (inbox, detour)
    }

    /// Passes on what the client has sent, and tells `note` about the next answer, for which
    /// `scratch` has room, and about what gets lost. Returns `false` once the way is of no use any
    /// longer: it was closed, or there is a better one.
    pub(super) fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &mut [u8],
        mut note: impl FnMut(Step<'_>),
    ) -> Poll<pingora::Result<bool>> {
        loop {
            let open = match &mut self.state {
                State::Opening(opening) => {
                    let opened = ready!(opening.as_mut().poll(cx))?;
                    self.state = State::Open(Box::new(opened));
                    continue;
                }
                State::Open(open) => open,
            };
            let has_come = self.inbox.poll_batch(cx, &mut self.batch).is_ready();
            if has_come && open.is_left(&self.through.exit.outbound) {
                return Poll::Ready(Ok(false));
            }
            while let Some((_, datagram, ())) = self.batch.take_next() {
                if !open.send(&self.through, datagram)? {
                    note(Step::Lost);
                }
            }
            open.exit.flush(cx);
            match open.exit.poll_receive(cx, scratch) {
                Poll::Ready(None) => return Poll::Ready(Ok(false)),
                Poll::Ready(Some(received)) => {
                    if open.is_from(received.from) {
                        note(Step::Answer(received.payload));
                        return Poll::Ready(Ok(true));
                    }
                }
                Poll::Pending if has_come => {}
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Passes on what the client sends, while the answers have to wait.
    pub(super) fn pass_on(&mut self, cx: &mut Context<'_>) {
        let State::Open(open) = &mut self.state else {
            return;
        };
        while self.inbox.poll_batch(cx, &mut self.batch).is_ready() {
            while let Some((_, datagram, ())) = self.batch.take_next() {
                // There has been an answer, so it is clear where this goes.
                let _ = open.send(&self.through, datagram);
            }
        }
        open.exit.flush(cx);
    }

    /// Gives back what it holds only for when much comes at once.
    pub(super) fn rest(&mut self) {
        self.inbox.shrink(&mut self.batch);
        if let State::Open(open) = &mut self.state {
            open.exit.rest();
        }
    }
}

impl Open {
    /// Sends `datagram` to the target that `through` leads to. Returns `false` if it got lost, and
    /// fails if there is no way there.
    fn send(&mut self, through: &Through, datagram: &[u8]) -> pingora::Result<bool> {
        if let Some(target) = &self.target {
            return Ok(self.exit.send(target, datagram).is_ok());
        }
        let destination = &through.destination;
        let written = address::write(destination);
        let (addresses, port) = (&self.addresses, destination.port);
        let reached = self.exit.reach(&written, addresses, port, datagram);
        self.target = Some(reached.map_err(no_way)?);
        Ok(true)
    }

    /// Whether what comes from the address that is written as `from` is from the target. Where a
    /// name leads that somebody else looks up, nobody knows here.
    fn is_from(&self, from: &[u8]) -> bool {
        let Some(target) = &self.target else {
            return false;
        };
        let written = &*target.written;
        let is_named = written.first() == Some(&address::NAME);
        // Some write addresses of version 4 as those of version 6.
        is_named || written == from || address::read(written) == address::read(from)
    }

    /// Whether `outbound`, if it is a group, would have datagrams go another way by now, as far as
    /// it was asked just now.
    fn is_left(&mut self, outbound: &Outbound) -> bool {
        let Some((chosen, asked)) = &mut self.chosen else {
            return false;
        };
        if asked.elapsed() < ASK_AGAIN {
            return false;
        }
        *asked = Instant::now();
        outbound.leaves(*chosen)
    }
}

/// Opens the way `through` an outbound within `limit`: if that is a group, through whichever of its
/// members works.
async fn open(through: Arc<Through>, limit: Duration) -> pingora::Result<Open> {
    let outbound = &through.exit.outbound;
    let is_group = outbound.kind() == Kind::Group;
    let each = if is_group {
        limit.min(NEXT_OUTBOUND)
    } else {
        limit
    };
    let opening = async {
        let (mut tried, mut failure) = (Vec::new(), None);
        while let Some(chosen) = outbound.choose(&through.destination, &tried) {
            match open_one(&through, &chosen, each).await {
                Ok((exit, addresses)) => {
                    return Ok(Open {
                        exit,
                        addresses,
                        target: None,
                        chosen: is_group.then(|| (chosen.id(), Instant::now())),
                    });
                }
                Err(error) => failure = Some(error),
            }
            tried.push(chosen.id());
        }
        Err(failure.map_or_else(
            || Error::explain(ErrorType::ConnectError, "no outbound takes datagrams").into_up(),
            no_way,
        ))
    };
    let opened = timeout(limit, opening).await;
    opened.unwrap_or_else(|_| Err(Error::new_up(ErrorType::ConnectTimedout)))
}

/// Opens the way `through` the outbound `chosen` within `limit`, and returns it with the addresses
/// of the target if that goes straight there.
async fn open_one(
    through: &Through,
    chosen: &Outbound,
    limit: Duration,
) -> Result<(Exit, Vec<IpAddr>), ConnectError> {
    let host = &through.destination.host;
    let addresses = match chosen.kind() {
        Kind::Direct => Addresses::new(&through.exit.resolver, host).open().await?,
        _ => Vec::new(),
    };
    // Nothing has gone through an outbound yet, see [`Through`].
    let exit = chosen.open_datagrams(&Trail::default(), limit).await?;
    Ok((exit, addresses))
}
