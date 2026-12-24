//! Connections to destinations that clients got, and that pass bytes on both ways until they end.

use std::borrow::Cow;
use std::io;

use bytes::Bytes;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use wormway_runtime::{Direction, End, Meter, Stream, relay};

use crate::passage::Passage;

/// Why a tunnel ended that was closed while both sides were still there.
pub(crate) const CUT: &str = "closed at the shutdown timeout";
/// Why a connection ended whose consumer was removed, turned off, or has expired.
pub(crate) const CONSUMER_GONE: &str = "the consumer may not be connected any longer";
/// Why a connection ended without any traffic.
pub(crate) const SILENT: &str = "silent for too long";
/// Why a connection ended that its consumer had no traffic left for.
pub(crate) const USED_UP: &str = "traffic quota used up";

/// A connection to a destination that a client got, and the one of the client.
pub(crate) struct Tunnel {
    /// The client.
    pub(crate) client: Stream,
    /// What the client has sent already.
    pub(crate) first: Bytes,
    /// The destination.
    pub(crate) upstream: Stream,
    /// Who asked for it.
    pub(crate) passage: Passage,
}

impl Tunnel {
    /// Passes bytes on until both sides are done, or one of them fails, or the tunnel has to end.
    pub(crate) async fn run(mut self) {
        let _listing = self.passage.list();
        self.passage.status = 200;
        self.passage.error = Some(CUT.into());
        let error = self.relay().await;
        self.passage.error = error;
    }

    /// Does the work of [`Tunnel::run`]. Returns why the tunnel ended early, if it did.
    async fn relay(&mut self) -> Option<Cow<'static, str>> {
        let tally = self.passage.tally.as_deref()?;
        let idle = self.passage.idle_timeout();
        let first = std::mem::take(&mut self.first);
        if !first.is_empty() {
            tally.count(Direction::Up, first.len());
            match tokio::time::timeout(idle, send(&mut self.upstream, &first)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => return Some(format!("upstream: {error}").into()),
                Err(_) => return Some(SILENT.into()),
            }
        }
        let end = tokio::select! {
            biased;
            end = relay(&mut self.client, &mut self.upstream, idle, tally) => end,
            reason = tally.ended() => return Some(reason.into()),
        };
        if matches!(end, End::Client(_)) {
            // What the client has sent is not all that it wanted to.
            self.upstream.break_off();
            // A connection that carries several tunnels is closed for the same reason as they are.
            if let Some(reason) = tally.end_reason() {
                return Some(reason.into());
            }
        }
        match end {
            End::Finished => None,
            End::Stopped => Some(USED_UP.into()),
            End::Idle => Some(SILENT.into()),
            // How a client looks over HTTP/2 that has closed its connection.
            End::Client(error) if error.kind() == io::ErrorKind::BrokenPipe => None,
            End::Client(error) => Some(format!("client: {error}").into()),
            End::Upstream(error) => Some(format!("upstream: {error}").into()),
        }
    }
}

/// Sends `bytes` through `stream`, which must not hold on to any of them: nothing says that more
/// come after them.
async fn send(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, BufWriter, duplex};

    use super::*;

    /// The first bytes get through also where a stream would rather wait for more.
    #[tokio::test]
    async fn sends_the_first_bytes_at_once() {
        let (near, mut far) = duplex(64);
        let mut stream = BufWriter::new(near);
        send(&mut stream, b"hello").await.unwrap();
        let mut got = [0; 5];
        let read = far.read_exact(&mut got);
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), read);
        read.await.expect("in time").unwrap();
        assert_eq!(&got, b"hello");
    }
}
