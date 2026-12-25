//! Connections through outbounds that Pingora keeps open between two requests. The way there may be
//! about to close: a machine at the other end of a tunnel, for one, waits for what goes through it
//! before it leaves. Nobody should hold on to a connection then that no request needs.

use std::sync::Arc;
use std::time::Duration;

use pingora::http::ResponseHeader;
use pingora::protocols::l4::stream::Stream;
use pingora::protocols::raw_connect::ProxyDigest;
use pingora::protocols::{Digest, GetProxyDigest};
use tokio::sync::watch;
use tokio::time::timeout;

/// How long a connection has to be without a request until nobody needs it. The next one may have
/// got it in the very moment that the last one was over.
const MOMENT: Duration = Duration::from_millis(50);

/// Knows how many requests use a connection.
pub(crate) struct Uses(watch::Sender<Option<usize>>);

/// A request on such a connection, until this is dropped.
pub(crate) struct Use(Arc<Uses>);

impl Uses {
    /// Has the requests counted that go over `stream`, a new connection.
    pub(crate) fn of(stream: &mut Stream) -> pingora::Result<Arc<Self>> {
        let uses = Arc::new(Self(watch::Sender::new(None)));
        // Pingora hands this on with the connection, whatever is on top of that. The answer is that
        // of a proxy, which there is none of.
        let answer = Box::new(ResponseHeader::build(200, None)?);
        let digest = ProxyDigest::new(answer, Some(Box::new(uses.clone())));
        stream.set_proxy_digest(digest);
        Ok(uses)
    }

    /// Waits until no request needs the connection any longer, after there has been one.
    pub(crate) async fn end(&self) {
        let mut count = self.0.subscribe();
        loop {
            // What it is about has not gone, since this is here.
            let _ = count.wait_for(|count| *count == Some(0)).await;
            let next = count.wait_for(|count| *count != Some(0));
            if timeout(MOMENT, next).await.is_err() {
                return;
            }
        }
    }
}

impl Use {
    /// Takes note of a request that goes over the connection which `digest` is about, if somebody
    /// counts them there.
    pub(crate) fn of(digest: Option<&Digest>) -> Option<Self> {
        let marked = digest?.proxy_digest.as_ref()?.user_data.as_ref()?;
        let uses = marked.downcast_ref::<Arc<Uses>>()?;
        let next = |count: &mut Option<usize>| *count = Some(count.map_or(1, |count| count + 1));
        uses.0.send_modify(next);
        Some(Self(uses.clone()))
    }
}

impl Drop for Use {
    /// The connection has one less.
    fn drop(&mut self) {
        let last = |count: &mut Option<usize>| *count = count.map(|count| count.saturating_sub(1));
        self.0.0.send_modify(last);
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::UnixStream;
    use tokio::time::{Instant, sleep};

    use super::*;

    /// Returns what Pingora tells about the connection `stream`.
    fn digest(stream: &Stream) -> Digest {
        Digest {
            proxy_digest: stream.get_proxy_digest(),
            ..Digest::default()
        }
    }

    /// A connection is needed until its first request is over, and as long as there is another one.
    #[tokio::test(start_paused = true)]
    async fn waits_for_requests() {
        let (near, _far) = UnixStream::pair().unwrap();
        let mut stream = Stream::from(near);
        assert!(Use::of(Some(&digest(&stream))).is_none());
        let uses = Uses::of(&mut stream).unwrap();
        let ends = |after: Duration| timeout(after, uses.end());
        let long = Duration::from_secs(60);
        assert!(ends(long).await.is_err(), "nobody has used it");
        let of = || Use::of(Some(&digest(&stream))).expect("somebody counts");
        let (one, two) = (of(), of());
        drop(one);
        assert!(ends(long).await.is_err(), "there is another one");
        let began = Instant::now();
        let next = async {
            drop(two);
            sleep(Duration::from_millis(20)).await;
            let next = of();
            sleep(long).await;
            drop(next);
        };
        let ending = async { ends(3 * long).await.map(|()| began.elapsed()) };
        let (ended, ()) = tokio::join!(ending, next);
        let took = ended.expect("nobody needs it any longer");
        assert!(took >= long + MOMENT, "{took:?}");
        assert!(Use::of(None).is_none());
    }
}
