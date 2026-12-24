//! Attempts at the same thing that go on side by side.

use std::future::poll_fn;
use std::task::Poll;

use wormway_runtime::BoxFuture;

/// Attempts that make a `T`, each with a `K` to know it by. Those that are not over end with this.
pub(crate) struct Attempts<'a, K, T>(Vec<(K, BoxFuture<'a, T>)>);

impl<'a, K, T> Attempts<'a, K, T> {
    /// None yet.
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    /// Adds one, which starts with the next call of [`Attempts::next`].
    pub(crate) fn add(&mut self, key: K, attempt: impl Future<Output = T> + Send + 'a) {
        self.0.push((key, Box::pin(attempt)));
    }

    /// Whether there are none that are not over.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns those that are not over, in the order in which they were added.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &K> {
        self.0.iter().map(|(key, _)| key)
    }

    /// Waits until one of them is over, and returns what it has made; `None` if there are none.
    pub(crate) async fn next(&mut self) -> Option<(K, T)> {
        poll_fn(|cx| {
            if self.0.is_empty() {
                return Poll::Ready(None);
            }
            let mut attempts = self.0.iter_mut().enumerate();
            let over = attempts.find_map(|(at, (_, attempt))| match attempt.as_mut().poll(cx) {
                Poll::Ready(made) => Some((at, made)),
                Poll::Pending => None,
            });
            over.map_or(Poll::Pending, |(at, made)| {
                let (key, _) = self.0.remove(at);
                Poll::Ready(Some((key, made)))
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::{Instant, sleep};

    use super::*;

    /// They go on at the same time, and are over in an order of their own.
    #[tokio::test(start_paused = true)]
    async fn goes_on_side_by_side() {
        let began = Instant::now();
        let mut attempts = Attempts::new();
        for seconds in [3, 1, 2] {
            attempts.add(seconds, async move {
                sleep(Duration::from_secs(seconds)).await;
                began.elapsed().as_secs()
            });
        }
        assert_eq!(attempts.next().await, Some((1, 1)));
        assert!(attempts.keys().eq(&[3, 2]));
        assert_eq!(attempts.next().await, Some((2, 2)));
        assert_eq!(attempts.next().await, Some((3, 3)));
        assert!(attempts.is_empty() && attempts.next().await.is_none());
    }
}
