//! The tasks that a connection over HTTP starts, which end with it at the latest.

use std::future::poll_fn;
use std::sync::{Arc, Mutex};
use std::task::{Poll, ready};

use hyper::rt::Executor;
use tokio::task::JoinSet;

use super::lock;

/// Runs the tasks of a connection. Clones run them for the same one.
#[derive(Clone)]
pub(super) struct Tasks(Arc<Mutex<Option<JoinSet<()>>>>);

impl Default for Tasks {
    /// No tasks yet.
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Some(JoinSet::new()))))
    }
}

impl Tasks {
    /// Runs `task`, unless the connection has ended.
    pub(super) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        if let Some(tasks) = lock(&self.0).as_mut() {
            // Those that are done make room.
            while tasks.try_join_next().is_some() {}
            tasks.spawn(task);
        }
    }

    /// Waits until every task is done.
    pub(super) async fn finished(&self) {
        poll_fn(|cx| {
            if let Some(tasks) = lock(&self.0).as_mut() {
                while ready!(tasks.poll_join_next(cx)).is_some() {}
            }
            Poll::Ready(())
        })
        .await;
    }

    /// Returns what ends the tasks when it is dropped: they hold on to one another, and would go
    /// on without the connection.
    pub(super) fn end_on_drop(&self) -> EndOnDrop {
        EndOnDrop(self.clone())
    }
}

impl<F: Future<Output = ()> + Send + 'static> Executor<F> for Tasks {
    /// Runs what HTTP/2 starts for each request.
    fn execute(&self, task: F) {
        self.spawn(task);
    }
}

/// Ends the tasks of a connection when it is dropped.
pub(super) struct EndOnDrop(Tasks);

impl Drop for EndOnDrop {
    /// Ends the tasks, and lets no more start.
    fn drop(&mut self) {
        let tasks = lock(&self.0.0).take();
        drop(tasks);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::oneshot;

    use super::*;

    /// Tasks run until they are done, or until the connection ends, and none starts after it.
    #[tokio::test]
    async fn end_with_the_connection() {
        let tasks = Tasks::default();
        let end = tasks.end_on_drop();
        let (done, ran) = oneshot::channel();
        tasks.spawn(async { done.send(()).unwrap() });
        ran.await.unwrap();
        tasks.finished().await;

        let (kept, dropped) = oneshot::channel::<()>();
        let holds_on = tasks.clone();
        tasks.spawn(async move {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            drop((kept, holds_on));
        });
        drop(end);
        let ended = tokio::time::timeout(Duration::from_secs(5), dropped).await;
        assert!(ended.unwrap().is_err());
        let (late, never) = oneshot::channel::<()>();
        tasks.spawn(async { late.send(()).unwrap() });
        assert!(never.await.is_err());
        tasks.finished().await;
    }
}
