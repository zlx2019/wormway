//! Taking what there is to share from each configuration.

use std::sync::Arc;

use wormway_core::config::{Config, Issue};
use wormway_runtime::{BoxFuture, Engine, Staged};

use crate::state::State;
use crate::{Shared, Shares};

impl Engine for Shares {
    /// Takes the listeners and the subscriptions of `config`, with the secrets that clients need.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            let (config, base) = (config.clone(), self.shared.base.clone());
            let reading = tokio::task::spawn_blocking(move || State::read(&config, &base));
            let state = reading.await.map_err(|error| {
                let problem = format!("cannot read what clients need: {error}");
                vec![Issue::new("listeners", problem)]
            })?;
            let next: Box<dyn Staged> = Box::new(Next {
                shared: self.shared.clone(),
                state,
            });
            Ok(next)
        })
    }
}

/// What the next configuration says.
struct Next {
    /// Where it goes.
    shared: Arc<Shared>,
    /// What it says, but for the consumers.
    state: State,
}

impl Staged for Next {
    /// Publishes it, with the consumers of the same configuration.
    fn commit(self: Box<Self>) {
        let members = self.shared.accounts.known();
        let state = self.state.with_members(members);
        self.shared.state.store(Arc::new(state));
    }
}
