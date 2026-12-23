//! The passwords of the listeners that hide what they are, made anew from each configuration.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use wormway_core::config::{Config, Issue, Name, Protocol};
use wormway_quic::Salamander;
use wormway_runtime::{BoxFuture, Engine, Staged};

/// What hides the listeners, by their names. Those that nothing hides are not there.
pub(crate) type Salamanders = HashMap<Name, Salamander>;

/// The engine that reads the passwords, and publishes them when a change commits.
pub(crate) struct Hidden {
    /// Where those in effect are published.
    pub(crate) target: Arc<ArcSwap<Salamanders>>,
    /// The directory that the files of passwords are relative to.
    pub(crate) base: PathBuf,
}

impl Engine for Hidden {
    /// Reads the passwords of the listeners in `config`.
    fn prepare<'a>(
        &'a self,
        config: &'a Config,
    ) -> BoxFuture<'a, Result<Box<dyn Staged>, Vec<Issue>>> {
        Box::pin(async move {
            let hidden = config.listeners.iter().filter_map(|(name, listener)| {
                let password = listener.hysteria2.salamander.clone();
                let password = password.filter(|_| listener.protocol == Protocol::Hysteria2)?;
                Some((name.clone(), password))
            });
            let (hidden, base) = (hidden.collect::<Vec<_>>(), self.base.clone());
            // It reads files.
            let reading = tokio::task::spawn_blocking(move || {
                let (mut salamanders, mut issues) = (Salamanders::new(), Vec::new());
                for (name, password) in hidden {
                    let problem = match password.read(&base) {
                        Ok(password) if password.len() >= Salamander::SHORTEST => {
                            salamanders.insert(name, Salamander::new(password.as_bytes()));
                            continue;
                        }
                        Ok(_) => {
                            let shortest = Salamander::SHORTEST;
                            format!("too short: clients take {shortest} bytes or more")
                        }
                        Err(problem) => problem,
                    };
                    let at = format!("listeners.{name}.hysteria2.salamander");
                    issues.push(Issue::new(at, problem));
                }
                if issues.is_empty() {
                    Ok(salamanders)
                } else {
                    Err(issues)
                }
            });
            let salamanders = reading.await.map_err(|error| {
                let problem = format!("cannot read the passwords of salamander: {error}");
                vec![Issue::new("listeners", problem)]
            })??;
            let next: Box<dyn Staged> = Box::new(Next {
                target: self.target.clone(),
                salamanders,
            });
            Ok(next)
        })
    }
}

/// The passwords of the next configuration.
struct Next {
    /// Where they go.
    target: Arc<ArcSwap<Salamanders>>,
    /// What they make.
    salamanders: Salamanders,
}

impl Staged for Next {
    /// Publishes them, for what comes in from now on.
    fn commit(self: Box<Self>) {
        self.target.store(Arc::new(self.salamanders));
    }
}
