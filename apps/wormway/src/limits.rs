//! The limit that the system puts on the open files of the process.

use nix::sys::resource::{Resource, getrlimit, rlim_t, setrlimit};
use tracing::{info, warn};

/// The most that macOS lets a process ask for when it says that there is no limit.
const OPEN_MAX: rlim_t = 10_240;
/// With fewer than this, connections may run out of them on a busy day.
const FEW: rlim_t = 4096;

/// Raises the limit to the most that the process may set by itself. Every connection takes an open
/// file, and one more towards an upstream, while systems start programs with about a thousand:
/// more breaks those that use `select`, which this one does not.
pub fn raise_open_files() {
    let (before, most) = match getrlimit(Resource::RLIMIT_NOFILE) {
        Ok(limits) => limits,
        Err(error) => {
            warn!("cannot read the limit of open files: {error}");
            return;
        }
    };
    let raised = [most, most.min(OPEN_MAX)]
        .into_iter()
        .find(|limit| *limit > before && setrlimit(Resource::RLIMIT_NOFILE, *limit, most).is_ok());
    let limit = raised.unwrap_or(before);
    if limit < FEW {
        warn!(
            limit,
            "few open files allowed: every connection takes one or two"
        );
    } else {
        info!(limit, before, "open files allowed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A low limit goes up as far as the system lets it, and one that is as high stays.
    #[test]
    fn raises_the_limit() {
        let (before, most) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        let low = before.min(256);
        setrlimit(Resource::RLIMIT_NOFILE, low, most).unwrap();
        raise_open_files();
        let (raised, still) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        assert!(raised >= most.min(OPEN_MAX), "{raised} of {most}");
        assert_eq!(still, most);
        raise_open_files();
        assert_eq!(getrlimit(Resource::RLIMIT_NOFILE).unwrap().0, raised);
    }
}
