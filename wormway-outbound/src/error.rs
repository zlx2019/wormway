//! Why connections do not come about.

use std::io;

use wormway_core::config::Name;
use wormway_dns::LookupError;

/// Why a connection did not come about, or why datagrams do not get out.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct ConnectError {
    /// What went wrong, as far as those have to know who asked for it.
    pub failure: Failure,
    /// All that is known about it, for the logs.
    pub detail: String,
}

/// What went wrong with a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The destination has no address.
    NoSuchHost,
    /// Nobody could say which address the destination has.
    NotLookedUp,
    /// The destination refused the connection.
    Refused,
    /// There is no way to the network of the destination.
    NetworkUnreachable,
    /// There is no way to the destination.
    HostUnreachable,
    /// The destination did not answer in time.
    TimedOut,
    /// The other proxy does not let connections get there.
    NotAllowed,
    /// The other proxy takes no datagrams.
    NoDatagrams,
    /// The destination is only at addresses that clients may not get to.
    NotPublic,
    /// Nothing goes out this way.
    Blocked,
    /// The other proxy cannot be reached, or does not do what it is there for.
    Outbound,
    /// Something else.
    Other,
}

impl ConnectError {
    /// The way out does not work, because of `detail`.
    pub(crate) fn outbound(detail: impl Into<String>) -> Self {
        Self {
            failure: Failure::Outbound,
            detail: detail.into(),
        }
    }

    /// The other proxy is there, but takes no datagrams, because of `detail`.
    pub(crate) fn no_datagrams(detail: impl Into<String>) -> Self {
        Self {
            failure: Failure::NoDatagrams,
            detail: detail.into(),
        }
    }

    /// Says in the logs that it was on the way through the outbound called `name`.
    pub(crate) fn through(mut self, name: &Name) -> Self {
        self.detail = format!("outbound \"{name}\": {}", self.detail);
        self
    }
}

impl From<io::Error> for ConnectError {
    /// The destination does not take the connection, or there is no way to it.
    fn from(error: io::Error) -> Self {
        let failure = match error.kind() {
            io::ErrorKind::ConnectionRefused => Failure::Refused,
            io::ErrorKind::NetworkUnreachable => Failure::NetworkUnreachable,
            io::ErrorKind::HostUnreachable => Failure::HostUnreachable,
            io::ErrorKind::TimedOut => Failure::TimedOut,
            _ => Failure::Other,
        };
        Self {
            failure,
            detail: error.to_string(),
        }
    }
}

impl From<LookupError> for ConnectError {
    /// The destination has no address, or nobody knows it.
    fn from(error: LookupError) -> Self {
        let failure = match error {
            LookupError::NotFound => Failure::NoSuchHost,
            LookupError::Failed(_) => Failure::NotLookedUp,
        };
        Self {
            failure,
            detail: error.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Failures that others may want to know apart stay apart, and the logs get to know which
    /// outbound it was.
    #[test]
    fn tells_failures_apart() {
        for (kind, failure) in [
            (io::ErrorKind::ConnectionRefused, Failure::Refused),
            (
                io::ErrorKind::NetworkUnreachable,
                Failure::NetworkUnreachable,
            ),
            (io::ErrorKind::HostUnreachable, Failure::HostUnreachable),
            (io::ErrorKind::TimedOut, Failure::TimedOut),
            (io::ErrorKind::PermissionDenied, Failure::Other),
        ] {
            assert_eq!(ConnectError::from(io::Error::from(kind)).failure, failure);
        }
        let failed = ConnectError::from(LookupError::Failed("no server".to_owned()));
        assert_eq!(failed.failure, Failure::NotLookedUp);
        let unknown = ConnectError::from(LookupError::NotFound);
        assert_eq!(unknown.failure, Failure::NoSuchHost);
        let through = unknown.through(&"office".parse().unwrap());
        assert_eq!(through.to_string(), "outbound \"office\": no such host");
    }
}
