//! Why clients do not get what they ask for, and how HTTP and SOCKS5 tell them.

use std::borrow::Cow;
use std::io;

use wormway_outbound::{ConnectError, Failure};

/// Why a client does not get what it asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The status that says so with HTTP, and in the logs whatever the protocol.
    pub(crate) status: u16,
    /// The reply that says so with SOCKS5.
    pub(crate) reply: Reply,
    /// What the client gets to know.
    pub(crate) reason: &'static str,
    /// What went wrong on the way to the destination, if it got that far.
    pub(crate) failure: Option<Failure>,
    /// What only the logs say.
    detail: Option<String>,
}

/// The replies of SOCKS5, as RFC 1928 numbers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Reply {
    /// The client has its connection.
    Succeeded = 0,
    /// Something else went wrong.
    Failed = 1,
    /// The client may not have it.
    NotAllowed = 2,
    /// There is no way to the network.
    NetworkUnreachable = 3,
    /// There is no way to the host.
    HostUnreachable = 4,
    /// The host refused the connection.
    ConnectionRefused = 5,
    /// The proxy cannot do that.
    CommandNotSupported = 7,
    /// The proxy does not know that kind of address.
    AddressNotSupported = 8,
}

impl Refusal {
    /// A refusal that the client may know everything about.
    const fn new(status: u16, reply: Reply, reason: &'static str) -> Self {
        Self {
            status,
            reply,
            reason,
            failure: None,
            detail: None,
        }
    }

    /// The client does not keep to the protocol.
    pub(crate) const fn malformed(reason: &'static str) -> Self {
        Self::new(400, Reply::Failed, reason)
    }

    /// The client asks for a command that the proxy does not have.
    pub(crate) const fn command() -> Self {
        Self::new(
            501,
            Reply::CommandNotSupported,
            "the proxy does not support the command",
        )
    }

    /// The client names its destination in a way that the proxy does not know.
    pub(crate) const fn address() -> Self {
        Self::new(400, Reply::AddressNotSupported, "unknown kind of address")
    }

    /// The client shows no credentials that the proxy can read.
    pub(crate) const fn credentials(reason: &'static str) -> Self {
        Self::new(407, Reply::NotAllowed, reason)
    }

    /// The client may not do that.
    pub(crate) const fn forbidden(reason: &'static str) -> Self {
        Self::new(403, Reply::NotAllowed, reason)
    }

    /// The client takes too long to say what it wants.
    pub(crate) const fn late() -> Self {
        Self::new(408, Reply::Failed, "the client took too long")
    }

    /// The client left before it had an answer.
    pub(crate) const fn left() -> Self {
        Self::new(499, Reply::Failed, "the client left")
    }

    /// There is no port for the datagrams of the client.
    pub(crate) fn no_port(error: io::Error) -> Self {
        Self {
            detail: Some(format!("no port for datagrams: {error}")),
            ..Self::new(503, Reply::Failed, "no port for datagrams")
        }
    }

    /// The client gets nothing, and does not get to know why, which is `detail`.
    pub(crate) fn unspoken(status: u16, detail: String) -> Self {
        Self {
            detail: Some(detail),
            ..Self::new(status, Reply::Failed, "refused")
        }
    }

    /// There was no time left to connect to the destination.
    pub(crate) fn timed_out() -> Self {
        Self {
            failure: Some(Failure::TimedOut),
            ..Self::new(504, Reply::HostUnreachable, "connecting timed out")
        }
    }

    /// The server took too long to answer.
    pub(crate) const fn silent() -> Self {
        Self::new(504, Reply::Failed, "the server did not answer in time")
    }

    /// The server gave no answer, or none that makes sense.
    pub(crate) fn no_answer(detail: String) -> Self {
        Self {
            detail: Some(detail),
            ..Self::new(502, Reply::Failed, "the server gave no valid answer")
        }
    }

    /// Returns why, for the logs.
    pub(crate) fn into_error(self) -> Cow<'static, str> {
        self.detail.map_or(Cow::Borrowed(self.reason), Cow::Owned)
    }
}

impl From<wormway_accounts::Refusal> for Refusal {
    /// Tells what other credentials would help against from what they would not. Clients do not
    /// get to know which part of their credentials is wrong.
    fn from(refusal: wormway_accounts::Refusal) -> Self {
        use wormway_accounts::Refusal::{
            Expired, NotChecked, QuotaUsedUp, TooManyConnections, TooManyGuesses, TurnedOff,
            UnknownApiKey, UnknownConsumer, WrongPassword,
        };
        let status = match refusal {
            UnknownConsumer | UnknownApiKey | WrongPassword | NotChecked => {
                return Self {
                    detail: Some(refusal.as_str().to_owned()),
                    ..Self::credentials("wrong name or password")
                };
            }
            TurnedOff | Expired => 403,
            TooManyGuesses | QuotaUsedUp | TooManyConnections => 429,
        };
        Self::new(status, Reply::NotAllowed, refusal.as_str())
    }
}

impl From<ConnectError> for Refusal {
    /// Clients get to know what it is about their destination, and nothing about the way there.
    fn from(error: ConnectError) -> Self {
        let failure = Some(error.failure);
        // The logs need nothing else either.
        let forbidden = |reason| Self {
            failure,
            ..Self::forbidden(reason)
        };
        let (status, reply, reason) = match error.failure {
            Failure::Blocked => return forbidden("blocked by a rule"),
            Failure::NotPublic => return forbidden("the destination is not on the internet"),
            Failure::NoSuchHost => (502, Reply::HostUnreachable, "no such host"),
            Failure::NotLookedUp => (
                502,
                Reply::HostUnreachable,
                "the host could not be looked up",
            ),
            Failure::Refused => (502, Reply::ConnectionRefused, "connection refused"),
            Failure::NetworkUnreachable => (502, Reply::NetworkUnreachable, "network unreachable"),
            Failure::HostUnreachable => (502, Reply::HostUnreachable, "host unreachable"),
            Failure::TimedOut => (504, Reply::HostUnreachable, "connecting timed out"),
            Failure::NotAllowed => (403, Reply::NotAllowed, "the next proxy does not allow it"),
            Failure::NoDatagrams => (502, Reply::Failed, "the next proxy takes no datagrams"),
            Failure::Outbound | Failure::Other => (502, Reply::Failed, "connecting failed"),
        };
        Self {
            failure,
            detail: Some(error.detail),
            ..Self::new(status, reply, reason)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every failure has a status and a reply of its own, and clients do not see what it is about
    /// this side.
    #[test]
    fn tells_failures_apart() {
        for (failure, status, reply) in [
            (Failure::NoSuchHost, 502, Reply::HostUnreachable),
            (Failure::NotLookedUp, 502, Reply::HostUnreachable),
            (Failure::Refused, 502, Reply::ConnectionRefused),
            (Failure::NetworkUnreachable, 502, Reply::NetworkUnreachable),
            (Failure::HostUnreachable, 502, Reply::HostUnreachable),
            (Failure::TimedOut, 504, Reply::HostUnreachable),
            (Failure::NotAllowed, 403, Reply::NotAllowed),
            (Failure::NoDatagrams, 502, Reply::Failed),
            (Failure::Outbound, 502, Reply::Failed),
            (Failure::Other, 502, Reply::Failed),
        ] {
            let detail = "10.0.0.53 is down".to_owned();
            let refusal = Refusal::from(ConnectError { failure, detail });
            let told = (refusal.status, refusal.reply, refusal.failure);
            assert_eq!(told, (status, reply, Some(failure)));
            assert!(!refusal.reason.contains("10.0.0.53"));
            assert_eq!(refusal.into_error(), "10.0.0.53 is down");
        }
        for (failure, reason) in [
            (Failure::Blocked, "blocked by a rule"),
            (Failure::NotPublic, "the destination is not on the internet"),
        ] {
            let detail = "outbound \"block\": leads nowhere".to_owned();
            let refusal = Refusal::from(ConnectError { failure, detail });
            let expected = Refusal {
                failure: Some(failure),
                ..Refusal::forbidden(reason)
            };
            assert_eq!(refusal, expected);
        }
        let late = Refusal::timed_out();
        assert_eq!((late.status, late.failure), (504, Some(Failure::TimedOut)));
    }

    /// Wrong credentials look the same whatever is wrong with them; consumers that may not come
    /// in now learn why.
    #[test]
    fn tells_refused_consumers_apart() {
        use wormway_accounts::Refusal::{Expired, QuotaUsedUp, UnknownConsumer, WrongPassword};
        let of = |refusal: wormway_accounts::Refusal| Refusal::from(refusal);
        assert_eq!(of(UnknownConsumer).reason, of(WrongPassword).reason);
        assert_eq!((of(WrongPassword).status, of(Expired).status), (407, 403));
        assert_eq!(of(WrongPassword).into_error(), "wrong password");
        assert_eq!(
            (of(QuotaUsedUp).status, of(QuotaUsedUp).reason),
            (429, "traffic quota used up")
        );
    }
}
