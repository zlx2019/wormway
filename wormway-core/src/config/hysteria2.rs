//! What listeners that speak Hysteria 2 may have besides the settings of every proxy.

use serde::{Deserialize, Serialize};

use super::{ByteSize, Secret};

/// Settings of a listener with protocol `hysteria2`: how fast it sends, and whether anyone can see
/// what it is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Settings {
    /// The password of Salamander, which makes everything look like random bytes: for networks that
    /// block QUIC or slow it down. Clients need it besides their own password, and whoever does not
    /// know it gets no answer at all. It has four bytes at least. Default: none, so that the listener
    /// looks like a web server that speaks HTTP/3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salamander: Option<Secret>,
    /// The most bytes per second to each client, such as `"25MiB"`. Clients say how fast they can
    /// receive, and get everything at that speed however much of it gets lost on the way, so a
    /// limit keeps those that say too much from taking all that the machine can send. Default: no
    /// limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_send: Option<ByteSize>,
    /// The most bytes per second from each client, which they are told and keep to. Default: no
    /// limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_receive: Option<ByteSize>,
    /// Find out how fast each client can receive, and have clients do the same, whatever speed they
    /// say: that does not press others aside on lines that many share. Clients that say none are
    /// served like this anyway. Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_client_bandwidth: Option<bool>,
}

impl Hysteria2Settings {
    /// Whether the speeds that clients say count for nothing.
    pub fn ignore_client_bandwidth(&self) -> bool {
        self.ignore_client_bandwidth.unwrap_or(false)
    }

    /// Whether every setting is left out.
    pub(super) fn is_default(&self) -> bool {
        *self == Self::default()
    }
}
