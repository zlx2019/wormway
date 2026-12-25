//! How outbounds and tunnels reach servers that are behind a web server or a CDN.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{ByteSize, HeaderName, HeaderValue};

/// How a tunnel, or an outbound with protocol `trojan` or `vless`, asks for its server over
/// WebSocket, which web servers and CDNs let through, such as `{ path = "/chat" }`. Everything goes
/// inside of TLS with the web server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WebSocketClient {
    /// The path that leads there, which a query may follow. Default: `"/"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The host to ask for, if that is not the one that the certificate is for: `tls.sni`, or the
    /// host of `address` without that. A CDN goes by it, whatever address it is reached at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// More headers of the request, such as `{ User-Agent = "…" }`. Without that one, it is the
    /// `User-Agent` of a browser, since some CDNs turn others away.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<HeaderName, HeaderValue>,
    /// Send the first bytes along with the request, up to this many, such as `"2KiB"`: that saves a
    /// round trip. Only for servers that know about it, as Wormway does, and Xray; at others, the
    /// first bytes would be lost. Default: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub early_data: Option<ByteSize>,
}

impl WebSocketClient {
    /// Returns the path to ask for.
    pub fn path(&self) -> &str {
        self.path.as_deref().unwrap_or("/")
    }

    /// Returns how many bytes may go with the request.
    pub fn early_data(&self) -> u64 {
        self.early_data.map_or(0, ByteSize::bytes)
    }
}
