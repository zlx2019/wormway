//! Subscriptions: what the apps of the consumers fetch to use the proxies, and to keep up with
//! changes.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::{Duration, Name, PublicHost};

/// What a consumer needs to use the proxies, for its apps to fetch and to ask for again from time
/// to time: links to the listeners, or a whole configuration for apps that are made of mihomo
/// (Clash) or sing-box, and a page with all of it for browsers. The last segment of the path is the
/// token of a consumer, as in `https://example.com/sub/<token>`; the dashboard shows it. It comes
/// from the password, and changes with it. The answer holds the password, so serve it over TLS
/// only.
///
/// Apps get what they take, going by what they say that they are. `?format=` with `links`,
/// `base64`, `clash`, `sing-box` or `page` asks for one of them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    /// What apps call it. Default: the host name that it is asked for at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The listeners to tell of, in this order; consumers are told of those that they may use.
    /// Those with protocol `socks5`, `http_proxy` and `mixed` have to be named here, as they do not
    /// encrypt by themselves. Default: every one with protocol `shadowsocks`, `trojan`, `vless` or
    /// `hysteria2`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<Name>,
    /// The host name or the IP address that leads to the listeners without `public`. Default: the
    /// host name that the subscription is asked for at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<PublicHost>,
    /// How often apps should ask again. They count in whole hours. Default: `"24h"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval: Option<Duration>,
    /// A YAML file with settings for mihomo (Clash), relative to the configuration file, such as
    /// rules and groups of your own. The proxies are added to it, so it goes without `proxies`, and
    /// its groups take them with `include-all: true`. Default: everything goes through the
    /// quickest, or the one that the user picks, but for private networks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clash: Option<PathBuf>,
    /// A JSON file with settings for sing-box, relative to the configuration file. The proxies are
    /// added to its `outbounds`, and its groups take them where they name the outbound `"*"`.
    /// Default: the same as with `clash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sing_box: Option<PathBuf>,
}

impl Subscription {
    /// Default of `update_interval`.
    pub const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

    /// Returns after how many hours apps should ask again, one at least.
    pub fn update_hours(&self) -> u64 {
        let interval = self
            .update_interval
            .unwrap_or(Self::DEFAULT_UPDATE_INTERVAL);
        interval.get().as_secs().div_ceil(60 * 60).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Apps count in hours, which are rounded up.
    #[test]
    fn counts_in_hours() {
        for (text, hours) in [
            ("", 24),
            ("update_interval = \"12h\"", 12),
            ("update_interval = \"61m\"", 2),
            ("update_interval = \"5m\"", 1),
            ("update_interval = \"7d\"", 168),
        ] {
            let subscription: Subscription = toml::from_str(text).unwrap();
            assert_eq!(subscription.update_hours(), hours, "{text}");
        }
    }
}
