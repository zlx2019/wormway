//! Groups of outbounds, which look like one to whatever names them.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::{Duration, Name, TargetAddress};

/// Settings of an outbound with protocol `group`: several others, one of which each connection goes
/// through.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OutboundGroup {
    /// The names of the outbounds, among which there may be other groups and `"direct"`. A
    /// connection that does not get out through the one that was picked tries the others.
    pub members: Vec<Name>,
    /// Which one connections go through, among those that work. Default: `"fastest"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pick: Option<GroupPick>,
    /// What is fetched through every member to find out which of them work, and how long they take:
    /// an address with `http://` or `https://`, which has to answer with a status from 200 to 399.
    /// Default: `"https://www.gstatic.com/generate_204"`, but nothing for members with protocol
    /// `tunnel`, which work for as long as a machine is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub url: Option<CheckUrl>,
    /// How often that happens, for as long as something goes through the group. Members that do not
    /// work are tried again every 30 seconds. Default: `"5m"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<Duration>,
    /// How long it may take. Default: `"5s"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<Duration>,
}

impl OutboundGroup {
    /// Default of `url`.
    pub const DEFAULT_URL: &str = "https://www.gstatic.com/generate_204";
    /// Default of `interval`.
    pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(300);
    /// Default of `timeout`.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

    /// Returns which member connections go through.
    pub fn pick(&self) -> GroupPick {
        self.pick.unwrap_or_default()
    }

    /// Returns what is fetched through the members.
    pub fn url(&self) -> CheckUrl {
        let url = self.url.clone();
        url.unwrap_or_else(|| Self::DEFAULT_URL.parse().expect("a sound address"))
    }

    /// Returns how often that happens.
    pub fn interval(&self) -> Duration {
        self.interval.unwrap_or(Self::DEFAULT_INTERVAL)
    }

    /// Returns how long it may take.
    pub fn timeout(&self) -> Duration {
        self.timeout.unwrap_or(Self::DEFAULT_TIMEOUT)
    }
}

/// Which member of an [`OutboundGroup`] connections go through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GroupPick {
    /// The one that answers in the shortest time. Another one has to be 50 ms faster to take its
    /// place, so that connections do not change sides all the time.
    #[default]
    Fastest,
    /// The first one in the list. Those behind it are for when it does not work.
    First,
    /// One after the other.
    RoundRobin,
    /// The same one for everything that goes to the same site, which then sees one address only.
    ConsistentHash,
}

impl fmt::Display for GroupPick {
    /// Writes the name that the configuration has for it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fastest => "fastest",
            Self::First => "first",
            Self::RoundRobin => "round_robin",
            Self::ConsistentHash => "consistent_hash",
        })
    }
}

/// The address of something to fetch over HTTP, such as `https://site.test/generate_204`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CheckUrl {
    /// Whether it is fetched over TLS.
    pub is_https: bool,
    /// The server.
    pub server: TargetAddress,
    /// What to ask it for: the path and the query.
    pub target: String,
}

impl CheckUrl {
    /// Returns the server as requests name it, without the port that everyone expects.
    pub fn authority(&self) -> String {
        let server = self.server.to_string();
        let usual = if self.is_https { ":443" } else { ":80" };
        match server.strip_suffix(usual) {
            Some(host) => host.to_owned(),
            None => server,
        }
    }
}

/// Text that is no [`CheckUrl`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid address \"{0}\": expected `http://` or `https://`, a host with or without a port, and a path"
)]
pub struct InvalidCheckUrl(String);

impl FromStr for CheckUrl {
    type Err = InvalidCheckUrl;

    /// Reads an address without a user and without a fragment.
    fn from_str(text: &str) -> Result<Self, InvalidCheckUrl> {
        let invalid = || InvalidCheckUrl(text.to_owned());
        let (is_https, rest) = match text.split_once("://").ok_or_else(invalid)? {
            ("http", rest) => (false, rest),
            ("https", rest) => (true, rest),
            _ => return Err(invalid()),
        };
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(end);
        let has_port = authority
            .rsplit_once(':')
            .is_some_and(|(_, port)| !port.contains(']'));
        let server = match (has_port, is_https) {
            (true, _) => authority.parse(),
            (false, true) => format!("{authority}:443").parse(),
            (false, false) => format!("{authority}:80").parse(),
        };
        let server = server.map_err(|_| invalid())?;
        let is_sound = target.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
            && !matches!(server, TargetAddress::Unix(_));
        if !is_sound {
            return Err(invalid());
        }
        let slash = if target.starts_with('/') { "" } else { "/" };
        Ok(Self {
            is_https,
            server,
            target: format!("{slash}{target}"),
        })
    }
}

impl fmt::Display for CheckUrl {
    /// Writes the address.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.is_https { "https" } else { "http" };
        write!(f, "{scheme}://{}{}", self.authority(), self.target)
    }
}

impl TryFrom<String> for CheckUrl {
    type Error = InvalidCheckUrl;

    /// Reads the written form.
    fn try_from(text: String) -> Result<Self, InvalidCheckUrl> {
        text.parse()
    }
}

impl From<CheckUrl> for String {
    /// Writes the address.
    fn from(url: CheckUrl) -> Self {
        url.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Addresses are read whatever they leave out, and written back without what is clear anyway.
    #[test]
    fn reads_and_writes_addresses() {
        for (text, server, target, written) in [
            (
                "https://Site.test",
                "site.test:443",
                "/",
                "https://site.test/",
            ),
            (
                "http://site.test/a?b=c",
                "site.test:80",
                "/a?b=c",
                "http://site.test/a?b=c",
            ),
            (
                "http://site.test:443?q",
                "site.test:443",
                "/?q",
                "http://site.test:443/?q",
            ),
            (
                "https://192.0.2.1:8443/x",
                "192.0.2.1:8443",
                "/x",
                "https://192.0.2.1:8443/x",
            ),
            (
                "https://[2001:db8::1]/x",
                "[2001:db8::1]:443",
                "/x",
                "https://[2001:db8::1]/x",
            ),
            (
                "http://[2001:db8::1]:81",
                "[2001:db8::1]:81",
                "/",
                "http://[2001:db8::1]:81/",
            ),
        ] {
            let url: CheckUrl = text.parse().unwrap();
            assert_eq!(url.server.to_string(), server);
            assert_eq!(
                (url.target.as_str(), url.to_string().as_str()),
                (target, written)
            );
            assert_eq!(written.parse(), Ok(url));
        }
        for text in [
            "",
            "site.test",
            "ftp://site.test",
            "https://",
            "https:///path",
            "https://me@site.test/",
            "https://site.test:0x50/",
            "https://site.test/a b",
            "https://site.test/#top",
            "https://unix:/run/app.sock",
            "https://2001:db8::1/",
        ] {
            assert!(text.parse::<CheckUrl>().is_err(), "{text}");
        }
    }

    /// Groups need members, and nothing else.
    #[test]
    fn reads_and_writes_groups() {
        let group: OutboundGroup = toml::from_str("members = [\"a\", \"direct\"]").unwrap();
        assert_eq!(group.pick(), GroupPick::Fastest);
        assert_eq!(group.url().to_string(), OutboundGroup::DEFAULT_URL);
        assert_eq!(group.interval(), Duration::from_secs(300));
        assert_eq!(group.timeout(), Duration::from_secs(5));
        let json = serde_json::to_string(&group).unwrap();
        assert_eq!(json, r#"{"members":["a","direct"]}"#);
        let text = r#"{"members":["a"],"pick":"consistent_hash","url":"http://site.test/up","interval":"1m","timeout":"2s"}"#;
        let group: OutboundGroup = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&group).unwrap(), text);
        for (pick, name) in [
            (GroupPick::Fastest, "fastest"),
            (GroupPick::First, "first"),
            (GroupPick::RoundRobin, "round_robin"),
            (GroupPick::ConsistentHash, "consistent_hash"),
        ] {
            assert_eq!(serde_json::to_string(&pick).unwrap(), format!("\"{pick}\""));
            assert_eq!(pick.to_string(), name);
        }
        assert!(toml::from_str::<OutboundGroup>("pick = \"first\"").is_err());
    }
}
