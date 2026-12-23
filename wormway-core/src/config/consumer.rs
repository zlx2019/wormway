//! The consumers: who may come in with a password or an API key, until when, and how much each
//! may use.

use std::fmt;
use std::num::NonZeroU32;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Datelike, Days, Months, NaiveDate, NaiveTime, Utc, Weekday};
use serde::{Deserialize, Serialize};

use super::{ByteSize, Secret, Timestamp, Uuid};

/// A client of the proxies and of the routes with authentication, known by its name. With a
/// password it signs in to the proxies, and with Basic authentication on routes, its name as the
/// user name; with API keys it sends one of them in a header. A hash of each is enough, except for
/// the protocols that encrypt with the password, which need `password` itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Consumer {
    /// Whether the consumer may come in. The credentials of one that is turned off count no
    /// longer, and so does its name in a JWT, in the certificate of a client or from an
    /// authentication service. Default: `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// When the consumer may come in no longer, as if it were turned off then: RFC 3339 with an
    /// offset, such as `"2027-06-30T00:00:00Z"`. Default: never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// The bcrypt hash of the password, as `htpasswd -nbB <name> <password>` prints it after
    /// the colon, such as `"$2y$05$..."`. Enough for routes, `socks5` and `http_proxy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<PasswordHash>,
    /// The password itself, in place of `password_hash`: `shadowsocks`, `trojan`, `vless` and
    /// `hysteria2` need it, or what comes from it. No two consumers may have the same, as some
    /// of them know a client by nothing else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    /// The UUID by which `vless` knows the consumer. Default: the one that stands for the
    /// password, which clients take for it as well: the password if that is a UUID, otherwise one
    /// of version 5 made from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<Uuid>,
    /// The SHA-256 of each API key, as `sha256:` and 64 hex digits, such as
    /// `printf %s "$KEY" | shasum -a 256` prints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_keys: Vec<ApiKeyHash>,
    /// What the connections of the consumer may take together.
    #[serde(default, skip_serializing_if = "ConsumerLimits::is_default")]
    pub limits: ConsumerLimits,
    /// How much traffic the consumer may have, such as `{ traffic = "200GiB", per = "month" }`.
    /// Default: no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<Quota>,
}

impl Consumer {
    /// Whether the consumer is turned on.
    pub fn enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    /// Whether the consumer has a password to sign in with.
    pub fn has_password(&self) -> bool {
        self.password_hash.is_some() || self.password.is_some()
    }
}

/// What the connections of a consumer may take together. They are not for requests on routes,
/// which have limits of their own with `key = "consumer"`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConsumerLimits {
    /// The most connections at once. Datagrams over `shadowsocks` need none, and count for nothing
    /// here. Default: no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<NonZeroU32>,
    /// The most bytes per second each way, such as `"10MiB"`. Default: no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<ByteSize>,
}

impl ConsumerLimits {
    /// Whether nothing is limited, so that the table can be left out.
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The traffic that a consumer may have in a period: what it sends and what it gets, which on
/// routes for HTTP is the content of its requests and of the responses. Once it is used up, its
/// requests get 429 and its connections end, until the next period starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Quota {
    /// The most bytes, such as `"200GiB"`.
    pub traffic: ByteSize,
    /// The period, which starts at midnight UTC. Default: `"month"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per: Option<QuotaPeriod>,
}

impl Quota {
    /// Returns the period in effect.
    pub fn per(&self) -> QuotaPeriod {
        self.per.unwrap_or(QuotaPeriod::Month)
    }
}

/// The period of a [`Quota`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum QuotaPeriod {
    /// A day.
    Day,
    /// A week, from Monday on.
    Week,
    /// A calendar month.
    Month,
    /// All the time: the traffic does not come back.
    Total,
}

impl QuotaPeriod {
    /// Returns when the period that `time` lies in started, which is 1970 for [`Self::Total`].
    pub fn start(self, time: SystemTime) -> SystemTime {
        self.first_day(time).map_or(UNIX_EPOCH, midnight)
    }

    /// Returns when the next period after the one that `time` lies in starts, if there is one.
    pub fn next(self, time: SystemTime) -> Option<SystemTime> {
        let first = self.first_day(time)?;
        let next = match self {
            Self::Day => first.checked_add_days(Days::new(1)),
            Self::Week => first.checked_add_days(Days::new(7)),
            Self::Month => first.checked_add_months(Months::new(1)),
            Self::Total => None,
        };
        next.map(midnight)
    }

    /// Returns the first day of the period that `time` lies in, if it has one.
    fn first_day(self, time: SystemTime) -> Option<NaiveDate> {
        let day = DateTime::<Utc>::from(time).date_naive();
        match self {
            Self::Day => Some(day),
            Self::Week => Some(day.week(Weekday::Mon).first_day()),
            Self::Month => day.with_day(1),
            Self::Total => None,
        }
    }
}

/// Returns the start of `day` in UTC.
fn midnight(day: NaiveDate) -> SystemTime {
    day.and_time(NaiveTime::MIN).and_utc().into()
}

/// The bcrypt hash of a password: `$2y$`, `$2b$`, `$2a$` or `$2x$`, a cost from `04` to `31`,
/// `$`, then 53 characters of salt and hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PasswordHash(String);

impl PasswordHash {
    /// Returns the hash as written.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether `text` is a bcrypt hash, see [`PasswordHash`].
fn is_bcrypt_hash(text: &str) -> bool {
    let bytes = text.as_bytes();
    let digit = |index: usize| bytes[index].is_ascii_digit().then(|| bytes[index] - b'0');
    bytes.len() == 60
        && bytes.starts_with(b"$2")
        && matches!(bytes[2], b'a' | b'b' | b'x' | b'y')
        && bytes[3] == b'$'
        && digit(4)
            .zip(digit(5))
            .is_some_and(|(tens, ones)| (4..=31).contains(&(tens * 10 + ones)))
        && bytes[6] == b'$'
        && bytes[7..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
}

impl TryFrom<String> for PasswordHash {
    type Error = InvalidPasswordHash;

    /// Accepts a bcrypt hash.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if is_bcrypt_hash(&value) {
            Ok(Self(value))
        } else {
            Err(InvalidPasswordHash)
        }
    }
}

impl From<PasswordHash> for String {
    /// Returns the hash as written.
    fn from(hash: PasswordHash) -> Self {
        hash.0
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for PasswordHash {
    /// Inlined: a named definition would add nothing to a plain string pattern.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "PasswordHash".into()
    }

    /// A bcrypt hash; keep in sync with `is_bcrypt_hash`.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^\\$2[abxy]\\$(0[4-9]|[12][0-9]|3[01])\\$[./A-Za-z0-9]{53}$"
        })
    }
}

/// Error for a string that is not a bcrypt hash. It does not repeat the string.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid password hash, expected a bcrypt hash of 60 characters such as htpasswd -nbB prints, starting with \"$2y$\" and a cost from 04 to 31"
)]
pub struct InvalidPasswordHash;

/// The SHA-256 of an API key, written as `sha256:` and 64 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ApiKeyHash([u8; 32]);

impl ApiKeyHash {
    /// What the written form starts with.
    const PREFIX: &str = "sha256:";

    /// Returns the hash.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl TryFrom<String> for ApiKeyHash {
    type Error = InvalidApiKeyHash;

    /// Accepts `sha256:` and 64 hex digits, in either case.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let hex = value
            .strip_prefix(Self::PREFIX)
            .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        let Some(hex) = hex else {
            return Err(InvalidApiKeyHash(value));
        };
        let mut bytes = [0; 32];
        for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks(2)) {
            let digits = std::str::from_utf8(pair).unwrap_or_default();
            *byte = u8::from_str_radix(digits, 16).map_err(|_| InvalidApiKeyHash(value.clone()))?;
        }
        Ok(Self(bytes))
    }
}

impl From<[u8; 32]> for ApiKeyHash {
    /// Takes the SHA-256 of a key.
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for ApiKeyHash {
    /// Writes `sha256:` and the hash in lowercase hex.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(Self::PREFIX)?;
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for ApiKeyHash {
    /// Writes the hash as written in the configuration.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ApiKeyHash({self})")
    }
}

impl From<ApiKeyHash> for String {
    /// Returns the written form, in lowercase.
    fn from(hash: ApiKeyHash) -> Self {
        hash.to_string()
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ApiKeyHash {
    /// Inlined: a named definition would add nothing to a plain string pattern.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ApiKeyHash".into()
    }

    /// `sha256:` and 64 hex digits.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({ "type": "string", "pattern": "^sha256:[0-9A-Fa-f]{64}$" })
    }
}

/// Error for a string that is not the SHA-256 of an API key.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid API key hash {0:?}, expected \"sha256:\" and the 64 hex digits of the SHA-256 of the key"
)]
pub struct InvalidApiKeyHash(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    /// The bcrypt hash of `secret` that `htpasswd -nbB alice secret` printed, with cost 5.
    const HASH: &str = "$2y$05$atrG/e30xORMbAv1bZIkc.h3rExQKJ.8OeGA.FH5MZmlRoe1gClGC";

    /// The SHA-256 of `test`.
    const KEY: &str = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    /// Password hashes and API key hashes are read and written back, the keys in lowercase.
    #[test]
    fn reads_and_writes_consumers() {
        let upper = KEY.replace("9f86d", "9F86D");
        let consumer: Consumer = toml::from_str(&format!(
            "password_hash = {HASH:?}\napi_keys = [{upper:?}]\n"
        ))
        .unwrap();
        assert_eq!(consumer.password_hash.as_ref().unwrap().as_str(), HASH);
        assert_eq!(consumer.api_keys[0].bytes()[..3], [0x9f, 0x86, 0xd0]);
        assert_eq!(
            ApiKeyHash::from(*consumer.api_keys[0].bytes()).to_string(),
            KEY
        );
        let json = serde_json::to_string(&consumer).unwrap();
        assert_eq!(
            json,
            format!(r#"{{"password_hash":"{HASH}","api_keys":["{KEY}"]}}"#)
        );
        assert_eq!(serde_json::from_str::<Consumer>(&json).unwrap(), consumer);
        assert_eq!(serde_json::to_string(&Consumer::default()).unwrap(), "{}");
        assert!(consumer.has_password() && !Consumer::default().has_password());

        let text = "password = \"secret\"\nuuid = \"0b31381d63244d53ad4f8cda48b30811\"\n";
        let consumer: Consumer = toml::from_str(text).unwrap();
        assert!(consumer.has_password());
        assert_eq!(
            serde_json::to_string(&consumer).unwrap(),
            r#"{"password":"secret","uuid":"0b31381d-6324-4d53-ad4f-8cda48b30811"}"#
        );
        assert!(!format!("{consumer:?}").contains("secret"));
    }

    /// Hashes in other forms are rejected, and the message of a password hash does not repeat
    /// it.
    #[test]
    fn rejects_malformed_hashes() {
        // The hash with the characters from `index` on replaced by `text`.
        let with = |index: usize, text: &str| {
            let mut hash = HASH.to_owned();
            hash.replace_range(index..index + text.len(), text);
            hash
        };
        for hash in [
            "",
            &HASH[..59],
            &format!("{HASH}x"),
            &with(2, "z"),
            &with(4, "03"),
            &with(4, "32"),
            &with(4, "5a"),
            &with(6, "."),
            &with(59, "!"),
        ] {
            assert_eq!(
                PasswordHash::try_from(hash.to_owned()),
                Err(InvalidPasswordHash),
                "{hash}"
            );
        }
        let error = toml::from_str::<Consumer>("password_hash = \"plain-text\"\n").unwrap_err();
        assert!(
            error.message().starts_with("invalid password hash"),
            "{error}"
        );
        assert!(!error.message().contains("plain-text"), "{error}");

        for key in [
            &KEY[7..],
            &KEY[..70],
            &format!("{KEY}0"),
            &KEY.replace("sha256:", "sha512:"),
            &KEY.replace("9f", "9g"),
            &KEY.replace("9f", "+f"),
        ] {
            assert!(ApiKeyHash::try_from(key.to_owned()).is_err(), "{key}");
        }
    }

    /// Consumers can be turned off, expire, and have limits and a quota, which counts by month
    /// unless it says otherwise.
    #[test]
    fn reads_and_writes_what_consumers_may_use() {
        let consumer: Consumer = toml::from_str(
            r#"
            enabled = false
            expires_at = 2027-06-30T00:00:00Z
            limits = { connections = 200, bandwidth = "10MiB" }
            quota = { traffic = "1TiB", per = "week" }
            "#,
        )
        .unwrap();
        assert!(!consumer.enabled());
        assert_eq!(consumer.limits.connections.map(NonZeroU32::get), Some(200));
        assert_eq!(consumer.quota.unwrap().per(), QuotaPeriod::Week);
        let json = serde_json::to_string(&consumer).unwrap();
        assert_eq!(
            json,
            r#"{"enabled":false,"expires_at":"2027-06-30T00:00:00Z","limits":{"connections":200,"bandwidth":"10MiB"},"quota":{"traffic":"1TiB","per":"week"}}"#
        );
        assert_eq!(serde_json::from_str::<Consumer>(&json).unwrap(), consumer);

        let plain: Consumer = toml::from_str("quota = { traffic = \"5GiB\" }\n").unwrap();
        assert!(plain.enabled() && plain.expires_at.is_none());
        assert_eq!(plain.quota.unwrap().per(), QuotaPeriod::Month);
        for text in [
            "limits = { connections = 0 }",
            "limits = { bandwidth = 5 }",
            "quota = { per = \"month\" }",
            "quota = { traffic = \"1GiB\", per = \"year\" }",
        ] {
            assert!(toml::from_str::<Consumer>(text).is_err(), "{text}");
        }
    }

    /// Periods start at midnight UTC: of the day, of the Monday before, of the first of the
    /// month, also at the end of a year and in leap years.
    #[test]
    fn finds_the_periods_of_quotas() {
        let at = |text: &str| text.parse::<Timestamp>().unwrap().time();
        for (period, time, start, next) in [
            (
                QuotaPeriod::Day,
                "2026-12-31T23:59:59Z",
                "2026-12-31",
                "2027-01-01",
            ),
            (
                QuotaPeriod::Day,
                "2027-01-01T00:00:00Z",
                "2027-01-01",
                "2027-01-02",
            ),
            // A Thursday, a Monday and a Sunday.
            (
                QuotaPeriod::Week,
                "2026-12-31T12:00:00Z",
                "2026-12-28",
                "2027-01-04",
            ),
            (
                QuotaPeriod::Week,
                "2027-01-04T00:00:00Z",
                "2027-01-04",
                "2027-01-11",
            ),
            (
                QuotaPeriod::Week,
                "2027-01-10T23:59:59Z",
                "2027-01-04",
                "2027-01-11",
            ),
            (
                QuotaPeriod::Month,
                "2028-02-29T10:00:00Z",
                "2028-02-01",
                "2028-03-01",
            ),
            (
                QuotaPeriod::Month,
                "2026-12-01T00:00:00+08:00",
                "2026-11-01",
                "2026-12-01",
            ),
        ] {
            let midnight = |day: &str| at(&format!("{day}T00:00:00Z"));
            assert_eq!(period.start(at(time)), midnight(start), "{time}");
            assert_eq!(period.next(at(time)), Some(midnight(next)), "{time}");
        }
        let now = at("2026-12-23T00:00:00Z");
        assert_eq!(QuotaPeriod::Total.start(now), UNIX_EPOCH);
        assert_eq!(QuotaPeriod::Total.next(now), None);
    }
}
