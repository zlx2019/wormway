//! Moments written as RFC 3339, such as `"2027-06-30T00:00:00Z"`.

use std::fmt;
use std::str::FromStr;
use std::time::SystemTime;

use chrono::{DateTime, FixedOffset, SecondsFormat};
use serde::de::value::MapAccessDeserializer;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// A moment, written as RFC 3339 with an offset, such as `"2027-06-30T00:00:00Z"` or
/// `"2027-06-30T08:00:00+08:00"`. TOML may leave the quotes out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(into = "String")]
pub struct Timestamp(DateTime<FixedOffset>);

impl Timestamp {
    /// Returns the moment.
    pub fn time(self) -> SystemTime {
        self.0.into()
    }
}

impl FromStr for Timestamp {
    type Err = InvalidTimestamp;

    /// Parses RFC 3339.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        DateTime::parse_from_rfc3339(text)
            .map(Self)
            .map_err(|_| InvalidTimestamp(text.to_owned()))
    }
}

impl fmt::Display for Timestamp {
    /// Writes RFC 3339 in the offset it was read in, with a fraction only if there is one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.to_rfc3339_opts(SecondsFormat::AutoSi, true))
    }
}

impl From<Timestamp> for String {
    /// Formats the moment, see the [`Display`](fmt::Display) implementation.
    fn from(timestamp: Timestamp) -> Self {
        timestamp.to_string()
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    /// Reads a string, or a time of TOML.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TimestampVisitor)
    }
}

/// Reads [`Timestamp`] from a string or from a time of TOML.
struct TimestampVisitor;

impl<'de> Visitor<'de> for TimestampVisitor {
    type Value = Timestamp;

    /// Describes the form for error messages.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a time such as \"2027-06-30T00:00:00Z\"")
    }

    /// Parses the text.
    fn visit_str<E: de::Error>(self, text: &str) -> Result<Timestamp, E> {
        text.parse().map_err(E::custom)
    }

    /// Takes a time of TOML, which its parser hands over as a map.
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Timestamp, A::Error> {
        let time = toml::value::Datetime::deserialize(MapAccessDeserializer::new(map))?;
        time.to_string().parse().map_err(de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Timestamp {
    /// Inlined: a named definition would add nothing to a plain string format.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Timestamp".into()
    }

    /// RFC 3339, as the format `date-time` of JSON Schema has it.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({ "type": "string", "format": "date-time" })
    }
}

/// Error for text that is not a [`Timestamp`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid time {0:?}, expected a date, a time and an offset, such as \"2027-06-30T00:00:00Z\" or \"2027-06-30T08:00:00+08:00\""
)]
pub struct InvalidTimestamp(String);

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    /// A table with a moment.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Table {
        /// The moment.
        at: Timestamp,
    }

    /// Moments are read from strings and from the times of TOML, and written in the offset
    /// they were read in.
    #[test]
    fn reads_and_writes_moments() {
        let midnight = UNIX_EPOCH + Duration::from_secs(1_814_313_600);
        for (text, written) in [
            ("\"2027-06-30T00:00:00Z\"", "2027-06-30T00:00:00Z"),
            ("2027-06-30T00:00:00Z", "2027-06-30T00:00:00Z"),
            ("2027-06-30 08:00:00+08:00", "2027-06-30T08:00:00+08:00"),
            ("\"2027-06-29T19:30:00-04:30\"", "2027-06-29T19:30:00-04:30"),
        ] {
            let table: Table = toml::from_str(&format!("at = {text}\n")).unwrap();
            assert_eq!(table.at.time(), midnight, "{text}");
            assert_eq!(table.at.to_string(), written);
            let json = serde_json::to_string(&table).unwrap();
            assert_eq!(json, format!("{{\"at\":\"{written}\"}}"));
            assert_eq!(serde_json::from_str::<Table>(&json).unwrap(), table);
            let toml = toml::to_string(&table).unwrap();
            assert_eq!(toml::from_str::<Table>(&toml).unwrap(), table);
        }
        let precise: Timestamp = "2027-06-30T00:00:00.250Z".parse().unwrap();
        assert_eq!(precise.to_string(), "2027-06-30T00:00:00.250Z");
    }

    /// Times without a date or an offset leave open which moment is meant.
    #[test]
    fn needs_an_offset() {
        for text in [
            "\"2027-06-30\"",
            "2027-06-30",
            "2027-06-30T00:00:00",
            "00:00:00",
            "\"tomorrow\"",
            "\"2027-02-30T00:00:00Z\"",
        ] {
            let error = toml::from_str::<Table>(&format!("at = {text}\n")).unwrap_err();
            let message = error.message();
            assert!(message.starts_with("invalid time "), "{text}: {message}");
        }
        assert!(toml::from_str::<Table>("at = 5\n").is_err());
    }
}
