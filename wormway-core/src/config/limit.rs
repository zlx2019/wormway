//! Limits of routes: how many requests may come per period and be in progress at once, counted
//! by key, and how fast responses are sent.

use std::fmt;

use serde::de::value::MapAccessDeserializer;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{ByteSize, Duration, HeaderName};

/// A limit on the rate of the requests of a route, counted by key: each key may make `burst`
/// requests at once and gets them back evenly, `requests` of them over `per`, so that on average
/// it makes at most `requests` requests per `per`. Requests over the limit are answered with 429
/// and a `Retry-After` header. Each instance of Wormway counts on its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// Requests per period.
    pub requests: u32,
    /// The period, such as `"1s"` or `"1m"`.
    pub per: Duration,
    /// The most requests that may come at once. Lower than `requests`, it spreads them out;
    /// higher, it lets a key that was quiet catch up. Default: `requests`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,
    /// What the requests are counted by. Default: `"client_ip"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<LimitKey>,
    /// Tell clients where they stand, in the headers `X-RateLimit-Limit`, the most requests at
    /// once, `X-RateLimit-Remaining`, how many of them are left, and `X-RateLimit-Reset`, the
    /// seconds until all are back. Default: `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<bool>,
}

impl RateLimit {
    /// Returns what the requests are counted by.
    pub fn key(&self) -> LimitKey {
        self.key.clone().unwrap_or(LimitKey::ClientIp)
    }

    /// Returns the most requests that may come at once.
    pub fn burst(&self) -> u32 {
        self.burst.unwrap_or(self.requests)
    }

    /// Whether responses tell where the client stands.
    pub fn headers(&self) -> bool {
        self.headers.unwrap_or(false)
    }
}

/// What the requests of a limit are counted by.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum LimitKey {
    /// The IP address of the client.
    ClientIp,
    /// The value of a request header, such as `{ header = "X-Tenant" }`. Requests without the
    /// header count by the IP address of the client.
    Header(HeaderName),
    /// The consumer that the authentication of the route found. The limit then counts after the
    /// authentication, and the others before it. Requests that pass without a consumer count by
    /// the IP address of the client.
    Consumer,
    /// Nothing: the requests of the route count together.
    Route,
}

/// A limit on the requests of a route in progress at once; more are answered with 503 right
/// away. Written as a number for all of them together, or as a table such as
/// `{ requests = 10, key = "client_ip" }` for each key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConcurrencyLimit {
    /// The most requests in progress at once.
    pub requests: u32,
    /// What they are counted by.
    pub key: LimitKey,
}

/// The table form of [`ConcurrencyLimit`].
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct ConcurrencyTable {
    /// The most requests in progress at once.
    requests: u32,
    /// What they are counted by.
    key: LimitKey,
}

impl Serialize for ConcurrencyLimit {
    /// Writes the number, or the table if there is a key.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.key {
            LimitKey::Route => serializer.serialize_u32(self.requests),
            key => ConcurrencyTable {
                requests: self.requests,
                key: key.clone(),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for ConcurrencyLimit {
    /// Reads either form.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ConcurrencyVisitor)
    }
}

/// Reads [`ConcurrencyLimit`] from a number or a table.
struct ConcurrencyVisitor;

impl<'de> Visitor<'de> for ConcurrencyVisitor {
    type Value = ConcurrencyLimit;

    /// Describes both forms for error messages.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "a number of requests, or a table such as { requests = 10, key = \"client_ip\" }",
        )
    }

    /// The limit of the whole route.
    fn visit_u64<E: de::Error>(self, requests: u64) -> Result<ConcurrencyLimit, E> {
        let requests = u32::try_from(requests)
            .map_err(|_| E::invalid_value(de::Unexpected::Unsigned(requests), &self))?;
        Ok(ConcurrencyLimit {
            requests,
            key: LimitKey::Route,
        })
    }

    /// The limit of the whole route: TOML has signed integers only.
    fn visit_i64<E: de::Error>(self, requests: i64) -> Result<ConcurrencyLimit, E> {
        let count = u64::try_from(requests)
            .map_err(|_| E::invalid_value(de::Unexpected::Signed(requests), &self))?;
        self.visit_u64(count)
    }

    /// The limit of each key.
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<ConcurrencyLimit, A::Error> {
        let table = ConcurrencyTable::deserialize(MapAccessDeserializer::new(map))?;
        Ok(ConcurrencyLimit {
            requests: table.requests,
            key: table.key,
        })
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ConcurrencyLimit {
    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ConcurrencyLimit".into()
    }

    /// A number, or a table with the key.
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let table = generator.subschema_for::<ConcurrencyTable>();
        schemars::json_schema!({
            "description": "The most requests in progress at once, as a number for all of them together, or as { requests = 10, key = \"client_ip\" } for each key.",
            "anyOf": [
                { "type": "integer", "format": "uint32", "minimum": 1 },
                table
            ]
        })
    }
}

/// A limit on how fast each response is sent, such as `{ rate = "1MiB", after = "10MiB" }`. It
/// counts the content before `compress`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BandwidthLimit {
    /// The most per second, such as `"512KiB"`.
    pub rate: ByteSize,
    /// How much of each response goes out at full speed first, such as `"10MiB"`. Default:
    /// nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<ByteSize>,
}

impl BandwidthLimit {
    /// Returns how many bytes of each response go out at full speed.
    pub fn after(&self) -> u64 {
        self.after.map_or(0, ByteSize::bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads a rate limit from TOML.
    fn read(text: &str) -> Result<RateLimit, toml::de::Error> {
        toml::from_str(text)
    }

    /// Keys come as names or as a table for a header, counting by client IP address without
    /// one, and are written back in the form they were read.
    #[test]
    fn reads_and_writes_keys() {
        let plain = read("requests = 100\nper = \"1s\"\n").unwrap();
        assert_eq!(plain.requests, 100);
        assert_eq!(plain.per.get().as_secs(), 1);
        assert_eq!(plain.key(), LimitKey::ClientIp);
        assert_eq!((plain.burst(), plain.headers()), (100, false));
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"requests":100,"per":"1s"}"#
        );

        let route = read("requests = 5\nper = \"1m\"\nkey = \"route\"\n").unwrap();
        assert_eq!(route.key(), LimitKey::Route);
        let consumer = read("requests = 5\nper = \"1m\"\nkey = \"consumer\"\n").unwrap();
        assert_eq!(consumer.key(), LimitKey::Consumer);
        let header = read(
            "requests = 5\nper = \"1m\"\nburst = 2\nheaders = true\nkey = { header = \"X-Tenant\" }\n",
        )
        .unwrap();
        assert_eq!((header.burst(), header.headers()), (2, true));
        let LimitKey::Header(name) = header.key() else {
            panic!("expected a header key, got {:?}", header.key());
        };
        assert_eq!(name.as_str(), "X-Tenant");
        let json = serde_json::to_string(&header).unwrap();
        assert_eq!(
            json,
            r#"{"requests":5,"per":"1m","burst":2,"key":{"header":"X-Tenant"},"headers":true}"#
        );
        assert_eq!(serde_json::from_str::<RateLimit>(&json).unwrap(), header);
    }

    /// Unknown keys, header names that are not tokens, and missing fields are rejected.
    #[test]
    fn rejects_malformed_limits() {
        for text in [
            "requests = 5\nper = \"1m\"\nkey = \"uri\"\n",
            "requests = 5\nper = \"1m\"\nkey = { header = \"X Tenant\" }\n",
            "requests = 5\nper = \"1m\"\nkey = { cookie = \"id\" }\n",
            "requests = 5\n",
            "per = \"1m\"\n",
            "requests = -1\nper = \"1m\"\n",
            "requests = 5\nper = \"1m\"\ndelay = 10\n",
        ] {
            assert!(read(text).is_err(), "{text}");
        }
    }

    /// Concurrency limits come as a number for the route or as a table with a key, and are
    /// written back in the same form.
    #[test]
    fn reads_and_writes_concurrency_limits() {
        /// A table that holds a limit.
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Holder {
            limit: ConcurrencyLimit,
        }
        let read = |value: &str| toml::from_str::<Holder>(&format!("limit = {value}"));
        for (value, requests, key, json) in [
            ("500", 500, LimitKey::Route, r#"{"limit":500}"#),
            (
                "{ requests = 10, key = \"client_ip\" }",
                10,
                LimitKey::ClientIp,
                r#"{"limit":{"requests":10,"key":"client_ip"}}"#,
            ),
        ] {
            let holder = read(value).unwrap();
            assert_eq!(holder.limit, ConcurrencyLimit { requests, key });
            assert_eq!(serde_json::to_string(&holder).unwrap(), json);
            assert_eq!(serde_json::from_str::<Holder>(json).unwrap(), holder);
        }
        for value in ["-1", "5000000000", "\"10\"", "{ requests = 10 }", "true"] {
            assert!(read(value).is_err(), "{value}");
        }
    }
}
