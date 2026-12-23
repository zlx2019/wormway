//! UUIDs, by which some protocols know their clients.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A UUID, written as 32 hex digits with dashes in between, such as
/// `"b831381d-6324-4d53-ad4f-8cda48b30811"`, or without them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Uuid([u8; 16]);

impl Uuid {
    /// How many digits come before each dash.
    const GROUPS: [usize; 4] = [8, 4, 4, 4];

    /// Returns the bytes.
    pub fn bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl From<[u8; 16]> for Uuid {
    /// Takes the bytes as they are.
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl FromStr for Uuid {
    type Err = InvalidUuid;

    /// Reads 32 hex digits in either case, with every dash where it belongs or with none.
    fn from_str(text: &str) -> Result<Self, InvalidUuid> {
        let mut digits = String::with_capacity(32);
        let mut rest = text;
        if text.contains('-') {
            for group in Self::GROUPS {
                let (start, end) = rest.split_once('-').ok_or(InvalidUuid)?;
                if start.len() != group {
                    return Err(InvalidUuid);
                }
                digits.push_str(start);
                rest = end;
            }
        }
        digits.push_str(rest);
        if digits.len() != 32 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(InvalidUuid);
        }
        let number = u128::from_str_radix(&digits, 16).map_err(|_| InvalidUuid)?;
        Ok(Self(number.to_be_bytes()))
    }
}

impl TryFrom<String> for Uuid {
    type Error = InvalidUuid;

    /// Reads the written form.
    fn try_from(text: String) -> Result<Self, InvalidUuid> {
        text.parse()
    }
}

impl fmt::Display for Uuid {
    /// Writes lowercase digits, with dashes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digits = format!("{:032x}", u128::from_be_bytes(self.0));
        let mut rest = digits.as_str();
        for group in Self::GROUPS {
            let (start, end) = rest.split_at(group);
            write!(f, "{start}-")?;
            rest = end;
        }
        f.write_str(rest)
    }
}

impl fmt::Debug for Uuid {
    /// Hides the digits: whoever knows them comes in.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Uuid(..)")
    }
}

impl From<Uuid> for String {
    /// Returns the written form.
    fn from(uuid: Uuid) -> Self {
        uuid.to_string()
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Uuid {
    /// Inlined: a named definition would add nothing to a plain string pattern.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Uuid".into()
    }

    /// Hex digits, with all of the dashes or none.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^([0-9A-Fa-f]{32}|[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})$"
        })
    }
}

/// Error for a text that is no UUID. It does not repeat the text, which may be a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid UUID, expected one such as \"b831381d-6324-4d53-ad4f-8cda48b30811\"")]
pub struct InvalidUuid;

#[cfg(test)]
mod tests {
    use super::*;

    /// UUIDs are read with and without dashes, in either case, and written in one way.
    #[test]
    fn reads_and_writes_uuids() {
        let written = "0b31381d-6324-4d53-ad4f-8cda48b30811";
        let uuid: Uuid = written.parse().unwrap();
        assert_eq!(uuid.bytes()[..3], [0x0b, 0x31, 0x38]);
        assert_eq!(uuid.to_string(), written);
        for other in [written.replace('-', ""), written.to_uppercase()] {
            assert_eq!(other.parse(), Ok(uuid), "{other}");
        }
        assert_eq!(
            serde_json::to_string(&uuid).unwrap(),
            format!("{written:?}")
        );
        assert_eq!(format!("{uuid:?}"), "Uuid(..)");
    }

    /// Dashes elsewhere, other lengths and other characters are no UUID.
    #[test]
    fn rejects_everything_else() {
        for text in [
            "",
            "0b31381d63244d53ad4f8cda48b3081",
            "0b31381d63244d53ad4f8cda48b308111",
            "0b31381d63244d53ad4f8cda48b3081g",
            "+b31381d63244d53ad4f8cda48b30811",
            "0b31381d-6324-4d53-ad4f8cda48b30811",
            "0b31381d6324-4d53-ad4f-8cda-48b30811",
            "0b31381d-6324-4d53-ad4f-8cda-48b30811",
            "-0b31381d6324-4d53-ad4f-8cda48b30811",
        ] {
            assert_eq!(text.parse::<Uuid>(), Err(InvalidUuid), "{text}");
        }
    }
}
