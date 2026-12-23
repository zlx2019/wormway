//! Pages sent with error statuses, in place of the plain ones of Wormway.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Files to send with error statuses, by status or class of statuses, such as
/// `{ 404 = "errors/404.html", 5xx = "errors/50x.html" }`; a status comes before its class.
/// Paths are relative to the configuration file. The files are kept in memory, at most
/// 1 MiB each, and read again on every change and on SIGHUP.
pub type ErrorPages = BTreeMap<ErrorStatus, PathBuf>;

/// The error statuses that a page is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum ErrorStatus {
    /// One status, from 400 to 599, such as `404`.
    Code(u16),
    /// Every status of a class, written as `4xx` or `5xx`: the first digit.
    Class(u8),
}

impl FromStr for ErrorStatus {
    type Err = InvalidErrorStatus;

    /// Parses a status or a class.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "4xx" => return Ok(Self::Class(4)),
            "5xx" => return Ok(Self::Class(5)),
            _ => {}
        }
        // `parse` alone would take a sign and leading zeros too.
        match text.parse::<u16>() {
            Ok(code) if text.len() == 3 && (400..=599).contains(&code) => Ok(Self::Code(code)),
            _ => Err(InvalidErrorStatus(text.to_owned())),
        }
    }
}

impl TryFrom<String> for ErrorStatus {
    type Error = InvalidErrorStatus;

    /// Parses a status or a class, see [`ErrorStatus`].
    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<ErrorStatus> for String {
    /// Writes the status or the class in the form it is read.
    fn from(status: ErrorStatus) -> Self {
        status.to_string()
    }
}

impl fmt::Display for ErrorStatus {
    /// Writes the status or the class in the form it is read.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Code(code) => write!(f, "{code}"),
            Self::Class(class) => write!(f, "{class}xx"),
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ErrorStatus {
    /// Inlined: a named definition would add nothing to a plain string pattern.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ErrorStatus".into()
    }

    /// A status from 400 to 599, or a class.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({ "type": "string", "pattern": "^([45][0-9][0-9]|[45]xx)$" })
    }
}

/// Error for a string that is not a valid [`ErrorStatus`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid error status {0:?}, expected a status from 400 to 599, 4xx or 5xx")]
pub struct InvalidErrorStatus(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    /// Statuses and classes are read as keys and written back; other keys are rejected.
    #[test]
    fn reads_statuses_and_classes() {
        let pages: ErrorPages =
            toml::from_str("404 = \"404.html\"\n4xx = \"4xx.html\"\n5xx = \"5xx.html\"\n").unwrap();
        let keys: Vec<String> = pages.keys().map(ErrorStatus::to_string).collect();
        assert_eq!(keys, ["404", "4xx", "5xx"]);
        assert_eq!(pages[&ErrorStatus::Code(404)], PathBuf::from("404.html"));
        let written = toml::to_string(&pages).unwrap();
        assert_eq!(toml::from_str::<ErrorPages>(&written).unwrap(), pages);
        for key in ["200", "399", "600", "3xx", "4XX", "0404", "+404", "any"] {
            assert_eq!(
                key.parse::<ErrorStatus>(),
                Err(InvalidErrorStatus(key.to_owned()))
            );
        }
    }
}
