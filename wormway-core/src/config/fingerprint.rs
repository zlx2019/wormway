//! SHA-256 hashes as they are written in the configuration, and the fingerprints of certificates.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// What the written form of a hash starts with.
const PREFIX: &str = "sha256:";

/// Reads `sha256:` and 64 hex digits, in either case.
pub(super) fn read_sha256(text: &str) -> Option<[u8; 32]> {
    let digits = text.strip_prefix(PREFIX)?.as_bytes();
    let (pairs, rest) = digits.as_chunks::<2>();
    if !rest.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let byte = |pair: &[u8; 2]| u8::from_str_radix(str::from_utf8(pair).ok()?, 16).ok();
    let bytes: Option<Vec<u8>> = pairs.iter().map(byte).collect();
    bytes?.try_into().ok()
}

/// Writes `sha256:` and the hash that `bytes` are in lowercase digits.
pub(super) fn write_sha256(bytes: &[u8; 32], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(PREFIX)?;
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
}

/// The SHA-256 of a certificate, written as `sha256:` and 64 hex digits. They may have colons in
/// between, as `openssl x509 -noout -fingerprint -sha256 -in cert.pem` prints them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Returns the hash.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Fingerprint {
    /// Takes the SHA-256 of a certificate.
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl FromStr for Fingerprint {
    type Err = InvalidFingerprint;

    /// Accepts the digits in either case, with a colon after every other one or without any.
    fn from_str(text: &str) -> Result<Self, InvalidFingerprint> {
        let invalid = || InvalidFingerprint(text.to_owned());
        let digits = text.strip_prefix(PREFIX).ok_or_else(invalid)?;
        let joined = if digits.contains(':') {
            if digits.split(':').any(|pair| pair.len() != 2) {
                return Err(invalid());
            }
            digits.replace(':', "")
        } else {
            digits.to_owned()
        };
        let bytes = read_sha256(&format!("{PREFIX}{joined}"));
        bytes.map(Self).ok_or_else(invalid)
    }
}

impl TryFrom<String> for Fingerprint {
    type Error = InvalidFingerprint;

    /// Reads the written form.
    fn try_from(text: String) -> Result<Self, InvalidFingerprint> {
        text.parse()
    }
}

impl fmt::Display for Fingerprint {
    /// Writes lowercase digits without colons.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_sha256(&self.0, f)
    }
}

impl fmt::Debug for Fingerprint {
    /// Writes it as in the configuration.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

impl From<Fingerprint> for String {
    /// Returns the written form.
    fn from(fingerprint: Fingerprint) -> Self {
        fingerprint.to_string()
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Fingerprint {
    /// Inlined: a named definition would add nothing to a plain string pattern.
    fn inline_schema() -> bool {
        true
    }

    /// Name of the schema.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Fingerprint".into()
    }

    /// Hex digits, with all of the colons or none.
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^sha256:([0-9A-Fa-f]{64}|[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){31})$"
        })
    }
}

/// Error for a text that is no fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid fingerprint {0:?}, expected \"sha256:\" and the 64 hex digits that openssl x509 -noout -fingerprint -sha256 -in <certificate> prints"
)]
pub struct InvalidFingerprint(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    /// Fingerprints are read with and without colons, and written without.
    #[test]
    fn reads_and_writes_fingerprints() {
        let written = format!("sha256:{}0f", "ab".repeat(31));
        let fingerprint: Fingerprint = written.parse().unwrap();
        assert_eq!(fingerprint.bytes()[30..], [0xab, 0x0f]);
        assert_eq!(fingerprint.to_string(), written);
        let printed = format!("sha256:{}0F", "AB:".repeat(31));
        assert_eq!(printed.parse(), Ok(fingerprint));
        assert_eq!(
            serde_json::to_string(&fingerprint).unwrap(),
            format!("{written:?}")
        );
        assert_eq!(Fingerprint::from(*fingerprint.bytes()), fingerprint);
        for broken in [
            &written[7..],
            &written[..written.len() - 2],
            &format!("{written}00"),
            &written.replace("0f", "0g"),
            &written.replacen("ab", "a:b", 1),
            &written.replacen("ab", "ab:", 1),
            "",
        ] {
            assert!(broken.parse::<Fingerprint>().is_err(), "{broken}");
        }
    }
}
