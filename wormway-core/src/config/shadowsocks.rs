//! What listeners that speak Shadowsocks need besides the settings of every proxy.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::Secret;

/// Settings of a listener with protocol `shadowsocks`: how it encrypts, and with which key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksSettings {
    /// How connections and datagrams are encrypted, which clients have to know. Those that start
    /// with `2022` are quicker with many consumers and see through what is sent again; the others
    /// are for clients that do not have them. Default: `"2022-blake3-aes-128-gcm"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<ShadowsocksMethod>,
    /// The key of the listener. The methods of 2022 need one, random bytes in Base64: 16 of them
    /// for `aes-128`, as `openssl rand -base64 16` prints them, 32 for `aes-256`. Clients put it
    /// in front of their own as the password, with a colon in between. The other methods have
    /// one, any text, only when `proxy.auth` is `false`: whoever knows it may use the proxy then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<Secret>,
}

impl ShadowsocksSettings {
    /// Returns the method in effect.
    pub fn method(&self) -> ShadowsocksMethod {
        self.method.unwrap_or_default()
    }
}

/// How Shadowsocks encrypts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ShadowsocksMethod {
    /// Shadowsocks 2022 with AES-128-GCM.
    #[default]
    #[serde(rename = "2022-blake3-aes-128-gcm")]
    Blake3Aes128Gcm,
    /// Shadowsocks 2022 with AES-256-GCM.
    #[serde(rename = "2022-blake3-aes-256-gcm")]
    Blake3Aes256Gcm,
    /// AES-128-GCM, with a key from a password.
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    /// AES-256-GCM, with a key from a password.
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    /// ChaCha20-Poly1305, with a key from a password, for clients whose processor has no
    /// instructions for AES.
    #[serde(rename = "chacha20-ietf-poly1305")]
    ChaCha20Poly1305,
}

impl ShadowsocksMethod {
    /// Whether it is one of Shadowsocks 2022, whose keys are random bytes rather than passwords.
    pub fn is_2022(self) -> bool {
        matches!(self, Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm)
    }

    /// Returns how many bytes its keys have.
    pub fn key_len(self) -> usize {
        match self {
            Self::Blake3Aes128Gcm | Self::Aes128Gcm => 16,
            Self::Blake3Aes256Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// Returns the name that clients know it by.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blake3Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Blake3Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-ietf-poly1305",
        }
    }
}

impl fmt::Display for ShadowsocksMethod {
    /// Writes the name used in the configuration file.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every method is read and written by the name that clients know it by.
    #[test]
    fn names_methods_as_clients_do() {
        for method in [
            ShadowsocksMethod::Blake3Aes128Gcm,
            ShadowsocksMethod::Blake3Aes256Gcm,
            ShadowsocksMethod::Aes128Gcm,
            ShadowsocksMethod::Aes256Gcm,
            ShadowsocksMethod::ChaCha20Poly1305,
        ] {
            let json = format!("\"{method}\"");
            assert_eq!(serde_json::to_string(&method).unwrap(), json);
            let read: ShadowsocksMethod = serde_json::from_str(&json).unwrap();
            assert_eq!(read, method);
            assert_eq!(method.is_2022(), json.contains("2022"));
            assert_eq!(method.key_len() == 16, json.contains("128"));
        }
        let settings: ShadowsocksSettings = toml::from_str("key = \"secret\"").unwrap();
        assert_eq!(settings.method(), ShadowsocksMethod::Blake3Aes128Gcm);
        assert!(!format!("{settings:?}").contains("secret"));
        assert!(toml::from_str::<ShadowsocksSettings>("method = \"rc4-md5\"").is_err());
    }
}
