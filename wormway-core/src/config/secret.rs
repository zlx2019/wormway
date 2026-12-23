//! Secrets, which the configuration holds or refers to.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A secret: its text, such as `"correct horse"`, or a reference to where it is, which is read
/// whenever the configuration is applied: `{ env = "NAME" }` takes an environment variable,
/// `{ file = "path" }` the content of a file, relative to the configuration file, without the
/// whitespace around it. Whoever can read the configuration, its database or a backup of them can
/// read a text as well.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(with = "Written"))]
#[serde(from = "Written", into = "Written")]
pub enum Secret {
    /// The secret itself.
    Text(String),
    /// The value of this environment variable.
    Env(String),
    /// The content of this file.
    File(PathBuf),
}

/// How a [`Secret`] is written.
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    untagged,
    deny_unknown_fields,
    expecting = "expected a text, { env = \"NAME\" } or { file = \"path\" }"
)]
enum Written {
    /// The secret itself.
    Text(String),
    /// Somewhere in the environment.
    Env {
        /// The name of the variable.
        env: String,
    },
    /// Somewhere on the disk.
    File {
        /// The path of the file.
        file: PathBuf,
    },
}

impl From<Written> for Secret {
    /// Takes what is written.
    fn from(written: Written) -> Self {
        match written {
            Written::Text(text) => Self::Text(text),
            Written::Env { env } => Self::Env(env),
            Written::File { file } => Self::File(file),
        }
    }
}

impl From<Secret> for Written {
    /// Writes the secret as it was read.
    fn from(secret: Secret) -> Self {
        match secret {
            Secret::Text(text) => Self::Text(text),
            Secret::Env(env) => Self::Env { env },
            Secret::File(file) => Self::File { file },
        }
    }
}

impl fmt::Debug for Secret {
    /// Writes where the secret is, but not a text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Text(..)"),
            Self::Env(name) => f.debug_tuple("Env").field(name).finish(),
            Self::File(path) => f.debug_tuple("File").field(path).finish(),
        }
    }
}

impl Secret {
    /// Returns the secret: the text, the environment variable, or the content of the file, whose
    /// path is relative to `base`; both of the latter without the whitespace around them. A
    /// missing or empty value is an error. It may read a file, so call it on the blocking pool
    /// unless it is a text.
    pub fn read(&self, base: &Path) -> Result<String, String> {
        let value = match self {
            Self::Text(text) => text.clone(),
            Self::Env(name) => std::env::var(name)
                .map_err(|_| format!("environment variable {name} is not set"))?
                .trim()
                .to_owned(),
            Self::File(path) => {
                let path = base.join(path);
                std::fs::read_to_string(&path)
                    .map_err(|error| format!("cannot read {}: {error}", path.display()))?
                    .trim()
                    .to_owned()
            }
        };
        if value.is_empty() {
            return Err("the value is empty".to_owned());
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Texts are taken as they are, environment variables and files without the whitespace around
    /// their value; missing ones and empty values are errors, with what was looked for.
    #[test]
    fn reads_secrets() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("token"), "  secret-token\n").unwrap();
        std::fs::write(dir.path().join("empty"), "\n").unwrap();
        let file = |name: &str| Secret::File(name.into());
        assert_eq!(file("token").read(dir.path()).unwrap(), "secret-token");
        let absolute = Secret::File(dir.path().join("token"));
        assert_eq!(
            absolute.read(Path::new("/elsewhere")).unwrap(),
            "secret-token"
        );
        let text = |text: &str| Secret::Text(text.to_owned()).read(dir.path());
        assert_eq!(text(" a b ").unwrap(), " a b ");
        for empty in [file("empty").read(dir.path()), text("")] {
            assert_eq!(empty.unwrap_err(), "the value is empty");
        }
        let missing = file("missing").read(dir.path()).unwrap_err();
        assert!(missing.starts_with("cannot read "), "{missing}");

        let path = Secret::Env("PATH".to_owned());
        assert!(!path.read(dir.path()).unwrap().is_empty());
        let unset = Secret::Env("WORMWAY_TEST_SURELY_UNSET".to_owned());
        assert_eq!(
            unset.read(dir.path()).unwrap_err(),
            "environment variable WORMWAY_TEST_SURELY_UNSET is not set"
        );
    }

    /// Secrets are written the way they were read, and do not show up where they are only looked
    /// at.
    #[test]
    fn reads_and_writes_secrets() {
        for (json, secret, shown) in [
            (r#""a b""#, Secret::Text("a b".to_owned()), "Text(..)"),
            (r#"{"env":"A"}"#, Secret::Env("A".to_owned()), r#"Env("A")"#),
            (r#"{"file":"a"}"#, Secret::File("a".into()), r#"File("a")"#),
        ] {
            let read: Secret = serde_json::from_str(json).unwrap();
            assert_eq!(read, secret);
            assert_eq!(serde_json::to_string(&read).unwrap(), json);
            assert_eq!(format!("{read:?}"), shown);
        }
        for json in ["5", "{}", r#"{"env":"A","file":"a"}"#, r#"{"text":"a"}"#] {
            let error = serde_json::from_str::<Secret>(json).unwrap_err();
            let expected = "expected a text, { env = \"NAME\" } or { file = \"path\" }";
            assert!(error.to_string().starts_with(expected), "{json}: {error}");
        }
    }
}
