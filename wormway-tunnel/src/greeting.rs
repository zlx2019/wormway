//! What both sides say first: the agent who it is, and the server whether that will do. Each of the
//! two messages is a JSON object with its length in front.

use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::proof::{Binding, Key, Side};

/// The version of what is spoken on a link.
const PROTOCOL: u32 = 1;
/// What agents hear that do not know the password. They do not hear whether there is such a name.
const UNKNOWN: &str = "unknown name or password";

/// What an agent says about itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Introduction {
    /// The name that the server knows it by.
    pub name: String,
    /// What sets it apart from others with the same name: one for each process.
    pub agent: String,
    /// The version of its program.
    pub version: String,
    /// The name of the machine that it runs on, if it knows that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Where it lets the server connect to, for people to read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offers: Vec<String>,
    /// Whether it passes datagrams on.
    pub datagrams: bool,
}

/// The first message, of an agent.
#[derive(Debug, Serialize, Deserialize)]
struct Hello {
    /// The version of what it speaks.
    protocol: u32,
    /// Shows that it knows the password.
    #[serde(default)]
    proof: String,
    /// Who it is.
    #[serde(flatten)]
    introduction: Introduction,
}

/// The answer of the server.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Welcome {
    /// Shows that it knows the password as well, if the agent does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof: Option<String>,
    /// Why the agent may not sign in otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refused: Option<String>,
}

/// Why an agent has not signed in.
#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    /// The connection broke, or the other side says nothing that makes sense.
    #[error("{0}")]
    Broken(#[from] io::Error),
    /// The server does not let it in, for this reason.
    #[error("the server refuses: {0}")]
    Refused(String),
    /// The server does not know the password, so it is not the one that it should be.
    #[error("the server does not know the password, so it may be somebody else")]
    Impostor,
    /// The agent does not know the password of the tunnel with this name, or there is none.
    #[error("unknown name or password for \"{0}\"")]
    Unknown(String),
}

/// Returns an error for something that makes no sense.
fn nonsense(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Sends `message` over `stream`.
async fn send(stream: &mut (impl AsyncWrite + Unpin), message: &impl Serialize) -> io::Result<()> {
    let text = serde_json::to_vec(message)?;
    let length = u16::try_from(text.len()).map_err(|_| nonsense("too much to say"))?;
    let bytes = [&length.to_be_bytes(), &text[..]].concat();
    stream.write_all(&bytes).await?;
    stream.flush().await
}

/// Receives a message from `stream`, and nothing of what comes behind it.
async fn receive<T: DeserializeOwned>(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<T> {
    let length = stream.read_u16().await?;
    let mut text = vec![0; length.into()];
    stream.read_exact(&mut text).await?;
    serde_json::from_slice(&text).map_err(|_| nonsense("the other side does not speak this"))
}

/// Signs in over `stream`, which has this `binding`, as the agent that knows `key` and says
/// `introduction` about itself.
pub(crate) async fn sign_in(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    binding: Binding,
    key: &Key,
    introduction: &Introduction,
) -> Result<(), SignInError> {
    let hello = Hello {
        protocol: PROTOCOL,
        proof: STANDARD.encode(key.prove(Side::Agent, &binding)),
        introduction: introduction.clone(),
    };
    send(stream, &hello).await?;
    let welcome: Welcome = receive(stream).await?;
    if let Some(reason) = welcome.refused {
        return Err(SignInError::Refused(reason));
    }
    let proof = STANDARD.decode(welcome.proof.unwrap_or_default());
    if !proof.is_ok_and(|proof| key.admits(Side::Server, &binding, &proof)) {
        return Err(SignInError::Impostor);
    }
    Ok(())
}

/// Lets the agent in that signs in over `stream`, which has this `binding`, if it knows the key
/// that `find` has for its name. Returns what it says about itself.
pub(crate) async fn admit(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    binding: Binding,
    find: impl FnOnce(&str) -> Option<Key>,
) -> Result<Introduction, SignInError> {
    let Hello {
        protocol,
        proof,
        introduction,
    } = receive(stream).await?;
    let refuse = |reason: String| Welcome {
        refused: Some(reason),
        ..Welcome::default()
    };
    if protocol != PROTOCOL {
        let reason = format!("it speaks version {PROTOCOL} of the protocol, not {protocol}");
        send(stream, &refuse(reason.clone())).await?;
        return Err(SignInError::Refused(reason));
    }
    let known = find(&introduction.name).filter(|key| {
        let proof = STANDARD.decode(proof);
        proof.is_ok_and(|proof| key.admits(Side::Agent, &binding, &proof))
    });
    let Some(key) = known else {
        send(stream, &refuse(UNKNOWN.to_owned())).await?;
        return Err(SignInError::Unknown(introduction.name));
    };
    let welcome = Welcome {
        proof: Some(STANDARD.encode(key.prove(Side::Server, &binding))),
        refused: None,
    };
    send(stream, &welcome).await?;
    Ok(introduction)
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;
    use wormway_testing::garbled;

    use super::*;

    /// What an agent says about itself.
    fn introduction() -> Introduction {
        Introduction {
            name: "home".to_owned(),
            agent: "7f3a".to_owned(),
            version: "1.2.3".to_owned(),
            host: Some("nas".to_owned()),
            offers: vec!["192.168.1.10:5000".to_owned()],
            datagrams: true,
        }
    }

    /// Has an agent with password `shown` sign in where the connection has the binding `theirs`,
    /// at a server that knows `home` by `known`, for which the binding is `ours`. Returns what both
    /// of them think of it.
    async fn meet(
        (shown, theirs): (&str, u8),
        (known, ours): (&str, u8),
    ) -> (Result<(), SignInError>, Result<Introduction, SignInError>) {
        let (mut near, mut far) = duplex(1024);
        let (shown, introduction) = (Key::new(shown), introduction());
        let find = |name: &str| (name == "home").then(|| Key::new(known));
        tokio::join!(
            sign_in(&mut near, Binding([theirs; 32]), &shown, &introduction),
            admit(&mut far, Binding([ours; 32]), find)
        )
    }

    /// An agent gets in if both sides know the password, on the same connection.
    #[tokio::test]
    async fn lets_agents_in() {
        let (agent, server) = meet(("sesame", 1), ("sesame", 1)).await;
        agent.unwrap();
        assert_eq!(server.unwrap(), introduction());
        // Somebody in between passes on what both say, but the connections are not the same.
        for (agent, server) in [
            (("simsim", 1), ("sesame", 1)),
            (("sesame", 1), ("sesame", 2)),
        ] {
            let (agent, server) = meet(agent, server).await;
            assert!(matches!(agent, Err(SignInError::Refused(reason)) if reason == UNKNOWN));
            assert!(matches!(server, Err(SignInError::Unknown(name)) if name == "home"));
        }
    }

    /// Nobody gets to know which names there are, and each side hears of a version that it does not
    /// speak.
    #[tokio::test]
    async fn says_why_not() {
        for (hello, expected) in [
            (
                r#"{"protocol":1,"name":"nas","agent":"","version":"","datagrams":true}"#,
                UNKNOWN,
            ),
            (
                r#"{"protocol":1,"name":"home","agent":"","version":"","datagrams":true,"proof":"?"}"#,
                UNKNOWN,
            ),
            (
                r#"{"protocol":2,"name":"home","agent":"","version":"","datagrams":true,"more":[]}"#,
                "it speaks version 1 of the protocol, not 2",
            ),
        ] {
            let (mut near, mut far) = duplex(1024);
            let length = u16::try_from(hello.len()).unwrap().to_be_bytes();
            near.write_all(&[&length, hello.as_bytes()].concat())
                .await
                .unwrap();
            let find = |name: &str| (name == "home").then(|| Key::new("sesame"));
            admit(&mut far, Binding([1; 32]), find).await.unwrap_err();
            let welcome: Welcome = receive(&mut near).await.unwrap();
            assert_eq!(welcome.refused.as_deref(), Some(expected));
            assert_eq!(welcome.proof, None);
        }
    }

    /// An agent does not stay with a server that does not know the password, whatever that says.
    #[tokio::test]
    async fn notices_impostors() {
        let other = Key::new("simsim").prove(Side::Server, &Binding([1; 32]));
        // What it has shown itself.
        let mirrored = Key::new("sesame").prove(Side::Agent, &Binding([1; 32]));
        for proof in [None, Some(vec![]), Some(other), Some(mirrored)] {
            let (mut near, mut far) = duplex(1024);
            let welcome = Welcome {
                proof: proof.map(|proof| STANDARD.encode(proof)),
                refused: None,
            };
            send(&mut far, &welcome).await.unwrap();
            let (key, introduction) = (Key::new("sesame"), introduction());
            let signed_in = sign_in(&mut near, Binding([1; 32]), &key, &introduction).await;
            assert!(
                matches!(signed_in, Err(SignInError::Impostor)),
                "{signed_in:?}"
            );
        }
    }

    /// Whatever a stranger says instead, it does not get in, and nobody waits for more than it has
    /// announced.
    #[tokio::test]
    async fn takes_no_nonsense() {
        let text = serde_json::to_vec(&Hello {
            protocol: PROTOCOL,
            proof: String::new(),
            introduction: introduction(),
        });
        let text = text.unwrap();
        let hello = [&u16::try_from(text.len()).unwrap().to_be_bytes(), &text[..]].concat();
        let http = b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n".to_vec();
        for bytes in garbled(&[hello, http], 2000) {
            let (mut near, mut far) = duplex(1 << 17);
            near.write_all(&bytes).await.unwrap();
            near.shutdown().await.unwrap();
            let find = |_: &str| Some(Key::new("sesame"));
            let admitted = admit(&mut far, Binding([1; 32]), find).await;
            assert!(admitted.is_err(), "{bytes:?}");
        }
    }
}
