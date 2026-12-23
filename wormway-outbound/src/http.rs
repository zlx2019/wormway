//! Asks HTTP proxies for connections, with `CONNECT`. Nothing is read beyond the header of the
//! answer, so that the connection is as good as one to the destination afterwards.

use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wormway_runtime::Stream;

use crate::destination::Destination;
use crate::error::{ConnectError, Failure};
use crate::server::{Credentials, hung_up};

/// The longest header of an answer, with those of interim answers.
const MAX_HEAD: usize = 16 * 1024;
/// How much is looked at at once. Most answers fit.
const LOOK: usize = 512;
/// The longest part of the first line that the logs get.
const MAX_REASON: usize = 100;

/// Has the proxy at the other side of `stream` connect to `destination`, showing `credentials` if
/// there are some.
pub(crate) async fn connect(
    stream: &mut Stream,
    credentials: Option<&Credentials>,
    destination: &Destination,
) -> Result<(), ConnectError> {
    let mut request = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n");
    if let Some(Credentials { username, password }) = credentials {
        let shown = BASE64.encode(format!("{username}:{password}"));
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&shown);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    let exchange = async {
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut head = Vec::new();
        loop {
            let start = head.len();
            read_head(stream, &mut head).await?;
            let status = Status::read(&head[start..])?;
            // Interim answers come before the final one.
            if !(100..200).contains(&status.code) {
                return Ok(status);
            }
        }
    };
    let status: Status = exchange
        .await
        .map_err(|error: io::Error| match error.kind() {
            io::ErrorKind::InvalidData => ConnectError::outbound(error.to_string()),
            _ => hung_up(&error),
        })?;
    status.verdict()
}

/// Adds the header of the next answer to `head`, and takes nothing from `stream` that comes after
/// it.
async fn read_head(stream: &mut Stream, head: &mut Vec<u8>) -> io::Result<()> {
    let start = head.len();
    loop {
        let mut ahead = [0; LOOK];
        let count = match &mut *stream {
            Stream::Tcp(stream) => stream.peek(&mut ahead).await?,
            // Those that have a buffer of their own give single bytes away for nothing.
            stream => stream.read(&mut ahead[..1]).await?,
        };
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut taken = 0;
        while taken < count && !is_complete(&head[start..]) {
            head.push(ahead[taken]);
            taken += 1;
        }
        if let Stream::Tcp(stream) = stream {
            stream.read_exact(&mut ahead[..taken]).await?;
        }
        if is_complete(&head[start..]) {
            return Ok(());
        }
        if head.len() > MAX_HEAD {
            let problem = "the proxy answered with too long a header";
            return Err(io::Error::new(io::ErrorKind::InvalidData, problem));
        }
    }
}

/// Whether `head` ends with an empty line.
fn is_complete(head: &[u8]) -> bool {
    head.ends_with(b"\n\r\n") || head.ends_with(b"\n\n")
}

/// The first line of an answer.
struct Status {
    /// The status.
    code: u16,
    /// The status with the words that come with it.
    text: String,
}

impl Status {
    /// Reads the first line of `head`.
    fn read(head: &[u8]) -> io::Result<Self> {
        let line = head.split(|byte| *byte == b'\n').next().unwrap_or_default();
        let line = String::from_utf8_lossy(line);
        let text = line
            .strip_prefix("HTTP/1.")
            .and_then(|rest| rest.split_once(' '))
            .map(|(_, status)| status.trim());
        let code = text.and_then(|text| text.split(' ').next()?.parse().ok());
        match (code, text) {
            (Some(code), Some(text)) => Ok(Self {
                code,
                text: text.chars().take(MAX_REASON).collect(),
            }),
            _ => {
                let problem = "the proxy does not speak HTTP/1.1";
                Err(io::Error::new(io::ErrorKind::InvalidData, problem))
            }
        }
    }

    /// Returns whether there is a connection now, or why there is none.
    fn verdict(self) -> Result<(), ConnectError> {
        let failure = match self.code {
            200..300 => return Ok(()),
            401 | 407 => {
                let problem = "the proxy refused the name and the password";
                return Err(ConnectError::outbound(problem));
            }
            403 => Failure::NotAllowed,
            504 => Failure::TimedOut,
            500..600 => Failure::Other,
            _ => Failure::Outbound,
        };
        Err(ConnectError {
            failure,
            detail: format!("the proxy says: {}", self.text),
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::{TcpListener, TcpStream};
    use wormway_testing::garbled;

    use super::*;
    use crate::destination::Host;

    /// Two sides of a connection, once over TCP and once with something in between.
    async fn pairs() -> [(Stream, Stream); 2] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap());
        let (near, accepted) = tokio::join!(near, listener.accept());
        let (inner, outer) = tokio::io::duplex(1024);
        [
            (near.unwrap().into(), accepted.unwrap().0.into()),
            (Stream::boxed(inner), Stream::boxed(outer)),
        ]
    }

    /// Asks the proxy that gives `answer`, in these pieces, for a connection to `host` over
    /// `near`. Returns what it was sent, and what becomes of it with what is left to read.
    async fn ask(
        (mut near, mut far): (Stream, Stream),
        credentials: Option<&Credentials>,
        host: &str,
        answer: &[&str],
    ) -> (String, Result<String, ConnectError>) {
        let destination = Destination::new(Host::parse(host).unwrap(), 443).unwrap();
        let asking = async {
            connect(&mut near, credentials, &destination).await?;
            let mut rest = String::new();
            near.read_to_string(&mut rest).await.unwrap();
            Ok(rest)
        };
        let answering = async {
            let mut request = Vec::new();
            while !is_complete(&request) {
                request.push(far.read_u8().await.unwrap());
            }
            for piece in answer {
                // It may have given up.
                let _ = far.write_all(piece.as_bytes()).await;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            drop(far);
            String::from_utf8(request).unwrap()
        };
        let exchange = async { tokio::join!(asking, answering) };
        let limit = std::time::Duration::from_secs(10);
        let exchange = tokio::time::timeout(limit, exchange).await;
        let (asked, request) = exchange.expect("in time");
        (request, asked)
    }

    /// The proxy gets the destination as the client knows it, with credentials if there are some,
    /// and what comes after the header of its answer is left for whoever uses the connection.
    #[tokio::test]
    async fn asks_for_connections() {
        for pair in pairs().await {
            let answer = ["HTTP/1.1 200 Connection established\r\n\r\nhello"];
            let (request, rest) = ask(pair, None, "Site.Test", &answer).await;
            let expected = "CONNECT site.test:443 HTTP/1.1\r\nHost: site.test:443\r\n\r\n";
            assert_eq!(request, expected);
            assert_eq!(rest.unwrap(), "hello");
        }
        let credentials = Credentials {
            username: "me".to_owned(),
            password: "secret".to_owned(),
        };
        for pair in pairs().await {
            // In pieces, after an interim answer, with headers, and with bare line feeds.
            let answer = [
                "HTTP/1.1 100 Continue\r\n\r",
                "\nHTTP/1.0 200\nVia: a, b\r\nX: y\n",
                "\n",
                "he",
                "llo",
            ];
            let (request, rest) = ask(pair, Some(&credentials), "2001:db8::1", &answer).await;
            let expected = "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\
                Proxy-Authorization: Basic bWU6c2VjcmV0\r\n\r\n";
            assert_eq!(request, expected);
            assert_eq!(rest.unwrap(), "hello");
        }
    }

    /// Whatever a proxy answers, asking it comes to an end once it hangs up, and nothing is taken
    /// that comes after the header.
    #[tokio::test]
    async fn puts_up_with_any_proxy() {
        let answers = [
            "HTTP/1.1 200 Connection established\r\n\r\nhello",
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 200\nVia: a, b\r\nX: y\n\nhello",
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno",
        ];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let destination = Destination::new(Host::parse("a.test").unwrap(), 443).unwrap();
        let mut connected = 0;
        for (index, answer) in garbled(&answers, 3000).enumerate() {
            let asking = async {
                let (mut near, mut far): (Stream, Stream) = if index % 8 == 0 {
                    let near = TcpStream::connect(address);
                    let (near, accepted) = tokio::join!(near, listener.accept());
                    (near.unwrap().into(), accepted.unwrap().0.into())
                } else {
                    let (near, far) = tokio::io::duplex(4096);
                    (Stream::boxed(near), Stream::boxed(far))
                };
                far.write_all(&answer).await.unwrap();
                far.shutdown().await.unwrap();
                if connect(&mut near, None, &destination).await.is_ok() {
                    let mut rest = Vec::new();
                    near.read_to_end(&mut rest).await.unwrap();
                    assert!(answer.ends_with(&rest), "{answer:?}");
                    connected += 1;
                }
            };
            let limit = std::time::Duration::from_secs(10);
            let asked = tokio::time::timeout(limit, asking).await;
            asked.unwrap_or_else(|_| panic!("waits for more than {answer:?}"));
        }
        assert!(connected > 500, "{connected}");
    }

    /// Answers that are no connection say why, as far as the proxy does.
    #[tokio::test]
    async fn tells_refusals_apart() {
        let endless = format!("HTTP/1.1 200 OK\r\nX: {}", "y".repeat(MAX_HEAD + LOOK));
        for (answer, failure, detail) in [
            (
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno",
                Failure::NotAllowed,
                "the proxy says: 403 Forbidden",
            ),
            (
                "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
                Failure::Outbound,
                "the proxy refused the name and the password",
            ),
            (
                "HTTP/1.1 502 Bad Gateway\r\n\r\n",
                Failure::Other,
                "the proxy says: 502 Bad Gateway",
            ),
            (
                "HTTP/1.1 504\r\n\r\n",
                Failure::TimedOut,
                "the proxy says: 504",
            ),
            (
                "HTTP/1.1 400 Bad Request\r\n\r\n",
                Failure::Outbound,
                "the proxy says: 400 Bad Request",
            ),
            (
                "SSH-2.0-OpenSSH\r\n\r\n",
                Failure::Outbound,
                "the proxy does not speak HTTP/1.1",
            ),
            ("HTTP/1.1 20", Failure::Outbound, "the proxy hung up"),
            (
                &endless,
                Failure::Outbound,
                "the proxy answered with too long a header",
            ),
        ] {
            for pair in pairs().await {
                let (_, asked) = ask(pair, None, "site.test", &[answer]).await;
                let error = asked.unwrap_err();
                assert_eq!((error.failure, error.detail.as_str()), (failure, detail));
            }
        }
    }
}
