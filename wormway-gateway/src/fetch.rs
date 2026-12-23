//! Requests that Wormway makes itself: the probes of the health checks, and the questions to
//! authentication services.

use std::sync::{Arc, OnceLock};

use bytes::{Bytes, BytesMut};
use pingora::connectors::http::Connector;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::protocols::http::client::HttpSession;
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorType, RetryType};

use crate::listener::panic_message;

/// The longest content of an answer that is kept: more than login pages and error messages
/// need.
const MAX_CONTENT: usize = 1024 * 1024;
/// How many kept connections may turn out closed before a request fails. Pingora leaves out
/// those that it sees closed, so only one that closes just then is met.
const STALE_ATTEMPTS: usize = 3;

/// Makes the requests of every upstream.
#[derive(Default)]
pub(crate) struct Fetcher {
    /// Connects to the targets, and keeps the connections of [`Fetcher::fetch`]. Created on
    /// first use, since it reads the certificate authorities of the system.
    connector: OnceLock<Arc<Connector>>,
}

impl Fetcher {
    /// Returns the connector, created on a blocking thread on first use. Pingora panics when it
    /// cannot read the certificate authorities of the system; that comes back as an error.
    pub(crate) async fn connector(&self) -> Result<Arc<Connector>, String> {
        if let Some(connector) = self.connector.get() {
            return Ok(connector.clone());
        }
        let created = tokio::task::spawn_blocking(|| Arc::new(Connector::new(None)))
            .await
            .map_err(|error| {
                let reason = match error.try_into_panic() {
                    Ok(panic) => panic_message(&*panic).to_owned(),
                    Err(error) => error.to_string(),
                };
                format!("cannot set up the connections of Wormway itself: {reason}")
            })?;
        Ok(self.connector.get_or_init(|| created).clone())
    }

    /// Sends `request`, which has no content and changes nothing, to `peer`, and returns the
    /// answer with its content. The connection is kept for the next request, and the request
    /// is sent again if a kept one turned out closed.
    pub(crate) async fn fetch(
        &self,
        peer: &HttpPeer,
        request: &RequestHeader,
    ) -> pingora::Result<(ResponseHeader, Bytes)> {
        let connector = self
            .connector()
            .await
            .map_err(|problem| Error::explain(ErrorType::InternalError, problem))?;
        let mut attempts = 1;
        loop {
            let (mut session, reused) = connector.get_http_session(peer).await?;
            session.set_read_timeout(peer.options.read_timeout);
            session.set_write_timeout(peer.options.write_timeout);
            match exchange(&mut session, request).await {
                Ok(answer) => {
                    connector
                        .release_http_session(session, peer, peer.options.idle_timeout)
                        .await;
                    return Ok(answer);
                }
                Err(error)
                    if reused
                        && error.retry == RetryType::ReusedOnly
                        && attempts < STALE_ATTEMPTS =>
                {
                    attempts += 1;
                }
                Err(mut error) => {
                    error.set_retry(false);
                    return Err(error);
                }
            }
        }
    }
}

/// Sends `request` over `session` and reads the final answer to its end.
async fn exchange(
    session: &mut HttpSession,
    request: &RequestHeader,
) -> pingora::Result<(ResponseHeader, Bytes)> {
    session
        .write_request_header(Box::new(request.clone()))
        .await?;
    session.finish_request_body().await?;
    let response = loop {
        session.read_response_header().await?;
        match session.response_header() {
            // Interim answers come before the final one.
            Some(response) if response.status.is_informational() => {}
            Some(response) => break response.clone(),
            None => return Err(Error::explain(ErrorType::ReadError, "no response header")),
        }
    };
    let mut content = BytesMut::new();
    while let Some(chunk) = session.read_response_body().await? {
        if content.len() + chunk.len() > MAX_CONTENT {
            return Err(Error::explain(
                ErrorType::ReadError,
                "an answer with more than 1 MiB of content",
            ));
        }
        content.extend_from_slice(&chunk);
    }
    Ok((response, content.freeze()))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    /// Reads the header of a request from `stream`; `false` once the client is gone.
    async fn read_request(stream: &mut TcpStream) -> bool {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read_u8().await {
                Ok(byte) => request.push(byte),
                Err(_) => return false,
            }
        }
        true
    }

    /// Answers `GET /` from a target at `address`.
    async fn fetch(
        fetcher: &Fetcher,
        address: std::net::SocketAddr,
    ) -> pingora::Result<(ResponseHeader, Bytes)> {
        let peer = HttpPeer::new(address, false, String::new())?;
        let mut request = RequestHeader::build("GET", b"/", None)?;
        request.insert_header("Host", "test")?;
        let fetch = fetcher.fetch(&peer, &request);
        tokio::time::timeout(std::time::Duration::from_secs(10), fetch)
            .await
            .expect("an answer in time")
    }

    /// Connections are used again, a request over one that closed meanwhile goes out over a new
    /// one, and interim answers are skipped.
    #[tokio::test]
    async fn keeps_connections_and_survives_closed_ones() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (connections, mut accepted) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            // Two answers per connection, but the third request over one meets a close.
            while let Ok((mut stream, _)) = listener.accept().await {
                connections.send(()).unwrap();
                tokio::spawn(async move {
                    for _ in 0..2 {
                        if !read_request(&mut stream).await {
                            return;
                        }
                        let answer = "HTTP/1.1 103 Early Hints\r\n\r\n\
                             HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        stream.write_all(answer.as_bytes()).await.unwrap();
                    }
                    read_request(&mut stream).await;
                });
            }
        });
        let fetcher = Fetcher::default();
        for _ in 0..3 {
            let (response, content) = fetch(&fetcher, address).await.unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(content, "ok");
        }
        assert!(accepted.try_recv().is_ok() && accepted.try_recv().is_ok());
        assert!(accepted.try_recv().is_err(), "more connections than needed");
    }

    /// Answers that never end are given up, rather than kept in memory.
    #[tokio::test]
    async fn gives_up_on_endless_answers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            while stream.write_all(&[b'x'; 64 * 1024]).await.is_ok() {}
        });
        let error = fetch(&Fetcher::default(), address).await.unwrap_err();
        assert!(error.to_string().contains("more than 1 MiB"), "{error}");
    }
}
