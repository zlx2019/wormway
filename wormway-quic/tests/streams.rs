//! Streams of connections, used like connections over TCP.

#[allow(dead_code, reason = "these tests do not measure anything")]
mod common;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use wormway_quic::{Speed, Stream, close};

use crate::common::{Line, Pair};

/// How long any exchange may take, so that one that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(60);

/// Connects over a line with room for everything here, and opens a stream there. Returns the ends of
/// the client and of the server, once that has got `hello`, and what has to stay for as long as they
/// do.
async fn stream() -> (Stream, Stream, Pair) {
    let line = Line {
        speed: 1e6,
        delay: Duration::from_millis(10),
        queue: 1e6,
        loss: 0.0,
        together: Duration::ZERO,
        limit: None,
    };
    let pair = Pair::connect(line, line, Arc::new(Speed::default())).await;
    let (send, receive) = pair.client.open_bi().await.expect("a stream");
    let mut client = Stream::new(send, receive);
    client.write_all(b"hello").await.expect("write");
    let (send, receive) = pair.server.accept_bi().await.expect("a stream");
    let mut server = Stream::new(send, receive);
    let mut hello = [0; 5];
    server.read_exact(&mut hello).await.expect("read");
    assert_eq!(&hello, b"hello");
    (client, server, pair)
}

/// Bytes go both ways, and each side can say that it is done while the other one goes on. Saying so
/// twice does no harm, and nothing gets lost when the stream is dropped then.
#[tokio::test(start_paused = true)]
async fn goes_both_ways() {
    let exchange = async {
        let (mut client, mut server, pair) = stream().await;
        client.shutdown().await.unwrap();
        let mut read = Vec::new();
        assert_eq!(server.read_to_end(&mut read).await.unwrap(), 0);
        let sent: Vec<u8> = (0..500_000).map(|at| (at % 251) as u8).collect();
        let answers = async {
            let delivered = server.delivered();
            server.write_all(&sent).await.unwrap();
            server.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
            drop(server);
            // Whoever closes the connection now loses nothing.
            delivered.await;
            pair.server.close(0_u32.into(), b"");
        };
        let (all, ()) = tokio::join!(client.read_to_end(&mut read), answers);
        all.unwrap();
        assert!(read == sent, "{} bytes", read.len());
        assert!(client.write_all(b"more").await.is_err());
    };
    timeout(LIMIT, exchange).await.unwrap();
}

/// Whoever drops a stream without saying that this was all breaks it off, both ways.
#[tokio::test(start_paused = true)]
async fn breaks_off() {
    let exchange = async {
        let (mut client, server, _pair) = stream().await;
        let delivered = server.delivered();
        drop(server);
        delivered.await;
        let mut read = Vec::new();
        let broken = client.read_to_end(&mut read).await.unwrap_err();
        assert_eq!(broken.kind(), io::ErrorKind::ConnectionReset);
        let broken = client.write_all(b"more").await.unwrap_err();
        assert_eq!(broken.kind(), io::ErrorKind::ConnectionReset);
    };
    timeout(LIMIT, exchange).await.unwrap();
}

/// Closing a connection makes no difference to its streams if the other side has done so before.
#[tokio::test(start_paused = true)]
async fn keeps_the_reason() {
    let exchange = async {
        let (_client, mut server, pair) = stream().await;
        pair.client.close(0_u32.into(), b"");
        pair.server.closed().await;
        close(&pair.server, 0_u32.into());
        let gone = server.read_u8().await.unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::BrokenPipe);

        let (mut client, mut server, pair) = stream().await;
        close(&pair.server, 0_u32.into());
        let gone = server.read_u8().await.unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::ConnectionAborted);
        let gone = client.read_u8().await.unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::BrokenPipe);
    };
    timeout(LIMIT, exchange).await.unwrap();
}
