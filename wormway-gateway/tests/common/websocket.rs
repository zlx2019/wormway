//! An upstream that switches protocols, and the message heads of raw HTTP/1.1 connections.

use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// A request that asks to switch to WebSocket, without its last empty line.
pub const UPGRADE: &str = "GET /chat HTTP/1.1\r\nHost: app\r\nConnection: Upgrade\r\n\
    Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

/// What the upstream of [`websocket_upstream`] sends before it echoes anything.
pub const GREETING: &[u8] = b"hello from the upstream";

/// Reads `stream` up to the empty line that ends a message head, byte by byte so that nothing
/// after it is taken, and returns the head.
pub async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> std::io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// The value of the header `name` in a message head, if it is there.
pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// An upstream started by [`websocket_upstream`], with what it saw.
pub struct Echo {
    /// Where it listens.
    pub addr: SocketAddr,
    /// The request head of each connection.
    pub heads: mpsc::UnboundedReceiver<String>,
    /// A message for each connection that ended because the other side closed it.
    pub ends: mpsc::UnboundedReceiver<()>,
}

/// Starts an upstream that switches each connection to WebSocket after its request head, sends
/// [`GREETING`], then echoes what it reads until the other side closes the connection.
pub async fn websocket_upstream() -> Echo {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local address");
    let (heads, head_receiver) = mpsc::unbounded_channel();
    let (ends, end_receiver) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (heads, ends) = (heads.clone(), ends.clone());
            tokio::spawn(async move {
                let Ok(head) = read_head(&mut stream).await else {
                    return;
                };
                let _ = heads.send(head);
                let response = b"HTTP/1.1 101 Switching Protocols\r\n\
                    Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
                if stream.write_all(response).await.is_err()
                    || stream.write_all(GREETING).await.is_err()
                {
                    return;
                }
                let (mut reader, mut writer) = stream.split();
                if tokio::io::copy(&mut reader, &mut writer).await.is_ok() {
                    let _ = ends.send(());
                }
            });
        }
    });
    Echo {
        addr,
        heads: head_receiver,
        ends: end_receiver,
    }
}
