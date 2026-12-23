//! The server that the load gets to.

use std::net::SocketAddr;

use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// The most bytes that are sent at once.
const CHUNK: usize = 256 * 1024;

/// Serves at `address` over TCP and UDP until the program ends.
pub async fn serve(address: SocketAddr) -> anyhow::Result<()> {
    let failed = || format!("cannot listen on {address}");
    let listener = TcpListener::bind(address).await.with_context(failed)?;
    let socket = UdpSocket::bind(address).await.with_context(failed)?;
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        loop {
            // An error is about something that was sent before.
            let Ok((length, client)) = socket.recv_from(&mut buffer).await else {
                continue;
            };
            let _ = socket.send_to(&buffer[..length], client).await;
        }
    });
    loop {
        let (stream, _) = listener.accept().await?;
        // Whoever has what it wants leaves.
        tokio::spawn(answer(stream));
    }
}

/// Sends as many bytes as `stream` asks for, again and again: it sends the number in four bytes, the
/// high ones first.
async fn answer(mut stream: TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let chunk = vec![7; CHUNK];
    loop {
        let mut left = stream.read_u32().await? as usize;
        while left > 0 {
            let piece = left.min(CHUNK);
            stream.write_all(&chunk[..piece]).await?;
            left -= piece;
        }
    }
}
