//! Listeners that look like a web server to whoever does not know a password. Over TLS, their
//! clients say who they are and where they want to go in their first bytes. There is nothing to
//! tell them, not even why they do not get there. Whoever starts with something else gets the
//! answers of a real web server, the listener that is the `fallback`.
//!
//! Clients also come from a real web server, which they have asked for WebSocket. Whoever does not
//! know a password there is let go.

mod framed;
mod opening;
mod rewound;
mod users;

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::server::TlsStream;
use wormway_accounts::Account;
use wormway_core::config::Protocol;
use wormway_protocols::{Carrier, Framing, vless};
use wormway_runtime::{Duplex, Stream, TlsFacts, Unwrapped};

use self::opening::{Asked, Opening};
use self::rewound::Rewound;
use crate::association::Association;
use crate::datagrams::Datagrams;
use crate::passage::{Client, Passage, Wish};
use crate::refusal::Refusal;
use crate::service::{HTTP2, Opened, ProxyService};
use crate::tunnel::Tunnel;

pub(crate) use self::users::{Registry, Users};

/// How long a client may take until it has said where it wants to go. Those that take longer are
/// for the web server.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long ending the connection of a client may take that gets nothing.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(1);
/// Room for the first bytes of a client, which mostly have some for the destination behind them.
const ROOM: usize = 4096;

/// What a client gets.
enum Granted {
    /// The connection to its destination.
    Connection(Stream),
    /// A way for its datagrams, and how those lie on its connection.
    Datagrams(Box<Datagrams>, Box<dyn Framing>),
}

/// Serves a client until it has what it asked for, which is returned with its own connection, or
/// gets nothing. Whoever does not know a password is for `web`, which gets the connection with what
/// was read from it. Those who come from a web server already have none, and are let go.
pub(crate) async fn serve<S: Duplex + 'static>(
    service: Arc<ProxyService>,
    mut stream: S,
    client: Client,
    web: Option<impl FnOnce(S, BytesMut)>,
) -> Option<Opened> {
    let protocol = service.protocol;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut read = BytesMut::with_capacity(ROOM);
    let users = service.shared.users.load_full();
    let opening = open(&mut stream, &mut read, protocol, &users);
    let opening = timeout_at(deadline, opening).await;
    let mut passage = Passage::new(service.clone(), client, name_of(protocol));
    let granted = match opening.unwrap_or(Opening::Other) {
        Opening::Request(account, asked) => {
            passage.consumer = Some(account.name().clone());
            match asked {
                Ok(asked) => grant(&service, &account, asked, &mut passage).await,
                Err(refusal) => Err(refusal),
            }
        }
        Opening::Unknown(what) => {
            let refusal = Refusal::unspoken(407, format!("unknown {what}"));
            let Some(web) = web else {
                return let_go(stream, passage, refusal).await;
            };
            passage.refuse(refusal);
            drop(passage);
            web(stream, read);
            return None;
        }
        Opening::Other => {
            let Some(web) = web else {
                let reason = "neither a password nor a request that is known";
                return let_go(stream, passage, Refusal::malformed(reason)).await;
            };
            // It gets its line there.
            passage.withdraw();
            web(stream, read);
            return None;
        }
        Opening::Left => {
            passage.withdraw();
            return None;
        }
    };
    let granted = match granted {
        Ok(granted) => granted,
        Err(refusal) => return let_go(stream, passage, refusal).await,
    };
    let stream = match protocol {
        Protocol::Vless => Stream::boxed(vless::answering(stream)),
        _ => Stream::boxed(stream),
    };
    Some(match granted {
        Granted::Connection(upstream) => Opened::Tunnel(Tunnel {
            client: stream,
            first: read.freeze(),
            upstream,
            passage,
        }),
        Granted::Datagrams(datagrams, framing) => {
            // Each destination that the client sends to has a line of its own.
            passage.withdraw();
            Opened::Association(Association {
                caller: Box::new(Carrier::new(stream, read, framing)),
                datagrams: *datagrams,
                idle: service.idle_timeout,
                shutdown: None,
            })
        }
    })
}

/// Ends the connection of a client that gets nothing because of `refusal`, which only the logs
/// hear.
async fn let_go<S: Duplex>(
    mut stream: S,
    mut passage: Passage,
    refusal: Refusal,
) -> Option<Opened> {
    passage.refuse(refusal);
    // The rest is not for the access log, which has its line now.
    drop(passage);
    let _ = timeout(FAREWELL_TIMEOUT, stream.shutdown()).await;
    None
}

/// Returns what the logs call `protocol`.
fn name_of(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Vless => "VLESS",
        _ => "Trojan",
    }
}

/// Reads what the client at the other end of `stream` starts with, which speaks `protocol`, into
/// `read`, until it is clear what that is. A request that makes sense is taken out of it.
async fn open(
    stream: &mut (impl AsyncRead + Unpin),
    read: &mut BytesMut,
    protocol: Protocol,
    users: &Users,
) -> Opening {
    loop {
        if let Some((opening, taken)) = opening::read(protocol, read, users) {
            read.advance(taken);
            return opening;
        }
        match stream.read_buf(read).await {
            Ok(1..) => {}
            // What a web server says to the beginning of something is up to it.
            Ok(0) if !read.is_empty() => return Opening::Other,
            _ => return Opening::Left,
        }
    }
}

/// Returns what the consumer with `account` gets of what it has `asked` for, and notes in
/// `passage` how that went.
async fn grant(
    service: &Arc<ProxyService>,
    account: &Arc<Account>,
    asked: Asked,
    passage: &mut Passage,
) -> Result<Granted, Refusal> {
    match asked {
        Asked::Connection(destination) => {
            let connecting = service.lead(Some(account), &destination, passage);
            connecting.await.map(Granted::Connection)
        }
        Asked::Datagrams(framing) => {
            passage.wish = Wish::Datagrams;
            service.admit(account)?;
            if !service.udp {
                return Err(Refusal::command());
            }
            let tally = passage.count(Some(account))?;
            let protocol = name_of(service.protocol);
            let datagrams = Datagrams::new(service.clone(), passage.client, protocol, tally)?;
            Ok(Granted::Datagrams(Box::new(datagrams), framing))
        }
    }
}

/// Has the web server that `service` looks like go on with `client`, which has sent what was
/// `read` so far, or closes the connection if there is none.
pub(crate) fn hand_over(
    service: &ProxyService,
    client: Client,
    stream: TlsStream<TcpStream>,
    read: BytesMut,
) {
    let Some(fallback) = &service.fallback else {
        return;
    };
    let (_, tls) = stream.get_ref();
    let version = tls.protocol_version().and_then(|version| version.as_str());
    let cipher = tls.negotiated_cipher_suite();
    let cipher = cipher.and_then(|cipher| cipher.suite().as_str());
    let conn = Unwrapped {
        peer: client.address,
        proxy: client.proxy,
        local: client.local,
        tls: Some(TlsFacts {
            version: version.unwrap_or_default(),
            cipher: cipher.unwrap_or_default(),
            http2: tls.alpn_protocol() == Some(HTTP2),
        }),
        stream: Box::new(Rewound::new(read.freeze(), stream)),
    };
    if !service.shared.handover.pass(fallback, conn) {
        tracing::debug!(
            listener = %service.listener, client = %client.address, %fallback,
            "closing a connection: the fallback does not run"
        );
    }
}
