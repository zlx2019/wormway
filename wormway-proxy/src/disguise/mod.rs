//! Listeners that look like a web server to whoever does not know a password. Over TLS, their
//! clients say who they are and where they want to go in their first bytes. There is nothing to
//! tell them, not even why they do not get there. Whoever starts with something else gets the
//! answers of a real web server, the listener that is the `fallback`.

mod framed;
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
use wormway_protocols::trojan::{self, Malformed, Request};
use wormway_runtime::{Decrypted, Stream, TlsFacts};

use self::framed::Framed;
use self::rewound::Rewound;
use crate::association::Association;
use crate::datagrams::Datagrams;
use crate::passage::{Client, Passage, Wish};
use crate::refusal::Refusal;
use crate::service::{HTTP2, Opened, ProxyService};
use crate::tunnel::Tunnel;

pub(crate) use self::users::{Registry, Users};

/// What the logs call it.
const PROTOCOL: &str = "Trojan";
/// How long a client may take until it has said where it wants to go. Those that take longer are
/// for the web server.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long ending the connection of a client may take that gets nothing.
const FAREWELL_TIMEOUT: Duration = Duration::from_secs(1);
/// Room for the first bytes of a client, which mostly have some for the destination behind them.
const ROOM: usize = 4096;

/// What a client starts with.
enum Opening {
    /// What the consumer with this account asks for.
    Request(Arc<Account>, Request),
    /// The consumer with this account asks for something that makes no sense.
    Malformed(Arc<Account>),
    /// It shows a password that nobody has.
    WrongPassword,
    /// Something else, or too little to tell.
    Other,
    /// It has left without a word.
    Left,
}

/// What a client gets.
enum Granted {
    /// The connection to its destination.
    Connection(Stream),
    /// A way for its datagrams.
    Datagrams(Box<Datagrams>),
}

/// Serves a client until it has what it asked for, which is returned with its own connection, or
/// gets nothing.
pub(crate) async fn serve(
    service: Arc<ProxyService>,
    mut stream: TlsStream<TcpStream>,
    client: Client,
) -> Option<Opened> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut read = BytesMut::with_capacity(ROOM);
    let users = service.shared.users.load_full();
    let opening = timeout_at(deadline, open(&mut stream, &mut read, &users)).await;
    let mut passage = Passage::new(service.clone(), client, PROTOCOL);
    let granted = match opening.unwrap_or(Opening::Other) {
        Opening::Request(account, request) => {
            passage.consumer = Some(account.name().clone());
            grant(&service, &account, request, &mut passage).await
        }
        Opening::Malformed(account) => {
            passage.consumer = Some(account.name().clone());
            Err(Refusal::unspoken(400, Malformed.to_string()))
        }
        Opening::WrongPassword => {
            passage.refuse(Refusal::unspoken(407, "unknown password".to_owned()));
            drop(passage);
            hand_over(&service, stream, read, client);
            return None;
        }
        Opening::Other => {
            // It gets its line there.
            passage.withdraw();
            hand_over(&service, stream, read, client);
            return None;
        }
        Opening::Left => {
            passage.withdraw();
            return None;
        }
    };
    match granted {
        Ok(Granted::Connection(upstream)) => Some(Opened::Tunnel(Tunnel {
            client: Stream::boxed(stream),
            first: read.freeze(),
            upstream,
            passage,
        })),
        Ok(Granted::Datagrams(datagrams)) => {
            // Each destination that the client sends to has a line of its own.
            passage.withdraw();
            Some(Opened::Association(Association {
                caller: Box::new(Framed::new(stream, read)),
                datagrams: *datagrams,
                idle: service.idle_timeout,
                shutdown: None,
            }))
        }
        Err(refusal) => {
            passage.refuse(refusal);
            // The rest is not for the access log, which has its line now.
            drop(passage);
            let _ = timeout(FAREWELL_TIMEOUT, stream.shutdown()).await;
            None
        }
    }
}

/// Reads what the client at the other end of `stream` starts with into `read`, until it is clear
/// what that is. A request that makes sense is taken out of it.
async fn open(
    stream: &mut (impl AsyncRead + Unpin),
    read: &mut BytesMut,
    users: &Users,
) -> Opening {
    loop {
        match trojan::Opening::read(read) {
            trojan::Opening::Password(hash, rest) => {
                let Some(account) = users.by_trojan(hash) else {
                    return Opening::WrongPassword;
                };
                match Request::read(rest) {
                    Ok(Some((request, length))) => {
                        let taken = read.len() - rest.len() + length;
                        read.advance(taken);
                        return Opening::Request(account.clone(), request);
                    }
                    Ok(None) => {}
                    Err(Malformed) => return Opening::Malformed(account.clone()),
                }
            }
            trojan::Opening::Other => return Opening::Other,
            trojan::Opening::More => {}
        }
        match stream.read_buf(read).await {
            Ok(1..) => {}
            // What a web server says to the beginning of something is up to it.
            Ok(0) if !read.is_empty() => return Opening::Other,
            _ => return Opening::Left,
        }
    }
}

/// Returns what the consumer with `account` gets that asks for `request`, and notes in `passage`
/// how that went.
async fn grant(
    service: &Arc<ProxyService>,
    account: &Arc<Account>,
    request: Request,
    passage: &mut Passage,
) -> Result<Granted, Refusal> {
    match request {
        Request::Connect(destination) => {
            let connecting = service.lead(Some(account), &destination, passage);
            connecting.await.map(Granted::Connection)
        }
        Request::Associate => {
            passage.wish = Wish::Datagrams;
            service.admit(account)?;
            if !service.udp {
                return Err(Refusal::command());
            }
            let tally = passage.count(Some(account))?;
            let datagrams = Datagrams::new(service.clone(), passage.client, PROTOCOL, tally)?;
            Ok(Granted::Datagrams(Box::new(datagrams)))
        }
    }
}

/// Has the web server that `service` looks like go on with `client`, which has sent what was
/// `read` so far, or closes the connection if there is none.
fn hand_over(service: &ProxyService, stream: TlsStream<TcpStream>, read: BytesMut, client: Client) {
    let Some(fallback) = &service.fallback else {
        return;
    };
    let (_, tls) = stream.get_ref();
    let version = tls.protocol_version().and_then(|version| version.as_str());
    let cipher = tls.negotiated_cipher_suite();
    let cipher = cipher.and_then(|cipher| cipher.suite().as_str());
    let conn = Decrypted {
        peer: client.address,
        tls: TlsFacts {
            version: version.unwrap_or_default(),
            cipher: cipher.unwrap_or_default(),
            http2: tls.alpn_protocol() == Some(HTTP2),
        },
        stream: Box::new(Rewound::new(read.freeze(), stream)),
    };
    if !service.shared.handover.pass(fallback, conn) {
        tracing::debug!(
            listener = %service.listener, client = %client.address, %fallback,
            "closing a connection: the fallback does not run"
        );
    }
}
