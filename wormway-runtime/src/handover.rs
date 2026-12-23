//! Connections that one listener has another one serve: a proxy that looks like a web server has a
//! real one answer whoever does not know its password.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use arc_swap::ArcSwap;
use tokio::net::TcpStream;
use wormway_core::config::Name;

use crate::host::Host;
use crate::stream::Duplex;

/// What goes over a TCP connection in some form.
pub trait OverTcp: Duplex + Sync {
    /// Returns the connection.
    fn tcp(&self) -> &TcpStream;
}

impl OverTcp for TcpStream {
    /// It is the connection itself.
    fn tcp(&self) -> &TcpStream {
        self
    }
}

/// A connection whose TLS has ended at the listener that accepted it.
pub struct Decrypted {
    /// What is inside the TLS. Nothing of what the client has sent is missing.
    pub stream: Box<dyn OverTcp>,
    /// Address of the client, see [`Connection::peer`](crate::Connection::peer).
    pub peer: SocketAddr,
    /// What the TLS is like.
    pub tls: TlsFacts,
}

/// What the client and the listener that accepted it have agreed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsFacts {
    /// The version, as in `TLSv1_3`.
    pub version: &'static str,
    /// The cipher suite, as in `TLS13_AES_128_GCM_SHA256`.
    pub cipher: &'static str,
    /// Whether they speak HTTP/2. Otherwise it is HTTP/1.1, if it is HTTP.
    pub http2: bool,
}

/// Has listeners serve connections that others have accepted. All clones are the same; they do not
/// keep any listener from ending.
#[derive(Clone, Default)]
pub struct Handover(Arc<ArcSwap<HashMap<Name, Weak<Host>>>>);

impl Handover {
    /// Has listener `name` serve `conn` as if the client had connected there, which its access
    /// rules and its limit of connections hold for. Returns `false` if there is no such listener,
    /// and the connection is closed then.
    pub fn pass(&self, name: &Name, conn: Decrypted) -> bool {
        let host = self.0.load().get(name).and_then(Weak::upgrade);
        host.map(|host| host.spawn_decrypted(conn)).is_some()
    }

    /// Has `hosts` serve what comes from now on.
    pub(crate) fn publish<'a>(&self, hosts: impl Iterator<Item = (&'a Name, &'a Arc<Host>)>) {
        let hosts = hosts.map(|(name, host)| (name.clone(), Arc::downgrade(host)));
        self.0.store(Arc::new(hosts.collect()));
    }
}
