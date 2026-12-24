//! Connections that one listener has another one serve: a proxy that looks like a web server has a
//! real one answer whoever does not know its password, and a web server has a proxy go on with
//! those who come for that.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};

use arc_swap::ArcSwap;
use tokio::io::DuplexStream;
use tokio::net::TcpStream;
use wormway_core::config::Name;

use crate::host::Host;
use crate::stream::Duplex;

/// What a client sends and gets inside of its TLS, or of whatever else it has come in.
pub trait Inside: Duplex + Sync {
    /// Returns the TCP connection that all of it is on, if that is known and has nothing else on
    /// it.
    fn tcp(&self) -> Option<&TcpStream> {
        None
    }
}

impl Inside for TcpStream {
    /// It is the connection itself.
    fn tcp(&self) -> Option<&TcpStream> {
        Some(self)
    }
}

/// What the client asks for came some other way.
impl Inside for DuplexStream {}

/// A connection that another listener has accepted, which has taken off what was around it: TLS,
/// for one.
pub struct Unwrapped {
    /// What was inside. Nothing of what the client has sent is missing.
    pub stream: Box<dyn Inside>,
    /// Address of the client, see [`Connection::peer`](crate::Connection::peer). The port is 0 if a
    /// trusted proxy has told the address without it.
    pub peer: SocketAddr,
    /// Address of the trusted proxy that connected, if it told another address for the client.
    pub proxy: Option<IpAddr>,
    /// The address of this machine that it has connected to.
    pub local: SocketAddr,
    /// What the TLS is like that the client has come in, if it has.
    pub tls: Option<TlsFacts>,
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
    pub fn pass(&self, name: &Name, conn: Unwrapped) -> bool {
        let host = self.0.load().get(name).and_then(Weak::upgrade);
        host.map(|host| host.spawn_unwrapped(conn)).is_some()
    }

    /// Has `hosts` serve what comes from now on.
    pub(crate) fn publish<'a>(&self, hosts: impl Iterator<Item = (&'a Name, &'a Arc<Host>)>) {
        let hosts = hosts.map(|(name, host)| (name.clone(), Arc::downgrade(host)));
        self.0.store(Arc::new(hosts.collect()));
    }
}
