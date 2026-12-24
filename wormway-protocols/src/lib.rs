//! What the encrypted proxy protocols put on the wire, for both sides of them: the servers that
//! clients of Wormway connect to, and the servers that Wormway is a client of.
//!
//! It is all about bytes. Who may use a server, where connections go and how datagrams get from
//! one address to another is up to others. The destinations that clients name are here as well,
//! with the way that SOCKS5 writes them, which most of the protocols have taken over.

pub mod address;
mod carrier;
mod destination;
mod framing;
pub mod hysteria2;
mod led;
mod random;
pub mod shadowsocks;
pub mod trojan;
pub mod vless;
pub mod websocket;
mod wire;

pub use crate::carrier::{Carrier, Datagram};
pub use crate::destination::{Destination, Host};
pub use crate::framing::{Framing, Over};
pub use crate::led::Led;
