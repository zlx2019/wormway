//! What Wormway adds to the QUIC of quinn: sockets that hide what goes over them, the speeds that
//! connections send at, streams that go both ways like connections over TCP, and servers that know
//! better than their clients say what those take.

mod congestion;
mod salamander;
mod socket;
mod stream;
mod tls;
mod transport;

pub use crate::congestion::Speed;
pub use crate::salamander::Salamander;
pub use crate::socket::Socket;
pub use crate::stream::{Stream, close};
pub use crate::tls::server_crypto;
pub use crate::transport::transport;
