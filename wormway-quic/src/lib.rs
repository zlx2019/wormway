//! What Wormway adds to the QUIC of quinn: sockets that hide what goes over them, the speeds that
//! connections send at, and streams that go both ways like connections over TCP.

mod congestion;
mod salamander;
mod socket;
mod stream;

pub use crate::congestion::Speed;
pub use crate::salamander::Salamander;
pub use crate::socket::Socket;
pub use crate::stream::Stream;
