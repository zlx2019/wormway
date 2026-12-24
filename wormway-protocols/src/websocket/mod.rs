//! WebSocket, as in RFC 6455, for what is no website: a connection that starts as a request of
//! HTTP, which CDNs and web servers let through, and takes any bytes from then on.
//!
//! Everything goes in frames. What one side writes at once is one of them, and where they begin and
//! end means nothing to the other. Nothing is compressed: what goes through is encrypted already.
//!
//! A client may send its first bytes with the request, in the header for the names of protocols,
//! which saves a round trip. Xray came up with that, and the others have taken it over.

mod frames;
mod handshake;
mod stream;

pub use self::handshake::{Asked, Refusal, Target};
pub use self::stream::Stream;
