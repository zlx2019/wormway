//! The links of tunnels. An agent runs on a machine that nobody can connect to, such as one behind
//! address translation. It connects to a server that everybody can reach, and signs in there. From
//! then on it is the server that asks: it opens streams on that connection, each with a
//! [`Request`], and the agent connects to the destination and says how that went with an
//! [`Answer`].
//!
//! A link goes over QUIC, or over HTTP/2 where UDP does not get through. Either way one connection
//! carries everything, so that a stream is there at once. Both sides show that they know the
//! password of the tunnel in a way that is good for this one connection only, which is why agents
//! do not look at the certificate of the server: somebody in between cannot show it.

mod frames;
mod greeting;
mod http2;
mod link;
mod proof;
mod request;
mod signs;

pub use crate::frames::Frames;
pub use crate::greeting::{Introduction, SignInError};
pub use crate::http2::Carrier;
pub use crate::link::{
    Event, Keeper, Link, Stream, Transport, admit_quic, admit_tls, sign_in_quic, sign_in_tls,
    transport,
};
pub use crate::proof::Key;
pub use crate::request::{Answer, Answered, Problem, Request};
pub use crate::signs::{Marks, Signs};
