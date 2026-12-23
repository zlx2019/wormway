//! Shadowsocks: the methods of 2022, as SIP022 and, for servers with many users, SIP023 have them,
//! and the ones with AEAD ciphers before those, as SIP004 has them.
//!
//! A server has [`Keys`]. [`accept`] reads the request of a client from a connection and finds
//! out which of the users it is, and [`Keys::start_session`] does the same for the first datagram
//! of a client. A client has a [`Password`], with which [`connect`] asks a server for a
//! connection to a destination, and a [`ClientSession`] sends datagrams. Both sides then have a
//! [`Stream`] each, where what is written is sealed and what is read is opened, and a session
//! each for their datagrams.

mod chunks;
mod cipher;
mod datagram;
mod key;
mod keys;
mod password;
mod replay;
mod request;
mod stream;
#[cfg(test)]
mod tests;

use std::time::{SystemTime, UNIX_EPOCH};

pub use wormway_core::config::ShadowsocksMethod as Method;

pub use crate::shadowsocks::cipher::Broken;
pub use crate::shadowsocks::datagram::{ClientSession, Parts, ServerSession, Started};
pub use crate::shadowsocks::key::{InvalidKey, Key};
pub use crate::shadowsocks::keys::Keys;
pub use crate::shadowsocks::password::Password;
pub use crate::shadowsocks::replay::Replays;
pub use crate::shadowsocks::request::{Accepted, Problem, Refused, Speech, accept, connect};
pub use crate::shadowsocks::stream::Stream;

/// What the messages of clients start with, with the methods of 2022.
const FROM_CLIENT: u8 = 0;
/// What those of servers start with.
const FROM_SERVER: u8 = 1;
/// The most seconds that the clocks of both sides may be apart.
const MAX_SKEW: u64 = 30;
/// The longest padding, which hides how long short messages are.
const MAX_PADDING: usize = 900;

/// The salt that the key of one direction of a connection is made with. Those of methods with
/// shorter ones have zeros at the end.
type Salt = [u8; 32];

/// Returns the seconds since 1970.
fn unix_time() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |now| now.as_secs());
    #[cfg(test)]
    let now = now.saturating_add_signed(tests::CLOCK.get());
    now
}

/// Checks that something was sent at `time`, more or less.
fn check_time(time: u64) -> Result<(), Problem> {
    let now = unix_time();
    if now.abs_diff(time) <= MAX_SKEW {
        return Ok(());
    }
    let ahead = i128::from(time) - i128::from(now);
    Err(Problem::Clock(i64::try_from(ahead).unwrap_or(i64::MAX)))
}
