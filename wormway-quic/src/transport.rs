//! The limits of connections, as far as both sides have the same.

use std::sync::Arc;
use std::time::Duration;

use quinn::{TransportConfig, VarInt};

use crate::congestion::{LEAST_KEPT, Speed};

/// How long a connection lasts without a sign of the other side. Clients send one every now and then
/// for as long as they need the connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// How many streams that go one way only the other side may open, of which HTTP/3 needs a few.
const ONE_WAY_STREAMS: VarInt = VarInt::from_u32(16);
/// How many bytes a stream may be ahead of whoever reads it.
const STREAM_WINDOW: VarInt = VarInt::from_u32(8 << 20);
/// The same for all streams of a connection.
const WINDOW: VarInt = VarInt::from_u32(20 << 20);
/// Room for the datagrams that wait for whoever takes them, and for those that wait to leave.
const DATAGRAMS: (usize, usize) = (1 << 20, 512 << 10);

/// Returns the limits of a connection that sends at `speed`, which should be polled to
/// [make room](Speed::make_room) for that. How many streams the other side may open that go both
/// ways depends on what it is.
pub fn transport(speed: Arc<Speed>) -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(IDLE_TIMEOUT.try_into().ok())
        .max_concurrent_uni_streams(ONE_WAY_STREAMS)
        .stream_receive_window(STREAM_WINDOW)
        .receive_window(WINDOW)
        .send_window(LEAST_KEPT)
        .datagram_receive_buffer_size(Some(DATAGRAMS.0))
        .datagram_send_buffer_size(DATAGRAMS.1)
        .congestion_controller_factory(speed);
    transport
}
