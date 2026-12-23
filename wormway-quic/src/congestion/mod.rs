//! How fast connections send: as fast as the way to the other side allows, or at a speed that they
//! were told.

mod arrivals;
mod bbr;
mod brutal;
mod pace;

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn::Connection;
use quinn::congestion::{Controller, ControllerFactory};
use tokio::sync::Notify;

use self::bbr::Bbr;
use self::brutal::Brutal;
use self::pace::Pace;

/// How long a round trip takes as long as nobody knows.
const FIRST_RTT: Duration = Duration::from_millis(100);
/// How many bytes a connection keeps until they have arrived, at least.
pub(crate) const LEAST_KEPT: u64 = 1 << 20;
/// The same, at most.
const MOST_KEPT: u64 = 32 << 20;

/// How fast a connection sends. It finds that out itself, until it is told. Every connection needs
/// one of its own, as the congestion control of its transport settings.
#[derive(Debug, Default)]
pub struct Speed {
    /// The bytes per second that it was told, or zero.
    fixed: AtomicU64,
    /// How many bytes may be on their way at once to get this fast, more or less.
    room: AtomicU64,
    /// Tells that this has changed.
    changed: Notify,
}

impl Speed {
    /// Has the connection send so many bytes per second from now on, whatever happens on the way,
    /// or find out again with zero.
    pub fn fix(&self, speed: u64) {
        self.fixed.store(speed, Ordering::Relaxed);
    }

    /// Returns the bytes per second that the connection was told to send, or zero.
    pub fn fixed(&self) -> u64 {
        self.fixed.load(Ordering::Relaxed)
    }

    /// Has `connection`, which sends at this speed, keep as many bytes until they have arrived as it
    /// takes to get there, whatever becomes of the way that they take. It never ends.
    pub async fn make_room(&self, connection: &Connection) {
        let mut kept = LEAST_KEPT;
        loop {
            // As much as TCP does: enough to go on with while the first half of it is on its way.
            let room = 2 * self.room.load(Ordering::Relaxed);
            let room = room.clamp(LEAST_KEPT, MOST_KEPT);
            if room != kept {
                connection.set_send_window(room);
                kept = room;
            }
            self.changed.notified().await;
        }
    }
}

impl ControllerFactory for Speed {
    /// Has a connection that starts `now` send at this speed.
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Sender {
            speed: self,
            mtu: current_mtu.into(),
            rtt: FIRST_RTT,
            pace: Pace::default(),
            is_paced: false,
            bbr: Bbr::new(),
            brutal: Brutal::new(now),
            room: 0,
        })
    }
}

/// Decides how much a connection sends.
#[derive(Clone)]
struct Sender {
    /// How fast it should be.
    speed: Arc<Speed>,
    /// How long packets are.
    mtu: u64,
    /// How long a round trip takes.
    rtt: Duration,
    /// Keeps to a speed.
    pace: Pace,
    /// Whether there is one.
    is_paced: bool,
    /// Finds it out.
    bbr: Bbr,
    /// Makes up for what gets lost, if it is told.
    brutal: Brutal,
    /// How many bytes there was last said to be room for.
    room: u64,
}

impl Sender {
    /// Says that so many bytes may be on their way at once, if that makes a difference. There are
    /// fewer for a moment every now and then, to find something out, which makes none.
    fn say(&mut self, room: u64) {
        let is_less = room < self.room / 2 && !self.bbr.is_quiet();
        if room > self.room + self.room / 4 || is_less {
            self.room = room;
            self.speed.room.store(room, Ordering::Relaxed);
            self.speed.changed.notify_one();
        }
    }
}

impl Controller for Sender {
    /// Counts what leaves.
    fn on_sent(&mut self, now: Instant, bytes: u64, _: u64) {
        self.bbr.departs(now, self.pace.in_flight);
        self.pace.sent(now, bytes);
    }

    /// Counts what has arrived.
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.rtt = rtt.get();
        self.bbr.arrive(now, sent, bytes);
        self.brutal.arrive(now, bytes);
    }

    /// Lets out as much as is due by now.
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, idle: bool, _: Option<u64>) {
        self.bbr.go_on(now, in_flight, idle);
        let speed = match self.speed.fixed() {
            0 => self.bbr.speed(self.mtu),
            fixed => Some(self.brutal.speed(now, fixed, self.mtu)),
        };
        let room = match (self.speed.fixed(), speed) {
            (0, _) | (_, None) => self.bbr.window(self.mtu),
            (_, Some(speed)) => (speed * self.rtt.as_secs_f64()) as u64,
        };
        self.say(room);
        self.is_paced = speed.is_some();
        let speed = speed.unwrap_or_default();
        let line = (self.rtt, self.mtu);
        self.pace.arrived(now, in_flight, idle, speed, line);
    }

    /// Counts what got lost.
    fn on_congestion_event(&mut self, now: Instant, _: Instant, everything: bool, lost: u64) {
        self.bbr.lose(lost, everything);
        self.brutal.lose(now, lost);
        self.pace.lost(lost);
    }

    /// Learns how long packets may be.
    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu.into();
    }

    /// Returns how much may be on its way.
    fn window(&self) -> u64 {
        let due = self.pace.window(self.mtu);
        match (self.speed.fixed(), self.is_paced) {
            // It needs a few to find out anything.
            (0, true) => due.max(Bbr::least(self.mtu)).min(self.bbr.window(self.mtu)),
            (0, false) => self.bbr.window(self.mtu),
            _ => due,
        }
    }

    /// Goes on with what is known, on another way to the same place.
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    /// Returns how much may be on its way at first.
    fn initial_window(&self) -> u64 {
        Bbr::new().window(self.mtu)
    }

    /// Returns itself.
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
