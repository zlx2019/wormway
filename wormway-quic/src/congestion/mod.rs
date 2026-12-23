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

use quinn::congestion::{Controller, ControllerFactory};

use self::bbr::Bbr;
use self::brutal::Brutal;
use self::pace::Pace;

/// How long a round trip takes as long as nobody knows.
const FIRST_RTT: Duration = Duration::from_millis(100);

/// How fast a connection sends. It finds that out itself, until it is told. Every connection needs
/// one of its own, as the congestion control of its transport settings.
#[derive(Debug, Default)]
pub struct Speed {
    /// The bytes per second that it was told, or zero.
    fixed: AtomicU64,
    /// How many bytes may be on their way at once.
    room: AtomicU64,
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

    /// Returns how many bytes may be on their way at once to get this fast, as far as is known. To
    /// keep more than twice as many for the connection helps nobody.
    pub fn room(&self) -> u64 {
        self.room.load(Ordering::Relaxed)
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
        self.speed.room.store(room, Ordering::Relaxed);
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
