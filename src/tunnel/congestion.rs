//! Congestion control for Tunnel connections that pace datagrams below their window.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics, Cubic, CubicConfig};
use quinn_proto::RttEstimator;

/// Cubic whose window also grows while a connection uses at least half of it.
///
/// Quinn calls a connection application limited whenever it has nothing left to send, and Cubic
/// then ignores its acknowledgments. Datagrams are paced below the window, so a connection that
/// carries only those would look that way forever and keep the window its handshake left, or what
/// losses made of it. RFC 9002, section 7.8, says not to count a sender that its pacing holds back.
/// Half the window is the share Linux TCP asks for in slow start.
#[derive(Clone)]
struct PacedCubic {
    cubic: Cubic,
    /// When the count for this round trip began.
    since: Option<Instant>,
    /// Bytes sent in this round trip and the one before.
    sent: [u64; 2],
}

impl PacedCubic {
    /// Whether this round trip or the one before it sent at least half the window.
    fn half_used(&mut self, now: Instant, rtt: Duration) -> bool {
        if self.since.is_none_or(|since| now >= since + rtt) {
            self.since = Some(now);
            self.sent = [0, self.sent[0]];
        }
        2 * self.sent[0].max(self.sent[1]) >= self.cubic.window()
    }
}

impl Controller for PacedCubic {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.sent[0] += bytes;
        self.cubic.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let app_limited = app_limited && !self.half_used(now, rtt.get());
        self.cubic.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.cubic
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.cubic.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        self.cubic.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.cubic.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.cubic.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Builds a [`PacedCubic`] with Quinn's defaults for each connection.
#[derive(Default)]
pub(super) struct PacedCubicConfig(Arc<CubicConfig>);

impl ControllerFactory for PacedCubicConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(PacedCubic {
            cubic: Cubic::new(self.0.clone(), now, current_mtu),
            since: None,
            sent: [0; 2],
        })
    }
}
