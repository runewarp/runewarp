//! The one send-rate limit that every datagram context on a Tunnel connection shares.
//!
//! The values are measured: see docs/research/tunnel-datagram-pacing.md.

use std::time::Duration;

use tokio::time::Instant;

use super::config::DATAGRAM_SEND_BUFFER;

/// Share of the path's estimated rate that datagrams may use. Quinn writes queued datagrams
/// before stream data, so the rest is what streams and control can rely on.
const RATE_SHARE: f64 = 0.8;

/// Bytes a sender may release at once however small the window, and at startup. The QUIC inside a
/// link sends up to ten packets together, and takes every one refused here for congestion.
const MIN_BURST: f64 = 13.0 * 1024.0;

/// Less than this is an empty send buffer: no packet is this small once its overhead counts.
const EMPTY: usize = 64;

/// What congestion control currently allows on the path.
#[derive(Clone, Copy, Debug)]
pub(super) struct PathEstimate {
    /// Congestion window in bytes.
    pub(super) window: u64,
    pub(super) rtt: Duration,
}

/// Token bucket over one sending connection. It saves up to one congestion window and refills at
/// [`RATE_SHARE`] of that window per round trip.
pub(super) struct DatagramPacer {
    tokens: f64,
    filled: Instant,
    /// A whole burst was waiting in the send buffer, or it was full. It has not been empty since.
    draining: bool,
}

impl DatagramPacer {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            tokens: MIN_BURST,
            filled: now,
            draining: false,
        }
    }

    /// Whether `bytes` may go out now, with `queued` bytes still waiting in the send buffer. A
    /// refusal costs nothing: the caller drops the datagram.
    ///
    /// The path can drain slower than its estimate, above all under loss. Streams and control
    /// wait behind whatever is queued, so once a full burst waits or `bytes` no longer fit beside
    /// what does, nothing joins it until all of it is gone and they had their turn.
    pub(super) fn admit(
        &mut self,
        now: Instant,
        bytes: usize,
        queued: usize,
        path: PathEstimate,
    ) -> bool {
        let burst = (path.window as f64).clamp(MIN_BURST, DATAGRAM_SEND_BUFFER as f64);
        let elapsed = now.saturating_duration_since(self.filled).as_secs_f64();
        // A zero RTT would divide by zero; a microsecond still only refills one burst.
        let rtt = path.rtt.as_secs_f64().max(1e-6);
        let refill = elapsed * path.window as f64 / rtt * RATE_SHARE;
        self.tokens = (self.tokens + refill).min(burst);
        self.filled = now;
        if queued as f64 >= burst || queued + bytes > DATAGRAM_SEND_BUFFER {
            self.draining = true;
        } else if queued < EMPTY {
            self.draining = false;
        }
        let admitted = !self.draining && self.tokens >= bytes as f64;
        if admitted {
            self.tokens -= bytes as f64;
        }
        admitted
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::Instant;

    use super::{DATAGRAM_SEND_BUFFER, DatagramPacer, MIN_BURST, PathEstimate};

    /// 10,000 bytes per 10 ms is 1 MB/s, so datagrams may use 800 bytes per millisecond. The window
    /// is below the smallest burst.
    const PATH: PathEstimate = PathEstimate {
        window: 10_000,
        rtt: Duration::from_millis(10),
    };

    fn admitted(
        pacer: &mut DatagramPacer,
        now: Instant,
        offers: usize,
        path: PathEstimate,
    ) -> usize {
        (0..offers)
            .filter(|_| pacer.admit(now, 1_000, 0, path))
            .count()
    }

    #[test]
    fn startup_is_the_smallest_burst_then_eighty_percent_of_the_path_rate() {
        let start = Instant::now();
        let mut pacer = DatagramPacer::new(start);
        assert_eq!(admitted(&mut pacer, start, 100, PATH), 13);

        // 312 bytes remain from the burst, then one second refills 800,000.
        let total: usize = (1..=1_000)
            .map(|ms| admitted(&mut pacer, start + Duration::from_millis(ms), 3, PATH))
            .sum();
        assert_eq!(total, 800);
    }

    #[test]
    fn an_idle_sender_saves_at_most_one_window() {
        let start = Instant::now();
        let later = start + Duration::from_secs(3_600);
        // From the smallest burst up to the whole send buffer.
        for (window, saved) in [(10_000, 13), (40_000, 40), (1_000_000, 65)] {
            let mut pacer = DatagramPacer::new(start);
            let path = PathEstimate { window, ..PATH };
            assert_eq!(admitted(&mut pacer, later, 100, path), saved, "{window}");
        }
    }

    #[test]
    fn the_rate_follows_the_path_estimate() {
        let start = Instant::now();
        let mut pacer = DatagramPacer::new(start);
        admitted(&mut pacer, start, 100, PATH);
        let halved = PathEstimate {
            rtt: Duration::from_millis(20),
            ..PATH
        };
        let total: usize = (1..=1_000)
            .map(|ms| admitted(&mut pacer, start + Duration::from_millis(ms), 3, halved))
            .sum();
        assert_eq!(total, 400);
    }

    #[test]
    fn a_path_without_an_rtt_estimate_still_admits_no_more_than_a_burst() {
        let start = Instant::now();
        let mut pacer = DatagramPacer::new(start);
        let unknown = PathEstimate {
            rtt: Duration::ZERO,
            ..PATH
        };
        let later = start + Duration::from_millis(1);
        assert_eq!(admitted(&mut pacer, later, 100, unknown), 13);
        assert_eq!(admitted(&mut pacer, later, 100, unknown), 0);
    }

    #[test]
    fn a_queue_that_filled_takes_nothing_until_it_is_empty() {
        let start = Instant::now();
        let mut pacer = DatagramPacer::new(start);
        let full = MIN_BURST as usize;
        assert!(pacer.admit(start, 1_000, full - 1, PATH));
        assert!(!pacer.admit(start, 1_000, full, PATH));
        // Streams go out in between, not only beside what is still queued.
        assert!(!pacer.admit(start, 1_000, 2_000, PATH));
        // An empty buffer still counts its own few bytes.
        assert!(pacer.admit(start, 1_000, 33, PATH));
        assert!(pacer.admit(start, 1_000, 2_000, PATH));
        // The refusals spent nothing.
        assert_eq!(admitted(&mut pacer, start, 100, PATH), 10);
    }

    /// With a window this large, a burst is the whole buffer, and no packet ever fills it exactly.
    #[test]
    fn a_buffer_without_room_for_one_more_packet_is_full_too() {
        let start = Instant::now();
        let path = PathEstimate {
            window: 1_000_000,
            ..PATH
        };
        let mut pacer = DatagramPacer::new(start);
        let now = start + Duration::from_secs(1);
        let packet = 1_289;
        let mut queued = 33;
        while pacer.admit(now, packet, queued, path) {
            queued += packet;
            assert!(queued <= DATAGRAM_SEND_BUFFER, "never past the buffer");
        }
        assert!(queued + packet > DATAGRAM_SEND_BUFFER);

        // One packet left, then all but one: streams still have not had their turn.
        let refilled = now + Duration::from_secs(1);
        assert!(!pacer.admit(refilled, packet, queued - packet, path));
        assert!(!pacer.admit(refilled, packet, 33 + packet, path));
        assert!(pacer.admit(refilled, packet, 33, path));
    }
}
