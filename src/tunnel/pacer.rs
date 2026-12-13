//! The one send-rate limit that every datagram context on a Tunnel connection shares.

use std::time::Duration;

use tokio::time::Instant;

/// Share of the path's estimated rate that datagrams may use. Quinn writes queued datagrams
/// before stream data, so the rest is what streams and control can rely on.
const RATE_SHARE: f64 = 0.8;

/// Bytes a sender may release at once, at startup or after a pause.
const BURST: f64 = 8.0 * 1024.0;

/// What congestion control currently allows on the path.
#[derive(Clone, Copy, Debug)]
pub(super) struct PathEstimate {
    /// Congestion window in bytes.
    pub(super) window: u64,
    pub(super) rtt: Duration,
}

/// Token bucket over one sending connection. It starts with one burst and refills at
/// [`RATE_SHARE`] of the congestion window per round trip, so startup never exceeds what
/// congestion control has already allowed.
pub(super) struct DatagramPacer {
    tokens: f64,
    filled: Instant,
}

impl DatagramPacer {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            tokens: BURST,
            filled: now,
        }
    }

    /// Whether `bytes` may go out now, with `queued` bytes still waiting in the send buffer. A
    /// refusal costs nothing: the caller drops the datagram.
    ///
    /// The path can drain slower than its estimate, above all under loss. Streams and control
    /// wait behind whatever is queued, so nothing joins a full burst that is still waiting.
    pub(super) fn admit(
        &mut self,
        now: Instant,
        bytes: usize,
        queued: usize,
        path: PathEstimate,
    ) -> bool {
        let elapsed = now.saturating_duration_since(self.filled).as_secs_f64();
        // A zero RTT would divide by zero; a microsecond still only refills one burst.
        let rtt = path.rtt.as_secs_f64().max(1e-6);
        let refill = elapsed * path.window as f64 / rtt * RATE_SHARE;
        self.tokens = (self.tokens + refill).min(BURST);
        self.filled = now;
        let admitted = (queued as f64) < BURST && self.tokens >= bytes as f64;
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

    use super::{DatagramPacer, PathEstimate};

    /// 100,000 bytes per 100 ms is 1 MB/s, so datagrams may use 800 bytes per millisecond.
    const PATH: PathEstimate = PathEstimate {
        window: 100_000,
        rtt: Duration::from_millis(100),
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
    fn startup_is_one_burst_then_eighty_percent_of_the_path_rate() {
        let start = Instant::now();
        let mut pacer = DatagramPacer::new(start);
        assert_eq!(admitted(&mut pacer, start, 100, PATH), 8);

        // 192 bytes remain from the burst, then one second refills 800,000.
        let total: usize = (1..=1_000)
            .map(|ms| admitted(&mut pacer, start + Duration::from_millis(ms), 3, PATH))
            .sum();
        assert_eq!(total, 800);
    }

    #[test]
    fn an_idle_sender_saves_at_most_one_burst() {
        let start = Instant::now();
        let mut pacer = DatagramPacer::new(start);
        let later = start + Duration::from_secs(3_600);
        assert_eq!(admitted(&mut pacer, later, 100, PATH), 8);
    }

    #[test]
    fn the_rate_follows_the_path_estimate() {
        let start = Instant::now();
        let mut pacer = DatagramPacer::new(start);
        admitted(&mut pacer, start, 100, PATH);
        let halved = PathEstimate {
            rtt: Duration::from_millis(200),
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
        assert_eq!(admitted(&mut pacer, later, 100, unknown), 8);
        assert_eq!(admitted(&mut pacer, later, 100, unknown), 0);
    }

    #[test]
    fn nothing_joins_a_burst_that_is_still_waiting() {
        let start = Instant::now();
        let mut pacer = DatagramPacer::new(start);
        assert!(!pacer.admit(start, 1_000, 8 * 1_024, PATH));
        // The refusal spent nothing, so the whole burst is there once the queue moves.
        assert!(pacer.admit(start, 1_000, 8 * 1_024 - 1, PATH));
        assert_eq!(admitted(&mut pacer, start, 100, PATH), 7);
    }
}
