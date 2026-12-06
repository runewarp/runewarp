//! Optional, zero-allocation per-Visitor stage latency probes for `benches/visitor_latency.rs`.
//!
//! Compiled only when the `latency-probes` Cargo feature is enabled; otherwise every hook compiles
//! away to a no-op so stock builds carry zero probe overhead.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum Stage {
    ScheduledLaunch = 0,
    TcpConnected = 1,
    RelayAccepted = 2,
    IntakeDone = 3,
    Routed = 4,
    StreamOpened = 5,
    EndpointReadDone = 6,
    BackendConnected = 7,
    FirstByte = 8,
}

pub const STAGE_COUNT: usize = 9;

#[cfg(feature = "latency-probes")]
mod enabled {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Instant;

    use super::{STAGE_COUNT, Stage};

    const PORTS: usize = 1 << 16;

    struct Table {
        epoch: Instant,
        slots: Box<[[AtomicU64; STAGE_COUNT]]>,
    }

    static ACTIVE: AtomicBool = AtomicBool::new(false);
    static TABLE: OnceLock<Table> = OnceLock::new();

    fn table() -> &'static Table {
        TABLE.get_or_init(|| {
            let mut vec = Vec::with_capacity(PORTS);
            for _ in 0..PORTS {
                vec.push(std::array::from_fn(|_| AtomicU64::new(0)));
            }
            Table {
                epoch: Instant::now(),
                slots: vec.into_boxed_slice(),
            }
        })
    }

    /// Initialize and clear the probe table, enabling recording.
    pub fn reset_and_enable() {
        let t = table();
        for slot in t.slots.iter() {
            for ts in slot.iter() {
                ts.store(0, Ordering::Relaxed);
            }
        }
        ACTIVE.store(true, Ordering::Release);
    }

    /// Disable recording.
    pub fn disable() {
        ACTIVE.store(false, Ordering::Release);
    }

    /// Clear one port's slot before starting a new attempt on that port.
    pub fn clear_port(port: u16) {
        if !ACTIVE.load(Ordering::Relaxed) {
            return;
        }
        let t = table();
        for ts in &t.slots[usize::from(port)] {
            ts.store(0, Ordering::Relaxed);
        }
    }

    /// Record the current monotonic nanosecond timestamp for `(port, stage)`.
    #[inline]
    pub fn record(port: u16, stage: Stage) {
        if !ACTIVE.load(Ordering::Relaxed) {
            return;
        }
        let Some(t) = TABLE.get() else {
            return;
        };
        // +1 so 0 remains the unset sentinel.
        let ns = t.epoch.elapsed().as_nanos() as u64 + 1;
        t.slots[usize::from(port)][stage as usize].store(ns, Ordering::Relaxed);
    }

    /// Read all stage timestamps (in nanoseconds since epoch; `None` if unset) for `port`.
    pub fn snapshot(port: u16) -> [Option<u64>; STAGE_COUNT] {
        let Some(t) = TABLE.get() else {
            return [None; STAGE_COUNT];
        };
        let slot = &t.slots[usize::from(port)];
        std::array::from_fn(|idx| {
            let v = slot[idx].load(Ordering::Acquire);
            v.checked_sub(1)
        })
    }
}

#[cfg(feature = "latency-probes")]
pub use enabled::{clear_port, disable, record, reset_and_enable, snapshot};

#[cfg(not(feature = "latency-probes"))]
#[inline]
pub fn record(_port: u16, _stage: Stage) {}

#[cfg(not(feature = "latency-probes"))]
pub fn reset_and_enable() {}

#[cfg(not(feature = "latency-probes"))]
pub fn disable() {}

#[cfg(not(feature = "latency-probes"))]
pub fn clear_port(_port: u16) {}

#[cfg(not(feature = "latency-probes"))]
pub fn snapshot(_port: u16) -> [Option<u64>; STAGE_COUNT] {
    [None; STAGE_COUNT]
}

#[cfg(all(test, feature = "latency-probes"))]
mod tests {
    use super::{Stage, clear_port, disable, record, reset_and_enable, snapshot};

    #[test]
    fn records_clears_and_disables_stage_timestamps() {
        reset_and_enable();
        let port = 54_321;
        clear_port(port);
        assert!(snapshot(port).iter().all(Option::is_none));

        record(port, Stage::ScheduledLaunch);
        record(port, Stage::FirstByte);
        let snap = snapshot(port);
        assert!(snap[Stage::ScheduledLaunch as usize].is_some());
        assert!(snap[Stage::FirstByte as usize].is_some());
        assert!(snap[Stage::FirstByte as usize] >= snap[Stage::ScheduledLaunch as usize]);

        clear_port(port);
        assert!(snapshot(port).iter().all(Option::is_none));

        disable();
        record(port, Stage::RelayAccepted);
        assert!(snapshot(port)[Stage::RelayAccepted as usize].is_none());
    }
}

#[cfg(all(test, not(feature = "latency-probes")))]
mod tests {
    use super::{Stage, clear_port, disable, record, reset_and_enable, snapshot};

    #[test]
    fn no_op_when_feature_disabled() {
        reset_and_enable();
        record(54_321, Stage::ScheduledLaunch);
        assert!(snapshot(54_321).iter().all(Option::is_none));
        clear_port(54_321);
        disable();
    }
}
