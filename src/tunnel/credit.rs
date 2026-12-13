//! Permit-backed QUIC Visitor credit on one Endpoint connection.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;

use super::MAX_IDLE_VISITOR_CREDIT;
use super::stream::StreamResource;
use crate::metrics::{CreditGauges, EndpointVisitorRejectReason};

struct State {
    idle: Vec<OwnedSemaphorePermit>,
    /// Active handler permits plus idle permits. All Quinn limit changes use this mutex.
    held: usize,
    maintaining: bool,
    /// Set by withdrawal, drain and close, after which idle maintenance never resumes.
    ended: bool,
    closed: bool,
    /// Last handler permit release; opens the re-advertise window.
    last_release: Option<Instant>,
    /// Last re-advertise, immediate or periodic; spaces them by [`READVERTISE_PERIOD`].
    last_readvertise: Option<Instant>,
}

/// Minimum spacing of replacement-credit re-advertises on one connection.
pub(super) const READVERTISE_PERIOD: Duration = Duration::from_millis(100);
/// Re-advertising continues this long after the last permit release, matching the QUIC idle
/// timeout. A transport free after the last repeat can still strand one credit until the next
/// release.
pub(super) const READVERTISE_WINDOW: Duration = crate::quic::IDLE_TIMEOUT;

pub(super) struct VisitorCredits {
    connection: quinn::Connection,
    budget: Arc<Semaphore>,
    state: Mutex<State>,
    active: watch::Sender<usize>,
    /// Published once idle maintenance stops, so the session task drops its pending acquisition.
    idle_stopped: watch::Sender<bool>,
    /// Wakes the session task to schedule periodic re-advertises after a permit release.
    released: Notify,
    observer: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    gauges: CreditGauges,
    #[cfg(test)]
    pub(super) guard_rejections: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pub(super) readvertisements: std::sync::atomic::AtomicUsize,
}

impl VisitorCredits {
    pub(super) fn new(
        connection: quinn::Connection,
        budget: Arc<Semaphore>,
        observer: Option<Arc<dyn Fn(bool) + Send + Sync>>,
        gauges: CreditGauges,
    ) -> Arc<Self> {
        Arc::new(Self {
            connection,
            budget,
            state: Mutex::new(State {
                idle: Vec::new(),
                held: 0,
                maintaining: true,
                ended: false,
                closed: false,
                last_release: None,
                last_readvertise: None,
            }),
            active: watch::Sender::new(0),
            idle_stopped: watch::Sender::new(false),
            released: Notify::new(),
            observer,
            gauges,
            #[cfg(test)]
            guard_rejections: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            readvertisements: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn set_limit(&self, state: &State) {
        let held = quinn::VarInt::from_u64(state.held as u64)
            .expect("held permits fit QUIC stream credit");
        self.connection.set_max_concurrent_bi_streams(held);
        // Quinn 0.11.11 / quinn-proto 0.11.19 batches MAX_STREAMS increments at
        // configured concurrency / 8. Setting zero queues any allocated, unsent
        // credit with a zero threshold; restoring held preserves our capacity.
        // Each call takes Quinn's own lock separately. Its driver can run between
        // calls: zero cannot allocate replacement credit, and restoring can only
        // allocate up to held. Already-sent credit is irrevocable, so assign's
        // no-wait guard is still required for FIN/ACK/EOF before handler Drop.
        // The controller mutex serializes all three calls against permit updates.
        // See ADR 0007 and quinn-rs/quinn#1517, comment 1474555820.
        self.connection.set_max_concurrent_bi_streams(0_u8.into());
        self.connection.set_max_concurrent_bi_streams(held);
    }

    /// Record a handler permit release and re-advertise at once unless a repeat ran within the last
    /// [`READVERTISE_PERIOD`]; then the session task's next periodic repeat covers it.
    ///
    /// Quinn frees the released stream's transport state only when the peer acknowledges its FIN
    /// or RESET, after the handler dropped its handles and after `before_drop` lowered the limit.
    /// That free raises Quinn's allocated credit without queueing MAX_STREAMS below its batching
    /// threshold (configured concurrency / 8), stranding replacement credit at a full budget
    /// (quinn-rs/quinn#3071). Neither h3-quinn nor Quinn exposes that moment, so the session task
    /// repeats the update for [`READVERTISE_WINDOW`] after each release. The immediate repeat
    /// covers synchronous receive-stop cleanup.
    fn released(&self) {
        let mut state = self.state();
        if !state.maintaining {
            return;
        }
        // Sample time under the mutex so concurrent releases and repeats stay ordered.
        let now = Instant::now();
        state.last_release = Some(now);
        self.readvertise_locked(&mut state, now);
        drop(state);
        self.released.notify_one();
    }

    /// Repeat the serialized limit update when the window is open and the last repeat is at
    /// least [`READVERTISE_PERIOD`] old, so a connection re-advertises at most ten times per
    /// second however often Visitors complete. Returns whether this call re-advertised.
    pub(super) fn readvertise(&self) -> bool {
        let mut state = self.state();
        self.readvertise_locked(&mut state, Instant::now())
    }

    /// [`Self::readvertise`] at an explicit time, for window and spacing tests.
    #[cfg(test)]
    pub(super) fn readvertise_at(&self, now: Instant) -> bool {
        let mut state = self.state();
        self.readvertise_locked(&mut state, now)
    }

    fn readvertise_locked(&self, state: &mut State, now: Instant) -> bool {
        if !self.window_open(state, now)
            || state
                .last_readvertise
                .is_some_and(|last| now.saturating_duration_since(last) < READVERTISE_PERIOD)
        {
            return false;
        }
        state.last_readvertise = Some(now);
        // Zero queues only credit Quinn already allocated against held permits, and restoring
        // never targets more than held permits. Assign's no-wait guard still covers credit
        // allocated to a finished transport whose handler retains its permit.
        self.set_limit(state);
        #[cfg(test)]
        self.readvertisements
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        true
    }

    fn window_open(&self, state: &State, now: Instant) -> bool {
        // A locally closed connection repeats nothing, even before session cleanup closes us.
        state.maintaining
            && self.connection.close_reason().is_none()
            && state
                .last_release
                .is_some_and(|release| now.saturating_duration_since(release) < READVERTISE_WINDOW)
    }

    /// When the session task should next re-advertise, or `None` once the window has closed,
    /// replenishment has stopped, or no permit was ever released.
    pub(super) fn next_readvertise(&self, now: Instant) -> Option<Instant> {
        let state = self.state();
        if !self.window_open(&state, now) {
            return None;
        }
        let next = state
            .last_readvertise
            .map_or(now, |last| last + READVERTISE_PERIOD);
        let release = state.last_release?;
        (next.saturating_duration_since(release) < READVERTISE_WINDOW).then_some(next)
    }

    /// Wait for a permit release that may open or extend the re-advertise window.
    pub(super) async fn wait_released(&self) {
        self.released.notified().await;
    }

    pub(super) fn needs_idle(&self) -> bool {
        self.idle_deficit() > 0
    }

    pub(super) fn idle_deficit(&self) -> usize {
        let state = self.state();
        if !state.maintaining {
            return 0;
        }
        MAX_IDLE_VISITOR_CREDIT.saturating_sub(state.idle.len())
    }

    pub(super) fn budget(&self) -> Arc<Semaphore> {
        self.budget.clone()
    }

    pub(super) fn note_budget(&self, acquired: bool) {
        if let Some(observer) = &self.observer {
            observer(acquired);
        }
    }

    pub(super) fn offer_batch(&self, permits: Vec<OwnedSemaphorePermit>) {
        if permits.is_empty() {
            return;
        }
        let mut state = self.state();
        if !state.maintaining {
            return;
        }
        let room = MAX_IDLE_VISITOR_CREDIT.saturating_sub(state.idle.len());
        let take = permits.len().min(room);
        if take == 0 {
            return;
        }
        state.idle.extend(permits.into_iter().take(take));
        state.held += take;
        self.set_limit(&state);
        for _ in 0..take {
            self.gauges.available.inc();
        }
        drop(state);
        self.note_budget(true);
    }

    #[cfg(test)]
    pub(super) fn offer(&self, permit: OwnedSemaphorePermit) {
        self.offer_batch(vec![permit]);
    }

    /// Transfer one already-reserved permit to a handler. Irrevocable credit can outlive a
    /// finished QUIC stream while its handler retains capacity; try the budget once in that case.
    pub(super) fn assign(self: &Arc<Self>) -> Option<Arc<dyn StreamResource>> {
        let mut state = self.state();
        // Only the session task assigns, and it closes credits after its intake loop ends,
        // so no Visitor stream reaches a closed controller.
        if state.closed {
            return None;
        }
        let permit = if let Some(permit) = state.idle.pop() {
            self.gauges.available.dec();
            permit
        } else {
            match self.budget.clone().try_acquire_owned() {
                Ok(permit) => {
                    state.held += 1;
                    self.set_limit(&state);
                    permit
                }
                Err(_) => {
                    #[cfg(test)]
                    crate::capacity_benchmark::GUARD_RESETS
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    #[cfg(test)]
                    self.guard_rejections
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    drop(state);
                    self.gauges
                        .reject_unassigned(EndpointVisitorRejectReason::Saturated);
                    self.note_budget(false);
                    return None;
                }
            }
        };
        self.active.send_modify(|active| *active += 1);
        self.gauges.active.inc();
        Some(Arc::new(VisitorPermit {
            credits: self.clone(),
            _permit: permit,
        }))
    }

    /// Wait for actual application resource release, rather than transport FIN enqueueing.
    pub(super) async fn drained(&self) {
        let _ = self
            .active
            .subscribe()
            .wait_for(|active| *active == 0)
            .await;
    }

    /// `drain` ends idle maintenance while retaining intake and active/queued Visitor leases.
    /// Sealed placement alone cannot do this: a committed stream can still need its reserved
    /// permit.
    pub(super) fn stop_idle(&self) {
        self.release_idle(&mut self.state());
    }

    /// Placement withdrawal stops replenishment but keeps idle permits reserved: the Relay may
    /// still commit Visitors on credit it already holds until its withdrawal commit, which the
    /// Endpoint first observes as `204`. [`Self::stop_idle`] then releases them.
    pub(super) fn stop_replenishing(&self) {
        let mut state = self.state();
        state.ended = true;
        state.maintaining = false;
        self.idle_stopped.send_replace(true);
    }

    /// Keep idle credit while this connection hosts Visitors, and none while it does not. Has no
    /// effect once withdrawal, drain or close ended maintenance for good.
    #[cfg(test)]
    pub(super) fn follow_role(&self, visitor: bool) {
        let mut state = self.state();
        if state.ended || state.maintaining == visitor {
            return;
        }
        if visitor {
            state.maintaining = true;
            self.idle_stopped.send_replace(false);
        } else {
            self.drop_idle(&mut state);
        }
    }

    /// Wait until idle maintenance is stopped, or is running, as `stopped` says.
    pub(super) async fn idle_stopped(&self, stopped: bool) {
        let _ = self
            .idle_stopped
            .subscribe()
            .wait_for(|now| *now == stopped)
            .await;
    }

    fn release_idle(&self, state: &mut State) {
        state.ended = true;
        self.drop_idle(state);
    }

    fn drop_idle(&self, state: &mut State) {
        state.maintaining = false;
        state.held -= state.idle.len();
        // Lower the target before releasing actual capacity to another connection.
        self.set_limit(state);
        self.gauges
            .available
            .dec_by(crate::metrics::gauge_value(state.idle.len()));
        state.idle.clear();
        self.idle_stopped.send_replace(true);
    }

    pub(super) fn close(&self) {
        let mut state = self.state();
        state.closed = true;
        self.release_idle(&mut state);
    }

    #[cfg(test)]
    pub(super) fn counts(&self) -> (usize, usize) {
        let state = self.state();
        (state.held - state.idle.len(), state.idle.len())
    }
}

struct VisitorPermit {
    credits: Arc<VisitorCredits>,
    // Retained through both transport-handle drops, after before_drop lowers the limit.
    _permit: OwnedSemaphorePermit,
}

impl StreamResource for VisitorPermit {
    fn before_drop(&self) {
        let mut state = self.credits.state();
        state.held -= 1;
        self.credits.set_limit(&state);
    }
}

impl Drop for VisitorPermit {
    fn drop(&mut self) {
        self.credits.active.send_modify(|active| *active -= 1);
        self.credits.gauges.active.dec();
        // Both transport handles dropped before this resource.
        self.credits.released();
    }
}

/// Abort and connection-loss cleanup releases idle credit even while handlers retain the pool.
pub(super) struct CreditMaintenance(pub(super) Arc<VisitorCredits>);
impl Drop for CreditMaintenance {
    fn drop(&mut self) {
        self.0.close();
    }
}
