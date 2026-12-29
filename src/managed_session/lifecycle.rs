//! One Managed-session connection lifecycle.
//!
//! Owns the absolute first-snapshot deadline, authenticated connection, SSE
//! parser, reconciliation queue, apply progress, state reporting, and timers.

use std::fmt;
use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use tracing::Instrument as _;

use super::adapter::{ApplyError, RoleAdapter};
use super::connection::{ConnectionError, ManagedSessionConnection};
use super::input::InputError;
use super::limits::{ManagedSessionLimitKind, ManagedSessionLimits};
use super::reconcile::{AppliedRevision, ConnectionApplied, QueuedSnapshot, SnapshotQueue};
use super::role::{EndpointSessionRole, ManagedSessionRole};
use super::session::ManagedSessionEvent;
use super::snapshot::{SnapshotEnvelope, SnapshotError, parse_snapshot_event};
use super::state::RoleState;
use super::timing::{FIRST_SNAPSHOT_DEADLINE, SessionDeadlines};
use super::tls::ControlTlsMaterial;
use crate::ControlAddress;
use crate::sse::{SseParseError, SseParseItem, SseParser};

#[derive(Debug)]
pub(super) enum ManagedSessionError {
    Connection(ConnectionError),
    Sse(SseParseError),
    Snapshot(SnapshotError),
    SilenceTimeout,
    FirstSnapshotTimeout,
    StateAcknowledgmentTimeout,
    InputLimit(InputError),
    StreamEnded,
}

impl fmt::Display for ManagedSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(error) => write!(formatter, "{error}"),
            Self::Sse(error) => write!(formatter, "{error}"),
            Self::Snapshot(error) => write!(formatter, "{error}"),
            Self::SilenceTimeout => {
                formatter.write_str("managed session timed out waiting for SSE bytes")
            }
            Self::FirstSnapshotTimeout => {
                formatter.write_str("managed session timed out waiting for the first snapshot")
            }
            Self::StateAcknowledgmentTimeout => {
                formatter.write_str("managed session timed out waiting for state acknowledgment")
            }
            Self::InputLimit(error) => write!(formatter, "{error}"),
            Self::StreamEnded => formatter.write_str("managed session SSE stream ended"),
        }
    }
}

impl std::error::Error for ManagedSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connection(error) => Some(error),
            Self::Sse(error) => Some(error),
            Self::Snapshot(error) => Some(error),
            Self::InputLimit(error) => Some(error),
            Self::SilenceTimeout
            | Self::FirstSnapshotTimeout
            | Self::StateAcknowledgmentTimeout
            | Self::StreamEnded => None,
        }
    }
}

pub(super) struct ConnectionRun {
    pub(super) result: Result<(), ManagedSessionError>,
    pub(super) received_valid_snapshot: bool,
}

pub(super) struct ConnectionLifecycle<I> {
    connection: ManagedSessionConnection,
    parser: SseParser,
    deadlines: SessionDeadlines,
    received_valid_snapshot: bool,
    connection_applied: ConnectionApplied,
    queue: SnapshotQueue<I>,
    report: ReportState,
    role_state: Option<Arc<dyn RoleState>>,
    limits: ManagedSessionLimits,
    role: ManagedSessionRole,
}

impl<I> ConnectionLifecycle<I> {
    pub(super) async fn connect(
        address: &ControlAddress,
        tls: &ControlTlsMaterial,
        role: ManagedSessionRole,
        limits: ManagedSessionLimits,
    ) -> Result<Self, ManagedSessionError> {
        let connection_started_at = Instant::now();
        let first_snapshot_deadline = connection_started_at + FIRST_SNAPSHOT_DEADLINE;
        let connection = tokio::time::timeout_at(
            first_snapshot_deadline,
            ManagedSessionConnection::connect(address, tls, role),
        )
        .await
        .map_err(|_| ManagedSessionError::FirstSnapshotTimeout)?
        .map_err(ManagedSessionError::Connection)?;

        Ok(Self {
            connection,
            parser: SseParser::new(limits.sse_limits()),
            deadlines: SessionDeadlines::new(connection_started_at),
            received_valid_snapshot: false,
            connection_applied: ConnectionApplied::new(),
            queue: SnapshotQueue::new(),
            report: ReportState::default(),
            role_state: None,
            limits,
            role,
        })
    }

    pub(super) async fn run<A, F, Fut>(
        mut self,
        adapter: &mut A,
        applied: &mut AppliedRevision,
        on_event: &mut F,
    ) -> ConnectionRun
    where
        A: RoleAdapter<Input = I>,
        F: FnMut(ManagedSessionEvent) -> Fut,
        Fut: Future<Output = ()>,
    {
        self.role_state = adapter.role_state();
        let result = self.run_state_machine(adapter, applied, on_event).await;
        ConnectionRun {
            result,
            received_valid_snapshot: self.received_valid_snapshot,
        }
    }

    async fn run_state_machine<A, F, Fut>(
        &mut self,
        adapter: &mut A,
        applied: &mut AppliedRevision,
        on_event: &mut F,
    ) -> Result<(), ManagedSessionError>
    where
        A: RoleAdapter<Input = I>,
        F: FnMut(ManagedSessionEvent) -> Fut,
        Fut: Future<Output = ()>,
    {
        loop {
            let mut no_apply = pending::<Result<(), ApplyError>>();
            let snapshot = match self
                .drive_until_transition::<A, _, _, _>(
                    ConnectionPhase::Idle,
                    Pin::new(&mut no_apply),
                    on_event,
                )
                .await?
            {
                ConnectionTransition::Apply(snapshot) => snapshot,
                ConnectionTransition::Applied(_) => unreachable!("idle phase cannot finish apply"),
            };

            let QueuedSnapshot {
                revision,
                change_seq,
                input,
            } = snapshot;
            on_event(ManagedSessionEvent::Applying {
                revision: revision.clone(),
            })
            .await;
            let span = crate::trace_export::TracedStage::new(tracing::info_span!(
                target: crate::trace_export::TARGET,
                parent: None,
                "managed.apply",
                runewarp.outcome = tracing::field::Empty,
                runewarp.role = match self.role {
                    ManagedSessionRole::Relay(_) => "relay",
                    ManagedSessionRole::Endpoint(_) => "endpoint",
                },
                runewarp.revision = tracing::field::display(&revision),
            ));
            let apply = adapter.apply(input);
            tokio::pin!(apply);
            let apply_result = match self
                .drive_until_transition::<A, _, _, _>(
                    ConnectionPhase::Applying,
                    apply.as_mut(),
                    on_event,
                )
                .await?
            {
                ConnectionTransition::Applied(result) => result,
                ConnectionTransition::Apply(_) => {
                    unreachable!("applying phase cannot start another apply")
                }
            };

            match apply_result {
                Ok(()) => {
                    span.finish("applied");
                    applied.set(revision.clone());
                    self.connection_applied.set(revision.clone(), change_seq);
                    on_event(ManagedSessionEvent::Applied {
                        revision: revision.clone(),
                    })
                    .await;
                    self.schedule_report(revision, change_seq, ConnectionPhase::Idle)
                        .await;
                }
                Err(error) => {
                    // Record ERROR first, so stopping during the callback cannot cancel the
                    // outcome. The held handle keeps the span open, so the rejection lines
                    // logged inside it carry its trace IDs.
                    let trace = span.span().clone();
                    span.fail("rejected");
                    trace.in_scope(|| {
                        tracing::warn!(error = %error, "managed session role input rejected");
                    });
                    trace
                        .in_scope(|| on_event(ManagedSessionEvent::Rejected { revision }))
                        .instrument(trace.clone())
                        .await;
                }
            }
            self.queue.finish_apply();
        }
    }

    async fn drive_until_transition<A, F, Fut, Apply>(
        &mut self,
        phase: ConnectionPhase,
        mut apply: Pin<&mut Apply>,
        on_event: &mut F,
    ) -> Result<ConnectionTransition<I>, ManagedSessionError>
    where
        A: RoleAdapter<Input = I>,
        F: FnMut(ManagedSessionEvent) -> Fut,
        Fut: Future<Output = ()>,
        Apply: Future<Output = Result<(), ApplyError>>,
    {
        loop {
            self.drive_report(phase).await;
            self.handle_timer()?;

            if phase == ConnectionPhase::Idle
                && let Some(pending) = self.queue.take_next()
            {
                if self
                    .connection_applied
                    .matches(&pending.revision, pending.change_seq)
                {
                    self.queue.finish_apply();
                    self.schedule_report(pending.revision, pending.change_seq, phase)
                        .await;
                    continue;
                }
                return Ok(ConnectionTransition::Apply(pending));
            }

            let wait = next_wait(&self.deadlines, Instant::now());
            let spacing_wait = if phase == ConnectionPhase::Idle {
                self.report.spacing_wait()
            } else {
                None
            };
            let refresh_wait = self
                .report
                .refresh_wait(self.role, self.limits.hosting_state_refresh_interval);
            let role_state = self.role_state.clone();
            tokio::select! {
                biased;
                result = apply.as_mut(), if phase == ConnectionPhase::Applying => {
                    return Ok(ConnectionTransition::Applied(result));
                }
                _ = tokio::time::sleep(wait) => {
                    self.handle_timer()?;
                }
                chunk = self.connection.next_chunk() => {
                    self.ingest_chunk::<A, _, _>(
                        chunk,
                        on_event,
                        phase == ConnectionPhase::Applying,
                    )
                    .await?;
                }
                result = wait_for_report(&mut self.report.in_flight) => {
                    self.report.in_flight = None;
                    self.on_report_finished(result, phase).await?;
                }
                _ = async {
                    if let Some(start_at) = spacing_wait {
                        tokio::time::sleep_until(start_at).await;
                    }
                }, if spacing_wait.is_some() => {}
                _ = async {
                    if let Some(refresh_at) = refresh_wait {
                        tokio::time::sleep_until(refresh_at).await;
                    }
                }, if refresh_wait.is_some() => {
                    self.report.pending = true;
                }
                _ = async {
                    if let Some(role_state) = &role_state {
                        role_state.changed().await;
                    }
                }, if role_state.is_some() => {
                    self.note_role_state_changed(phase).await;
                }
            }
        }
    }

    async fn ingest_chunk<A, F, Fut>(
        &mut self,
        chunk: Result<Option<bytes::Bytes>, ConnectionError>,
        on_event: &mut F,
        applying: bool,
    ) -> Result<(), ManagedSessionError>
    where
        A: RoleAdapter<Input = I>,
        F: FnMut(ManagedSessionEvent) -> Fut,
        Fut: Future<Output = ()>,
    {
        let Some(bytes) = chunk.map_err(ManagedSessionError::Connection)? else {
            return Err(ManagedSessionError::StreamEnded);
        };
        if bytes.is_empty() {
            return Ok(());
        }

        let now = Instant::now();
        self.deadlines.note_bytes(now);
        let items = self.parser.push(&bytes).map_err(|error| {
            if let SseParseError::LimitExceeded { limit, value, max } = error {
                log_limit_exceeded(limit.into(), value, max);
            }
            ManagedSessionError::Sse(error)
        })?;

        for item in items {
            match item {
                SseParseItem::Comment => {}
                SseParseItem::Event(event) => {
                    if event.event_type.is_none() && event.data.is_empty() {
                        continue;
                    }
                    let envelope = parse_snapshot_event(
                        event.event_type.as_deref(),
                        &event.data,
                        &self.limits,
                    )
                    .map_err(|error| {
                        if let SnapshotError::LimitExceeded { limit, value, max } = error {
                            log_limit_exceeded(limit, value, max);
                        }
                        ManagedSessionError::Snapshot(error)
                    })?;
                    let snapshot_received_at = Instant::now();
                    if !self.deadlines.try_note_valid_snapshot(snapshot_received_at) {
                        return Err(ManagedSessionError::FirstSnapshotTimeout);
                    }
                    if !self.received_valid_snapshot {
                        self.received_valid_snapshot = true;
                    }
                    on_event(ManagedSessionEvent::Snapshot {
                        revision: envelope.revision.clone(),
                    })
                    .await;
                    self.accept_envelope::<A, _, _>(envelope, on_event, applying)
                        .await?;
                }
            }
        }
        Ok(())
    }

    async fn accept_envelope<A, F, Fut>(
        &mut self,
        envelope: SnapshotEnvelope<'_>,
        on_event: &mut F,
        applying: bool,
    ) -> Result<(), ManagedSessionError>
    where
        A: RoleAdapter<Input = I>,
        F: FnMut(ManagedSessionEvent) -> Fut,
        Fut: Future<Output = ()>,
    {
        let SnapshotEnvelope { revision, input } = envelope;
        let input = match A::parse_input(input.get(), &self.limits) {
            Ok(input) => input,
            Err(error @ InputError::LimitExceeded { limit, value, max }) => {
                log_limit_exceeded(limit, value, max);
                return Err(ManagedSessionError::InputLimit(error));
            }
            Err(error) => {
                tracing::warn!(error = %error, "managed session role input invalid");
                on_event(ManagedSessionEvent::Rejected { revision }).await;
                return Ok(());
            }
        };

        let change_seq = match self.role {
            ManagedSessionRole::Relay(_) => A::input_change_seq(&input),
            ManagedSessionRole::Endpoint(_) => None,
        };
        if let Some(seq) = change_seq
            && let Some(reason) = self.check_change_seq_order(seq, &revision)
        {
            tracing::warn!(reason, "managed session relay change_seq rejected");
            on_event(ManagedSessionEvent::Rejected { revision }).await;
            return Ok(());
        }

        if !applying
            && !self.queue.has_pending()
            && self.connection_applied.matches(&revision, change_seq)
        {
            self.schedule_report(revision, change_seq, ConnectionPhase::Idle)
                .await;
            return Ok(());
        }

        let queued = QueuedSnapshot {
            revision,
            change_seq,
            input,
        };
        let superseded = if applying {
            self.queue.note_while_applying(queued)
        } else {
            self.queue.note_when_idle(queued)
        };
        if let Some(revision) = superseded {
            on_event(ManagedSessionEvent::Superseded { revision }).await;
        }
        Ok(())
    }

    /// Enforce monotonic `change_seq` ordering within one live connection against the latest
    /// completed, currently applying, and currently queued snapshots.
    fn check_change_seq_order(&self, seq: u64, revision: &str) -> Option<&'static str> {
        let anchors = [
            self.connection_applied
                .highest_change_seq()
                .map(|(s, r)| (r, Some(s))),
            self.queue.applying_meta(),
            self.queue.pending_meta(),
        ];
        for (anchor_revision, anchor_seq) in anchors.into_iter().flatten() {
            let Some(anchor_seq) = anchor_seq else {
                continue;
            };
            if seq < anchor_seq {
                return Some("change_seq regressed on live connection");
            }
            if seq == anchor_seq && revision != anchor_revision {
                return Some("change_seq reused with a different revision on live connection");
            }
        }
        None
    }

    fn handle_timer(&self) -> Result<(), ManagedSessionError> {
        let now = Instant::now();
        if self.deadlines.expired(now) {
            if !self.received_valid_snapshot && now >= self.deadlines.first_snapshot_deadline {
                return Err(ManagedSessionError::FirstSnapshotTimeout);
            }
            return Err(ManagedSessionError::SilenceTimeout);
        }
        Ok(())
    }

    /// Queue a state document for `(revision, completed_change_seq)`. It replaces any unsent one
    /// and starts once idle, no request is in flight, and the per-second spacing allows.
    async fn schedule_report(
        &mut self,
        revision: String,
        completed_change_seq: Option<u64>,
        phase: ConnectionPhase,
    ) {
        self.report.revision = Some(revision);
        self.report.completed_change_seq = completed_change_seq;
        self.report.pending = true;
        self.drive_report(phase).await;
    }

    /// Queue a state document for a role fact change. Before this connection reports a revision
    /// there is nothing to send; its first snapshot will report the full document. Starts are
    /// deferred while `phase == ConnectionPhase::Applying` so old revisions/sequences never pair
    /// with mid-apply role state.
    async fn note_role_state_changed(&mut self, phase: ConnectionPhase) {
        if self.report.revision.is_some() {
            self.report.pending = true;
            self.drive_report(phase).await;
        }
    }

    async fn drive_report(&mut self, phase: ConnectionPhase) {
        if phase != ConnectionPhase::Idle || self.report.in_flight.is_some() || !self.report.pending
        {
            return;
        }
        let Some(revision) = self.report.revision.clone() else {
            return;
        };
        let now = Instant::now();
        if self
            .report
            .next_start_at()
            .is_some_and(|start_at| now < start_at)
        {
            return;
        }
        self.report.pending = false;
        self.report.last_started = Some(now);
        let hosting_seq = match self.role {
            ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting) => {
                self.report.next_seq = self.report.next_seq.saturating_add(1);
                Some(self.report.next_seq)
            }
            ManagedSessionRole::Relay(_)
            | ManagedSessionRole::Endpoint(EndpointSessionRole::Caller) => None,
        };
        let completed_change_seq = match self.role {
            ManagedSessionRole::Relay(_) => self.report.completed_change_seq,
            ManagedSessionRole::Endpoint(_) => None,
        };
        let payload = ManagedSessionConnection::render_state_payload(
            &revision,
            completed_change_seq,
            hosting_seq,
            self.role_state.as_deref(),
        )
        .await;
        self.report.in_flight = Some(
            self.connection
                .begin_put_state_payload(payload, &self.limits),
        );
    }

    async fn on_report_finished(
        &mut self,
        result: Result<(), ConnectionError>,
        phase: ConnectionPhase,
    ) -> Result<(), ManagedSessionError> {
        match result {
            Ok(()) => {
                self.drive_report(phase).await;
                Ok(())
            }
            Err(ConnectionError::StateRequestTimeout | ConnectionError::StateResponseTimeout) => {
                Err(ManagedSessionError::StateAcknowledgmentTimeout)
            }
            Err(error) => Err(ManagedSessionError::Connection(error)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectionPhase {
    Idle,
    Applying,
}

enum ConnectionTransition<I> {
    Apply(QueuedSnapshot<I>),
    Applied(Result<(), ApplyError>),
}

type StateReportFuture = Pin<Box<dyn Future<Output = Result<(), ConnectionError>> + Send>>;

/// Minimum spacing between the starts of two state requests on one connection.
const STATE_REQUEST_SPACING: Duration = Duration::from_secs(1);

/// One in-flight state request and at most one pending document. A pending document is rendered
/// when it starts, so a newer change always replaces an unsent one.
#[derive(Default)]
struct ReportState {
    in_flight: Option<StateReportFuture>,
    pending: bool,
    /// Revision this connection last scheduled; every document reports it.
    revision: Option<String>,
    /// Ordered change sequence completed alongside `revision` on Relay sessions.
    completed_change_seq: Option<u64>,
    last_started: Option<Instant>,
    /// Per-connection monotonic sequence number for hosting Endpoint state reports.
    next_seq: u64,
}

impl ReportState {
    fn next_start_at(&self) -> Option<Instant> {
        self.last_started
            .map(|started| started + STATE_REQUEST_SPACING)
    }

    /// When a pending document waits only for request spacing, the instant it may start.
    fn spacing_wait(&self) -> Option<Instant> {
        (self.pending && self.in_flight.is_none() && self.revision.is_some())
            .then(|| self.next_start_at())
            .flatten()
    }

    /// When a hosting session has reported a revision and is idle, the instant to re-report
    /// its full state document. Never runs on Relay or Caller sessions.
    fn refresh_wait(&self, role: ManagedSessionRole, interval: Duration) -> Option<Instant> {
        if role != ManagedSessionRole::Endpoint(EndpointSessionRole::Hosting) {
            return None;
        }
        if self.pending || self.in_flight.is_some() || self.revision.is_none() {
            return None;
        }
        self.last_started.map(|started| started + interval)
    }
}

async fn wait_for_report(report: &mut Option<StateReportFuture>) -> Result<(), ConnectionError> {
    match report {
        Some(report) => report.await,
        None => pending().await,
    }
}

fn next_wait(deadlines: &SessionDeadlines, now: Instant) -> Duration {
    let wait = deadlines.next_deadline().saturating_duration_since(now);
    if wait.is_zero() {
        Duration::from_millis(1)
    } else {
        wait
    }
}

fn log_limit_exceeded(limit: ManagedSessionLimitKind, value: usize, max: usize) {
    tracing::warn!(
        limit = limit.as_str(),
        value,
        max,
        "managed session input limit exceeded"
    );
}
