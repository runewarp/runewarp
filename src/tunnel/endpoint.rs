//! Endpoint side of a WebTransport Tunnel connection.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use tokio::io::BufReader;
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot, watch};
use tokio::time::{Instant, sleep_until, timeout_at};
use web_transport_quinn::{ClientError, Session};

use crate::RelayHostname;

use super::control::{
    ControlMessage, ControlRead, KIND_CONTROL, KIND_VISITOR_TCP, kind_prefix, read_control,
    read_varint,
};
use super::events::{RelayRuntimeGeneration, TunnelEventState};
use super::stream::{EndpointTunnelStream, TunnelStream, VisitorRecv, VisitorSend};
use super::{
    CLOSE_ORDERLY, CLOSE_PROTOCOL, OwnedTask, TUNNEL_PATH, TunnelError, TunnelTiming,
    close_connection,
};

type ControlReader = BufReader<VisitorRecv>;

/// Endpoint-owned Tunnel connection whose Relay passed the first-snapshot gate.
///
/// Establishment sends WebTransport CONNECT, opens the Tunnel control stream and waits for the
/// Relay's first valid snapshot, so a caller may offer availability as soon as it holds this
/// handle. A control stream that ends, resets or breaks the protocol, or a changed generation,
/// closes the connection with session code 1.
///
/// After the gate it keeps up to [`MAX_IDLE_VISITOR_CREDIT`](super::MAX_IDLE_VISITOR_CREDIT) idle credits reserved, each holding
/// one permit from the Endpoint-instance stream budget, and replenishes credit as permits become
/// available until `drain` releases idle capacity. After each permit release it re-advertises
/// already-backed stream credit for a bounded window (see `docs/protocol.md`, Saturation
/// recovery). Visitor streams are delivered by [`EndpointTunnel::accept_tunnel_stream`].
/// [`EndpointTunnel::withdrawal`] withdraws the connection from placement during graceful
/// Endpoint shutdown.
///
/// A candidate attempt ([`EndpointTunnel::establish_candidate`]) additionally requires the first
/// snapshot to name an expected generation. [`EndpointTunnel::replacement_hint`] reports the
/// replacement hint the Endpoint may act on.
///
/// Dropping the handle closes the connection immediately with session code 0.
pub struct EndpointTunnel {
    connection: quinn::Connection,
    session: Session,
    state: watch::Receiver<TunnelEventState>,
    hint: watch::Receiver<ReplacementHint>,
    assigned: mpsc::UnboundedReceiver<EndpointTunnelStream>,
    signals: Arc<Signals>,
    /// The control stream's send half. Held for the connection's lifetime: dropping it would FIN
    /// the control stream, which the Relay treats as a protocol error.
    control: Arc<Mutex<VisitorSend>>,
    _control_reader: OwnedTask,
    #[cfg(test)]
    contexts: Arc<super::datagrams::Contexts>,
    #[cfg(test)]
    _context_writer: OwnedTask,
    /// What the Relay acknowledged, on a connection joined under the Tunnel contract.
    #[cfg(test)]
    availability: watch::Sender<super::join::Availability>,
    credits: Arc<super::credit::VisitorCredits>,
    _session: OwnedTask,
    /// Held by a candidate until [`Self::release_credit`]; the session offers no credit before.
    credit_release: Option<oneshot::Sender<()>>,
}

/// Control-stream state the handle, its tasks and withdrawal share.
struct Signals {
    /// Published once the Relay's `drain` arrives.
    drain: watch::Sender<bool>,
    /// Set once the Endpoint decides to withdraw.
    withdrawing: AtomicBool,
    /// Set once `withdraw` has been written or is being written, so it is sent at most once.
    withdraw_sent: AtomicBool,
    /// Why the Endpoint closed the connection as a protocol error, if it did.
    protocol_error: OnceLock<&'static str>,
    /// Takes the acknowledgement of a new offer. A `joined` nobody waits for is a protocol error.
    #[cfg(test)]
    reoffer: std::sync::Mutex<Option<oneshot::Sender<super::join::Availability>>>,
}

impl EndpointTunnel {
    /// Open the WebTransport session and Tunnel control stream on an authenticated Tunnel
    /// connection to `relay_hostname`, wait for the Relay's first valid snapshot, then offer
    /// credit.
    ///
    /// `stream_budget` is the Endpoint-instance stream-handler budget shared by every Tunnel
    /// connection; each idle credit or active stream holds one permit until its Tunnel stream drops.
    pub async fn establish(
        connection: quinn::Connection,
        relay_hostname: &RelayHostname,
        stream_budget: Arc<Semaphore>,
    ) -> Result<Self, TunnelError> {
        Self::establish_with_timing(
            connection,
            relay_hostname,
            stream_budget,
            TunnelTiming::default(),
        )
        .await
    }

    /// Like [`Self::establish`] for a candidate connection: the first snapshot must name
    /// `expected_generation`. Any other generation closes the connection with session code 0
    /// before any credit and returns [`TunnelError::WrongGeneration`]. A candidate that passes
    /// offers no Visitor credit until [`Self::release_credit`].
    pub async fn establish_candidate(
        connection: quinn::Connection,
        relay_hostname: &RelayHostname,
        stream_budget: Arc<Semaphore>,
        expected_generation: RelayRuntimeGeneration,
    ) -> Result<Self, TunnelError> {
        Self::establish_internal(
            connection,
            relay_hostname,
            stream_budget,
            EstablishOptions {
                expected_generation: Some(expected_generation),
                ..EstablishOptions::default()
            },
        )
        .await
    }

    /// Production establishment reporting Endpoint-instance budget saturation to `observer`, with
    /// an optional candidate generation check.
    pub(crate) async fn establish_with_budget_observer(
        connection: quinn::Connection,
        relay_hostname: &RelayHostname,
        stream_budget: Arc<Semaphore>,
        observer: Arc<dyn Fn(bool) + Send + Sync>,
        credit_gauges: crate::metrics::CreditGauges,
        expected_generation: Option<RelayRuntimeGeneration>,
    ) -> Result<Self, TunnelError> {
        Self::establish_internal(
            connection,
            relay_hostname,
            stream_budget,
            EstablishOptions {
                budget_observer: Some(observer),
                credit_gauges,
                expected_generation,
                ..EstablishOptions::default()
            },
        )
        .await
    }

    pub(crate) async fn establish_with_timing(
        connection: quinn::Connection,
        relay_hostname: &RelayHostname,
        stream_budget: Arc<Semaphore>,
        timing: TunnelTiming,
    ) -> Result<Self, TunnelError> {
        Self::establish_internal(
            connection,
            relay_hostname,
            stream_budget,
            EstablishOptions {
                timing,
                ..EstablishOptions::default()
            },
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn establish_candidate_with_timing(
        connection: quinn::Connection,
        relay_hostname: &RelayHostname,
        stream_budget: Arc<Semaphore>,
        expected_generation: RelayRuntimeGeneration,
        timing: TunnelTiming,
    ) -> Result<Self, TunnelError> {
        Self::establish_internal(
            connection,
            relay_hostname,
            stream_budget,
            EstablishOptions {
                timing,
                expected_generation: Some(expected_generation),
                ..EstablishOptions::default()
            },
        )
        .await
    }

    /// Establish under the exact Tunnel contract: offer `offer` once the first snapshot is valid,
    /// and return only when the Relay acknowledges the join. `expected_generation` marks a
    /// candidate, as in [`Self::establish_candidate`].
    #[cfg(test)]
    pub(crate) async fn join_with_timing(
        connection: quinn::Connection,
        relay_hostname: &RelayHostname,
        stream_budget: Arc<Semaphore>,
        offer: super::join::Availability,
        expected_generation: Option<RelayRuntimeGeneration>,
        timing: TunnelTiming,
    ) -> Result<Self, TunnelError> {
        Self::establish_internal(
            connection,
            relay_hostname,
            stream_budget,
            EstablishOptions {
                timing,
                expected_generation,
                offer: Some(offer),
                ..EstablishOptions::default()
            },
        )
        .await
    }

    async fn establish_internal(
        connection: quinn::Connection,
        relay_hostname: &RelayHostname,
        stream_budget: Arc<Semaphore>,
        options: EstablishOptions,
    ) -> Result<Self, TunnelError> {
        let EstablishOptions {
            timing,
            budget_observer,
            credit_gauges,
            expected_generation,
            #[cfg(test)]
            offer,
        } = options;
        // One absolute window covers CONNECT, the control stream and the first snapshot.
        let deadline = Instant::now() + timing.initial_state_deadline;
        let opened = open_control(
            &connection,
            relay_hostname,
            #[cfg(test)]
            offer.is_some(),
        );
        let opened = within_establishment(&connection, deadline, opened).await?;
        #[cfg(test)]
        let (session, mut control, mut control_reader, mut initial) = opened;
        #[cfg(not(test))]
        let (session, control, control_reader, initial) = opened;
        // A candidate that reached another runtime, including the primary's, is not a failure of
        // the Relay; it closes cleanly before any credit exists.
        if expected_generation.is_some_and(|expected| expected != initial.relay_generation) {
            session.close(CLOSE_ORDERLY, b"unexpected relay generation");
            return Err(TunnelError::WrongGeneration);
        }
        #[cfg(test)]
        let availability = match offer {
            Some(offer) => {
                let join = request_join(
                    &session,
                    &mut control,
                    &mut control_reader,
                    &mut initial,
                    offer,
                );
                Some(within_establishment(&connection, deadline, join).await?)
            }
            None => None,
        };

        let signals = Arc::new(Signals {
            drain: watch::Sender::new(false),
            withdrawing: AtomicBool::new(false),
            withdraw_sent: AtomicBool::new(false),
            protocol_error: OnceLock::new(),
            #[cfg(test)]
            reoffer: std::sync::Mutex::new(None),
        });
        let (state_sender, state) = watch::channel(initial);
        let (hint_sender, hint) = watch::channel(ReplacementHint {
            generation: initial.hinted_replacement(),
        });
        #[cfg(test)]
        let contexts = super::datagrams::Contexts::endpoint(connection.clone(), session.clone());
        let control = Arc::new(Mutex::new(control));
        let control_task = OwnedTask::spawn(follow_control(
            control_reader,
            session.clone(),
            state_sender,
            hint_sender,
            signals.clone(),
            #[cfg(test)]
            contexts.clone(),
        ));
        #[cfg(test)]
        let context_writer = OwnedTask::spawn(write_contexts(control.clone(), contexts.clone()));

        // Intake never waits for handlers. Every queued stream owns a budget permit, which
        // bounds this queue by the Endpoint-instance budget despite its unbounded channel API.
        let (assigned_sender, assigned) = mpsc::unbounded_channel();
        let credits = super::credit::VisitorCredits::new(
            connection.clone(),
            stream_budget,
            budget_observer,
            credit_gauges,
        );
        // Only a Visitor host reserves credit. Calls and links need none.
        #[cfg(test)]
        if availability.is_some_and(|availability| !availability.visitor) {
            credits.stop_replenishing();
        }
        // A candidate offers no credit until it joins, so a rejected candidate never holds a
        // committed Visitor.
        let (credit_release, credit_released) = match expected_generation {
            Some(_) => {
                let (release, released) = oneshot::channel();
                (Some(release), Some(released))
            }
            None => (None, None),
        };
        let session_task = OwnedTask::spawn(run_intake(
            session.clone(),
            super::credit::CreditMaintenance(credits.clone()),
            signals.drain.subscribe(),
            assigned_sender,
            credit_released,
        ));

        #[cfg(test)]
        crate::capacity_benchmark::CONNECTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Self {
            connection,
            session,
            state,
            hint,
            assigned,
            signals,
            control,
            _control_reader: control_task,
            #[cfg(test)]
            contexts,
            #[cfg(test)]
            _context_writer: context_writer,
            #[cfg(test)]
            availability: watch::Sender::new(availability.unwrap_or_default()),
            credits,
            _session: session_task,
            credit_release,
        })
    }

    /// Start offering Visitor credit on a candidate connection. A no-op otherwise, or when
    /// already released.
    pub fn release_credit(&mut self) {
        if let Some(release) = self.credit_release.take() {
            let _ = release.send(());
        }
    }

    /// Wait for a Relay-opened Visitor stream on this connection's WebTransport session.
    ///
    /// Returns `None` once the connection closes or session intake ends. `drain` alone keeps the
    /// session alive so already-placed Visitors can finish.
    pub async fn accept_tunnel_stream(&mut self) -> Option<EndpointTunnelStream> {
        tokio::select! {
            stream = self.assigned.recv() => stream,
            _ = self.connection.closed() => None,
        }
    }

    /// Withdraw this connection from placement and close it.
    ///
    /// Idle Visitor credit replenishment stops at once, but offered credit stays reserved so
    /// Visitors the Relay commits before its withdrawal commit keep their permits. The returned
    /// future sends one `withdraw` on the control stream, unless `drain` already arrived, and waits
    /// for `drain`. Any `drain`, before or after `withdraw`, confirms the withdrawal: it is
    /// recorded at once (see [`Self::withdrawal_confirmed`]) and releases idle permits to the
    /// Endpoint-instance budget; the future then waits for local Visitor leases to drain, so final
    /// bytes already in flight reach their handlers. It always ends by closing the session with
    /// code 0; dropping it early leaves closing to the caller.
    pub fn withdrawal(&self) -> impl Future<Output = WithdrawalOutcome> + Send + 'static + use<> {
        self.credits.stop_replenishing();
        self.signals.withdrawing.store(true, Ordering::SeqCst);
        #[cfg(test)]
        self.contexts.seal();
        let connection = self.connection.clone();
        let session = self.session.clone();
        let credits = self.credits.clone();
        let signals = self.signals.clone();
        let control = self.control.clone();
        async move {
            let mut drain = signals.drain.subscribe();
            // A withdrawal decided after `drain` sends nothing: it is already confirmed.
            if !*drain.borrow() && !signals.withdraw_sent.swap(true, Ordering::SeqCst) {
                let line = ControlMessage::Withdraw.encode();
                let mut control = control.lock().await;
                // A failed write surfaces as connection loss or a protocol error below.
                tokio::select! {
                    _ = control.write_all(&line) => {}
                    _ = connection.closed() => {}
                }
            }
            let outcome = tokio::select! {
                biased;
                _ = drain.wait_for(|drained| *drained) => WithdrawalOutcome::Confirmed,
                _ = connection.closed() => {
                    if *signals.drain.borrow() {
                        WithdrawalOutcome::Confirmed
                    } else {
                        closed_outcome(&signals)
                    }
                }
            };
            if outcome == WithdrawalOutcome::Confirmed {
                credits.stop_idle();
                tokio::select! {
                    _ = credits.drained() => {}
                    _ = connection.closed() => {}
                }
            }
            session.close(CLOSE_ORDERLY, b"withdrawn");
            outcome
        }
    }

    /// Whether `drain` has confirmed a placement withdrawal, even if local Visitor leases are
    /// still draining.
    pub fn withdrawal_confirmed(&self) -> bool {
        self.signals.withdrawing.load(Ordering::SeqCst) && *self.signals.drain.borrow()
    }

    /// Whether `drain` has arrived.
    #[cfg(test)]
    pub(super) fn drained(&self) -> watch::Receiver<bool> {
        self.signals.drain.subscribe()
    }

    /// Close immediately when the Endpoint runtime stops.
    pub fn close(&self) {
        close_connection(&self.connection, CLOSE_ORDERLY, b"endpoint closing");
    }

    /// Runtime generation of the Relay this connection reached.
    pub fn relay_generation(&self) -> RelayRuntimeGeneration {
        self.state.borrow().relay_generation
    }

    /// Latest Relay snapshot.
    pub fn event_state(&self) -> watch::Receiver<TunnelEventState> {
        self.state.clone()
    }

    /// Replacement hint the Endpoint may act on for this connection.
    ///
    /// The sender drops when control-stream reading stops: after connection loss or a protocol
    /// error. `drain` keeps the last valid hint.
    pub fn replacement_hint(&self) -> watch::Receiver<ReplacementHint> {
        self.hint.clone()
    }

    /// Wait until the connection closes for any reason.
    pub fn closed(&self) -> impl Future<Output = quinn::ConnectionError> + Send + 'static + use<> {
        let connection = self.connection.clone();
        async move { connection.closed().await }
    }

    /// Write raw bytes on the control stream, for tests that break or extend the protocol.
    #[cfg(test)]
    pub(crate) async fn write_control_for_test(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.control
            .lock()
            .await
            .write_all(bytes)
            .await
            .map_err(std::io::Error::other)
    }

    /// Datagram contexts on this connection.
    #[cfg(test)]
    pub(crate) fn contexts(&self) -> Arc<super::datagrams::Contexts> {
        self.contexts.clone()
    }

    /// What the Relay acknowledged last: when this connection joined, or for its latest offer.
    #[cfg(test)]
    pub(crate) fn availability(&self) -> super::join::Availability {
        *self.availability.borrow()
    }

    /// Offer what this Endpoint hosts now, after a live change, and return what the Relay
    /// acknowledges. Roles it gains take placement only from then on; roles it drops leave at
    /// once. One offer at a time.
    #[cfg(test)]
    pub(crate) async fn reoffer(
        &self,
        offer: super::join::Availability,
    ) -> Result<super::join::Availability, TunnelError> {
        let (answer, answered) = oneshot::channel();
        *self
            .signals
            .reoffer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(answer);
        let line = super::join::encode_join(self.relay_generation(), offer);
        let written = self.control.lock().await.write_all(&line).await;
        written.map_err(|_| TunnelError::ControlStreamEnded)?;
        let effective = tokio::select! {
            effective = answered => effective.map_err(|_| TunnelError::ControlStreamEnded)?,
            error = self.connection.closed() => return Err(TunnelError::Transport(error)),
        };
        self.availability.send_replace(effective);
        Ok(effective)
    }

    #[cfg(test)]
    pub(crate) fn visitor_credit_counts(&self) -> (usize, usize) {
        self.credits.counts()
    }

    #[cfg(test)]
    pub(crate) fn readvertisements(&self) -> usize {
        self.credits
            .readvertisements
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn guard_rejections(&self) -> usize {
        self.credits
            .guard_rejections
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Observe task completion while retaining the handle, without aborting the observer on drop.
    #[cfg(test)]
    pub(crate) async fn session_observer_stopped_for_test(&mut self) {
        (&mut self._session.0)
            .await
            .expect("WebTransport session observer task");
    }
}

impl Drop for EndpointTunnel {
    fn drop(&mut self) {
        close_connection(&self.connection, CLOSE_ORDERLY, b"");
    }
}

/// Establishment knobs shared by production, candidate and test entry points.
#[derive(Default)]
struct EstablishOptions {
    timing: TunnelTiming,
    budget_observer: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    /// Endpoint-instance credit gauges; tests and library callers get detached ones.
    credit_gauges: crate::metrics::CreditGauges,
    /// Candidate attempts require the first snapshot to name this generation.
    expected_generation: Option<RelayRuntimeGeneration>,
    /// Require the Tunnel contract and join with this offer.
    #[cfg(test)]
    offer: Option<super::join::Availability>,
}

/// Run one establishment step until `deadline`, closing the connection if it fails.
async fn within_establishment<T>(
    connection: &quinn::Connection,
    deadline: Instant,
    step: impl Future<Output = Result<T, TunnelError>>,
) -> Result<T, TunnelError> {
    match timeout_at(deadline, step).await {
        Ok(Ok(done)) => Ok(done),
        Ok(Err(error)) => {
            if let Some(error) = connection.close_reason() {
                return Err(TunnelError::Transport(error));
            }
            let code = match error {
                TunnelError::Incompatible(_) | TunnelError::ControlStreamEnded => CLOSE_PROTOCOL,
                _ => CLOSE_ORDERLY,
            };
            close_connection(connection, code, b"tunnel establishment failed");
            Err(error)
        }
        Err(_) => {
            close_connection(connection, CLOSE_ORDERLY, b"tunnel establishment timed out");
            Err(TunnelError::InitialStateTimeout)
        }
    }
}

/// The replacement hint an Endpoint may act on for one connection.
///
/// `generation` is the latest snapshot's hint. It is `None` when the snapshot carries no hint or
/// the hint names this connection's own generation. A control stream never resubscribes, so a
/// control-stream failure closes the connection rather than interrupting the hint.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReplacementHint {
    pub generation: Option<RelayRuntimeGeneration>,
}

/// How placement withdrawal on one connection ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WithdrawalOutcome {
    /// The Relay sent `drain`: placement is sealed and its local work on the connection is done.
    Confirmed,
    /// Quiescence was not confirmed; active Visitors may have been terminated.
    Unconfirmed(UnconfirmedDrain),
    /// The control stream broke the protocol.
    ProtocolFailure(ProtocolFailure),
}

/// Why a withdrawal drain stayed unconfirmed. Ordinary network uncertainty, not a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnconfirmedDrain {
    /// The connection closed before `drain`, including Relay revocation and shutdown.
    ConnectionLost,
    /// The Endpoint-instance graceful-shutdown deadline expired.
    Deadline,
    /// Fast shutdown superseded the withdrawal.
    FastShutdown,
}

/// A Tunnel control protocol violation that ended a withdrawal. Only the Endpoint's own
/// judgment counts: no peer acts on a received close code, so a Relay close is connection loss.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolFailure {
    /// The Endpoint closed the connection because the Relay broke the control protocol.
    Relay(&'static str),
}

impl fmt::Display for UnconfirmedDrain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ConnectionLost => "connection-lost",
            Self::Deadline => "deadline",
            Self::FastShutdown => "fast-shutdown",
        })
    }
}

impl fmt::Display for ProtocolFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Relay(reason) => formatter.write_str(reason),
        }
    }
}

/// The outcome of a withdrawal whose connection closed before `drain`.
fn closed_outcome(signals: &Signals) -> WithdrawalOutcome {
    match signals.protocol_error.get() {
        Some(reason) => WithdrawalOutcome::ProtocolFailure(ProtocolFailure::Relay(reason)),
        None => WithdrawalOutcome::Unconfirmed(UnconfirmedDrain::ConnectionLost),
    }
}

/// Send CONNECT, open the control stream and read until the first valid snapshot. Unknown
/// message types before it are ignored and do not pass the gate.
async fn open_control(
    connection: &quinn::Connection,
    relay_hostname: &RelayHostname,
    #[cfg(test)] contract: bool,
) -> Result<(Session, VisitorSend, ControlReader, TunnelEventState), TunnelError> {
    let url = url::Url::parse(&format!("https://{relay_hostname}{TUNNEL_PATH}"))
        .map_err(|_| TunnelError::Incompatible("invalid-relay-hostname"))?;
    let request = web_transport_quinn::proto::ConnectRequest::new(url);
    #[cfg(test)]
    let request = if contract {
        request.with_protocol(super::join::TUNNEL_CONTRACT)
    } else {
        request
    };
    let session = Session::connect(connection.clone(), request)
        .await
        .map_err(connect_error)?;
    #[cfg(test)]
    if contract && session.protocol() != Some(super::join::TUNNEL_CONTRACT) {
        session.close(CLOSE_PROTOCOL, b"tunnel-contract");
        return Err(TunnelError::Incompatible("tunnel-contract"));
    }
    let (mut send, recv) = session
        .open_bi()
        .await
        .map_err(|error| TunnelError::Session(Box::new(error)))?;
    send.write_all(&kind_prefix(KIND_CONTROL))
        .await
        .map_err(|error| TunnelError::Session(Box::new(error)))?;
    let mut recv = BufReader::new(recv);
    let mut line = Vec::new();
    let (reason, error) = loop {
        match read_control(&mut recv, &mut line).await {
            ControlRead::Message(ControlMessage::Snapshot(state)) => {
                return Ok((session, send, recv, state));
            }
            ControlRead::Message(ControlMessage::Unknown) => {}
            #[cfg(test)]
            ControlRead::Message(
                ControlMessage::Context(_)
                | ControlMessage::Join { .. }
                | ControlMessage::Joined(_),
            ) => {
                let reason = "unexpected-control-message";
                break (reason, TunnelError::Incompatible(reason));
            }
            ControlRead::Message(ControlMessage::Drain | ControlMessage::Withdraw) => {
                let reason = "unexpected-control-message";
                break (reason, TunnelError::Incompatible(reason));
            }
            ControlRead::Invalid(error) => {
                break (error.as_str(), TunnelError::Incompatible(error.as_str()));
            }
            ControlRead::Ended | ControlRead::Failed => {
                break ("control-stream-ended", TunnelError::ControlStreamEnded);
            }
        }
    };
    // Closing here, before the session drops, keeps code 1 instead of the drop's 0.
    session.close(CLOSE_PROTOCOL, reason.as_bytes());
    Err(error)
}

/// Send `join` for the generation just read and wait for the Relay's acknowledgement, following
/// any snapshot that arrives first.
#[cfg(test)]
async fn request_join(
    session: &Session,
    control: &mut VisitorSend,
    recv: &mut ControlReader,
    state: &mut TunnelEventState,
    offer: super::join::Availability,
) -> Result<super::join::Availability, TunnelError> {
    let join = ControlMessage::Join {
        generation: state.relay_generation,
        offer,
    };
    control
        .write_all(&join.encode())
        .await
        .map_err(|_| TunnelError::ControlStreamEnded)?;
    let mut line = Vec::new();
    let reason = loop {
        match read_control(recv, &mut line).await {
            ControlRead::Message(ControlMessage::Joined(effective))
                if effective.intersect(offer) == effective =>
            {
                return Ok(effective);
            }
            ControlRead::Message(ControlMessage::Joined(_)) => break "joined-beyond-offer",
            ControlRead::Message(ControlMessage::Snapshot(snapshot))
                if snapshot.relay_generation == state.relay_generation =>
            {
                *state = snapshot;
            }
            ControlRead::Message(ControlMessage::Snapshot(_)) => break "generation-changed",
            ControlRead::Message(ControlMessage::Drain) => {
                // The Relay is going away, which is no protocol error.
                return Err(TunnelError::Session("relay drained before joining".into()));
            }
            ControlRead::Message(ControlMessage::Unknown) => {}
            ControlRead::Message(
                ControlMessage::Withdraw | ControlMessage::Context(_) | ControlMessage::Join { .. },
            ) => break "unexpected-control-message",
            ControlRead::Invalid(error) => break error.as_str(),
            ControlRead::Ended | ControlRead::Failed => {
                return Err(TunnelError::ControlStreamEnded);
            }
        }
    };
    session.close(CLOSE_PROTOCOL, reason.as_bytes());
    Err(TunnelError::Incompatible(reason))
}

fn connect_error(error: ClientError) -> TunnelError {
    match error {
        ClientError::HttpError(web_transport_quinn::ConnectError::ErrorStatus(response)) => {
            TunnelError::Rejected(response.status.as_u16())
        }
        ClientError::Connection(error) => TunnelError::Transport(error),
        error => TunnelError::Session(Box::new(error)),
    }
}

/// Read the control stream after the first snapshot: later snapshots, and `drain`. Any end,
/// reset or protocol violation closes the session with code 1.
async fn follow_control(
    mut recv: ControlReader,
    session: Session,
    state: watch::Sender<TunnelEventState>,
    hint: watch::Sender<ReplacementHint>,
    signals: Arc<Signals>,
    #[cfg(test)] contexts: Arc<super::datagrams::Contexts>,
) {
    let mut line = Vec::new();
    let reason = loop {
        match read_control(&mut recv, &mut line).await {
            ControlRead::Message(ControlMessage::Snapshot(snapshot)) => {
                if snapshot.relay_generation != state.borrow().relay_generation {
                    break "generation-changed";
                }
                state.send_if_modified(|current| std::mem::replace(current, snapshot) != snapshot);
                hint.send_if_modified(|hint| {
                    let generation = snapshot.hinted_replacement();
                    std::mem::replace(&mut hint.generation, generation) != generation
                });
            }
            ControlRead::Message(ControlMessage::Drain) => {
                // The Relay writes nothing after this, answers to link requests included.
                #[cfg(test)]
                contexts.seal();
                signals.drain.send_replace(true);
            }
            ControlRead::Message(ControlMessage::Withdraw) => break "unexpected-control-message",
            #[cfg(test)]
            ControlRead::Message(ControlMessage::Joined(effective)) => {
                let waiting = signals
                    .reoffer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                match waiting {
                    Some(answer) => {
                        let _ = answer.send(effective);
                    }
                    None => break "unexpected-control-message",
                }
            }
            #[cfg(test)]
            ControlRead::Message(ControlMessage::Join { .. }) => {
                break "unexpected-control-message";
            }
            #[cfg(test)]
            ControlRead::Message(ControlMessage::Context(message)) => {
                if let Err(reason) = contexts.receive(message) {
                    break reason;
                }
            }
            ControlRead::Message(ControlMessage::Unknown) => {}
            ControlRead::Invalid(error) => break error.as_str(),
            ControlRead::Ended | ControlRead::Failed => {
                // Connection loss is not the control stream's failure.
                if session.close_reason().is_some() {
                    return;
                }
                break "control-stream-ended";
            }
        }
    };
    let _ = signals.protocol_error.set(reason);
    session.close(CLOSE_PROTOCOL, reason.as_bytes());
}

/// Write queued context lines between whole `withdraw` writes. A failed write ends the control
/// stream, which the reader or the Relay turns into the connection's end.
#[cfg(test)]
async fn write_contexts(
    control: Arc<Mutex<VisitorSend>>,
    contexts: Arc<super::datagrams::Contexts>,
) {
    loop {
        let line = ControlMessage::Context(contexts.next_line().await).encode();
        if control.lock().await.write_all(&line).await.is_err() {
            return;
        }
    }
}

/// Offer credit and accept Relay-opened streams until the session ends, then close it.
///
/// Each accepted stream takes a permit at once and reads its kind on its own task, so intake
/// never waits on a peer. After `drain`, idle credit returns to the budget; once local leases
/// drain, the session closes with code 0.
async fn run_intake(
    session: Session,
    maintenance: super::credit::CreditMaintenance,
    mut drain: watch::Receiver<bool>,
    assigned: mpsc::UnboundedSender<EndpointTunnelStream>,
    credit_released: Option<oneshot::Receiver<()>>,
) {
    if let Some(released) = credit_released {
        let released = tokio::select! {
            released = released => released.is_ok(),
            _ = session.closed() => false,
        };
        if !released {
            session.close(CLOSE_ORDERLY, b"candidate not joined");
            return;
        }
    }
    // Retain a pending semaphore acquisition across arrivals to preserve queue fairness between
    // connections. Session intake never waits for a handler or budget permit.
    let credits = &maintenance.0;
    let mut draining = false;
    let mut idle_stopped = false;
    let acquisition = Some(credits.budget().acquire_owned());
    tokio::pin!(acquisition);
    // One timer serves every release's re-advertise window on this connection.
    let readvertise = sleep_until(Instant::now());
    tokio::pin!(readvertise);
    loop {
        let needs_idle = credits.needs_idle();
        if needs_idle && credits.budget().available_permits() == 0 {
            credits.note_budget(false);
        }
        let next_readvertise = credits.next_readvertise(Instant::now());
        if let Some(deadline) = next_readvertise
            && readvertise.deadline() != deadline
        {
            readvertise.as_mut().reset(deadline);
        }
        let (mut send, recv) = tokio::select! {
            stream = session.accept_bi() => match stream {
                Ok(stream) => stream,
                Err(_) => break,
            },
            _ = drain.wait_for(|drained| *drained), if !draining => {
                draining = true;
                // Drop even a pending acquisition so it retains no semaphore queue position or
                // reserved permit while this connection finishes Visitors.
                acquisition.set(None);
                credits.stop_idle();
                continue;
            }
            _ = credits.idle_stopped(), if !idle_stopped => {
                // Withdrawal or drain stopped idle maintenance. Drop even a pending acquisition
                // so it retains no semaphore queue position or permit.
                idle_stopped = true;
                acquisition.set(None);
                continue;
            }
            _ = credits.drained(), if draining => {
                // The Relay closes the whole Tunnel when it sees this close.
                session.close(CLOSE_ORDERLY, b"drained");
                break;
            }
            permit = async {
                acquisition.as_mut().as_pin_mut()
                    .expect("idle maintenance owns an acquisition").await
            }, if needs_idle => {
                match permit {
                    Ok(permit) => {
                        let deficit = credits.idle_deficit();
                        let mut batch = Vec::with_capacity(deficit.max(1));
                        batch.push(permit);
                        let budget = credits.budget();
                        while batch.len() < deficit {
                            match budget.clone().try_acquire_owned() {
                                Ok(extra) => batch.push(extra),
                                Err(_) => break,
                            }
                        }
                        credits.offer_batch(batch);
                    }
                    Err(_) => break,
                }
                acquisition.set(Some(credits.budget().acquire_owned()));
                continue;
            }
            () = &mut readvertise, if next_readvertise.is_some() => {
                credits.readvertise();
                continue;
            }
            () = credits.wait_released(), if next_readvertise.is_none() => continue,
        };
        let Some(permit) = credits.assign() else {
            let _ = send.reset(0);
            continue;
        };
        let stream = TunnelStream::new(recv, send, permit);
        tokio::spawn(dispatch_kind(
            stream,
            assigned.clone(),
            drain.clone(),
            session.clone(),
        ));
    }
    session.close(CLOSE_ORDERLY, b"");
}

/// Read one Relay-opened stream's kind and deliver a Visitor stream. Any other kind, and a kind
/// still missing at `drain`, drops the stream, which resets it and returns its permit.
async fn dispatch_kind(
    mut stream: EndpointTunnelStream,
    assigned: mpsc::UnboundedSender<EndpointTunnelStream>,
    mut drain: watch::Receiver<bool>,
    session: Session,
) {
    let kind = tokio::select! {
        // A kind that is already readable wins over `drain`, so a queued Visitor is delivered.
        biased;
        kind = read_varint(&mut stream) => kind,
        // A Visitor's kind precedes any Relay `drain`, which waits for the Relay's local work.
        _ = drain.wait_for(|drained| *drained) => return,
        _ = session.closed() => return,
    };
    if let Ok(KIND_VISITOR_TCP) = kind {
        let _ = assigned.send(stream);
    }
}
