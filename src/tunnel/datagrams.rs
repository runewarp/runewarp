//! Private datagrams on one Tunnel connection, beside its Visitor streams.
//!
//! Both peers hold one [`Contexts`] per connection. The Relay offers a context on the Tunnel
//! control stream and the Endpoint answers it once. From then on each side sends whole opaque
//! packets on it until either closes it. Nothing here waits on datagrams: what cannot go out or
//! be handed over at once drops and is counted, so streams and control never queue behind it.
//!
//! One dispatcher task reads every datagram on the connection, and one pacer limits everything
//! the connection sends. On the Relay the dispatcher passes each link packet straight to the
//! link's other connection, changing only its context ID. [`links`] sets those links up.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::{Instant, timeout_at};
use web_transport_quinn::{Session, SessionError, WebTransportError};

use super::config::DATAGRAM_SEND_BUFFER;
use super::context::{
    CONTEXT_OVERHEAD, ContextMessage, FIRST_CONTEXT, LINK_PACKET, LinkRefusal, MAX_CONTEXT,
    decode_datagram, encode_datagram,
};
use super::pacer::{DatagramPacer, PathEstimate};
use super::relay::VisitorWork;
use crate::EndpointIdentity;

mod links;

pub(crate) use links::{HostLeg, LINK_SETUP_BUDGET, LinkRequest};

/// Contexts one connection holds at once for links its Endpoint hosts, including those whose last
/// control line is unwritten. It bounds the control lines and unanswered offers either peer keeps.
const MAX_HOSTED: usize = 1024;

/// Packets queued for one context's reader.
const INBOUND_PACKETS: usize = 64;

/// The Relay tells a sender at most this often, per context, that its packets no longer fit.
const NOTICE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Wire bytes around an encoded datagram: the session ID, the frame type and its length. Charged
/// to the pacer so that many tiny packets cannot outrun it.
const FRAME_OVERHEAD: usize = 4;

/// Why a datagram was dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DatagramDrop {
    /// Sending: larger than the connection carries whole now. There is no fragmentation.
    Oversized,
    /// Sending: over the paced rate, or the send buffer is full.
    Excess,
    /// Sending: the context or the connection has ended. Receiving: the context ID was skipped,
    /// refused or closed.
    Retired,
    /// Receiving: another session, or no valid context ID.
    Malformed,
    /// Receiving: a context ID that was never announced.
    Unknown,
    /// Receiving: the context is offered but not yet accepted.
    Pending,
    /// Receiving: the context's reader is behind.
    Overrun,
}

const DROP_REASONS: usize = DatagramDrop::Overrun as usize + 1;

/// Why a context did not open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OpenContextError {
    /// Placement is sealed or withdrawn, or the connection ended.
    Closed,
    /// The connection has issued its last context ID. Only a new connection has more.
    Exhausted,
    /// The connection holds its maximum number of contexts.
    Busy,
    /// The peer refused.
    Rejected(LinkRefusal),
    /// The peer did not answer before the deadline.
    TimedOut,
}

impl OpenContextError {
    /// What the caller of the link learns.
    pub(crate) fn refusal(self) -> LinkRefusal {
        match self {
            Self::Closed | Self::Exhausted => LinkRefusal::Unavailable,
            Self::Busy => LinkRefusal::Busy,
            Self::Rejected(refusal) => refusal,
            Self::TimedOut => LinkRefusal::Timeout,
        }
    }
}

/// Which peer this is. Only the Relay issues context IDs.
enum Role {
    Relay {
        /// Counts contexts as placed work, so `drain` waits for them as it does for Visitors.
        placed_work: Arc<watch::Sender<usize>>,
    },
    Endpoint,
}

/// Every datagram context on one Tunnel connection.
pub(crate) struct Contexts {
    role: Role,
    connection: quinn::Connection,
    session: Session,
    table: Mutex<Table>,
    lines_ready: Notify,
    /// An offer arrived at the Endpoint, or a link request at the Relay.
    arrived: Notify,
    exhausted: watch::Sender<bool>,
    /// Shared by every context, so one busy context cannot spend more than the connection may.
    /// `None` only for an unpaced baseline.
    pacer: Mutex<Option<DatagramPacer>>,
    /// Lowers [`Self::max_packet`] below what the path carries, to reach a size limit at will.
    packet_limit: AtomicUsize,
    /// Loses every packet above this size after it was sent, as a path that shrank silently does.
    discard_above: AtomicUsize,
    /// A narrow, lossy path after every send, if a test set one.
    constrained: Mutex<Option<ConstrainedPath>>,
    drops: [AtomicU64; DROP_REASONS],
}

/// A path that carries `rate` bytes a second with `burst` bytes of headroom and loses every
/// `lose_every`th packet, or none if it is zero. What exceeds the rate is lost, as a full queue
/// at a bottleneck loses it. Nothing about it is random, so a run can be repeated.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PathConstraint {
    pub(crate) rate: u64,
    pub(crate) burst: u64,
    pub(crate) lose_every: u64,
}

struct ConstrainedPath {
    constraint: PathConstraint,
    tokens: f64,
    refilled: Instant,
    packets: u64,
    lost: u64,
}

impl ConstrainedPath {
    fn new(constraint: PathConstraint) -> Self {
        Self {
            constraint,
            tokens: constraint.burst as f64,
            refilled: Instant::now(),
            packets: 0,
            lost: 0,
        }
    }

    /// Whether a packet of `length` bytes gets through now.
    fn carries(&mut self, now: Instant, length: usize) -> bool {
        let PathConstraint {
            rate,
            burst,
            lose_every,
        } = self.constraint;
        let elapsed = now.saturating_duration_since(self.refilled).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate as f64).min(burst as f64);
        self.refilled = now;
        self.packets += 1;
        let lost = lose_every > 0 && self.packets.is_multiple_of(lose_every);
        if lost || self.tokens < length as f64 {
            self.lost += 1;
            return false;
        }
        self.tokens -= length as f64;
        true
    }
}

struct Table {
    /// The highest ID issued or announced. IDs at or below it are never used again.
    high_water: u64,
    entries: HashMap<u64, Entry>,
    /// Control lines not yet handed to the writer, in announcement order.
    outbox: VecDeque<ContextMessage>,
    /// Endpoint: offers nobody has taken yet, each with its caller.
    offered: VecDeque<(u64, EndpointIdentity)>,
    requests: links::Requests,
    /// Relay: an offer timed out when the peer had sent this many frames.
    suspect_since: Option<u64>,
    /// No context becomes live from now on.
    sealed: bool,
    ended: bool,
}

struct Entry {
    leg: Leg,
    phase: Phase,
    _work: Option<VisitorWork>,
}

/// Which end of a link a connection carries. One connection can carry both, for different links.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Leg {
    Caller,
    Host,
}

enum Phase {
    /// Offered and unanswered. The Relay tells its waiting open.
    Pending(Option<oneshot::Sender<Result<(), OpenContextError>>>),
    /// Relay: the Endpoint accepted and nothing is delivered yet.
    Accepted,
    Live(Delivery),
    /// Retired here, with its last control line still to be written.
    Retired,
}

/// Where packets that arrive on a live context go.
enum Delivery {
    /// To the context's own reader.
    Reader(Reader),
    /// Relay: out on the link's other connection.
    Forward(links::Route),
}

/// A context's own end on an Endpoint.
struct Reader {
    inbound: mpsc::Sender<Bytes>,
    /// Woken when a packet on the context was too large: here, or for the Relay's other leg.
    undersized: Arc<Notify>,
}

/// What a context's owner keeps of its [`Reader`].
struct Inbox {
    packets: mpsc::Receiver<Bytes>,
    undersized: Arc<Notify>,
}

impl Reader {
    fn pair() -> (Delivery, Inbox) {
        let (inbound, packets) = mpsc::channel(INBOUND_PACKETS);
        let undersized = Arc::new(Notify::new());
        let reader = Self {
            inbound,
            undersized: undersized.clone(),
        };
        (
            Delivery::Reader(reader),
            Inbox {
                packets,
                undersized,
            },
        )
    }
}

impl Inbox {
    /// Build the context only once no lock is held: dropping it takes the table's.
    fn into_context(self, id: u64, contexts: Arc<Contexts>) -> DatagramContext {
        DatagramContext {
            id,
            packets: self.packets,
            undersized: self.undersized,
            contexts,
        }
    }
}

impl Phase {
    /// Tell a waiting open, if there is one, why it failed. Returns the route of a link whose
    /// other leg must end too.
    fn end(self, error: OpenContextError) -> Option<links::Route> {
        match self {
            Self::Pending(Some(answer)) => {
                let _ = answer.send(Err(error));
                None
            }
            Self::Live(Delivery::Forward(route)) => Some(route),
            _ => None,
        }
    }
}

impl Table {
    fn is_live(&self, id: u64) -> bool {
        matches!(
            self.entries.get(&id),
            Some(Entry {
                phase: Phase::Live(_),
                ..
            })
        )
    }

    /// Wake the owner of `id`, if this side holds its reader, because a packet was too large.
    fn note_undersized(&self, id: u64) {
        if let Some(Entry {
            phase: Phase::Live(Delivery::Reader(reader)),
            ..
        }) = self.entries.get(&id)
        {
            reader.undersized.notify_one();
        }
    }

    /// Contexts held for one end of links.
    fn held(&self, leg: Leg) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.leg == leg)
            .count()
    }

    /// End `id` here and queue its last control line, unless it already ended. `refusal` answers
    /// an offer that was still open.
    #[must_use = "the link's other leg must end too"]
    fn retire(&mut self, id: u64, role: &Role, refusal: LinkRefusal) -> Option<links::Route> {
        let entry = self.entries.get_mut(&id)?;
        let answered = match &entry.phase {
            Phase::Pending(_) => false,
            Phase::Accepted | Phase::Live(_) => true,
            Phase::Retired => return None,
        };
        let route =
            std::mem::replace(&mut entry.phase, Phase::Retired).end(OpenContextError::Closed);
        self.offered.retain(|(offered, _)| *offered != id);
        // An offer the writer has not taken leaves nothing behind but a skipped ID, so a blocked
        // control stream does not collect expired offers. The last ID still goes out: it is what
        // tells the Endpoint that the connection is exhausted.
        if let Some(unwritten) = self.outbox.iter().position(
            |queued| matches!(queued, ContextMessage::Offer { context, .. } if *context == id),
        ) && id != MAX_CONTEXT
        {
            self.outbox.remove(unwritten);
            self.entries.remove(&id);
            return route;
        }
        self.outbox.push_back(match role {
            Role::Endpoint if !answered => ContextMessage::Reject {
                context: id,
                reason: refusal,
            },
            _ => ContextMessage::Close { context: id },
        });
        route
    }
}

impl Contexts {
    pub(super) fn relay(
        connection: quinn::Connection,
        session: Session,
        placed_work: Arc<watch::Sender<usize>>,
    ) -> Arc<Self> {
        Self::start(Role::Relay { placed_work }, connection, session)
    }

    pub(super) fn endpoint(connection: quinn::Connection, session: Session) -> Arc<Self> {
        Self::start(Role::Endpoint, connection, session)
    }

    fn start(role: Role, connection: quinn::Connection, session: Session) -> Arc<Self> {
        let contexts = Arc::new(Self {
            role,
            connection,
            session,
            table: Mutex::new(Table {
                high_water: FIRST_CONTEXT - 1,
                entries: HashMap::new(),
                outbox: VecDeque::new(),
                offered: VecDeque::new(),
                requests: links::Requests::default(),
                suspect_since: None,
                sealed: false,
                ended: false,
            }),
            lines_ready: Notify::new(),
            arrived: Notify::new(),
            exhausted: watch::Sender::new(false),
            pacer: Mutex::new(Some(DatagramPacer::new(Instant::now()))),
            packet_limit: AtomicUsize::new(usize::MAX),
            discard_above: AtomicUsize::new(usize::MAX),
            constrained: Mutex::new(None),
            drops: Default::default(),
        });
        // Not an owned task: it ends with the connection, which every Tunnel handle closes on
        // drop, and must outlive the handle to end the contexts others still hold.
        tokio::spawn(contexts.clone().dispatch());
        contexts
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolve once the connection has used its last context or request ID, so only a replacement
    /// connection can open more.
    pub(crate) async fn exhausted(&self) {
        // The sender lives as long as `self`.
        let _ = self.exhausted.subscribe().wait_for(|spent| *spent).await;
    }

    /// The largest packet one datagram carries whole now. Zero without datagram support.
    pub(crate) fn max_packet(&self) -> usize {
        self.session
            .max_datagram_size()
            .saturating_sub(CONTEXT_OVERHEAD)
            .min(self.packet_limit.load(Ordering::Relaxed))
    }

    /// Carry no packet above `bytes` from now on, as after the path shrank.
    pub(crate) fn limit_packets(&self, bytes: usize) {
        self.packet_limit.store(bytes, Ordering::Relaxed);
    }

    /// Lose every packet above `bytes` from now on without telling anyone, as a path does that
    /// shrank after the last size check.
    pub(crate) fn discard_above(&self, bytes: usize) {
        self.discard_above.store(bytes, Ordering::Relaxed);
    }

    /// Put a narrow, lossy path after every send from now on, or none.
    pub(crate) fn constrain(&self, constraint: Option<PathConstraint>) {
        *self
            .constrained
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = constraint.map(ConstrainedPath::new);
    }

    /// Packets offered to the constrained path so far, and how many it lost.
    pub(crate) fn constrained_tally(&self) -> (u64, u64) {
        self.constrained
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or((0, 0), |path| (path.packets, path.lost))
    }

    /// Send at any rate, to measure what pacing prevents.
    pub(crate) fn stop_pacing(&self) {
        *self.pacer.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Jump the Relay's ID allocation forward, to reach the end of the namespace.
    pub(crate) fn spend_ids_through(&self, id: u64) {
        self.table().high_water = id;
        self.note_exhaustion(id);
    }

    fn note_exhaustion(&self, id: u64) {
        if id == MAX_CONTEXT {
            self.exhausted.send_replace(true);
        }
    }

    /// Relay: offer the next context to this Endpoint as `caller`'s link and wait until `deadline`
    /// for the Endpoint to accept it. Giving up, including by dropping this future, retires the ID.
    pub(crate) async fn offer(
        self: &Arc<Self>,
        caller: &EndpointIdentity,
        deadline: Instant,
    ) -> Result<HostLeg, OpenContextError> {
        let (answer, answered) = oneshot::channel();
        let leg = self.announce(caller, answer)?;
        match timeout_at(deadline, answered).await {
            Ok(Ok(Ok(()))) => Ok(leg),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => Err(OpenContextError::Closed),
            Err(_) => Err(OpenContextError::TimedOut),
        }
    }

    /// Allocate an ID and queue its offer under one lock, so announcements go out in ID order.
    fn announce(
        self: &Arc<Self>,
        caller: &EndpointIdentity,
        answer: oneshot::Sender<Result<(), OpenContextError>>,
    ) -> Result<HostLeg, OpenContextError> {
        let Role::Relay { placed_work } = &self.role else {
            return Err(OpenContextError::Closed);
        };
        let mut table = self.table();
        if table.sealed {
            return Err(OpenContextError::Closed);
        }
        if table.high_water == MAX_CONTEXT {
            return Err(OpenContextError::Exhausted);
        }
        if table.held(Leg::Host) == MAX_HOSTED {
            return Err(OpenContextError::Busy);
        }
        let id = self.next_id(&mut table);
        table.entries.insert(
            id,
            Entry {
                leg: Leg::Host,
                phase: Phase::Pending(Some(answer)),
                _work: Some(VisitorWork::start(placed_work)),
            },
        );
        table.outbox.push_back(ContextMessage::Offer {
            context: id,
            caller: caller.clone(),
        });
        drop(table);
        self.lines_ready.notify_one();
        Ok(HostLeg::new(id, self.clone()))
    }

    /// Relay: spend the next context ID. The caller checked that one is left, and announces it
    /// under the same lock.
    fn next_id(&self, table: &mut Table) -> u64 {
        table.high_water += 1;
        self.note_exhaustion(table.high_water);
        table.high_water
    }

    /// Endpoint: the next offer to answer, or `None` once the connection ended.
    pub(crate) async fn next_offer(self: &Arc<Self>) -> Option<ContextOffer> {
        loop {
            {
                let mut table = self.table();
                if let Some((id, caller)) = table.offered.pop_front() {
                    return Some(ContextOffer {
                        id,
                        caller,
                        contexts: self.clone(),
                        accepted: false,
                    });
                }
                if table.ended {
                    return None;
                }
            }
            self.arrived.notified().await;
        }
    }

    /// The next control line for the peer. Cancellation never loses a line.
    pub(super) async fn next_line(&self) -> ContextMessage {
        loop {
            if let Some(message) = self.take_line() {
                return message;
            }
            self.lines_ready.notified().await;
        }
    }

    fn take_line(&self) -> Option<ContextMessage> {
        let mut table = self.table();
        let message = table.outbox.pop_front()?;
        // The last line for a context or a request frees its place.
        match &message {
            ContextMessage::Reject { context, .. } | ContextMessage::Close { context } => {
                table.entries.remove(context);
            }
            ContextMessage::Failed { request, .. } => table.requests.free(*request),
            ContextMessage::TooSmall { context } => {
                if let Some(Entry {
                    phase: Phase::Live(Delivery::Forward(route)),
                    ..
                }) = table.entries.get_mut(context)
                {
                    route.notice_written();
                }
            }
            _ => {}
        }
        Some(message)
    }

    /// A link or context message from the peer. An error breaks the control protocol. Answers,
    /// cancels and closes for something that already ended arrive in ordinary races, so they
    /// change nothing.
    pub(super) fn receive(self: &Arc<Self>, message: ContextMessage) -> Result<(), &'static str> {
        match (&self.role, message) {
            (Role::Endpoint, ContextMessage::Offer { context, caller }) => {
                self.receive_offer(context, caller)
            }
            (Role::Relay { .. }, ContextMessage::Accept { context }) => {
                let mut table = self.table();
                if context > table.high_water {
                    return Err("unknown-context");
                }
                if let Some(entry) = table.entries.get_mut(&context)
                    && let Phase::Pending(answer) = &mut entry.phase
                    && let Some(answer) = answer.take()
                {
                    entry.phase = Phase::Accepted;
                    let _ = answer.send(Ok(()));
                }
                Ok(())
            }
            (Role::Relay { .. }, ContextMessage::Reject { context, reason }) => {
                self.receive_end(context, reason)
            }
            (_, ContextMessage::Close { context }) => {
                self.receive_end(context, LinkRefusal::Unavailable)
            }
            (
                Role::Relay { placed_work },
                ContextMessage::Open {
                    request,
                    target,
                    timeout_ms,
                },
            ) => self.receive_open(request, target, timeout_ms, placed_work),
            (Role::Relay { .. }, ContextMessage::Cancel { request }) => {
                self.receive_cancel(request)
            }
            (Role::Endpoint, ContextMessage::Opened { request, context }) => {
                self.receive_opened(request, context)
            }
            (Role::Endpoint, ContextMessage::Failed { request, reason }) => {
                self.receive_failed(request, reason)
            }
            (Role::Endpoint, ContextMessage::TooSmall { context }) => {
                let table = self.table();
                if context > table.high_water {
                    return Err("unknown-context");
                }
                // A notice for a context that ended since is an ordinary race.
                table.note_undersized(context);
                Ok(())
            }
            _ => Err("unexpected-control-message"),
        }
    }

    fn receive_offer(&self, id: u64, caller: EndpointIdentity) -> Result<(), &'static str> {
        let mut table = self.table();
        self.spend_announced(&mut table, id)?;
        // An honest Relay counts the same contexts, so it never gets here.
        if table.held(Leg::Host) == MAX_HOSTED {
            return Err("too-many-contexts");
        }
        if table.ended {
            return Ok(());
        }
        let phase = if table.sealed {
            table.outbox.push_back(ContextMessage::Reject {
                context: id,
                reason: LinkRefusal::Unavailable,
            });
            self.lines_ready.notify_one();
            Phase::Retired
        } else {
            table.offered.push_back((id, caller));
            self.arrived.notify_one();
            Phase::Pending(None)
        };
        table.entries.insert(
            id,
            Entry {
                leg: Leg::Host,
                phase,
                _work: None,
            },
        );
        Ok(())
    }

    /// Endpoint: `id` is spent whatever becomes of it: accepted, refused or too late.
    fn spend_announced(&self, table: &mut Table, id: u64) -> Result<(), &'static str> {
        if id <= table.high_water {
            return Err("context-reused");
        }
        table.high_water = id;
        self.note_exhaustion(id);
        Ok(())
    }

    /// The peer is done with `id`.
    fn receive_end(&self, id: u64, refusal: LinkRefusal) -> Result<(), &'static str> {
        let mut table = self.table();
        if id > table.high_water {
            return Err("unknown-context");
        }
        // Nothing queued for it matters any more.
        table.outbox.retain(|queued| queued.context() != Some(id));
        table.offered.retain(|(offered, _)| *offered != id);
        let route = table
            .entries
            .remove(&id)
            .and_then(|entry| entry.phase.end(OpenContextError::Rejected(refusal)));
        drop(table);
        route.into_iter().for_each(links::Route::retire);
        Ok(())
    }

    /// End `id` here and queue its last control line, unless it already ended. A link ends on
    /// both its connections before this returns.
    fn retire(&self, id: u64, refusal: LinkRefusal) {
        let route = self.table().retire(id, &self.role, refusal);
        self.lines_ready.notify_one();
        route.into_iter().for_each(links::Route::retire);
    }

    /// Let nothing become live from now on, and refuse every unanswered offer and request.
    /// Contexts that already are live keep running.
    pub(super) fn seal(&self) {
        let mut table = self.table();
        table.sealed = true;
        let unopened: Vec<u64> = table
            .entries
            .iter()
            .filter(|(_, entry)| matches!(entry.phase, Phase::Pending(_) | Phase::Accepted))
            .map(|(id, _)| *id)
            .collect();
        for id in unopened {
            // A context that never opened has no other leg.
            let _ = table.retire(id, &self.role, LinkRefusal::Unavailable);
        }
        table.refuse_requests(&self.role);
        drop(table);
        self.lines_ready.notify_one();
    }

    /// The connection ended, and every context with it.
    fn end(&self) {
        let mut table = self.table();
        table.sealed = true;
        table.ended = true;
        let routes: Vec<_> = table
            .entries
            .drain()
            .filter_map(|(_, entry)| entry.phase.end(OpenContextError::Closed))
            .collect();
        table.outbox.clear();
        table.offered.clear();
        table.requests.clear();
        drop(table);
        self.arrived.notify_one();
        routes.into_iter().for_each(links::Route::retire);
    }

    /// The underlying connection's counters, to measure what its links cost.
    pub(crate) fn connection_stats(&self) -> quinn::ConnectionStats {
        self.connection.stats()
    }

    /// Datagrams dropped so far for `reason`.
    pub(crate) fn dropped(&self, reason: DatagramDrop) -> u64 {
        self.drops[reason as usize].load(Ordering::Relaxed)
    }

    fn drop_for(&self, reason: DatagramDrop) -> DatagramDrop {
        self.drops[reason as usize].fetch_add(1, Ordering::Relaxed);
        reason
    }

    /// Read every datagram on the connection until it ends.
    async fn dispatch(self: Arc<Self>) {
        loop {
            match self.session.read_datagram().await {
                Ok(datagram) => {
                    if let Err(reason) = self.deliver(datagram) {
                        self.drop_for(reason);
                    }
                }
                Err(SessionError::WebTransportError(WebTransportError::UnknownSession)) => {
                    self.drop_for(DatagramDrop::Malformed);
                }
                Err(_) => break,
            }
        }
        self.end();
    }

    fn deliver(&self, datagram: Bytes) -> Result<(), DatagramDrop> {
        let (id, packet) = decode_datagram(datagram).ok_or(DatagramDrop::Malformed)?;
        let table = self.table();
        let (contexts, next) = match table.entries.get(&id).map(|entry| &entry.phase) {
            Some(Phase::Live(Delivery::Reader(reader))) => {
                return reader
                    .inbound
                    .try_send(packet)
                    .map_err(|error| match error {
                        mpsc::error::TrySendError::Full(_) => DatagramDrop::Overrun,
                        mpsc::error::TrySendError::Closed(_) => DatagramDrop::Retired,
                    });
            }
            Some(Phase::Live(Delivery::Forward(route))) => route.next_hop(),
            Some(Phase::Pending(_) | Phase::Accepted) => return Err(DatagramDrop::Pending),
            None if id > table.high_water => return Err(DatagramDrop::Unknown),
            Some(Phase::Retired) | None => return Err(DatagramDrop::Retired),
        };
        drop(table);
        // The sending connection counts what it drops.
        if contexts.send(next, &packet) == Err(DatagramDrop::Oversized)
            && packet.len() <= LINK_PACKET
        {
            self.notice_too_small(id);
        }
        Ok(())
    }

    /// Relay: tell the Endpoint that sent on `id` that a packet no larger than [`LINK_PACKET`] no
    /// longer fits the other leg, at most once per [`NOTICE_INTERVAL`].
    fn notice_too_small(&self, id: u64) {
        let mut table = self.table();
        let Some(Entry {
            phase: Phase::Live(Delivery::Forward(route)),
            ..
        }) = table.entries.get_mut(&id)
        else {
            return;
        };
        if !route.notice_due(Instant::now(), NOTICE_INTERVAL) {
            return;
        }
        table
            .outbox
            .push_back(ContextMessage::TooSmall { context: id });
        drop(table);
        self.lines_ready.notify_one();
    }

    fn send(&self, id: u64, packet: &[u8]) -> Result<(), DatagramDrop> {
        self.try_send(id, packet).map_err(|reason| {
            // Only a packet a link must carry says the link no longer fits. A link sends nothing
            // larger, so a larger one is not a link's to signal.
            if reason == DatagramDrop::Oversized && packet.len() <= LINK_PACKET {
                self.table().note_undersized(id);
            }
            self.drop_for(reason)
        })
    }

    fn try_send(&self, id: u64, packet: &[u8]) -> Result<(), DatagramDrop> {
        // Held through the send, so nothing goes out on `id` once it retired.
        let table = self.table();
        if !table.is_live(id) {
            return Err(DatagramDrop::Retired);
        }
        let length = packet.len() + CONTEXT_OVERHEAD;
        if packet.len() > self.max_packet() {
            return Err(DatagramDrop::Oversized);
        }
        // Held through the send, so no other context takes the space this one measured. Quinn
        // would otherwise make room by dropping older datagrams without telling anyone.
        let mut pacer = self.pacer.lock().unwrap_or_else(PoisonError::into_inner);
        let space = self.session.datagram_send_buffer_space();
        if length > space {
            return Err(DatagramDrop::Excess);
        }
        if let Some(pacer) = pacer.as_mut() {
            let path = self.connection.stats().path;
            let path = PathEstimate {
                window: path.cwnd,
                rtt: path.rtt,
            };
            let queued = DATAGRAM_SEND_BUFFER.saturating_sub(space);
            if !pacer.admit(Instant::now(), length + FRAME_OVERHEAD, queued, path) {
                return Err(DatagramDrop::Excess);
            }
        }
        if packet.len() > self.discard_above.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut constrained = self
            .constrained
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(path) = constrained.as_mut()
            && !path.carries(Instant::now(), length)
        {
            return Ok(());
        }
        drop(constrained);
        self.session
            .send_datagram(encode_datagram(id, packet))
            .map_err(|error| match error {
                SessionError::SendDatagramError(quinn::SendDatagramError::TooLarge) => {
                    DatagramDrop::Oversized
                }
                _ => DatagramDrop::Retired,
            })
    }
}

/// An unanswered offer. Dropping it refuses it.
pub(crate) struct ContextOffer {
    id: u64,
    caller: EndpointIdentity,
    contexts: Arc<Contexts>,
    accepted: bool,
}

impl ContextOffer {
    /// The key the Relay authenticated for the caller.
    pub(crate) fn caller(&self) -> &EndpointIdentity {
        &self.caller
    }

    /// Refuse the offer and say why.
    pub(crate) fn reject(self, refusal: LinkRefusal) {
        self.contexts.retire(self.id, refusal);
    }

    /// Take the context, or `None` when the offer ended first: the Relay gave up, this side
    /// sealed, or the connection closed.
    pub(crate) fn accept(mut self) -> Option<DatagramContext> {
        let (delivery, inbox) = Reader::pair();
        let mut table = self.contexts.table();
        let entry = table.entries.get_mut(&self.id)?;
        if !matches!(entry.phase, Phase::Pending(_)) {
            return None;
        }
        entry.phase = Phase::Live(delivery);
        table
            .outbox
            .push_back(ContextMessage::Accept { context: self.id });
        drop(table);
        self.contexts.lines_ready.notify_one();
        self.accepted = true;
        Some(inbox.into_context(self.id, self.contexts.clone()))
    }
}

impl Drop for ContextOffer {
    fn drop(&mut self) {
        if !self.accepted {
            self.contexts.retire(self.id, LinkRefusal::Unavailable);
        }
    }
}

/// One open context on one Tunnel connection. Dropping it closes the context.
pub(crate) struct DatagramContext {
    id: u64,
    packets: mpsc::Receiver<Bytes>,
    undersized: Arc<Notify>,
    contexts: Arc<Contexts>,
}

/// Sends on a context that someone else owns and reads.
#[derive(Clone)]
pub(crate) struct ContextSender {
    id: u64,
    contexts: Arc<Contexts>,
}

impl ContextSender {
    /// Send one whole packet now, or drop it, count it and say why.
    pub(crate) fn send(&self, packet: &[u8]) -> Result<(), DatagramDrop> {
        self.contexts.send(self.id, packet)
    }
}

impl DatagramContext {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Whether neither side has closed the context.
    pub(crate) fn is_open(&self) -> bool {
        self.contexts.table().is_live(self.id)
    }

    /// Packets waiting for [`Self::recv`].
    pub(crate) fn queued(&self) -> usize {
        self.packets.len()
    }

    /// Send one whole packet now, or drop it, count it and say why.
    pub(crate) fn send(&self, packet: &[u8]) -> Result<(), DatagramDrop> {
        self.contexts.send(self.id, packet)
    }

    pub(crate) fn sender(&self) -> ContextSender {
        ContextSender {
            id: self.id,
            contexts: self.contexts.clone(),
        }
    }

    /// Notified, at least once, after a packet of at most [`LINK_PACKET`] bytes on this context was
    /// too large to send here, or the Relay said it was too large for the other leg.
    pub(crate) fn undersized(&self) -> Arc<Notify> {
        self.undersized.clone()
    }

    /// The next packet from the peer, or `None` once the context ended.
    pub(crate) async fn recv(&mut self) -> Option<Bytes> {
        self.packets.recv().await
    }
}

impl Drop for DatagramContext {
    fn drop(&mut self) {
        self.contexts.retire(self.id, LinkRefusal::Unavailable);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_constrained_path_loses_the_same_packets_every_run_and_keeps_its_rate() {
        let start = Instant::now();
        let constraint = PathConstraint {
            rate: 1_000,
            burst: 3_000,
            lose_every: 4,
        };
        let carried = |path: &mut ConstrainedPath| {
            (0..8).map(|_| path.carries(start, 100)).collect::<Vec<_>>()
        };
        let mut first = ConstrainedPath::new(constraint);
        let pattern = carried(&mut first);
        assert_eq!(pattern, [true, true, true, false, true, true, true, false]);
        assert_eq!(carried(&mut ConstrainedPath::new(constraint)), pattern);
        assert_eq!(first.lost, 2);

        // Past its burst it carries only what its rate refills.
        let mut path = ConstrainedPath::new(PathConstraint {
            lose_every: 0,
            ..constraint
        });
        assert!(path.carries(start, 3_000));
        assert!(!path.carries(start, 1));
        assert!(!path.carries(start + Duration::from_millis(499), 500));
        assert!(path.carries(start + Duration::from_millis(999), 499));
    }
}
