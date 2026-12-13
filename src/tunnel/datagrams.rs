//! Private datagrams on one Tunnel connection, beside its Visitor streams.
//!
//! Both peers hold one [`Contexts`] per connection. The Relay offers a context on the Tunnel
//! control stream and the Endpoint answers it once. From then on each side sends whole opaque
//! packets on it until either closes it. Nothing here waits on datagrams: what cannot go out or
//! be handed over at once drops and is counted, so streams and control never queue behind it.
//!
//! One dispatcher task reads every datagram on the connection, and one pacer limits everything
//! the connection sends.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::{Instant, timeout};
use web_transport_quinn::{Session, SessionError, WebTransportError};

use super::config::DATAGRAM_SEND_BUFFER;
use super::context::{
    CONTEXT_OVERHEAD, ContextMessage, FIRST_CONTEXT, MAX_CONTEXT, decode_datagram, encode_datagram,
};
use super::pacer::{DatagramPacer, PathEstimate};
use super::relay::VisitorWork;

/// Contexts one connection holds at once, including those whose last control line is unwritten.
/// It bounds the control lines and unanswered offers either peer keeps.
const MAX_CONTEXTS: usize = 1024;

/// Packets queued for one context's reader.
const INBOUND_PACKETS: usize = 64;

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

/// Why the Relay could not open a context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OpenContextError {
    /// Placement is sealed or withdrawn, or the connection ended.
    Closed,
    /// The connection has issued its last context ID. Only a new connection has more.
    Exhausted,
    /// The connection holds its maximum number of contexts.
    Busy,
    /// The Endpoint refused the offer.
    Rejected,
    /// The Endpoint did not answer before the deadline.
    TimedOut,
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
    offers_ready: Notify,
    exhausted: watch::Sender<bool>,
    /// Shared by every context, so one busy context cannot spend more than the connection may.
    /// `None` only for an unpaced baseline.
    pacer: Mutex<Option<DatagramPacer>>,
    drops: [AtomicU64; DROP_REASONS],
}

struct Table {
    /// The highest ID issued or announced. IDs at or below it are never used again.
    high_water: u64,
    entries: HashMap<u64, Entry>,
    /// Control lines not yet handed to the writer, in announcement order.
    outbox: VecDeque<ContextMessage>,
    /// Endpoint: offers nobody has taken yet.
    offered: VecDeque<u64>,
    /// No context becomes live from now on.
    sealed: bool,
    ended: bool,
}

struct Entry {
    phase: Phase,
    _work: Option<VisitorWork>,
}

enum Phase {
    /// Offered and unanswered. The Relay keeps what its waiting open needs.
    Pending(Option<Opening>),
    Live(mpsc::Sender<Bytes>),
    /// Retired here, with its last control line still to be written.
    Retired,
}

struct Opening {
    inbound: mpsc::Sender<Bytes>,
    answer: oneshot::Sender<Result<(), OpenContextError>>,
}

impl Phase {
    /// Tell a waiting open, if there is one, why it failed.
    fn refuse(self, error: OpenContextError) {
        if let Self::Pending(Some(opening)) = self {
            let _ = opening.answer.send(Err(error));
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

    /// End `id` here and queue its last control line, unless it already ended.
    fn retire(&mut self, id: u64, role: &Role) {
        let Some(entry) = self.entries.get_mut(&id) else {
            return;
        };
        let answered = match &entry.phase {
            Phase::Pending(_) => false,
            Phase::Live(_) => true,
            Phase::Retired => return,
        };
        std::mem::replace(&mut entry.phase, Phase::Retired).refuse(OpenContextError::Closed);
        self.offered.retain(|offered| *offered != id);
        // An offer the writer has not taken leaves nothing behind but a skipped ID, so a blocked
        // control stream does not collect expired offers. The last ID still goes out: it is what
        // tells the Endpoint that the connection is exhausted.
        if let Some(unwritten) = self
            .outbox
            .iter()
            .position(|queued| *queued == ContextMessage::Offer(id))
            && id != MAX_CONTEXT
        {
            self.outbox.remove(unwritten);
            self.entries.remove(&id);
            return;
        }
        self.outbox.push_back(match role {
            Role::Endpoint if !answered => ContextMessage::Reject(id),
            _ => ContextMessage::Close(id),
        });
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
                sealed: false,
                ended: false,
            }),
            lines_ready: Notify::new(),
            offers_ready: Notify::new(),
            exhausted: watch::Sender::new(false),
            pacer: Mutex::new(Some(DatagramPacer::new(Instant::now()))),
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

    /// Resolve once the connection has used its last context ID, so only a replacement connection
    /// can open more.
    pub(crate) async fn exhausted(&self) {
        // The sender lives as long as `self`.
        let _ = self.exhausted.subscribe().wait_for(|spent| *spent).await;
    }

    /// The largest packet one datagram carries whole now. Zero without datagram support.
    pub(crate) fn max_packet(&self) -> usize {
        self.session
            .max_datagram_size()
            .saturating_sub(CONTEXT_OVERHEAD)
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

    /// Relay: offer the next context and wait up to `deadline` for the Endpoint to accept it.
    /// Giving up, including by dropping this future, retires the ID.
    pub(crate) async fn open(
        self: &Arc<Self>,
        deadline: Duration,
    ) -> Result<DatagramContext, OpenContextError> {
        let (answer, answered) = oneshot::channel();
        let context = self.offer(answer)?;
        match timeout(deadline, answered).await {
            Ok(Ok(Ok(()))) => Ok(context),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => Err(OpenContextError::Closed),
            Err(_) => Err(OpenContextError::TimedOut),
        }
    }

    /// Allocate an ID and queue its offer under one lock, so offers go out in ID order.
    fn offer(
        self: &Arc<Self>,
        answer: oneshot::Sender<Result<(), OpenContextError>>,
    ) -> Result<DatagramContext, OpenContextError> {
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
        if table.entries.len() == MAX_CONTEXTS {
            return Err(OpenContextError::Busy);
        }
        table.high_water += 1;
        let id = table.high_water;
        self.note_exhaustion(id);
        let (inbound, packets) = mpsc::channel(INBOUND_PACKETS);
        table.entries.insert(
            id,
            Entry {
                phase: Phase::Pending(Some(Opening { inbound, answer })),
                _work: Some(VisitorWork::start(placed_work)),
            },
        );
        table.outbox.push_back(ContextMessage::Offer(id));
        drop(table);
        self.lines_ready.notify_one();
        Ok(DatagramContext {
            id,
            packets,
            contexts: self.clone(),
        })
    }

    /// Endpoint: the next offer to answer, or `None` once the connection ended.
    pub(crate) async fn next_offer(self: &Arc<Self>) -> Option<ContextOffer> {
        loop {
            {
                let mut table = self.table();
                if let Some(id) = table.offered.pop_front() {
                    return Some(ContextOffer {
                        id,
                        contexts: self.clone(),
                        accepted: false,
                    });
                }
                if table.ended {
                    return None;
                }
            }
            self.offers_ready.notified().await;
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
        // The last line for a context frees its place.
        if let ContextMessage::Reject(id) | ContextMessage::Close(id) = message {
            table.entries.remove(&id);
        }
        Some(message)
    }

    /// A context message from the peer. An error breaks the control protocol. Answers and closes
    /// for a context that already ended arrive in ordinary races, so they change nothing.
    pub(super) fn receive(&self, message: ContextMessage) -> Result<(), &'static str> {
        let mut table = self.table();
        let id = message.context();
        match (&self.role, message) {
            (Role::Endpoint, ContextMessage::Offer(_)) => {
                if id <= table.high_water {
                    return Err("context-reused");
                }
                // An honest Relay counts the same contexts, so it never gets here.
                if table.entries.len() == MAX_CONTEXTS {
                    return Err("too-many-contexts");
                }
                // Spent whatever happens next: accepted, refused or too late.
                table.high_water = id;
                self.note_exhaustion(id);
                if table.ended {
                    return Ok(());
                }
                let phase = if table.sealed {
                    table.outbox.push_back(ContextMessage::Reject(id));
                    self.lines_ready.notify_one();
                    Phase::Retired
                } else {
                    table.offered.push_back(id);
                    self.offers_ready.notify_one();
                    Phase::Pending(None)
                };
                table.entries.insert(id, Entry { phase, _work: None });
            }
            (Role::Endpoint, ContextMessage::Accept(_) | ContextMessage::Reject(_))
            | (Role::Relay { .. }, ContextMessage::Offer(_)) => {
                return Err("unexpected-control-message");
            }
            _ if id > table.high_water => return Err("unknown-context"),
            (Role::Relay { .. }, ContextMessage::Accept(_)) => {
                if let Some(entry) = table.entries.get_mut(&id)
                    && let Phase::Pending(opening) = &mut entry.phase
                    && let Some(Opening { inbound, answer }) = opening.take()
                {
                    entry.phase = Phase::Live(inbound);
                    let _ = answer.send(Ok(()));
                }
            }
            (_, ContextMessage::Reject(_) | ContextMessage::Close(_)) => {
                // The peer is done with the ID, so nothing queued for it matters any more.
                table.outbox.retain(|queued| queued.context() != id);
                table.offered.retain(|offered| *offered != id);
                if let Some(entry) = table.entries.remove(&id) {
                    entry.phase.refuse(OpenContextError::Rejected);
                }
            }
        }
        Ok(())
    }

    /// End `id` here and queue its last control line, unless it already ended.
    fn retire(&self, id: u64) {
        self.table().retire(id, &self.role);
        self.lines_ready.notify_one();
    }

    /// Let nothing become live from now on, and refuse every unanswered offer. Contexts that
    /// already are live keep running.
    pub(super) fn seal(&self) {
        let mut table = self.table();
        table.sealed = true;
        let pending: Vec<u64> = table
            .entries
            .iter()
            .filter(|(_, entry)| matches!(entry.phase, Phase::Pending(_)))
            .map(|(id, _)| *id)
            .collect();
        for id in pending {
            table.retire(id, &self.role);
        }
        self.lines_ready.notify_one();
    }

    /// The connection ended, and every context with it.
    fn end(&self) {
        let mut table = self.table();
        table.sealed = true;
        table.ended = true;
        table.entries.clear();
        table.outbox.clear();
        table.offered.clear();
        self.offers_ready.notify_one();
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
        match table.entries.get(&id).map(|entry| &entry.phase) {
            Some(Phase::Live(inbound)) => inbound.try_send(packet).map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => DatagramDrop::Overrun,
                mpsc::error::TrySendError::Closed(_) => DatagramDrop::Retired,
            }),
            Some(Phase::Pending(_)) => Err(DatagramDrop::Pending),
            None if id > table.high_water => Err(DatagramDrop::Unknown),
            Some(Phase::Retired) | None => Err(DatagramDrop::Retired),
        }
    }

    fn send(&self, id: u64, packet: &[u8]) -> Result<(), DatagramDrop> {
        self.try_send(id, packet)
            .map_err(|reason| self.drop_for(reason))
    }

    fn try_send(&self, id: u64, packet: &[u8]) -> Result<(), DatagramDrop> {
        if !self.table().is_live(id) {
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
    contexts: Arc<Contexts>,
    accepted: bool,
}

impl ContextOffer {
    /// Take the context, or `None` when the offer ended first: the Relay gave up, this side
    /// sealed, or the connection closed.
    pub(crate) fn accept(mut self) -> Option<DatagramContext> {
        let (inbound, packets) = mpsc::channel(INBOUND_PACKETS);
        let mut table = self.contexts.table();
        let entry = table.entries.get_mut(&self.id)?;
        if !matches!(entry.phase, Phase::Pending(_)) {
            return None;
        }
        entry.phase = Phase::Live(inbound);
        table.outbox.push_back(ContextMessage::Accept(self.id));
        drop(table);
        self.contexts.lines_ready.notify_one();
        self.accepted = true;
        Some(DatagramContext {
            id: self.id,
            packets,
            contexts: self.contexts.clone(),
        })
    }
}

impl Drop for ContextOffer {
    fn drop(&mut self) {
        if !self.accepted {
            self.contexts.retire(self.id);
        }
    }
}

/// One open context on one Tunnel connection. Dropping it closes the context.
pub(crate) struct DatagramContext {
    id: u64,
    packets: mpsc::Receiver<Bytes>,
    contexts: Arc<Contexts>,
}

impl DatagramContext {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Packets waiting for [`Self::recv`].
    pub(crate) fn queued(&self) -> usize {
        self.packets.len()
    }

    /// Send one whole packet now, or drop it, count it and say why.
    pub(crate) fn send(&self, packet: &[u8]) -> Result<(), DatagramDrop> {
        self.contexts.send(self.id, packet)
    }

    /// The next packet from the peer, or `None` once the context ended.
    pub(crate) async fn recv(&mut self) -> Option<Bytes> {
        self.packets.recv().await
    }
}

impl Drop for DatagramContext {
    fn drop(&mut self) {
        self.contexts.retire(self.id);
    }
}
