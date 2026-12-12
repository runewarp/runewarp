//! Relay side of Visitor associations on one Tunnel connection.
//!
//! The Relay allocates every context ID. Allocation and the `association_open` enqueue happen
//! under one lock, so the single control writer sends opens in ID order and an ID is consumed
//! only once its open is queued. Datagrams follow at once; there is no accept.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use tokio::sync::mpsc;
use web_transport_quinn::Session;

use super::association::{AssociationLimits, CONTEXT_OVERHEAD, FIRST_CONTEXT, encode_datagram};
use super::control::{AssociationCloseReason, AssociationRejectReason, ControlMessage};
use super::relay::VisitorWork;
use crate::PublicHostname;

/// Association control lines the Relay may queue ahead of its control writer.
pub(super) const ASSOCIATION_QUEUE: usize = 1024;

/// What a Relay association hears from its Tunnel connection.
pub(crate) trait RelayAssociationEvents: Send + Sync + 'static {
    /// One payload for the Visitor, from the Endpoint.
    fn datagram(&self, payload: Bytes);
    /// The association ended from the Tunnel side. Called at most once, and never after the
    /// Relay closed the association itself.
    fn ended(&self, end: AssociationEnd);
}

/// How an association ended from the Tunnel side.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AssociationEnd {
    Rejected(AssociationRejectReason),
    /// The Endpoint sent `association_close`.
    Closed,
    /// The Tunnel connection ended.
    ConnectionLost,
}

/// Why no association could be opened on a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OpenAssociationError {
    /// Sealed, withdrawn or closed: the connection takes no new Visitors.
    Closed,
    /// The connection has issued its last context ID.
    Exhausted,
    /// The association queue ahead of the control writer is full.
    Busy,
}

/// Why a datagram did not go out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AssociationSendError {
    /// The payload does not fit the session's datagram ceiling after the context ID.
    TooLarge,
    /// The connection ended or does not carry datagrams.
    Closed,
}

/// Association state shared by a [`super::RelayTunnel`], its tasks and its associations.
pub(super) struct RelayAssociations {
    table: Mutex<Table>,
    queue: mpsc::Sender<ControlMessage>,
    limits: AssociationLimits,
}

struct Table {
    next_context: u64,
    live: HashMap<u64, Live>,
    /// Set once the connection ended: nothing new opens and nothing is live.
    lost: bool,
}

struct Live {
    events: Arc<dyn RelayAssociationEvents>,
    /// Keeps the connection's `drain` back until the association retires.
    _work: VisitorWork,
}

impl RelayAssociations {
    pub(super) fn new(limits: AssociationLimits) -> (Arc<Self>, mpsc::Receiver<ControlMessage>) {
        let (queue, queued) = mpsc::channel(ASSOCIATION_QUEUE);
        let associations = Arc::new(Self {
            table: Mutex::new(Table {
                next_context: FIRST_CONTEXT,
                live: HashMap::new(),
                lost: false,
            }),
            queue,
            limits,
        });
        (associations, queued)
    }

    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this connection has issued its last context ID.
    pub(super) fn exhausted(&self) -> bool {
        self.table().next_context > self.limits.max_context
    }

    pub(super) fn live_count(&self) -> usize {
        self.table().live.len()
    }

    /// Allocate the next context ID and queue its `association_open`. The caller holds the
    /// placement-commitment lock, so the open is never queued after a withdrawal commits.
    pub(super) fn open(
        &self,
        hostname: PublicHostname,
        events: Arc<dyn RelayAssociationEvents>,
        work: VisitorWork,
    ) -> Result<u64, OpenAssociationError> {
        let mut table = self.table();
        if table.lost {
            return Err(OpenAssociationError::Closed);
        }
        let context = table.next_context;
        if context > self.limits.max_context {
            return Err(OpenAssociationError::Exhausted);
        }
        self.queue
            .try_send(ControlMessage::AssociationOpen { context, hostname })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => OpenAssociationError::Busy,
                mpsc::error::TrySendError::Closed(_) => OpenAssociationError::Closed,
            })?;
        table.next_context += 1;
        table.live.insert(
            context,
            Live {
                events,
                _work: work,
            },
        );
        Ok(context)
    }

    /// Retire `context` locally and tell the Endpoint, unless it already ended.
    fn close(&self, context: u64, reason: AssociationCloseReason) {
        if self.table().live.remove(&context).is_some() {
            // The Endpoint's idle timeout covers a close lost to a full queue.
            let _ = self
                .queue
                .try_send(ControlMessage::AssociationClose { context, reason });
        }
    }

    /// The Endpoint ended `context`. A reject or close for a context that is not live on this
    /// connection, such as one that arrives after the Relay retired it, is ignored.
    pub(super) fn end(&self, context: u64, end: AssociationEnd) {
        let live = self.table().live.remove(&context);
        if let Some(live) = live {
            live.events.ended(end);
        }
    }

    /// One datagram from the Endpoint. Datagrams for contexts that are not live drop.
    pub(super) fn deliver(&self, context: u64, payload: Bytes) {
        let events = self
            .table()
            .live
            .get(&context)
            .map(|live| live.events.clone());
        if let Some(events) = events {
            events.datagram(payload);
        }
    }

    /// The connection ended: every live association ends with it.
    pub(super) fn lose_all(&self) {
        let live = {
            let mut table = self.table();
            table.lost = true;
            std::mem::take(&mut table.live)
        };
        for live in live.into_values() {
            live.events.ended(AssociationEnd::ConnectionLost);
        }
    }
}

/// One live association on a Relay Tunnel connection. Dropping it closes the association.
pub(crate) struct RelayAssociation {
    context: u64,
    session: Session,
    associations: Arc<RelayAssociations>,
}

impl RelayAssociation {
    pub(super) fn new(
        context: u64,
        session: Session,
        associations: Arc<RelayAssociations>,
    ) -> Self {
        Self {
            context,
            session,
            associations,
        }
    }

    #[cfg(test)]
    pub(crate) fn context(&self) -> u64 {
        self.context
    }

    /// Send one Visitor payload to the Endpoint.
    pub(crate) fn send(&self, payload: &[u8]) -> Result<(), AssociationSendError> {
        send_datagram(&self.session, self.context, payload)
    }

    /// Retire the association and tell the Endpoint, unless it already ended.
    pub(crate) fn close(&self, reason: AssociationCloseReason) {
        self.associations.close(self.context, reason);
    }
}

impl Drop for RelayAssociation {
    fn drop(&mut self) {
        self.close(AssociationCloseReason::Closed);
    }
}

/// Send `payload` on `context`, refusing what the session's datagram ceiling cannot carry.
pub(super) fn send_datagram(
    session: &Session,
    context: u64,
    payload: &[u8],
) -> Result<(), AssociationSendError> {
    if payload.len() + CONTEXT_OVERHEAD > session.max_datagram_size() {
        return Err(AssociationSendError::TooLarge);
    }
    session
        .send_datagram(encode_datagram(context, payload))
        .map_err(|error| match error {
            web_transport_quinn::SessionError::SendDatagramError(
                quinn::SendDatagramError::TooLarge,
            ) => AssociationSendError::TooLarge,
            _ => AssociationSendError::Closed,
        })
}

/// Read the connection's datagrams and hand each to its association until the connection ends,
/// then end every association. Not an owned task: it must outlive a dropped handle long enough
/// to see the close.
pub(super) async fn receive_datagrams(session: Session, associations: Arc<RelayAssociations>) {
    while let Some((context, payload)) = super::association::next_datagram(&session).await {
        associations.deliver(context, payload);
    }
    associations.lose_all();
}
