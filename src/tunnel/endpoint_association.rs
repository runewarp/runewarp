//! Endpoint side of Visitor associations on one Tunnel connection.
//!
//! The Endpoint keeps a high-water mark of context IDs: an `association_open` must carry the next
//! ID, and only a valid, in-order open advances it. A datagram can overtake its open, so the
//! Endpoint holds a few datagrams for a context above the mark for a short time.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use web_transport_quinn::Session;

use super::association::{AssociationLimits, CONTEXT_OVERHEAD, next_datagram};
use super::control::{AssociationCloseReason, AssociationRejectReason, ControlMessage};
use super::relay_association::{AssociationSendError, send_datagram};
use crate::PublicHostname;

/// Datagrams held for one context whose open has not arrived.
const MAX_EARLY_PER_CONTEXT: usize = 8;
/// How long datagrams wait for their open.
const EARLY_TIMEOUT: Duration = Duration::from_secs(1);
/// Contexts with held datagrams on one connection.
const MAX_EARLY_CONTEXTS: usize = 256;
/// Bytes of held datagrams on one connection.
const MAX_EARLY_BYTES: usize = 1024 * 1024;
/// Datagrams queued toward one association's backend socket.
const ASSOCIATION_INBOUND: usize = 64;
/// Opened associations queued for the Endpoint's handler before it refuses more.
const ASSIGNED_ASSOCIATIONS: usize = 1024;
/// Association control lines queued ahead of the Endpoint's control writer.
pub(super) const OUTBOUND_CONTROL: usize = 1024;

/// A control line from the Relay that breaks the association protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct OutOfOrder;

/// Association state shared by an [`super::EndpointTunnel`], its tasks and its associations.
pub(super) struct EndpointAssociations {
    table: Mutex<Table>,
    outbound: mpsc::Sender<ControlMessage>,
    assigned: mpsc::Sender<EndpointAssociation>,
    session: Session,
    limits: AssociationLimits,
}

struct Table {
    high_water: u64,
    live: HashMap<u64, mpsc::Sender<Bytes>>,
    early: EarlyDatagrams,
    lost: bool,
}

impl EndpointAssociations {
    pub(super) fn new(
        session: Session,
        limits: AssociationLimits,
    ) -> (
        Arc<Self>,
        mpsc::Receiver<ControlMessage>,
        mpsc::Receiver<EndpointAssociation>,
    ) {
        let (outbound, outbound_lines) = mpsc::channel(OUTBOUND_CONTROL);
        let (assigned, assigned_associations) = mpsc::channel(ASSIGNED_ASSOCIATIONS);
        let associations = Arc::new(Self {
            table: Mutex::new(Table {
                high_water: 0,
                live: HashMap::new(),
                early: EarlyDatagrams::default(),
                lost: false,
            }),
            outbound,
            assigned,
            session,
            limits,
        });
        (associations, outbound_lines, assigned_associations)
    }

    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An `association_open` from the Relay. It must carry the next context ID. Returns whether it
    /// used the connection's last one.
    pub(super) fn open(
        self: &Arc<Self>,
        context: u64,
        hostname: PublicHostname,
    ) -> Result<bool, OutOfOrder> {
        let (sender, inbound) = mpsc::channel(ASSOCIATION_INBOUND);
        {
            let mut table = self.table();
            if context != table.high_water + 1 || context > self.limits.max_context {
                return Err(OutOfOrder);
            }
            table.high_water = context;
            for payload in table.early.take(context) {
                let _ = sender.try_send(payload);
            }
            if !table.lost {
                table.live.insert(context, sender);
            }
        }
        let association = EndpointAssociation {
            context,
            hostname,
            inbound,
            associations: self.clone(),
            finished: false,
        };
        if let Err(error) = self.assigned.try_send(association) {
            let association = match error {
                mpsc::error::TrySendError::Full(association)
                | mpsc::error::TrySendError::Closed(association) => association,
            };
            association.reject(AssociationRejectReason::Unavailable);
        }
        Ok(context == self.limits.max_context)
    }

    /// An `association_close` from the Relay. Closing an ID that was never opened breaks the
    /// protocol; closing one that already ended is a no-op.
    pub(super) fn close(&self, context: u64) -> Result<(), OutOfOrder> {
        let mut table = self.table();
        if context > table.high_water {
            return Err(OutOfOrder);
        }
        table.live.remove(&context);
        Ok(())
    }

    /// One datagram from the Relay.
    fn deliver(&self, context: u64, payload: Bytes) {
        let mut table = self.table();
        if let Some(sender) = table.live.get(&context) {
            // A full queue drops, like any congested UDP path.
            let _ = sender.try_send(payload);
        } else if context > table.high_water && !table.lost {
            table.early.hold(Instant::now(), context, payload);
        }
    }

    /// The connection ended: every association and every held datagram goes.
    fn lose_all(&self) {
        let mut table = self.table();
        table.lost = true;
        table.live.clear();
        table.early = EarlyDatagrams::default();
    }

    /// End `context` locally and queue `message` for the Relay, unless it already ended.
    fn finish(&self, context: u64, message: ControlMessage) {
        if self.table().live.remove(&context).is_some() {
            // The Relay's own timeouts cover a line lost to a full queue.
            let _ = self.outbound.try_send(message);
        }
    }

    #[cfg(test)]
    pub(super) fn held_early(&self) -> usize {
        self.table().early.datagrams
    }
}

/// Read the connection's datagrams and hand each to its association until the connection ends.
pub(super) async fn receive_datagrams(associations: Arc<EndpointAssociations>) {
    let session = associations.session.clone();
    while let Some((context, payload)) = next_datagram(&session).await {
        associations.deliver(context, payload);
    }
    associations.lose_all();
}

/// Datagrams for contexts above the high-water mark, bounded per context and per connection.
#[derive(Default)]
struct EarlyDatagrams {
    by_context: HashMap<u64, (Instant, Vec<Bytes>)>,
    /// Hold order, oldest first. Entries may be stale; the map is authoritative.
    order: VecDeque<(Instant, u64)>,
    datagrams: usize,
    bytes: usize,
}

impl EarlyDatagrams {
    fn hold(&mut self, now: Instant, context: u64, payload: Bytes) {
        self.expire(now);
        if self.bytes + payload.len() > MAX_EARLY_BYTES {
            return;
        }
        let held = match self.by_context.get_mut(&context) {
            Some((_, held)) => held,
            None => {
                if self.by_context.len() == MAX_EARLY_CONTEXTS {
                    return;
                }
                self.order.push_back((now, context));
                &mut self
                    .by_context
                    .entry(context)
                    .or_insert((now, Vec::new()))
                    .1
            }
        };
        if held.len() == MAX_EARLY_PER_CONTEXT {
            return;
        }
        self.bytes += payload.len();
        self.datagrams += 1;
        held.push(payload);
    }

    fn take(&mut self, context: u64) -> Vec<Bytes> {
        self.expire(Instant::now());
        let Some((_, held)) = self.by_context.remove(&context) else {
            return Vec::new();
        };
        self.forget(&held);
        held
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(started, context)) = self.order.front() {
            if now.saturating_duration_since(started) < EARLY_TIMEOUT {
                break;
            }
            self.order.pop_front();
            if self
                .by_context
                .get(&context)
                .is_some_and(|(held_since, _)| *held_since == started)
                && let Some((_, held)) = self.by_context.remove(&context)
            {
                self.forget(&held);
            }
        }
    }

    fn forget(&mut self, held: &[Bytes]) {
        self.datagrams -= held.len();
        self.bytes -= held.iter().map(Bytes::len).sum::<usize>();
    }
}

/// One Visitor association the Relay opened on an Endpoint Tunnel connection. Dropping it closes
/// the association.
pub(crate) struct EndpointAssociation {
    context: u64,
    hostname: PublicHostname,
    inbound: mpsc::Receiver<Bytes>,
    associations: Arc<EndpointAssociations>,
    finished: bool,
}

impl EndpointAssociation {
    pub(crate) fn hostname(&self) -> &PublicHostname {
        &self.hostname
    }

    /// The largest payload one datagram toward the Relay can carry now.
    pub(crate) fn max_payload(&self) -> usize {
        self.associations
            .session
            .max_datagram_size()
            .saturating_sub(CONTEXT_OVERHEAD)
    }

    /// The next Visitor payload, or `None` once the Relay closed the association or the
    /// connection ended.
    pub(crate) async fn recv(&mut self) -> Option<Bytes> {
        self.inbound.recv().await
    }

    /// Send one backend payload toward the Visitor.
    pub(crate) fn send(&self, payload: &[u8]) -> Result<(), AssociationSendError> {
        send_datagram(&self.associations.session, self.context, payload)
    }

    /// Refuse the association.
    pub(crate) fn reject(mut self, reason: AssociationRejectReason) {
        self.finished = true;
        self.associations.finish(
            self.context,
            ControlMessage::AssociationReject {
                context: self.context,
                reason,
            },
        );
    }

    /// End the association and tell the Relay.
    pub(crate) fn close(mut self, reason: AssociationCloseReason) {
        self.finished = true;
        self.associations.finish(
            self.context,
            ControlMessage::AssociationClose {
                context: self.context,
                reason,
            },
        );
    }
}

impl Drop for EndpointAssociation {
    fn drop(&mut self) {
        if !self.finished {
            self.associations.finish(
                self.context,
                ControlMessage::AssociationClose {
                    context: self.context,
                    reason: AssociationCloseReason::Closed,
                },
            );
        }
    }
}

impl std::fmt::Debug for EndpointAssociation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EndpointAssociation")
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_datagrams_are_capped_by_context_count() {
        let now = Instant::now();
        let mut early = EarlyDatagrams::default();
        for context in 1..=300 {
            early.hold(now, context, Bytes::from_static(b"early"));
        }
        assert_eq!(early.datagrams, 256);
        assert!(early.take(257).is_empty());

        // An open makes room for another context.
        assert_eq!(early.take(1), ["early"]);
        early.hold(now, 257, Bytes::from_static(b"next"));
        assert_eq!(early.take(257), ["next"]);
    }

    #[test]
    fn early_datagrams_are_capped_by_bytes() {
        let now = Instant::now();
        let mut early = EarlyDatagrams::default();
        let payload = Bytes::from(vec![0; 1_024]);
        // 8 KiB per context, so 1 MiB is full after 128 of the 256 contexts.
        for context in 1..=200 {
            for _ in 0..8 {
                early.hold(now, context, payload.clone());
            }
        }
        assert_eq!((early.datagrams, early.bytes), (1_024, 1024 * 1024));
        assert_eq!(early.take(128).len(), 8);
        assert!(early.take(129).is_empty());

        early.hold(now, 129, payload);
        assert_eq!(early.take(129).len(), 1);
    }
}
