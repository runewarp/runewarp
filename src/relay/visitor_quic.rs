//! The Relay's Visitor associations: the table behind step 4 of the shared socket's classifier.
//!
//! One association is one Visitor UDP flow, keyed by its local and remote socket addresses and
//! carried on one Tunnel connection. The demux calls in with everything a Visitor sends; the
//! Tunnel connection's tasks call in with what the Endpoint sends back. Nothing here waits, so
//! the demux places a new association inline.
//!
//! An association starts *unconfirmed*: it lives for a short fixed time, under a small global cap
//! and a cap per source address. The first short-header packet from the Visitor makes it
//! *confirmed*, with an idle timeout and a larger cap. Confirmation is accounting only, because
//! the blind Relay cannot authenticate the packet; traffic flows both ways in either state.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use prometheus_client::metrics::gauge::Gauge;
use quinn::udp::Transmit;
use quinn::{AsyncUdpSocket, ConnectionId};

use super::authorization::VisitorRefusal;
use super::tunnel_router::{QuicPlacementError, TunnelRouter};
use crate::PublicHostname;
use crate::metrics::{
    RelayMetrics, VisitorAssociationRetireReason as RetireReason, VisitorAssociationState,
    VisitorDatagramDropReason,
};
use crate::quic_initial::{Version, initial_close};
use crate::runtime_log::{EventLevel, RateLimitedLog};
use crate::tunnel::{
    AssociationCloseReason, AssociationEnd, AssociationRejectReason, AssociationSendError,
    RelayAssociation, RelayAssociationEvents,
};

const ROUTE_REJECTED: &str = "relay QUIC route rejected";
const ROUTE_UNAVAILABLE: &str = "relay QUIC route unavailable";

/// Bounds on the association table.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AssociationTableLimits {
    /// How long an association may wait for the Visitor's first short-header packet.
    pub(crate) unconfirmed_timeout: Duration,
    /// How long a confirmed association lasts without a datagram in either direction.
    pub(crate) idle_timeout: Duration,
    pub(crate) max_unconfirmed: usize,
    pub(crate) max_unconfirmed_per_source: usize,
    pub(crate) max_confirmed: usize,
}

impl Default for AssociationTableLimits {
    fn default() -> Self {
        Self {
            unconfirmed_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            max_unconfirmed: 4_096,
            max_unconfirmed_per_source: 256,
            max_confirmed: 65_536,
        }
    }
}

/// The full local and remote address of one Visitor's UDP flow.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct VisitorTuple {
    pub(crate) local: SocketAddr,
    pub(crate) remote: SocketAddr,
}

/// What an Initial close to this Visitor needs. Kept until the association is confirmed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct InitialReply {
    pub(crate) version: Version,
    pub(crate) original_dcid: ConnectionId,
    pub(crate) client_scid: ConnectionId,
}

/// Why a Visitor datagram went nowhere.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CarryError {
    /// The Visitor may not reach the hostname over QUIC. It was sent an Initial close.
    Refused(VisitorRefusal),
    /// No Tunnel connection can carry the Visitor now.
    NoConnection,
    /// The association table is full, globally or for this source.
    TableFull,
    /// The datagram does not fit the Tunnel connection's datagram ceiling.
    TooLarge,
}

pub(crate) struct VisitorAssociations {
    router: TunnelRouter,
    limits: AssociationTableLimits,
    table: Mutex<Table>,
    /// Activity times are milliseconds after this.
    epoch: Instant,
    metrics: RelayMetrics,
    log: RateLimitedLog,
}

struct Table {
    entries: HashMap<VisitorTuple, Entry>,
    /// When to look at each entry next, earliest first. Every entry has exactly one.
    deadlines: BTreeMap<(Instant, u64), VisitorTuple>,
    /// Unconfirmed associations by source address.
    unconfirmed: HashMap<IpAddr, usize>,
    unconfirmed_total: usize,
    next_id: u64,
    unconfirmed_gauge: Gauge,
    confirmed_gauge: Gauge,
}

struct Entry {
    state: Arc<AssociationState>,
    deadline: Instant,
    /// The connection ID the Visitor's last ClientHello was sent to.
    initial_dcid: ConnectionId,
    /// `Some` while unconfirmed.
    reply: Option<InitialReply>,
}

/// One association's forwarding state, shared with its Tunnel connection.
struct AssociationState {
    /// Tells this association from a later one on the same tuple.
    id: u64,
    key: VisitorTuple,
    hostname: PublicHostname,
    /// The real UDP socket the Visitor reached, and the local IP replies leave from.
    socket: Arc<dyn AsyncUdpSocket>,
    reply_from: Option<IpAddr>,
    /// Set once, right after the table admits the association.
    association: OnceLock<RelayAssociation>,
    last_active: AtomicU64,
    table: Weak<VisitorAssociations>,
}

/// What the demux needs to know about a live association.
pub(crate) struct LiveVisitor {
    pub(crate) hostname: PublicHostname,
    /// The connection ID the Visitor's last ClientHello was sent to.
    pub(crate) initial_dcid: ConnectionId,
}

/// A new Visitor whose ClientHello named a Public hostname.
pub(crate) struct NewVisitor<'a> {
    pub(crate) key: VisitorTuple,
    pub(crate) hostname: &'a PublicHostname,
    pub(crate) socket: &'a Arc<dyn AsyncUdpSocket>,
    pub(crate) reply_from: Option<IpAddr>,
    pub(crate) reply: InitialReply,
    /// The largest datagram that carried part of the ClientHello. The connection must fit it.
    pub(crate) largest_datagram: usize,
}

impl std::fmt::Debug for VisitorAssociations {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (unconfirmed, confirmed) = self.counts();
        formatter
            .debug_struct("VisitorAssociations")
            .field("unconfirmed", &unconfirmed)
            .field("confirmed", &confirmed)
            .finish_non_exhaustive()
    }
}

impl VisitorAssociations {
    pub(crate) fn new(router: TunnelRouter, limits: AssociationTableLimits) -> Arc<Self> {
        let metrics = router.metrics();
        Arc::new(Self {
            router,
            limits,
            table: Mutex::new(Table {
                entries: HashMap::new(),
                deadlines: BTreeMap::new(),
                unconfirmed: HashMap::new(),
                unconfirmed_total: 0,
                next_id: 0,
                unconfirmed_gauge: metrics
                    .visitor_associations(VisitorAssociationState::Unconfirmed),
                confirmed_gauge: metrics.visitor_associations(VisitorAssociationState::Confirmed),
            }),
            epoch: Instant::now(),
            metrics,
            log: RateLimitedLog::default(),
        })
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The live association on `key`.
    pub(crate) fn live(&self, key: &VisitorTuple) -> Option<LiveVisitor> {
        self.table().entries.get(key).map(|entry| LiveVisitor {
            hostname: entry.state.hostname.clone(),
            initial_dcid: entry.initial_dcid,
        })
    }

    /// Notes that the Visitor on `key` sent a new ClientHello for the same hostname.
    pub(crate) fn restart(&self, key: &VisitorTuple, reply: InitialReply) {
        if let Some(entry) = self.table().entries.get_mut(key) {
            entry.initial_dcid = reply.original_dcid;
            if entry.reply.is_some() {
                entry.reply = Some(reply);
            }
        }
    }

    /// Places a new Visitor on a Tunnel connection. Its datagrams then go through
    /// [`Self::carry`]. A refused Visitor gets one Initial close; every other failure is silent.
    pub(crate) fn open(
        self: &Arc<Self>,
        now: Instant,
        visitor: NewVisitor<'_>,
    ) -> Result<(), CarryError> {
        let opened = self.place(now, &visitor);
        match opened {
            Ok(()) => self.metrics().visitor_association_opened(),
            Err(error) => {
                if matches!(error, CarryError::Refused(_)) {
                    self.send_initial_close(
                        visitor.socket.as_ref(),
                        visitor.key.remote,
                        visitor.reply_from,
                        &visitor.reply,
                    );
                }
                self.log_unplaced(visitor.hostname, error);
            }
        }
        opened
    }

    fn place(self: &Arc<Self>, now: Instant, visitor: &NewVisitor<'_>) -> Result<(), CarryError> {
        let key = visitor.key;
        let connection = self
            .router
            .place_visitor_quic(
                visitor.hostname,
                key.remote.ip().to_canonical(),
                visitor.largest_datagram,
            )
            .map_err(|error| match error {
                QuicPlacementError::Refused(refusal) => CarryError::Refused(refusal),
                QuicPlacementError::NoConnection => CarryError::NoConnection,
            })?;
        // Admit the association before opening it on the connection, so an end that races the open
        // finds it.
        let state = {
            let mut table = self.table();
            let source = key.remote.ip().to_canonical();
            if table.unconfirmed_total >= self.limits.max_unconfirmed
                || table.unconfirmed.get(&source).copied().unwrap_or_default()
                    >= self.limits.max_unconfirmed_per_source
            {
                return Err(CarryError::TableFull);
            }
            let id = table.next_id;
            table.next_id += 1;
            let state = Arc::new(AssociationState {
                id,
                key,
                hostname: visitor.hostname.clone(),
                socket: Arc::clone(visitor.socket),
                reply_from: visitor.reply_from,
                association: OnceLock::new(),
                last_active: AtomicU64::new(self.millis(now)),
                table: Arc::downgrade(self),
            });
            table.insert(Entry {
                state: Arc::clone(&state),
                deadline: now + self.limits.unconfirmed_timeout,
                initial_dcid: visitor.reply.original_dcid,
                reply: Some(visitor.reply),
            });
            state
        };
        match connection.open_association(visitor.hostname.clone(), state.clone()) {
            Ok(association) => {
                let _ = state.association.set(association);
                Ok(())
            }
            Err(_) => {
                self.remove(&state);
                Err(CarryError::NoConnection)
            }
        }
    }

    /// Tells a Visitor's QUIC client to give up with `unrecognized_name`, so it falls back to TCP
    /// at once. The packet is under a tenth of the smallest Initial a client may send, so a
    /// spoofed source cannot turn the Relay into an amplifier.
    fn send_initial_close(
        &self,
        socket: &dyn AsyncUdpSocket,
        visitor: SocketAddr,
        reply_from: Option<IpAddr>,
        reply: &InitialReply,
    ) {
        let close = initial_close(reply.version, &reply.original_dcid, &reply.client_scid);
        self.send_to_visitor(socket, visitor, reply_from, &close);
    }

    fn send_to_visitor(
        &self,
        socket: &dyn AsyncUdpSocket,
        visitor: SocketAddr,
        reply_from: Option<IpAddr>,
        datagram: &[u8],
    ) {
        let sent = socket.try_send(&Transmit {
            destination: visitor,
            // The Tunnel carries no ECN marks.
            ecn: None,
            contents: datagram,
            segment_size: None,
            src_ip: reply_from,
        });
        if sent.is_err() {
            // A full send buffer drops, as on any congested UDP path.
            self.metrics()
                .visitor_datagrams_dropped(VisitorDatagramDropReason::SendFailed, 1);
        }
    }

    /// A Visitor sends Initials from any source it likes, so these lines are rate-limited.
    fn log_unplaced(&self, hostname: &PublicHostname, error: CarryError) {
        let (level, event, reason) = match error {
            CarryError::Refused(refusal) => (
                EventLevel::Debug,
                ROUTE_REJECTED,
                match refusal {
                    VisitorRefusal::UnauthorizedHostname => "unauthorized-public-hostname",
                    VisitorRefusal::ProtocolNotAllowed => "protocol-not-allowed",
                    VisitorRefusal::SourceNotAllowed => "source-not-allowed",
                },
            ),
            CarryError::NoConnection => (
                EventLevel::Warn,
                ROUTE_UNAVAILABLE,
                "no-active-tunnel-connection",
            ),
            CarryError::TableFull => (EventLevel::Warn, ROUTE_UNAVAILABLE, "association-limit"),
            // Placement checks the size, so only a placed Visitor's datagram is too large.
            CarryError::TooLarge => return,
        };
        self.log.route(level, event, hostname.as_str(), reason);
    }

    pub(crate) fn metrics(&self) -> &RelayMetrics {
        &self.metrics
    }

    /// Sends one Visitor datagram on the live association for `key`. A short-header packet
    /// confirms the association first. `None` when the tuple has no association.
    pub(crate) fn carry(
        &self,
        now: Instant,
        key: &VisitorTuple,
        short_header: bool,
        datagram: &[u8],
    ) -> Option<Result<(), CarryError>> {
        let (state, full) = {
            let mut table = self.table();
            let entry = table.entries.get(key)?;
            let state = Arc::clone(&entry.state);
            let confirms = short_header && entry.reply.is_some();
            let full = confirms
                && table.entries.len() - table.unconfirmed_total >= self.limits.max_confirmed;
            if confirms && !full {
                table.confirm(key);
            }
            (state, full)
        };
        if full {
            if self.remove(&state).is_some() {
                state.close(AssociationCloseReason::Unconfirmed);
                self.metrics
                    .visitor_association_retired(RetireReason::AssociationLimit);
            }
            self.log_unplaced(&state.hostname, CarryError::TableFull);
            return Some(Err(CarryError::TableFull));
        }
        state.touch(self.millis(now));
        let sent = match state
            .association
            .get()
            .map(|carrier| carrier.send(datagram))
        {
            Some(Ok(())) => Ok(()),
            Some(Err(AssociationSendError::TooLarge)) => Err(CarryError::TooLarge),
            Some(Err(AssociationSendError::Closed)) | None => Err(CarryError::NoConnection),
        };
        Some(sent)
    }

    /// Retires unconfirmed associations past their deadline and idle confirmed ones.
    pub(crate) fn expire(&self, now: Instant) {
        let mut expired = Vec::new();
        {
            let mut table = self.table();
            while let Some((&(deadline, _), &key)) = table.deadlines.first_key_value() {
                if deadline > now {
                    break;
                }
                let Some(entry) = table.entries.get(&key) else {
                    table.deadlines.pop_first();
                    continue;
                };
                let idle_at = self.epoch
                    + Duration::from_millis(entry.state.last_active.load(Ordering::Relaxed))
                    + self.limits.idle_timeout;
                let state = Arc::clone(&entry.state);
                if entry.reply.is_some() {
                    table.remove(&key);
                    expired.push((
                        state,
                        AssociationCloseReason::Unconfirmed,
                        RetireReason::Unconfirmed,
                    ));
                } else if idle_at > now {
                    table.reschedule(&key, idle_at);
                } else {
                    table.remove(&key);
                    expired.push((state, AssociationCloseReason::Idle, RetireReason::Idle));
                }
            }
        }
        for (state, close, retired) in expired {
            state.close(close);
            self.metrics.visitor_association_retired(retired);
        }
    }

    /// Expire associations for as long as the Relay runs.
    pub(crate) async fn run_expiry(self: Arc<Self>) {
        let shortest = self
            .limits
            .unconfirmed_timeout
            .min(self.limits.idle_timeout);
        let mut tick = tokio::time::interval((shortest / 10).max(Duration::from_millis(1)));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.expire(Instant::now());
        }
    }

    /// Unconfirmed and confirmed associations now.
    pub(crate) fn counts(&self) -> (usize, usize) {
        let table = self.table();
        (
            table.unconfirmed_total,
            table.entries.len() - table.unconfirmed_total,
        )
    }

    /// How many Visitors the table ever admitted.
    #[cfg(test)]
    pub(crate) fn admitted(&self) -> u64 {
        self.table().next_id
    }

    #[cfg(test)]
    pub(crate) fn reply(&self, key: &VisitorTuple) -> Option<InitialReply> {
        self.table().entries.get(key).and_then(|entry| entry.reply)
    }

    /// Forgets the association, unless a later association already took its tuple.
    fn remove(&self, state: &AssociationState) -> Option<Entry> {
        let mut table = self.table();
        let current = table
            .entries
            .get(&state.key)
            .is_some_and(|entry| entry.state.id == state.id);
        current.then(|| table.remove(&state.key)).flatten()
    }

    fn millis(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_millis()).unwrap_or(u64::MAX)
    }
}

impl Table {
    fn insert(&mut self, entry: Entry) {
        let key = entry.state.key;
        *self
            .unconfirmed
            .entry(key.remote.ip().to_canonical())
            .or_default() += 1;
        self.unconfirmed_total += 1;
        self.unconfirmed_gauge.inc();
        self.deadlines.insert((entry.deadline, entry.state.id), key);
        self.entries.insert(key, entry);
    }

    /// Moves the entry to the confirmed state and drops its reply metadata. Its deadline stays:
    /// [`VisitorAssociations::expire`] then finds it confirmed and moves it to the idle one.
    fn confirm(&mut self, key: &VisitorTuple) {
        if self
            .entries
            .get_mut(key)
            .and_then(|entry| entry.reply.take())
            .is_some()
        {
            self.release_unconfirmed(key);
            self.confirmed_gauge.inc();
        }
    }

    fn reschedule(&mut self, key: &VisitorTuple, deadline: Instant) {
        if let Some(entry) = self.entries.get_mut(key) {
            self.deadlines.remove(&(entry.deadline, entry.state.id));
            entry.deadline = deadline;
            self.deadlines.insert((deadline, entry.state.id), *key);
        }
    }

    fn remove(&mut self, key: &VisitorTuple) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.deadlines.remove(&(entry.deadline, entry.state.id));
        if entry.reply.is_some() {
            self.release_unconfirmed(key);
        } else {
            self.confirmed_gauge.dec();
        }
        Some(entry)
    }

    fn release_unconfirmed(&mut self, key: &VisitorTuple) {
        self.unconfirmed_total -= 1;
        self.unconfirmed_gauge.dec();
        let source = key.remote.ip().to_canonical();
        if let Some(count) = self.unconfirmed.get_mut(&source) {
            *count -= 1;
            if *count == 0 {
                self.unconfirmed.remove(&source);
            }
        }
    }
}

impl AssociationState {
    fn touch(&self, millis: u64) {
        self.last_active.fetch_max(millis, Ordering::Relaxed);
    }

    fn close(&self, reason: AssociationCloseReason) {
        if let Some(association) = self.association.get() {
            association.close(reason);
        }
    }
}

impl RelayAssociationEvents for AssociationState {
    fn datagram(&self, payload: Bytes) {
        let Some(table) = self.table.upgrade() else {
            return;
        };
        self.touch(table.millis(Instant::now()));
        table.send_to_visitor(
            self.socket.as_ref(),
            self.key.remote,
            self.reply_from,
            &payload,
        );
    }

    /// The Tunnel side already forgot the association. An Endpoint without a QUIC Service for the
    /// hostname refuses an unconfirmed Visitor with an Initial close; every other end is silent.
    fn ended(&self, end: AssociationEnd) {
        let Some(table) = self.table.upgrade() else {
            return;
        };
        let Some(entry) = table.remove(self) else {
            return;
        };
        let (retired, rejection) = match end {
            AssociationEnd::Rejected(AssociationRejectReason::NoService) => {
                if let Some(reply) = &entry.reply {
                    table.send_initial_close(
                        self.socket.as_ref(),
                        self.key.remote,
                        self.reply_from,
                        reply,
                    );
                }
                (RetireReason::NoService, Some("endpoint-no-service"))
            }
            AssociationEnd::Rejected(AssociationRejectReason::Unavailable) => {
                (RetireReason::Unavailable, Some("endpoint-unavailable"))
            }
            AssociationEnd::Closed => (RetireReason::EndpointClosed, None),
            AssociationEnd::ConnectionLost => (RetireReason::ConnectionLost, None),
        };
        table.metrics.visitor_association_retired(retired);
        if let Some(reason) = rejection {
            table.log.route(
                EventLevel::Debug,
                ROUTE_REJECTED,
                self.hostname.as_str(),
                reason,
            );
        }
    }
}
