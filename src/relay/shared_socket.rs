//! The Relay's shared Tunnel and Visitor QUIC socket.
//!
//! A Tunnel listener socket can carry both Endpoint Tunnel connections and Visitor QUIC. Quinn
//! runs on [`SharedSocket`], an abstract socket that reads the real UDP socket and passes Quinn
//! only the datagrams [`Classifier`] assigns to it. Everything else is carried on a Visitor
//! association, held for reassembly, or dropped and counted. The Relay never sends version negotiation, Retry or stateless resets
//! toward a Visitor, because Quinn never sees a Visitor's packets.
//!
//! Classification, first match wins (see ADR 0020):
//!
//! 1. A long header with a version other than QUIC v1 or v2 drops.
//! 2. A Destination Connection ID the Relay issued goes to Quinn.
//! 3. A long header on a Tunnel handshake route goes to Quinn.
//! 4. A datagram on the tuple of a live Visitor association goes to that association, unless it is
//!    the start of another connection whose ClientHello names another hostname, which drops.
//! 5. A fresh Initial is reassembled until its ClientHello is complete. The Relay hostname as SNI
//!    sends it to Quinn and opens a Tunnel handshake route; any other SNI opens a Visitor
//!    association.
//! 6. Everything else drops.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aws_lc_rs::{constant_time, hmac};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ConnectionId, ConnectionIdGenerator, UdpPoller};

use super::visitor_quic::{
    CarryError, InitialReply, NewVisitor, VisitorAssociations, VisitorTuple,
};
use crate::quic_initial::{
    Header, HeaderError, InitialError, InitialReader, LongHeader, MIN_INITIAL_DATAGRAM, PacketType,
    Version, parse_header,
};
use crate::{PublicHostname, RelayHostname};

/// Length of every connection ID the Relay issues: a random body followed by a keyed tag.
pub(crate) const RELAY_CONNECTION_ID_LENGTH: usize = 16;
const CONNECTION_ID_BODY_LENGTH: usize = 8;

/// Datagrams one flow may buffer while its ClientHello is incomplete.
const MAX_FLOW_DATAGRAMS: usize = 4;
/// Bytes one flow may buffer while its ClientHello is incomplete.
const MAX_FLOW_BYTES: usize = 16 * 1024;
/// How long one flow may wait for the rest of its ClientHello.
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a Tunnel handshake route lasts: the handshake's own timeout.
const TUNNEL_ROUTE_TIMEOUT: Duration = crate::quic::HANDSHAKE_TIMEOUT;

/// Socket reads with nothing for Quinn before the socket yields to other tasks.
const MAX_EMPTY_READS: usize = 4;

/// Recognises the connection IDs this Relay process issues.
///
/// Each ID is 8 random bytes followed by the first 8 bytes of their HMAC-SHA-256 under a key
/// drawn fresh at every start. The demux and Quinn share one key, so the demux can route a
/// packet to Quinn without Quinn's connection table, and IDs from an earlier process no longer
/// validate.
#[derive(Clone)]
pub(crate) struct RelayConnectionIds {
    key: hmac::Key,
}

impl RelayConnectionIds {
    pub(crate) fn generate() -> Self {
        let key: [u8; 32] = rand::random();
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &key),
        }
    }

    /// A connection ID generator for Quinn under this key.
    pub(crate) fn generator(&self) -> RelayConnectionIdGenerator {
        RelayConnectionIdGenerator { ids: self.clone() }
    }

    /// Whether `cid` starts with a connection ID issued under this key.
    pub(crate) fn issued(&self, cid: &[u8]) -> bool {
        let Some(cid) = cid.get(..RELAY_CONNECTION_ID_LENGTH) else {
            return false;
        };
        let (body, tag) = cid.split_at(CONNECTION_ID_BODY_LENGTH);
        let expected = hmac::sign(&self.key, body);
        constant_time::verify_slices_are_equal(&expected.as_ref()[..tag.len()], tag).is_ok()
    }

    fn issue(&self) -> ConnectionId {
        let body: [u8; CONNECTION_ID_BODY_LENGTH] = rand::random();
        let tag = hmac::sign(&self.key, &body);
        let mut cid = [0_u8; RELAY_CONNECTION_ID_LENGTH];
        cid[..CONNECTION_ID_BODY_LENGTH].copy_from_slice(&body);
        cid[CONNECTION_ID_BODY_LENGTH..].copy_from_slice(
            &tag.as_ref()[..RELAY_CONNECTION_ID_LENGTH - CONNECTION_ID_BODY_LENGTH],
        );
        ConnectionId::new(&cid)
    }
}

pub(crate) struct RelayConnectionIdGenerator {
    ids: RelayConnectionIds,
}

impl ConnectionIdGenerator for RelayConnectionIdGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        self.ids.issue()
    }

    fn validate(&self, cid: &ConnectionId) -> Result<(), quinn_proto::InvalidCid> {
        if self.ids.issued(cid) {
            Ok(())
        } else {
            Err(quinn_proto::InvalidCid)
        }
    }

    fn cid_len(&self) -> usize {
        RELAY_CONNECTION_ID_LENGTH
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Why the demux dropped a datagram. Each reason counts datagrams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DropReason {
    /// Step 1: a long header with a version other than QUIC v1 or v2, or a version other than v1
    /// on its way to Quinn.
    UnsupportedVersion,
    /// Too short to hold a QUIC header.
    Malformed,
    /// Step 6: nothing routes it.
    Unroutable,
    /// A 0-RTT packet without an admitted Initial.
    ZeroRtt,
    /// A Visitor Initial, or a fresh one, in a datagram under 1,200 bytes.
    UndersizedInitial,
    /// A fresh Initial that does not decrypt, or whose frames are invalid.
    Undecryptable,
    /// A complete ClientHello without a usable SNI.
    InvalidClientHello,
    /// Reassembly ran past its per-flow or global bounds.
    ReassemblyLimit,
    /// Reassembly waited longer than a second.
    ReassemblyExpired,
    /// Step 4: a ClientHello for another hostname on a live association's tuple.
    ServerNameChanged,
    /// A Visitor for a hostname that takes no Visitor QUIC from this source.
    VisitorNotAuthorized,
    /// No Tunnel connection can carry the Visitor.
    NoTunnelConnection,
    /// The association table is full, globally or for this source.
    AssociationLimit,
    /// A Visitor datagram over its Tunnel connection's datagram ceiling.
    OversizedVisitorDatagram,
}

impl From<CarryError> for DropReason {
    fn from(error: CarryError) -> Self {
        match error {
            CarryError::NotAuthorized => Self::VisitorNotAuthorized,
            CarryError::NoConnection => Self::NoTunnelConnection,
            CarryError::TableFull => Self::AssociationLimit,
            CarryError::TooLarge => Self::OversizedVisitorDatagram,
        }
    }
}

impl DropReason {
    const COUNT: usize = 14;

    fn index(self) -> usize {
        self as usize
    }
}

/// A datagram held while its ClientHello was incomplete, with the metadata it arrived with.
#[derive(Debug)]
pub(crate) struct HeldDatagram {
    pub(crate) datagram: Vec<u8>,
    pub(crate) meta: RecvMeta,
}

impl PartialEq for HeldDatagram {
    fn eq(&self, other: &Self) -> bool {
        self.datagram == other.datagram
            && self.meta.addr == other.meta.addr
            && self.meta.dst_ip == other.meta.dst_ip
            && self.meta.ecn == other.meta.ecn
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Verdict {
    /// Pass the datagram to Quinn.
    Quinn,
    /// Sent on a Visitor association.
    Carried,
    /// Held until the rest of its ClientHello arrives.
    Held,
    /// A Tunnel ClientHello is complete: pass these datagrams to Quinn, in order, in place of the
    /// one just read. They include it.
    Replay(Vec<HeldDatagram>),
    Drop(DropReason),
}

/// Bounds on what the classifier keeps for flows it has not yet routed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClassifierLimits {
    pub(crate) max_reassemblies: usize,
    pub(crate) max_reassembly_bytes: usize,
    pub(crate) max_tunnel_routes: usize,
}

impl Default for ClassifierLimits {
    fn default() -> Self {
        Self {
            max_reassemblies: 4096,
            max_reassembly_bytes: 8 * 1024 * 1024,
            max_tunnel_routes: 4096,
        }
    }
}

/// A client's flow before it is routed: its source address and original Destination Connection ID.
type HandshakeKey = (SocketAddr, ConnectionId);

struct Reassembly {
    reader: InitialReader,
    held: Vec<HeldDatagram>,
    /// Bytes of `held`, for the per-flow cap.
    bytes: usize,
    started: Instant,
}

impl Reassembly {
    /// Memory charged to the global byte cap: held datagrams and the reader's CRYPTO buffer.
    fn charge(&self) -> usize {
        self.bytes + self.reader.buffered_bytes()
    }
}

/// The Visitor side of one shared socket.
pub(crate) struct VisitorSide {
    pub(crate) associations: Arc<VisitorAssociations>,
    /// The real socket, which sends what Endpoints return.
    pub(crate) socket: Arc<dyn AsyncUdpSocket>,
    pub(crate) local: SocketAddr,
}

impl VisitorSide {
    /// The datagram's full tuple. On a wildcard bind the local IP comes with the datagram.
    fn tuple(&self, meta: &RecvMeta) -> VisitorTuple {
        VisitorTuple {
            local: SocketAddr::new(
                meta.dst_ip.unwrap_or_else(|| self.local.ip()),
                self.local.port(),
            ),
            remote: meta.addr,
        }
    }
}

/// Decides where each datagram on a shared socket goes. One classifier serves one socket.
pub(crate) struct Classifier {
    visitors: VisitorSide,
    ids: RelayConnectionIds,
    relay_hostname: RelayHostname,
    limits: ClassifierLimits,
    reassemblies: HashMap<HandshakeKey, Reassembly>,
    /// Reassembly start order, oldest first. Entries may be stale; the map is authoritative.
    reassembly_order: VecDeque<(Instant, HandshakeKey)>,
    reassembly_bytes: usize,
    tunnel_routes: HashMap<HandshakeKey, Instant>,
    tunnel_route_order: VecDeque<(Instant, HandshakeKey)>,
    dropped: [u64; DropReason::COUNT],
}

impl fmt::Debug for Classifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Classifier")
            .field("reassemblies", &self.reassemblies.len())
            .field("tunnel_routes", &self.tunnel_routes.len())
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

impl Classifier {
    pub(crate) fn new(
        ids: RelayConnectionIds,
        relay_hostname: RelayHostname,
        limits: ClassifierLimits,
        visitors: VisitorSide,
    ) -> Self {
        Self {
            visitors,
            ids,
            relay_hostname,
            limits,
            reassemblies: HashMap::new(),
            reassembly_order: VecDeque::new(),
            reassembly_bytes: 0,
            tunnel_routes: HashMap::new(),
            tunnel_route_order: VecDeque::new(),
            dropped: [0; DropReason::COUNT],
        }
    }

    /// Datagrams dropped for `reason` so far.
    #[allow(dead_code)] // Read by tests until Visitor QUIC metrics expose the counts.
    pub(crate) fn dropped(&self, reason: DropReason) -> u64 {
        self.dropped[reason.index()]
    }

    /// Reassemblies the classifier still tracks, including order entries of flows that ended.
    #[cfg(test)]
    pub(crate) fn tracked_reassemblies(&self) -> usize {
        self.reassembly_order.len()
    }

    pub(crate) fn classify(&mut self, now: Instant, meta: RecvMeta, datagram: &[u8]) -> Verdict {
        self.expire(now);
        let verdict = self.route(now, meta, datagram);
        if let Verdict::Drop(reason) = verdict {
            self.count(reason, 1);
        }
        verdict
    }

    fn route(&mut self, now: Instant, meta: RecvMeta, datagram: &[u8]) -> Verdict {
        let header = match parse_header(datagram) {
            Ok(Header::Long(header)) => header,
            Ok(Header::Short) => {
                // Step 2. Short headers carry no connection ID length; the Relay's are 16 bytes.
                if self.ids.issued(&datagram[1..]) {
                    return Verdict::Quinn;
                }
                // Step 4, then 6.
                let tuple = self.visitors.tuple(&meta);
                return self
                    .visitors
                    .associations
                    .carry(now, &tuple, true, datagram)
                    .map_or(Verdict::Drop(DropReason::Unroutable), carried);
            }
            Err(HeaderError::UnsupportedVersion) => {
                return Verdict::Drop(DropReason::UnsupportedVersion);
            }
            Err(HeaderError::Malformed) => return Verdict::Drop(DropReason::Malformed),
        };
        // Steps 2 and 3.
        if self.ids.issued(header.dcid)
            || self
                .tunnel_routes
                .contains_key(&(meta.addr, ConnectionId::new(header.dcid)))
        {
            return to_quinn(&header);
        }
        if let Some(verdict) = self.live_association(now, meta, &header, datagram) {
            return verdict;
        }
        // Step 5, then 6.
        match header.packet_type {
            PacketType::Initial => self.fresh_initial(now, meta, &header, datagram),
            PacketType::ZeroRtt => Verdict::Drop(DropReason::ZeroRtt),
            PacketType::Handshake | PacketType::Retry => Verdict::Drop(DropReason::Unroutable),
        }
    }

    /// Step 4 for a long header.
    ///
    /// An Initial that decrypts under a connection ID the association has not seen starts another
    /// connection, or follows a backend's Retry. Its ClientHello decides, so it goes through
    /// reassembly. Every other Initial is carried: retransmissions reuse the first connection ID,
    /// and after the backend's first reply a client addresses the backend's, whose Initials only
    /// the first connection ID decrypts.
    fn live_association(
        &mut self,
        now: Instant,
        meta: RecvMeta,
        header: &LongHeader<'_>,
        datagram: &[u8],
    ) -> Option<Verdict> {
        let tuple = self.visitors.tuple(&meta);
        let live = self.visitors.associations.live(&tuple)?;
        if header.packet_type == PacketType::Initial {
            if datagram.len() < MIN_INITIAL_DATAGRAM {
                return Some(Verdict::Drop(DropReason::UndersizedInitial));
            }
            let dcid = ConnectionId::new(header.dcid);
            if dcid != live.initial_dcid
                && (self.reassemblies.contains_key(&(meta.addr, dcid))
                    || InitialReader::new(header)
                        .is_some_and(|mut reader| reader.read(datagram).is_ok()))
            {
                return Some(self.fresh_initial(now, meta, header, datagram));
            }
        }
        self.visitors
            .associations
            .carry(now, &tuple, false, datagram)
            .map(carried)
    }

    /// Opens an association for a complete Visitor ClientHello, or keeps the live one for the same
    /// hostname, and sends its datagrams.
    fn visitor_client_hello(
        &mut self,
        now: Instant,
        header: &LongHeader<'_>,
        hostname: &PublicHostname,
        held: &[HeldDatagram],
        meta: &RecvMeta,
        datagram: &[u8],
    ) -> Verdict {
        let associations = &self.visitors.associations;
        let key = self.visitors.tuple(meta);
        let reply = InitialReply {
            version: header.version,
            original_dcid: ConnectionId::new(header.dcid),
            client_scid: ConnectionId::new(header.scid),
        };
        let datagrams = || {
            held.iter()
                .map(|held| held.datagram.as_slice())
                .chain([datagram])
        };
        let opened = if associations.live(&key).is_some() {
            associations.restart(&key, reply);
            Ok(())
        } else {
            associations.open(
                now,
                NewVisitor {
                    key,
                    hostname,
                    socket: &self.visitors.socket,
                    reply_from: meta.dst_ip,
                    reply,
                    largest_datagram: datagrams().map(<[u8]>::len).max().unwrap_or_default(),
                },
            )
        };
        if let Err(error) = opened {
            self.count(error.into(), held.len() as u64);
            return Verdict::Drop(error.into());
        }
        let mut verdict = Verdict::Carried;
        for datagram in datagrams() {
            verdict = associations
                .carry(now, &key, false, datagram)
                .map_or(Verdict::Drop(DropReason::NoTunnelConnection), carried);
        }
        verdict
    }

    fn fresh_initial(
        &mut self,
        now: Instant,
        meta: RecvMeta,
        header: &LongHeader<'_>,
        datagram: &[u8],
    ) -> Verdict {
        if datagram.len() < MIN_INITIAL_DATAGRAM {
            return Verdict::Drop(DropReason::UndersizedInitial);
        }
        let key = (meta.addr, ConnectionId::new(header.dcid));
        let Some(mut reassembly) = self.reassemblies.remove(&key) else {
            let Some(mut reader) = InitialReader::new(header) else {
                return Verdict::Drop(DropReason::Unroutable);
            };
            return match reader.read(datagram) {
                Ok(Some(hello)) => {
                    self.route_client_hello(now, key, header, &hello, Vec::new(), meta, datagram)
                }
                Ok(None) => {
                    self.start_reassembly(now, key, reader, meta, datagram);
                    Verdict::Held
                }
                Err(error) => Verdict::Drop(initial_drop_reason(&error)),
            };
        };
        self.reassembly_bytes -= reassembly.charge();
        if reassembly.held.len() == MAX_FLOW_DATAGRAMS
            || reassembly.bytes + datagram.len() > MAX_FLOW_BYTES
        {
            self.count(DropReason::ReassemblyLimit, reassembly.held.len() as u64);
            return Verdict::Drop(DropReason::ReassemblyLimit);
        }
        match reassembly.reader.read(datagram) {
            Ok(Some(hello)) => {
                self.route_client_hello(now, key, header, &hello, reassembly.held, meta, datagram)
            }
            Ok(None) => {
                reassembly.bytes += datagram.len();
                reassembly.held.push(held(meta, datagram));
                self.reassembly_bytes += reassembly.charge();
                self.reassemblies.insert(key, reassembly);
                self.enforce_reassembly_bytes();
                Verdict::Held
            }
            // The datagram alone was bad; the flow keeps what it has.
            Err(error @ (InitialError::Undecryptable | InitialError::Malformed)) => {
                self.reassembly_bytes += reassembly.charge();
                self.reassemblies.insert(key, reassembly);
                Verdict::Drop(initial_drop_reason(&error))
            }
            Err(error) => {
                self.count(initial_drop_reason(&error), reassembly.held.len() as u64);
                Verdict::Drop(initial_drop_reason(&error))
            }
        }
    }

    /// Routes a complete ClientHello. `held` are the flow's earlier datagrams; `datagram` is the
    /// one that completed it.
    #[allow(clippy::too_many_arguments)]
    fn route_client_hello(
        &mut self,
        now: Instant,
        key: HandshakeKey,
        header: &LongHeader<'_>,
        hello: &crate::ParsedClientHello,
        mut held: Vec<HeldDatagram>,
        meta: RecvMeta,
        datagram: &[u8],
    ) -> Verdict {
        let hostname = hello.public_hostname();
        let live = self.visitors.associations.live(&self.visitors.tuple(&meta));
        if live.is_some_and(|live| live.hostname != *hostname) {
            self.count(DropReason::ServerNameChanged, held.len() as u64);
            return Verdict::Drop(DropReason::ServerNameChanged);
        }
        if hostname.as_str() != self.relay_hostname.as_str() {
            return self.visitor_client_hello(now, header, hostname, &held, &meta, datagram);
        }
        if header.version != Version::V1 {
            self.count(DropReason::UnsupportedVersion, held.len() as u64);
            return Verdict::Drop(DropReason::UnsupportedVersion);
        }
        self.add_tunnel_route(now, key);
        if held.is_empty() {
            Verdict::Quinn
        } else {
            held.push(self::held(meta, datagram));
            Verdict::Replay(held)
        }
    }

    fn start_reassembly(
        &mut self,
        now: Instant,
        key: HandshakeKey,
        reader: InitialReader,
        meta: RecvMeta,
        datagram: &[u8],
    ) {
        let reassembly = Reassembly {
            reader,
            held: vec![held(meta, datagram)],
            bytes: datagram.len(),
            started: now,
        };
        self.reassembly_bytes += reassembly.charge();
        self.reassemblies.insert(key, reassembly);
        self.reassembly_order.push_back((now, key));
        while self.reassemblies.len() > self.limits.max_reassemblies {
            self.evict_oldest_reassembly(DropReason::ReassemblyLimit);
        }
        self.enforce_reassembly_bytes();
        // Flows that ended leave their order entry behind. Drop those once they outnumber the
        // entry cap, so the queue stays within twice the cap at amortised constant cost.
        if self.reassembly_order.len() > 2 * self.limits.max_reassemblies {
            let reassemblies = &self.reassemblies;
            self.reassembly_order.retain(|(started, key)| {
                reassemblies
                    .get(key)
                    .is_some_and(|reassembly| reassembly.started == *started)
            });
        }
    }

    fn enforce_reassembly_bytes(&mut self) {
        while self.reassembly_bytes > self.limits.max_reassembly_bytes {
            self.evict_oldest_reassembly(DropReason::ReassemblyLimit);
        }
    }

    /// Evicts the oldest open reassembly, skipping order entries of flows that already ended.
    fn evict_oldest_reassembly(&mut self, reason: DropReason) {
        while let Some((started, key)) = self.reassembly_order.pop_front() {
            if self.remove_reassembly(started, key, reason) {
                return;
            }
        }
    }

    /// Removes the reassembly for `key` if it is the one that began at `started`.
    fn remove_reassembly(
        &mut self,
        started: Instant,
        key: HandshakeKey,
        reason: DropReason,
    ) -> bool {
        if self
            .reassemblies
            .get(&key)
            .is_some_and(|reassembly| reassembly.started == started)
            && let Some(reassembly) = self.reassemblies.remove(&key)
        {
            self.reassembly_bytes -= reassembly.charge();
            self.count(reason, reassembly.held.len() as u64);
            return true;
        }
        false
    }

    fn add_tunnel_route(&mut self, now: Instant, key: HandshakeKey) {
        self.tunnel_routes.insert(key, now);
        self.tunnel_route_order.push_back((now, key));
        while self.tunnel_routes.len() > self.limits.max_tunnel_routes {
            let Some((created, key)) = self.tunnel_route_order.pop_front() else {
                break;
            };
            if self.tunnel_routes.get(&key) == Some(&created) {
                self.tunnel_routes.remove(&key);
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        while let Some((started, key)) = self.reassembly_order.front().copied() {
            if now.saturating_duration_since(started) <= REASSEMBLY_TIMEOUT {
                break;
            }
            self.reassembly_order.pop_front();
            self.remove_reassembly(started, key, DropReason::ReassemblyExpired);
        }
        while let Some((created, key)) = self.tunnel_route_order.front().copied() {
            if now.saturating_duration_since(created) <= TUNNEL_ROUTE_TIMEOUT {
                break;
            }
            self.tunnel_route_order.pop_front();
            if self.tunnel_routes.get(&key) == Some(&created) {
                self.tunnel_routes.remove(&key);
            }
        }
    }

    fn count(&mut self, reason: DropReason, datagrams: u64) {
        self.dropped[reason.index()] += datagrams;
    }
}

fn carried(sent: Result<(), CarryError>) -> Verdict {
    match sent {
        Ok(()) => Verdict::Carried,
        Err(error) => Verdict::Drop(error.into()),
    }
}

/// Quinn speaks QUIC v1 only. Sending it another version would make it answer with version
/// negotiation.
fn to_quinn(header: &LongHeader<'_>) -> Verdict {
    if header.version == Version::V1 {
        Verdict::Quinn
    } else {
        Verdict::Drop(DropReason::UnsupportedVersion)
    }
}

fn initial_drop_reason(error: &InitialError) -> DropReason {
    match error {
        InitialError::Undecryptable | InitialError::Malformed => DropReason::Undecryptable,
        InitialError::CryptoTooLong => DropReason::ReassemblyLimit,
        InitialError::InvalidClientHello => DropReason::InvalidClientHello,
    }
}

fn held(meta: RecvMeta, datagram: &[u8]) -> HeldDatagram {
    HeldDatagram {
        datagram: datagram.to_vec(),
        meta,
    }
}

/// How a Tunnel listener socket is owned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocketRole {
    /// Carries Tunnel and Visitor QUIC. The demux reads it and feeds Quinn.
    Shared,
    /// Carries Tunnel QUIC only. Quinn owns it directly.
    #[cfg_attr(not(test), allow(dead_code))] // Bound once Visitor QUIC can listen elsewhere.
    TunnelOnly,
}

/// A Quinn endpoint for one bound Tunnel listener socket.
///
/// Every endpoint issues connection IDs under `ids`, so the demux on any shared socket can tell
/// them apart from a Visitor's. Visitors on a shared socket are carried in `associations`.
pub(crate) fn tunnel_endpoint(
    socket: std::net::UdpSocket,
    role: SocketRole,
    ids: &RelayConnectionIds,
    relay_hostname: &RelayHostname,
    associations: &Arc<VisitorAssociations>,
    server_config: quinn::ServerConfig,
) -> io::Result<quinn::Endpoint> {
    match role {
        SocketRole::Shared => {
            shared_tunnel_endpoint(socket, ids, relay_hostname, associations, server_config)
                .map(|(endpoint, _)| endpoint)
        }
        SocketRole::TunnelOnly => quinn::Endpoint::new(
            endpoint_config(ids),
            Some(server_config),
            socket,
            Arc::new(crate::relay_connection_log::RelayQuicRuntime),
        ),
    }
}

/// A Quinn endpoint on a [`SharedSocket`] over `socket`, and the shared socket itself.
pub(crate) fn shared_tunnel_endpoint(
    socket: std::net::UdpSocket,
    ids: &RelayConnectionIds,
    relay_hostname: &RelayHostname,
    associations: &Arc<VisitorAssociations>,
    server_config: quinn::ServerConfig,
) -> io::Result<(quinn::Endpoint, Arc<SharedSocket>)> {
    let runtime = Arc::new(crate::relay_connection_log::RelayQuicRuntime);
    let inner = quinn::Runtime::wrap_udp_socket(runtime.as_ref(), socket)?;
    let classifier = Classifier::new(
        ids.clone(),
        relay_hostname.clone(),
        ClassifierLimits::default(),
        VisitorSide {
            associations: Arc::clone(associations),
            socket: Arc::clone(&inner),
            local: inner.local_addr()?,
        },
    );
    let shared = Arc::new(SharedSocket::new(inner, classifier));
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        endpoint_config(ids),
        Some(server_config),
        Arc::clone(&shared) as Arc<dyn AsyncUdpSocket>,
        runtime,
    )?;
    Ok((endpoint, shared))
}

fn endpoint_config(ids: &RelayConnectionIds) -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    let ids = ids.clone();
    config.cid_generator(move || Box::new(ids.generator()));
    config
}

/// The abstract socket Quinn runs on for a shared Tunnel listener.
///
/// Receiving reads the real socket, keeps the datagrams the [`Classifier`] gives Quinn, and
/// passes their metadata through unchanged: the local destination IP that replies leave from on
/// a wildcard bind, ECN, and GRO segment sizes. A GRO batch that mixes Quinn's datagrams with
/// others is split by stride and compacted. Sending goes straight to the real socket.
#[derive(Debug)]
pub(crate) struct SharedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    demux: Mutex<Demux>,
}

#[derive(Debug)]
struct Demux {
    classifier: Classifier,
    /// Datagrams of completed Tunnel ClientHellos, delivered to Quinn before the next read.
    replay: VecDeque<HeldDatagram>,
}

impl SharedSocket {
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>, classifier: Classifier) -> Self {
        Self {
            inner,
            demux: Mutex::new(Demux {
                classifier,
                replay: VecDeque::new(),
            }),
        }
    }

    fn demux(&self) -> std::sync::MutexGuard<'_, Demux> {
        self.demux
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn dropped(&self, reason: DropReason) -> u64 {
        self.demux().classifier.dropped(reason)
    }
}

impl Demux {
    /// Classifies every datagram in the first `count` buffers and compacts Quinn's to the front.
    /// Returns how many buffers Quinn should read.
    fn filter(
        &mut self,
        now: Instant,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        count: usize,
    ) -> usize {
        let mut kept = 0;
        for index in 0..count {
            let received = meta[index];
            let length = received.len.min(bufs[index].len());
            let stride = match received.stride {
                0 => length,
                stride => stride.min(length),
            };
            let mut write = 0;
            let mut read = 0;
            while read < length {
                let end = (read + stride).min(length);
                let segment = RecvMeta {
                    len: end - read,
                    stride: end - read,
                    ..received
                };
                match self
                    .classifier
                    .classify(now, segment, &bufs[index][read..end])
                {
                    Verdict::Quinn => {
                        // Only the last segment may be shorter than the stride, so kept
                        // segments stay stride-aligned.
                        if write != read {
                            bufs[index].copy_within(read..end, write);
                        }
                        write += end - read;
                    }
                    Verdict::Replay(datagrams) => self.replay.extend(datagrams),
                    Verdict::Carried | Verdict::Held | Verdict::Drop(_) => {}
                }
                read = end;
            }
            if write == 0 {
                continue;
            }
            if kept != index {
                let (front, back) = bufs.split_at_mut(index);
                front[kept][..write].copy_from_slice(&back[0][..write]);
            }
            meta[kept] = RecvMeta {
                len: write,
                stride,
                ..received
            };
            kept += 1;
        }
        kept
    }

    fn deliver_replay(&mut self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> usize {
        let mut delivered = 0;
        while delivered < bufs.len().min(meta.len()) {
            let Some(held) = self.replay.pop_front() else {
                break;
            };
            let length = held.datagram.len();
            let Some(buf) = bufs[delivered].get_mut(..length) else {
                continue;
            };
            buf.copy_from_slice(&held.datagram);
            meta[delivered] = RecvMeta {
                len: length,
                stride: length,
                ..held.meta
            };
            delivered += 1;
        }
        delivered
    }
}

impl AsyncUdpSocket for SharedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut demux = self.demux();
        for _ in 0..MAX_EMPTY_READS {
            if !demux.replay.is_empty() {
                return Poll::Ready(Ok(demux.deliver_replay(bufs, meta)));
            }
            let count = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(count)) => count,
                other => return other,
            };
            let kept = demux.filter(Instant::now(), bufs, meta, count);
            if kept > 0 {
                return Poll::Ready(Ok(kept));
            }
        }
        // Yield, so a flood of datagrams Quinn never sees cannot hold its driver task.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
