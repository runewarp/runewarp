//! PROTOTYPE Relay: one UDP socket shared by the Tunnel QUIC endpoint (Quinn) and blind Visitor
//! QUIC passthrough. A demux task reads every datagram and decides its owner before Quinn sees it.
//!
//! Owner test, in order:
//! - long header with a DCID learned for an association -> that association
//! - DCID carrying the Relay's keyed tag (Quinn issues only tagged CIDs) -> Quinn
//! - Initial whose (source, DCID) already classified as Tunnel -> Quinn
//! - other Initial -> bounded ClientHello reassembly -> SNI decides Tunnel, Visitor, or close
//! - short header: tagged DCID -> Quinn; learned DCID -> association; else the source tuple if
//!   exactly one association uses it; else drop.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ConnectionId, ConnectionIdGenerator, Runtime, UdpPoller};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::carrier::{self, Carrier, ControlWrite, Sent};
use crate::wire::{self, LongType};

pub const TUNNEL_CID_LEN: usize = 12;
const TAG_LEN: usize = 4;
pub const MAX_PATHS: usize = 4;
pub const MAX_PENDING_DATAGRAMS: usize = 4;
pub const PENDING_DEADLINE: Duration = Duration::from_secs(1);
/// Smallest inner datagram an association must carry: a client Initial.
pub const MIN_INNER: usize = 1200;

fn tag(key: &[u8; 32], body: &[u8]) -> [u8; TAG_LEN] {
    let digest = Sha256::new()
        .chain_update(key)
        .chain_update(body)
        .finalize();
    digest[..TAG_LEN].try_into().unwrap()
}

pub fn is_tunnel_cid(key: &[u8; 32], cid: &[u8]) -> bool {
    cid.len() >= TUNNEL_CID_LEN
        && tag(key, &cid[..TUNNEL_CID_LEN - TAG_LEN])
            == cid[TUNNEL_CID_LEN - TAG_LEN..TUNNEL_CID_LEN]
}

/// Quinn issues only CIDs the demux can recognise without Quinn's own table.
pub struct TaggedCidGenerator(pub [u8; 32]);

impl ConnectionIdGenerator for TaggedCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut cid = [0u8; TUNNEL_CID_LEN];
        let body: [u8; TUNNEL_CID_LEN - TAG_LEN] = rand::random();
        cid[..TUNNEL_CID_LEN - TAG_LEN].copy_from_slice(&body);
        cid[TUNNEL_CID_LEN - TAG_LEN..].copy_from_slice(&tag(&self.0, &body));
        ConnectionId::new(&cid)
    }
    fn validate(&self, cid: &ConnectionId) -> Result<(), quinn_proto::InvalidCid> {
        if is_tunnel_cid(&self.0, cid) {
            Ok(())
        } else {
            Err(quinn_proto::InvalidCid)
        }
    }
    fn cid_len(&self) -> usize {
        TUNNEL_CID_LEN
    }
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// The Quinn side of the shared socket: sends go straight out, receives come from the demux.
#[derive(Debug)]
pub struct DemuxedSocket {
    sender: Arc<dyn AsyncUdpSocket>,
    rx: Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    local: SocketAddr,
}

impl AsyncUdpSocket for DemuxedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.sender.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.sender.try_send(transmit)
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock().unwrap();
        match rx.poll_recv(cx) {
            Poll::Ready(Some((data, addr))) => {
                let len = data.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&data[..len]);
                meta[0] = RecvMeta {
                    addr,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::other("demux closed"))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn max_transmit_segments(&self) -> usize {
        self.sender.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        1
    }
    fn may_fragment(&self) -> bool {
        self.sender.may_fragment()
    }
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub to_quinn: u64,
    pub tunnel_client_hello_datagrams: Vec<usize>,
    pub visitor_client_hello_datagrams: Vec<usize>,
    pub admitted: u64,
    pub initial_close_sent: u64,
    pub admission_refused_ceiling: u64,
    pub routed_by_dcid: u64,
    pub routed_by_tuple: u64,
    pub learned_from_return: u64,
    pub learned_by_tuple: u64,
    pub retry_scids_learned: u64,
    pub paths_added: u64,
    pub drop_unknown: u64,
    pub drop_ambiguous: u64,
    pub drop_too_large: u64,
    pub drop_no_tunnel: u64,
    pub drop_pending_bound: u64,
    pub drop_unknown_version: u64,
    pub drop_early_zero_rtt: u64,
    pub drop_budget: u64,
    pub fanout: u64,
    pub paths_evicted: u64,
    /// Received GRO batches (more than one datagram per read) split by the demux.
    pub gro_batches: u64,
    /// Largest datagram of each admitted Visitor Initial flight.
    pub visitor_initial_sizes: Vec<usize>,
    /// First backend datagram carrying a server Initial, per association.
    pub backend_initial_sizes: Vec<usize>,
    pub retired: u64,
    pub log: Vec<String>,
}

struct PathEntry {
    id: u64,
    addr: SocketAddr,
    last: Instant,
    bytes_in: u64,
    bytes_out: u64,
}

impl PathEntry {
    fn new(id: u64, addr: SocketAddr) -> Self {
        Self {
            id,
            addr,
            last: Instant::now(),
            bytes_in: 0,
            bytes_out: 0,
        }
    }
}

struct Assoc {
    sni: String,
    /// Visitor tuples. Path 0 is the admitting tuple; rebinding adds more, evicting the least
    /// recently used once `MAX_PATHS` is reached.
    paths: Vec<PathEntry>,
    next_path: u64,
    dcids: HashSet<Vec<u8>>,
    cid_len: Option<usize>,
    last_seen: Instant,
    backend_initial_seen: bool,
}

struct Pending {
    datagrams: Vec<Vec<u8>>,
    asm: wire::ClientHelloAssembly,
    started: Instant,
    version: u32,
    client_scid: Vec<u8>,
}

struct Tunnel {
    carrier: Arc<Carrier>,
    control: ControlWrite,
}

#[derive(Default)]
struct State {
    assocs: HashMap<u64, Assoc>,
    by_dcid: HashMap<Vec<u8>, u64>,
    by_tuple: HashMap<SocketAddr, Vec<u64>>,
    cid_lens: BTreeSet<usize>,
    pending: HashMap<(SocketAddr, Vec<u8>), Pending>,
    tunnel_initials: HashMap<(SocketAddr, Vec<u8>), Instant>,
    next_assoc: u64,
    tunnel: Option<Tunnel>,
    stats: Stats,
}

pub struct RelayConfig {
    pub relay_hostnames: Vec<String>,
    /// Public hostnames routed to the Tunnel with `visitor-protocols` including `quic`.
    pub quic_hostnames: Vec<String>,
    pub idle_timeout: Duration,
    /// Cap each added (rebound) path at 3x the bytes received from it, never lifted.
    pub rebind_budget: bool,
    /// Send an unknown-DCID packet to every association on an ambiguous tuple.
    pub fanout_ambiguous: bool,
}

pub struct Relay {
    pub addr: SocketAddr,
    pub endpoint: quinn::Endpoint,
    socket: Arc<UdpSocket>,
    /// quinn-udp state for the shared socket. Quinn enables UDP GRO on it (Linux), so the demux
    /// must read with segment metadata and split each batch by stride.
    udp_state: quinn::udp::UdpSocketState,
    key: [u8; 32],
    config: RelayConfig,
    state: Mutex<State>,
}

pub fn frame(assoc: u64, path: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    wire::write_varint(&mut out, assoc);
    wire::write_varint(&mut out, path);
    out.extend_from_slice(payload);
    out
}

pub fn unframe(datagram: &[u8]) -> Option<(u64, u64, &[u8])> {
    let mut pos = 0;
    let assoc = wire::read_varint(datagram, &mut pos)?;
    let path = wire::read_varint(datagram, &mut pos)?;
    Some((assoc, path, &datagram[pos..]))
}

/// Tunnel framing per inner packet, including h3's 1-byte Quarter Stream ID.
pub fn framing_len(assoc: u64, path: u64) -> usize {
    1 + frame(assoc, path, &[]).len()
}

impl Relay {
    pub async fn start(
        std_socket: std::net::UdpSocket,
        server_config: quinn::ServerConfig,
        config: RelayConfig,
    ) -> io::Result<Arc<Self>> {
        std_socket.set_nonblocking(true)?;
        let addr = std_socket.local_addr()?;
        // LAB_RELAY_KEY (64 hex) keeps the CID tag key and stateless-reset key across restarts.
        let key: [u8; 32] = std::env::var("LAB_RELAY_KEY")
            .ok()
            .map(|hex| {
                (0..32)
                    .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap()
            })
            .unwrap_or_else(rand::random);
        let sender = quinn::TokioRuntime.wrap_udp_socket(std_socket.try_clone()?)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let demuxed = Arc::new(DemuxedSocket {
            sender,
            rx: Mutex::new(rx),
            local: addr,
        });
        let mut endpoint_config = if std::env::var("LAB_RELAY_KEY").is_ok() {
            quinn::EndpointConfig::new(Arc::new(ResetKey(key)))
        } else {
            quinn::EndpointConfig::default()
        };
        endpoint_config.cid_generator(move || Box::new(TaggedCidGenerator(key)));
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            Some(server_config),
            demuxed,
            Arc::new(quinn::TokioRuntime),
        )?;
        let udp_state = quinn::udp::UdpSocketState::new((&std_socket).into())?;
        let socket = Arc::new(UdpSocket::from_std(std_socket)?);
        let relay = Arc::new(Self {
            addr,
            endpoint,
            socket,
            udp_state,
            key,
            config,
            state: Mutex::new(State::default()),
        });
        tokio::spawn(relay.clone().demux(tx));
        tokio::spawn(relay.clone().accept_tunnels());
        tokio::spawn(relay.clone().expire());
        Ok(relay)
    }

    pub fn stats(&self) -> Stats {
        self.state.lock().unwrap().stats.clone()
    }

    pub fn associations(&self) -> Vec<(u64, String, Vec<SocketAddr>, usize)> {
        let state = self.state.lock().unwrap();
        let mut out: Vec<_> = state
            .assocs
            .iter()
            .map(|(id, a)| {
                (
                    *id,
                    a.sni.clone(),
                    a.paths.iter().map(|p| p.addr).collect(),
                    a.dcids.len(),
                )
            })
            .collect();
        out.sort_by_key(|entry| entry.0);
        out
    }

    pub fn tunnel_ceiling(&self) -> Option<usize> {
        let state = self.state.lock().unwrap();
        state.tunnel.as_ref().and_then(|t| t.carrier.ceiling())
    }

    pub fn tunnel_connection(&self) -> Option<quinn::Connection> {
        self.state
            .lock()
            .unwrap()
            .tunnel
            .as_ref()
            .map(|t| t.carrier.conn.clone())
    }

    pub fn carrier(&self) -> Option<Arc<Carrier>> {
        self.state
            .lock()
            .unwrap()
            .tunnel
            .as_ref()
            .map(|t| t.carrier.clone())
    }

    fn log(state: &mut State, line: String) {
        state.stats.log.push(line);
    }

    async fn accept_tunnels(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let relay = self.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let established = match carrier::accept(conn.clone()).await {
                    Ok(established) => established,
                    Err(err) => {
                        let mut state = relay.state.lock().unwrap();
                        Self::log(
                            &mut state,
                            format!("tunnel WebTransport setup failed: {err}"),
                        );
                        return;
                    }
                };
                let carrier::Established {
                    carrier,
                    mut reader,
                    control_write,
                    control_read: recv,
                } = established;
                {
                    let mut state = relay.state.lock().unwrap();
                    state.tunnel = Some(Tunnel {
                        carrier: carrier.clone(),
                        control: control_write,
                    });
                    Self::log(
                        &mut state,
                        format!("tunnel WebTransport session from {}", conn.remote_address()),
                    );
                }
                let control_relay = relay.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(recv).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let parts: Vec<_> = line.split(' ').collect();
                        if parts.first() == Some(&"CLOSE") {
                            if let Some(id) = parts.get(1).and_then(|v| v.parse().ok()) {
                                let mut state = control_relay.state.lock().unwrap();
                                Self::retire(&mut state, id, "endpoint close");
                            }
                        }
                    }
                });
                loop {
                    match reader.read_datagram().await {
                        Ok(datagram) => relay.handle_return(datagram.payload()).await,
                        Err(err) => {
                            let mut state = relay.state.lock().unwrap();
                            let ids: Vec<u64> = state.assocs.keys().copied().collect();
                            for id in ids {
                                Self::retire(&mut state, id, "tunnel lost");
                            }
                            if state
                                .tunnel
                                .as_ref()
                                .is_some_and(|t| t.carrier.conn.stable_id() == conn.stable_id())
                            {
                                state.tunnel = None;
                            }
                            Self::log(&mut state, format!("tunnel closed: {err}"));
                            return;
                        }
                    }
                }
            });
        }
    }

    fn retire(state: &mut State, id: u64, why: &str) {
        if let Some(assoc) = state.assocs.remove(&id) {
            for dcid in &assoc.dcids {
                state.by_dcid.remove(dcid);
            }
            for path in &assoc.paths {
                if let Some(list) = state.by_tuple.get_mut(&path.addr) {
                    list.retain(|a| *a != id);
                    if list.is_empty() {
                        state.by_tuple.remove(&path.addr);
                    }
                }
            }
            state.stats.retired += 1;
            Self::log(state, format!("assoc {id} ({}) retired: {why}", assoc.sni));
        }
    }

    async fn expire(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut closes = Vec::new();
            {
                let mut state = self.state.lock().unwrap();
                let now = Instant::now();
                let idle: Vec<u64> = state
                    .assocs
                    .iter()
                    .filter(|(_, a)| now - a.last_seen > self.config.idle_timeout)
                    .map(|(id, _)| *id)
                    .collect();
                for id in idle {
                    Self::retire(&mut state, id, "idle");
                    if let Some(t) = &state.tunnel {
                        closes.push((t.control.clone(), id));
                    }
                }
                state
                    .pending
                    .retain(|_, p| now - p.started < PENDING_DEADLINE);
                state
                    .tunnel_initials
                    .retain(|_, t| now - *t < Duration::from_secs(10));
            }
            for (control, id) in closes {
                let _ = control
                    .lock()
                    .await
                    .write_all(format!("CLOSE {id}\n").as_bytes())
                    .await;
            }
        }
    }

    async fn demux(self: Arc<Self>, quinn_tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>) {
        let mut buf = vec![0u8; 65_536];
        let mut batches = 0u64;
        loop {
            let mut meta = [RecvMeta::default()];
            let received = self
                .socket
                .async_io(tokio::io::Interest::READABLE, || {
                    let mut bufs = [IoSliceMut::new(&mut buf)];
                    self.udp_state
                        .recv((&*self.socket).into(), &mut bufs, &mut meta)
                })
                .await;
            if received.is_err() {
                continue;
            }
            let (len, stride, src) = (meta[0].len, meta[0].stride.max(1), meta[0].addr);
            if len > stride {
                batches += 1;
                self.state.lock().unwrap().stats.gro_batches = batches;
            }
            for datagram in buf[..len]
                .chunks(stride)
                .map(<[u8]>::to_vec)
                .collect::<Vec<_>>()
            {
                let actions = self.classify(datagram, src);
                for action in actions {
                    match action {
                        Action::Quinn(d) => {
                            let _ = quinn_tx.send((d, src));
                        }
                        Action::Tunnel(carrier, d) => {
                            if let Sent::TooLarge = carrier.send(d) {
                                self.state.lock().unwrap().stats.drop_too_large += 1;
                            }
                        }
                        Action::Reply(d) => {
                            let _ = self.socket.send_to(&d, src).await;
                        }
                        Action::Open(control, id, sni) => {
                            // Lifecycle goes on the reliable control stream; packets may beat it.
                            tokio::spawn(async move {
                                let _ = control
                                    .lock()
                                    .await
                                    .write_all(format!("OPEN {id} {sni}\n").as_bytes())
                                    .await;
                            });
                        }
                    }
                }
            }
        }
    }

    fn classify(&self, datagram: Vec<u8>, src: SocketAddr) -> Vec<Action> {
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        let first = datagram[0];
        if first & 0x80 == 0 {
            return self.classify_short(state, datagram, src);
        }
        let Some(header) = wire::parse_long(&datagram, 0) else {
            state.stats.drop_unknown_version += 1;
            return vec![];
        };
        if let Some(id) = state.by_dcid.get(&header.dcid).copied() {
            state.stats.routed_by_dcid += 1;
            return self.to_assoc(state, id, src, datagram, true);
        }
        if is_tunnel_cid(&self.key, &header.dcid) {
            state.stats.to_quinn += 1;
            return vec![Action::Quinn(datagram)];
        }
        let key = (src, header.dcid.clone());
        if state.tunnel_initials.contains_key(&key) {
            state.stats.to_quinn += 1;
            return vec![Action::Quinn(datagram)];
        }
        match header.ty {
            LongType::Initial => {}
            LongType::ZeroRtt => {
                state.stats.drop_early_zero_rtt += 1;
                return vec![];
            }
            _ => {
                state.stats.drop_unknown += 1;
                return vec![];
            }
        }
        let Some(frames) = wire::decrypt_client_initial(&datagram, &header) else {
            state.stats.drop_unknown += 1;
            return vec![];
        };
        let pending = state.pending.entry(key.clone()).or_insert_with(|| Pending {
            datagrams: Vec::new(),
            asm: Default::default(),
            started: Instant::now(),
            version: header.version,
            client_scid: header.scid.clone(),
        });
        pending.datagrams.push(datagram);
        pending.asm.add(wire::crypto_fragments(&frames));
        if pending.datagrams.len() > MAX_PENDING_DATAGRAMS
            || pending.asm.bytes > wire::MAX_CLIENT_HELLO
        {
            state.pending.remove(&key);
            state.stats.drop_pending_bound += 1;
            return vec![];
        }
        let Some(hello) = pending.asm.complete() else {
            return vec![];
        };
        let pending = state.pending.remove(&key).unwrap();
        let count = pending.datagrams.len();
        let sni = hello.sni.clone().unwrap_or_default();
        if self.config.relay_hostnames.iter().any(|h| *h == sni) {
            // Terminal Tunnel branch: a failed mTLS handshake never falls back to Visitors.
            state.stats.tunnel_client_hello_datagrams.push(count);
            state.tunnel_initials.insert(key, Instant::now());
            Self::log(
                state,
                format!(
                    "tunnel ClientHello sni={sni} datagrams={count} len={}",
                    hello.length
                ),
            );
            state.stats.to_quinn += count as u64;
            return pending.datagrams.into_iter().map(Action::Quinn).collect();
        }
        state.stats.visitor_client_hello_datagrams.push(count);
        if !self.config.quic_hostnames.iter().any(|h| *h == sni) {
            state.stats.initial_close_sent += 1;
            Self::log(
                state,
                format!("visitor sni={sni:?} unauthorized: Initial close unrecognized_name"),
            );
            return vec![Action::Reply(wire::initial_close_unrecognized_name(
                pending.version,
                &header.dcid,
                &pending.client_scid,
            ))];
        }
        let Some(tunnel) = state.tunnel.as_ref() else {
            state.stats.drop_no_tunnel += 1;
            return vec![];
        };
        let id = state.next_assoc;
        // Gate on the largest Initial this Visitor actually sent (quic-go and Chrome pad above 1200).
        let initial = pending.datagrams.iter().map(|d| d.len()).max().unwrap_or(0);
        state.stats.visitor_initial_sizes.push(initial);
        let need = initial.max(MIN_INNER) + framing_len(id, 0);
        let ceiling = tunnel.carrier.ceiling().unwrap_or(0);
        if ceiling < need {
            state.stats.admission_refused_ceiling += 1;
            Self::log(
                state,
                format!("visitor sni={sni} refused: tunnel datagram ceiling {ceiling} < {need}"),
            );
            return vec![];
        }
        state.next_assoc += 1;
        let conn = tunnel.carrier.clone();
        let control = tunnel.control.clone();
        state.assocs.insert(
            id,
            Assoc {
                sni: sni.clone(),
                paths: vec![PathEntry::new(0, src)],
                next_path: 1,
                dcids: HashSet::from([header.dcid.clone()]),
                cid_len: None,
                last_seen: Instant::now(),
                backend_initial_seen: false,
            },
        );
        state.by_dcid.insert(header.dcid.clone(), id);
        state.by_tuple.entry(src).or_default().push(id);
        state.stats.admitted += 1;
        Self::log(
            state,
            format!(
                "visitor sni={sni} alpn={:?} ech={} datagrams={count} -> assoc {id} (ceiling {ceiling}, need {need})",
                hello.alpn, hello.ech
            ),
        );
        let mut actions = vec![Action::Open(control, id, sni)];
        for d in pending.datagrams {
            actions.push(Action::Tunnel(conn.clone(), frame(id, 0, &d)));
        }
        actions
    }

    fn classify_short(&self, state: &mut State, datagram: Vec<u8>, src: SocketAddr) -> Vec<Action> {
        if datagram.len() > TUNNEL_CID_LEN
            && is_tunnel_cid(&self.key, &datagram[1..1 + TUNNEL_CID_LEN])
        {
            state.stats.to_quinn += 1;
            return vec![Action::Quinn(datagram)];
        }
        // Longest CID length first, so a short learned CID cannot shadow a longer one.
        for len in state.cid_lens.iter().rev().copied().collect::<Vec<_>>() {
            if let Some(dcid) = datagram.get(1..1 + len) {
                if let Some(id) = state.by_dcid.get(dcid).copied() {
                    state.stats.routed_by_dcid += 1;
                    return self.to_assoc(state, id, src, datagram, true);
                }
            }
        }
        match state.by_tuple.get(&src).map(|v| v.as_slice()) {
            Some([id]) => {
                let id = *id;
                state.stats.routed_by_tuple += 1;
                if let Some(len) = state.assocs.get(&id).and_then(|a| a.cid_len) {
                    if let Some(dcid) = datagram.get(1..1 + len) {
                        state.by_dcid.insert(dcid.to_vec(), id);
                        state
                            .assocs
                            .get_mut(&id)
                            .unwrap()
                            .dcids
                            .insert(dcid.to_vec());
                        state.stats.learned_by_tuple += 1;
                    }
                }
                self.to_assoc(state, id, src, datagram, false)
            }
            Some([]) | None => {
                state.stats.drop_unknown += 1;
                vec![]
            }
            Some(ids) if self.config.fanout_ambiguous => {
                let ids = ids.to_vec();
                state.stats.fanout += 1;
                ids.into_iter()
                    .flat_map(|id| self.to_assoc(state, id, src, datagram.clone(), false))
                    .collect()
            }
            Some(_) => {
                state.stats.drop_ambiguous += 1;
                vec![]
            }
        }
    }

    fn to_assoc(
        &self,
        state: &mut State,
        id: u64,
        src: SocketAddr,
        datagram: Vec<u8>,
        by_dcid: bool,
    ) -> Vec<Action> {
        let Some(conn) = state.tunnel.as_ref().map(|t| t.carrier.clone()) else {
            state.stats.drop_no_tunnel += 1;
            return vec![];
        };
        let now = Instant::now();
        let assoc = state.assocs.get_mut(&id).unwrap();
        assoc.last_seen = now;
        let mut evicted = None;
        let mut added = None;
        let index = match assoc.paths.iter().position(|p| p.addr == src) {
            Some(index) => index,
            None if by_dcid => {
                // Unambiguous rebinding: keep the old path, add a new one. The Endpoint mirrors
                // it with a new backend socket so the backend validates the new address itself.
                // Rebinding-added tuples never join the tuple fallback, so a party that knows
                // another Visitor's DCID cannot make that Visitor's tuple ambiguous.
                if assoc.paths.len() >= MAX_PATHS {
                    let lru = (0..assoc.paths.len())
                        .min_by_key(|i| assoc.paths[*i].last)
                        .unwrap();
                    evicted = Some(assoc.paths.remove(lru).addr);
                }
                let path_id = assoc.next_path;
                assoc.next_path += 1;
                assoc.paths.push(PathEntry::new(path_id, src));
                added = Some(path_id);
                assoc.paths.len() - 1
            }
            None => {
                state.stats.drop_unknown += 1;
                return vec![];
            }
        };
        let entry = &mut assoc.paths[index];
        entry.last = now;
        entry.bytes_in += datagram.len() as u64;
        let path = entry.id;
        if let Some(addr) = evicted {
            state.stats.paths_evicted += 1;
            if let Some(list) = state.by_tuple.get_mut(&addr) {
                list.retain(|a| *a != id);
            }
        }
        if let Some(path_id) = added {
            state.stats.paths_added += 1;
            Self::log(
                state,
                format!("assoc {id} rebinding: new path {path_id} from {src}"),
            );
        }
        vec![Action::Tunnel(conn, frame(id, path, &datagram))]
    }

    async fn handle_return(&self, datagram: &[u8]) {
        let Some((id, path, payload)) = unframe(datagram) else {
            return;
        };
        let target = {
            let mut state = self.state.lock().unwrap();
            let state = &mut *state;
            let Some(assoc) = state.assocs.get_mut(&id) else {
                state.stats.drop_unknown += 1;
                return;
            };
            assoc.last_seen = Instant::now();
            let rebind_budget = self.config.rebind_budget;
            let target = match assoc.paths.iter_mut().find(|p| p.id == path) {
                Some(entry) => {
                    let len = payload.len() as u64;
                    if entry.id > 0 && rebind_budget && entry.bytes_out + len > 3 * entry.bytes_in {
                        state.stats.drop_budget += 1;
                        return;
                    }
                    entry.bytes_out += len;
                    Some(entry.addr)
                }
                None => None,
            };
            let packets = wire::long_packets(payload);
            if packets.iter().any(|h| h.ty == LongType::Initial) {
                state.stats.backend_initial_sizes.push(payload.len());
            }
            // Learn backend-issued CIDs from visible long-header SCIDs (Initial, Handshake, Retry).
            for header in packets {
                if header.scid.is_empty() || assoc.dcids.contains(&header.scid) {
                    continue;
                }
                assoc.dcids.insert(header.scid.clone());
                assoc.cid_len = Some(header.scid.len());
                state.cid_lens.insert(header.scid.len());
                state.by_dcid.insert(header.scid.clone(), id);
                state.stats.learned_from_return += 1;
                if header.ty == LongType::Retry {
                    state.stats.retry_scids_learned += 1;
                    state.stats.log.push(format!(
                        "assoc {id} learned backend Retry SCID ({} bytes)",
                        header.scid.len()
                    ));
                }
            }
            target
        };
        if let Some(target) = target {
            let _ = self.socket.send_to(payload, target).await;
        }
    }
}

enum Action {
    Quinn(Vec<u8>),
    Tunnel(Arc<Carrier>, Vec<u8>),
    Reply(Vec<u8>),
    Open(ControlWrite, u64, String),
}

/// Lab stateless-reset key derived from the persistent Relay key (keyed SHA-256, not HMAC).
struct ResetKey([u8; 32]);

impl quinn_proto::crypto::HmacKey for ResetKey {
    fn sign(&self, data: &[u8], out: &mut [u8]) {
        let digest = Sha256::new()
            .chain_update(b"reset")
            .chain_update(self.0)
            .chain_update(data)
            .finalize();
        out.copy_from_slice(&digest[..out.len()]);
    }
    fn signature_len(&self) -> usize {
        32
    }
    fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), quinn_proto::crypto::CryptoError> {
        let mut expected = [0u8; 32];
        self.sign(data, &mut expected);
        if expected[..] == signature[..] {
            Ok(())
        } else {
            Err(quinn_proto::crypto::CryptoError)
        }
    }
}
