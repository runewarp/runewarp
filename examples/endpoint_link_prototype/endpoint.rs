//! PROTOTYPE (#464) lab Endpoint: Tunnel connections to one or more Relays, the caller and
//! destination sides of Endpoint links on one shared virtual-socket Quinn endpoint, and
//! TCP/UDP forwards and Services (#462 items 1-30).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h3::quic::{BidiStream as _, RecvStream as _, SendStream as _};
use h3_datagram::datagram_handler::{DatagramSender, HandleDatagramsExt};
use runewarp::{IdentityKey, IdentityRole};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::common::*;
use crate::vsock::{LinkCarrier, VSock};

type Sender = DatagramSender<h3_quinn::datagram::SendDatagramHandler, Bytes>;
type ClientSession =
    h3_webtransport::client::WebTransportSession<h3_quinn::BidiStream<Bytes>, Bytes>;
type ServerSession = h3_webtransport::server::WebTransportSession<h3_quinn::Connection, Bytes>;

const ROLE: &str = "endpoint";

#[derive(Default)]
struct Stats {
    tunnel_dgram_in: AtomicU64,
    tunnel_dgram_unmapped: AtomicU64,
    tunnel_send_too_large: AtomicU64,
    tunnel_send_err: AtomicU64,
    links_opened: AtomicU64,
    links_accepted: AtomicU64,
    link_open_failed: AtomicU64,
    caller_mismatch: AtomicU64,
    incoming_unknown: AtomicU64,
    flows_refused: AtomicU64,
    udp_oversize: AtomicU64,
    udp_unknown_flow: AtomicU64,
    udp_send_err: AtomicU64,
}

pub struct Ep {
    key: IdentityKey,
    me: [u8; 32],
    relay_id: [u8; 32],
    vsock: Arc<VSock>,
    quinn: quinn::Endpoint,
    direct: Option<quinn::Endpoint>,
    direct_peer: Option<SocketAddr>,
    tunnels: Mutex<Vec<Arc<Tunnel>>>,
    services: HashMap<(String, u8), SocketAddr>,
    service_allow: HashMap<String, Vec<[u8; 32]>>,
    pending: Mutex<HashMap<SocketAddr, [u8; 32]>>,
    upper: Mutex<HashMap<SocketAddr, u16>>,
    inner: Mutex<HashMap<SocketAddr, quinn::Connection>>,
    links: tokio::sync::Mutex<HashMap<[u8; 32], Arc<Link>>>,
    stats: Stats,
}

struct Tunnel {
    id: u64,
    conn: quinn::Connection,
    sender: Mutex<Sender>,
    links: Mutex<HashMap<u64, SocketAddr>>,
    ep: std::sync::Weak<Ep>,
    _driver: tokio::task::JoinHandle<()>,
}

#[derive(Debug)]
struct TunnelCarrier {
    tunnel: Arc<Tunnel>,
    link: u64,
}

impl std::fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tunnel({})", self.id)
    }
}

impl Tunnel {
    /// Largest inner packet for `link`: DATAGRAM ceiling minus Quarter Stream ID and link ID.
    fn max_packet(&self, link: u64) -> usize {
        self.conn
            .max_datagram_size()
            .unwrap_or(0)
            .saturating_sub(1 + varint_len(link))
    }
}

impl LinkCarrier for TunnelCarrier {
    fn send(&self, packet: &[u8]) {
        let mut out = Vec::with_capacity(packet.len() + 8);
        put_varint(&mut out, self.link);
        out.extend_from_slice(packet);
        let r = self
            .tunnel
            .sender
            .lock()
            .unwrap()
            .send_datagram(Bytes::from(out));
        if let Some(ep) = self.tunnel.ep.upgrade() {
            match r {
                Ok(()) => {}
                Err(h3_datagram::datagram_handler::SendDatagramError::TooLarge { .. }) => {
                    ep.stats
                        .tunnel_send_too_large
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    ep.stats.tunnel_send_err.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    fn max_packet(&self) -> Option<usize> {
        Some(self.tunnel.max_packet(self.link))
    }
    fn closed(&self) -> bool {
        self.tunnel.conn.close_reason().is_some()
    }
}

/// Caller side of one link.
struct Link {
    dest: [u8; 32],
    conn: quinn::Connection,
    session_id: u64,
    dgram: Mutex<Sender>,
    udp_flows: Mutex<HashMap<u64, (Arc<UdpSocket>, SocketAddr)>>,
    _control: Mutex<Option<quinn::SendStream>>,
}

impl Link {
    /// Largest application UDP payload: inner DATAGRAM ceiling minus Quarter Stream ID and flow ID.
    fn max_udp(&self, flow: u64) -> usize {
        self.conn
            .max_datagram_size()
            .unwrap_or(0)
            .saturating_sub(varint_len(self.session_id / 4) + varint_len(flow))
    }
}

fn parse_services(s: &str) -> HashMap<(String, u8), SocketAddr> {
    s.split(',')
        .filter(|e| !e.is_empty())
        .map(|e| {
            let (name, target) = e.split_once('=').expect("name=tcp://addr");
            let (scheme, addr) = target.split_once("://").expect("scheme://addr");
            let t = if scheme == "udp" {
                TRANSPORT_UDP
            } else {
                TRANSPORT_TCP
            };
            ((name.to_string(), t), addr.parse().expect("target addr"))
        })
        .collect()
}

fn parse_service_allow(s: &str) -> HashMap<String, Vec<[u8; 32]>> {
    s.split(';')
        .filter(|e| !e.is_empty())
        .map(|e| {
            let (name, callers) = e.split_once('=').expect("svc=caller|caller");
            let ids = callers
                .split('|')
                .map(|c| if c == "*" { [0; 32] } else { parse_id(c) })
                .collect();
            (name.to_string(), ids)
        })
        .collect()
}

impl Ep {
    fn service_admits(&self, name: &str, caller: &[u8; 32]) -> bool {
        match self.service_allow.get(name) {
            None => self.service_allow.is_empty(),
            Some(ids) => ids.contains(caller) || ids.contains(&[0; 32]),
        }
    }

    fn any_service_admits(&self, caller: &[u8; 32]) -> bool {
        self.services
            .keys()
            .any(|(n, _)| self.service_admits(n, caller))
    }

    fn cleanup_link(&self, vaddr: SocketAddr, why: &str) {
        self.vsock.unregister(vaddr);
        self.pending.lock().unwrap().remove(&vaddr);
        self.upper.lock().unwrap().remove(&vaddr);
        if let Some(c) = self.inner.lock().unwrap().remove(&vaddr) {
            c.close(0u32.into(), why.as_bytes());
        }
    }
}

pub async fn run() -> Result<(), Error> {
    let key = load_key(&std::env::var("KEY")?);
    let me = *key.endpoint_identity().as_bytes();
    let vsock = VSock::new();
    let mut ep_cfg = quinn::EndpointConfig::default();
    ep_cfg.max_udp_payload_size(1452)?;
    let quinn = quinn::Endpoint::new_with_abstract_socket(
        ep_cfg,
        Some(quinn::ServerConfig::with_crypto(server_crypto(
            &key,
            IdentityRole::Endpoint,
            None,
        ))),
        vsock.clone(),
        Arc::new(quinn::TokioRuntime),
    )?;
    let direct = match std::env::var("DIRECT_LISTEN") {
        Ok(a) => {
            let mut sc =
                quinn::ServerConfig::with_crypto(server_crypto(&key, IdentityRole::Endpoint, None));
            sc.transport_config(link_transport(1452));
            Some(quinn::Endpoint::server(sc, a.parse()?)?)
        }
        Err(_) if std::env::var("DIRECT_PEER").is_ok() => {
            Some(quinn::Endpoint::client("0.0.0.0:0".parse()?)?)
        }
        Err(_) => None,
    };
    let ep = Arc::new(Ep {
        me,
        relay_id: std::env::var("RELAY_ID")
            .map(|s| parse_id(&s))
            .unwrap_or([0; 32]),
        key,
        vsock,
        quinn,
        direct,
        direct_peer: std::env::var("DIRECT_PEER")
            .ok()
            .map(|a| a.parse().unwrap()),
        tunnels: Mutex::new(Vec::new()),
        services: parse_services(&std::env::var("SERVICES").unwrap_or_default()),
        service_allow: parse_service_allow(&std::env::var("SERVICE_ALLOW").unwrap_or_default()),
        pending: Mutex::new(HashMap::new()),
        upper: Mutex::new(HashMap::new()),
        inner: Mutex::new(HashMap::new()),
        links: tokio::sync::Mutex::new(HashMap::new()),
        stats: Stats::default(),
    });
    log(ROLE, format!("identity {}", id_text(&ep.me)));

    // Destination: accept inner handshakes on the shared endpoint (and the direct one, if any).
    tokio::spawn(accept_links(ep.clone(), ep.quinn.clone(), false));
    if std::env::var("DIRECT_LISTEN").is_ok() {
        tokio::spawn(accept_links(ep.clone(), ep.direct.clone().unwrap(), true));
    }

    // Tunnels.
    if let Ok(relays) = std::env::var("RELAYS") {
        let outer = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
        for (i, addr) in relays.split(',').filter(|a| !a.is_empty()).enumerate() {
            let addr: SocketAddr = addr.parse()?;
            tokio::spawn(tunnel_loop(
                ep.clone(),
                outer.clone(),
                addr,
                i as u64 * 1000,
            ));
        }
    }

    // Caller forwards.
    for spec in std::env::var("FORWARDS")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
    {
        let (proto, rest) = spec.split_once(':').unwrap();
        let (listen, target) = rest.rsplit_once('=').unwrap();
        let (dest, service) = target.split_once('/').unwrap();
        let dest = parse_id(dest);
        let listen: SocketAddr = listen.parse()?;
        if proto == "udp" {
            tokio::spawn(udp_forward(ep.clone(), listen, dest, service.to_string()));
        } else {
            tokio::spawn(tcp_forward(ep.clone(), listen, dest, service.to_string()));
        }
    }

    tokio::spawn(stats_loop(ep.clone()));
    // SIGTERM: close every Tunnel and link cleanly, so the Relay learns at once.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    term.recv().await;
    for t in ep.tunnels.lock().unwrap().iter() {
        t.conn.close(0u32.into(), b"shutdown");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    log(ROLE, "shutdown");
    std::process::exit(0);
}

async fn stats_loop(ep: Arc<Ep>) {
    let mut last = String::new();
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let s = &ep.stats;
        let v = &ep.vsock.stats;
        let ceilings: Vec<String> = ep
            .tunnels
            .lock()
            .unwrap()
            .iter()
            .map(|t| format!("{}", t.conn.max_datagram_size().unwrap_or(0)))
            .collect();
        let inner: Vec<String> = ep
            .inner
            .lock()
            .unwrap()
            .values()
            .map(|c| format!("{}", c.max_datagram_size().unwrap_or(0)))
            .collect();
        let line = format!(
            "{{\"tunnel_ceilings\":[{}],\"inner_dgram_ceilings\":[{}],\"routes\":{},\"vsock_sent\":{},\"vsock_recv\":{},\"vsock_recv_dropped\":{},\"vsock_unknown_peer\":{},\"tunnel_dgram_in\":{},\"tunnel_dgram_unmapped\":{},\"tunnel_send_too_large\":{},\"tunnel_send_err\":{},\"links_opened\":{},\"links_accepted\":{},\"link_open_failed\":{},\"caller_mismatch\":{},\"incoming_unknown\":{},\"flows_refused\":{},\"udp_oversize\":{},\"udp_unknown_flow\":{},\"udp_send_err\":{}}}",
            ceilings.join(","),
            inner.join(","),
            ep.vsock.routes(),
            v.sent.load(Ordering::Relaxed),
            v.recv.load(Ordering::Relaxed),
            v.recv_dropped_full.load(Ordering::Relaxed),
            v.send_unknown_peer.load(Ordering::Relaxed),
            s.tunnel_dgram_in.load(Ordering::Relaxed),
            s.tunnel_dgram_unmapped.load(Ordering::Relaxed),
            s.tunnel_send_too_large.load(Ordering::Relaxed),
            s.tunnel_send_err.load(Ordering::Relaxed),
            s.links_opened.load(Ordering::Relaxed),
            s.links_accepted.load(Ordering::Relaxed),
            s.link_open_failed.load(Ordering::Relaxed),
            s.caller_mismatch.load(Ordering::Relaxed),
            s.incoming_unknown.load(Ordering::Relaxed),
            s.flows_refused.load(Ordering::Relaxed),
            s.udp_oversize.load(Ordering::Relaxed),
            s.udp_unknown_flow.load(Ordering::Relaxed),
            s.udp_send_err.load(Ordering::Relaxed),
        );
        if line != last {
            log(ROLE, format!("stats {line}"));
            last = line;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Tunnel connections
// ---------------------------------------------------------------------------------------------

async fn tunnel_loop(ep: Arc<Ep>, outer: quinn::Endpoint, addr: SocketAddr, id_base: u64) {
    let mut n = 0;
    loop {
        n += 1;
        let started = Instant::now();
        match connect_tunnel(&ep, &outer, addr, id_base + n).await {
            Ok((tunnel, session)) => {
                log(
                    ROLE,
                    format!(
                        "tunnel {} up to {addr} in {:.0} ms, ceiling {:?}",
                        tunnel.id,
                        elapsed_ms(started),
                        tunnel.conn.max_datagram_size()
                    ),
                );
                ep.tunnels.lock().unwrap().push(tunnel.clone());
                // Destination: accept link OPENs from the Relay.
                let (e2, t2, s2) = (ep.clone(), tunnel.clone(), session.clone());
                let opens = tokio::spawn(async move {
                    while let Some(stream) = s2.accept_bi().await {
                        let (e, t) = (e2.clone(), t2.clone());
                        tokio::spawn(async move {
                            if let Err(err) = handle_open(e, t, stream).await {
                                log(ROLE, format!("open error: {err}"));
                            }
                        });
                    }
                });
                let reason = tunnel.conn.closed().await;
                opens.abort();
                ep.tunnels.lock().unwrap().retain(|t| t.id != tunnel.id);
                // Losing the Tunnel ends every link on it at once (#462 item 26).
                let slots: Vec<SocketAddr> = tunnel
                    .links
                    .lock()
                    .unwrap()
                    .drain()
                    .map(|(_, v)| v)
                    .collect();
                for v in &slots {
                    ep.cleanup_link(*v, "tunnel lost");
                }
                log(
                    ROLE,
                    format!(
                        "tunnel {} closed: {reason}; ended {} links",
                        tunnel.id,
                        slots.len()
                    ),
                );
                drop(session);
            }
            Err(e) => log(ROLE, format!("tunnel to {addr} failed: {e}")),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn connect_tunnel(
    ep: &Arc<Ep>,
    outer: &quinn::Endpoint,
    addr: SocketAddr,
    id: u64,
) -> Result<(Arc<Tunnel>, Arc<ClientSession>), Error> {
    let mut cfg = quinn::ClientConfig::new(client_crypto(&ep.key, ep.relay_id, true));
    cfg.transport_config(Arc::new(tunnel_transport(true)));
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        outer.connect_with(cfg, addr, "relay")?,
    )
    .await??;
    let (driver, send_request) = h3::client::builder()
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .webtransport_drafts([h3::ext::WebTransportDraft::Draft07])
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let sid = h3::quic::StreamId::try_from(0u64).unwrap();
    let sender = driver.get_datagram_sender(sid);
    let mut reader = driver.get_datagram_reader();
    let limits = h3_webtransport::client::Limits {
        incoming: 1024.try_into().unwrap(),
        pending_prefixes: 256.try_into().unwrap(),
        streams_per_session: 4096.try_into().unwrap(),
        ..Default::default()
    };
    let (mut driver, mut client) = h3_webtransport::client::new(driver, send_request, limits);
    let driver = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    let req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://relay{TUNNEL_PATH}"))
        .body(())?;
    let session = Arc::new(client.connect(req).await?);
    let tunnel = Arc::new(Tunnel {
        id,
        conn: conn.clone(),
        sender: Mutex::new(sender),
        links: Mutex::new(HashMap::new()),
        ep: Arc::downgrade(ep),
        _driver: driver,
    });
    let (e, t) = (ep.clone(), tunnel.clone());
    tokio::spawn(async move {
        while let Ok(d) = reader.read_datagram().await {
            e.stats.tunnel_dgram_in.fetch_add(1, Ordering::Relaxed);
            let Some((link, rest)) = get_varint(d.payload()) else {
                continue;
            };
            let vaddr = t.links.lock().unwrap().get(&link).copied();
            match vaddr {
                Some(v) => e.vsock.inject(v, rest.to_vec()),
                None => {
                    e.stats
                        .tunnel_dgram_unmapped
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    Ok((tunnel, session))
}

// ---------------------------------------------------------------------------------------------
// Destination side
// ---------------------------------------------------------------------------------------------

type WtBidi = h3_webtransport::stream::BidiStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn handle_open(ep: Arc<Ep>, tunnel: Arc<Tunnel>, stream: WtBidi) -> Result<(), Error> {
    let (mut s, mut r) = stream.split();
    if read_varint(&mut r).await? != KIND_LINK_CONTROL || r.read_u8().await? != OP_OPEN {
        s.reset(0x10);
        return Ok(());
    }
    let link = read_varint(&mut r).await?;
    let mut caller = [0u8; 32];
    r.read_exact(&mut caller).await?;
    // Link-level refusal uses the same generic code as the Relay (#462 item 10).
    if !ep.any_service_admits(&caller) {
        log(
            ROLE,
            format!("refuse link from {}: no Service admits it", short(&caller)),
        );
        s.write_all(&[OP_REJECT, REJECT_UNAVAILABLE]).await?;
        s.shutdown().await?;
        return Ok(());
    }
    let max = tunnel.max_packet(link);
    if max < INNER_MIN_MTU as usize {
        log(
            ROLE,
            format!(
                "refuse link from {}: carrier ceiling {max} < 1200",
                short(&caller)
            ),
        );
        s.write_all(&[OP_REJECT, REJECT_TOO_SMALL]).await?;
        s.shutdown().await?;
        return Ok(());
    }
    let vaddr = ep.vsock.register(Arc::new(TunnelCarrier {
        tunnel: tunnel.clone(),
        link,
    }));
    tunnel.links.lock().unwrap().insert(link, vaddr);
    // Per-link server config inputs are ready before the inner handshake can arrive.
    ep.pending.lock().unwrap().insert(vaddr, caller);
    ep.upper
        .lock()
        .unwrap()
        .insert(vaddr, max.min(u16::MAX as usize) as u16);
    s.write_all(&[OP_ACCEPT]).await?;
    log(
        ROLE,
        format!(
            "accept link {} from {} on tunnel {} as {vaddr}, carrier max {max}",
            link,
            short(&caller),
            tunnel.id
        ),
    );
    let mut buf = [0u8; 64];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            _ => {}
        }
    }
    tunnel.links.lock().unwrap().remove(&link);
    ep.cleanup_link(vaddr, "control ended");
    log(
        ROLE,
        format!(
            "link {link} on tunnel {} ended: control stream ended",
            tunnel.id
        ),
    );
    Ok(())
}

async fn accept_links(ep: Arc<Ep>, endpoint: quinn::Endpoint, direct: bool) {
    while let Some(inc) = endpoint.accept().await {
        let addr = inc.remote_address();
        let expected = if direct {
            None
        } else {
            ep.pending.lock().unwrap().remove(&addr)
        };
        if !direct && expected.is_none() {
            ep.stats.incoming_unknown.fetch_add(1, Ordering::Relaxed);
            inc.refuse();
            continue;
        }
        let upper = if direct {
            1452
        } else {
            ep.upper.lock().unwrap().get(&addr).copied().unwrap_or(1200)
        };
        let mut sc =
            quinn::ServerConfig::with_crypto(server_crypto(&ep.key, IdentityRole::Endpoint, None));
        sc.transport_config(link_transport(upper));
        sc.migration(false);
        let ep = ep.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let conn = match inc.accept_with(Arc::new(sc)) {
                Ok(c) => match c.await {
                    Ok(c) => c,
                    Err(e) => return log(ROLE, format!("inner handshake from {addr} failed: {e}")),
                },
                Err(e) => return log(ROLE, format!("inner accept failed: {e}")),
            };
            let caller = peer_id(&conn).unwrap();
            // The destination authenticates the caller from its certificate; the Relay's
            // announcement is only a cross-check (#462 item 4).
            if let Some(exp) = expected {
                if exp != caller {
                    ep.stats.caller_mismatch.fetch_add(1, Ordering::Relaxed);
                    log(
                        ROLE,
                        format!(
                            "caller mismatch: announced {} presented {}",
                            short(&exp),
                            short(&caller)
                        ),
                    );
                    conn.close(1u32.into(), b"caller mismatch");
                    return;
                }
            }
            ep.stats.links_accepted.fetch_add(1, Ordering::Relaxed);
            ep.inner.lock().unwrap().insert(addr, conn.clone());
            log(
                ROLE,
                format!(
                    "inner link from {} up in {:.0} ms (direct={direct})",
                    short(&caller),
                    elapsed_ms(started)
                ),
            );
            if let Err(e) = serve_link(ep.clone(), conn.clone(), caller).await {
                log(ROLE, format!("link from {} ended: {e}", short(&caller)));
            }
            if direct {
                ep.inner.lock().unwrap().remove(&addr);
            }
        });
    }
}

async fn serve_link(ep: Arc<Ep>, conn: quinn::Connection, caller: [u8; 32]) -> Result<(), Error> {
    let mut h3 = h3::server::builder()
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .webtransport_drafts([h3::ext::WebTransportDraft::Draft07])
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let resolver = h3.accept().await?.ok_or("closed before CONNECT")?;
    let (req, stream) = resolver.resolve_request().await?;
    if req.uri().path() != LINK_PATH {
        return Err("bad link path".into());
    }
    let session = Arc::new(ServerSession::accept(req, stream, h3).await?);
    let sender = Arc::new(Mutex::new(session.datagram_sender()));
    let mut reader = session.datagram_reader();
    let flows: Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>> = Arc::new(Mutex::new(HashMap::new()));
    let (e, f) = (ep.clone(), flows.clone());
    let dg = tokio::spawn(async move {
        while let Ok(d) = reader.read_datagram().await {
            let Some((flow, data)) = get_varint(d.payload()) else {
                continue;
            };
            let sock = f.lock().unwrap().get(&flow).cloned();
            match sock {
                Some(s) => {
                    let _ = s.try_send(data);
                }
                None => {
                    e.stats.udp_unknown_flow.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    while let Ok(Some(resolver)) = session.accept_bi().await {
        let (ep, flows, sender) = (ep.clone(), flows.clone(), sender.clone());
        tokio::spawn(async move {
            if let Ok(h3_webtransport::server::AcceptedBi::BidiStream(_, s)) =
                resolver.resolve().await
            {
                if let Err(e) = handle_flow(ep, caller, s, flows, sender).await {
                    log(ROLE, format!("flow error: {e}"));
                }
            }
        });
    }
    dg.abort();
    Ok(())
}

async fn handle_flow(
    ep: Arc<Ep>,
    caller: [u8; 32],
    mut stream: WtBidi,
    flows: Arc<Mutex<HashMap<u64, Arc<UdpSocket>>>>,
    sender: Arc<Mutex<Sender>>,
) -> Result<(), Error> {
    let flow = stream.recv_id().into_inner();
    let len = read_varint(&mut stream).await? as usize;
    let mut name = vec![0u8; len.min(255)];
    stream.read_exact(&mut name).await?;
    let name = String::from_utf8_lossy(&name).to_string();
    let transport = stream.read_u8().await?;
    let target = ep.services.get(&(name.clone(), transport)).copied();
    // Unknown Service, denied caller and missing target all get the same reset (#462 item 16).
    let target = match target {
        Some(t) if ep.service_admits(&name, &caller) => t,
        _ => {
            ep.stats.flows_refused.fetch_add(1, Ordering::Relaxed);
            log(
                ROLE,
                format!(
                    "refuse flow {flow} {name}/{transport} from {}",
                    short(&caller)
                ),
            );
            let (mut s, mut r) = stream.split();
            s.reset(FLOW_REFUSED as u64);
            r.stop_sending(FLOW_REFUSED as u64);
            return Ok(());
        }
    };
    if transport == TRANSPORT_TCP {
        let mut tcp = match TcpStream::connect(target).await {
            Ok(t) => t,
            Err(_) => {
                let (mut s, mut r) = stream.split();
                s.reset(FLOW_REFUSED as u64);
                r.stop_sending(FLOW_REFUSED as u64);
                return Ok(());
            }
        };
        tcp.set_nodelay(true)?;
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
        return Ok(());
    }
    let sock = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    sock.connect(target).await?;
    flows.lock().unwrap().insert(flow, sock.clone());
    let s2 = sock.clone();
    let ret = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = s2.recv(&mut buf).await {
            let mut out = Vec::with_capacity(n + 8);
            put_varint(&mut out, flow);
            out.extend_from_slice(&buf[..n]);
            let _ = sender.lock().unwrap().send_datagram(Bytes::from(out));
        }
    });
    let mut buf = [0u8; 64];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            _ => {}
        }
    }
    ret.abort();
    flows.lock().unwrap().remove(&flow);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Caller side
// ---------------------------------------------------------------------------------------------

async fn get_link(ep: &Arc<Ep>, dest: [u8; 32]) -> Result<Arc<Link>, Error> {
    let mut links = ep.links.lock().await;
    if let Some(l) = links.get(&dest) {
        if l.conn.close_reason().is_none() {
            return Ok(l.clone());
        }
    }
    let started = Instant::now();
    let r = if ep.direct_peer.is_some() {
        open_direct(ep, dest).await
    } else {
        open_link(ep, dest).await
    };
    match r {
        Ok(l) => {
            ep.stats.links_opened.fetch_add(1, Ordering::Relaxed);
            log(
                ROLE,
                format!(
                    "link to {} open in {:.0} ms, inner dgram ceiling {:?}",
                    short(&dest),
                    elapsed_ms(started),
                    l.conn.max_datagram_size()
                ),
            );
            links.insert(dest, l.clone());
            Ok(l)
        }
        Err(e) => {
            ep.stats.link_open_failed.fetch_add(1, Ordering::Relaxed);
            log(
                ROLE,
                format!(
                    "link to {} failed after {:.0} ms: {e}",
                    short(&dest),
                    elapsed_ms(started)
                ),
            );
            Err(e)
        }
    }
}

async fn open_link(ep: &Arc<Ep>, dest: [u8; 32]) -> Result<Arc<Link>, Error> {
    let tunnels: Vec<Arc<Tunnel>> = ep.tunnels.lock().unwrap().clone();
    if tunnels.is_empty() {
        return Err("no Tunnel connection".into());
    }
    let mut last: Error = "no attempt".into();
    // Bounded retries across connected Relays (#462 item 27).
    for tunnel in tunnels.iter().take(3) {
        match open_on(ep, tunnel, dest).await {
            Ok(l) => return Ok(l),
            Err(e) => last = e,
        }
    }
    Err(last)
}

async fn open_on(ep: &Arc<Ep>, tunnel: &Arc<Tunnel>, dest: [u8; 32]) -> Result<Arc<Link>, Error> {
    // The Endpoint opens a WebTransport bidi stream on the Tunnel session by hand: the h3 fork's
    // client has no open_bi, so write the 0x41 signal and session ID ourselves.
    let (mut cs, mut cr) = tunnel.conn.open_bi().await?;
    let mut hdr = Vec::new();
    put_varint(&mut hdr, WT_BIDI);
    put_varint(&mut hdr, 0);
    put_varint(&mut hdr, KIND_LINK_CONTROL);
    hdr.push(OP_OPEN);
    hdr.extend_from_slice(&dest);
    cs.write_all(&hdr).await?;
    let link = tokio::time::timeout(Duration::from_secs(5), async {
        match cr.read_u8().await? {
            OP_ACCEPT => Ok::<_, Error>(read_varint(&mut cr).await?),
            OP_REJECT => {
                Err(format!("rejected: {}", reject_name(cr.read_u8().await.unwrap_or(0))).into())
            }
            _ => Err("bad reply".into()),
        }
    })
    .await
    .map_err(|_| "OPEN timed out")??;
    let max = tunnel.max_packet(link);
    if max < INNER_MIN_MTU as usize {
        let _ = cs.reset(0u32.into());
        return Err(format!("too_small: carrier ceiling {max}").into());
    }
    let vaddr = ep.vsock.register(Arc::new(TunnelCarrier {
        tunnel: tunnel.clone(),
        link,
    }));
    tunnel.links.lock().unwrap().insert(link, vaddr);
    let fail = |e: String| {
        tunnel.links.lock().unwrap().remove(&link);
        ep.cleanup_link(vaddr, "open failed");
        e
    };
    let mut cfg = quinn::ClientConfig::new(client_crypto(&ep.key, dest, false));
    cfg.transport_config(link_transport(max.min(u16::MAX as usize) as u16));
    let connecting = ep
        .quinn
        .connect_with(cfg, vaddr, "link")
        .map_err(|e| fail(e.to_string()))?;
    let conn = match tokio::time::timeout(Duration::from_secs(5), connecting).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let _ = cs.reset(0u32.into());
            return Err(fail(format!("inner handshake failed: {e}")).into());
        }
        Err(_) => {
            let _ = cs.reset(0u32.into());
            return Err(fail("inner handshake timed out (too_small or lost)".into()).into());
        }
    };
    ep.inner.lock().unwrap().insert(vaddr, conn.clone());
    let link_obj = finish_link(conn.clone(), dest, Some(cs))
        .await
        .map_err(|e| fail(e.to_string()))?;
    // When either control stream ends, the link ends (#462 item 7).
    let (e, t, c) = (ep.clone(), tunnel.clone(), conn.clone());
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        tokio::select! {
            _ = async { loop { match cr.read(&mut buf).await { Ok(Some(0)) | Ok(None) | Err(_) => break, _ => {} } } } => {}
            _ = c.closed() => {}
        }
        t.links.lock().unwrap().remove(&link);
        e.cleanup_link(vaddr, "control ended");
        log(ROLE, format!("link {link} on tunnel {} ended", t.id));
    });
    Ok(link_obj)
}

async fn open_direct(ep: &Arc<Ep>, dest: [u8; 32]) -> Result<Arc<Link>, Error> {
    let mut cfg = quinn::ClientConfig::new(client_crypto(&ep.key, dest, false));
    cfg.transport_config(link_transport(1452));
    let direct = ep.direct.as_ref().unwrap();
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        direct.connect_with(cfg, ep.direct_peer.unwrap(), "link")?,
    )
    .await
    .map_err(|_| "direct handshake timed out")??;
    finish_link(conn, dest, None).await
}

async fn finish_link(
    conn: quinn::Connection,
    dest: [u8; 32],
    control: Option<quinn::SendStream>,
) -> Result<Arc<Link>, Error> {
    let (driver, send_request) = h3::client::builder()
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_webtransport_sessions(1)
        .webtransport_drafts([h3::ext::WebTransportDraft::Draft07])
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let sid = h3::quic::StreamId::try_from(0u64).unwrap();
    let sender = driver.get_datagram_sender(sid);
    let mut reader = driver.get_datagram_reader();
    let (mut driver, mut client) =
        h3_webtransport::client::new(driver, send_request, Default::default());
    tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    let req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://link{LINK_PATH}"))
        .body(())?;
    let session = client.connect(req).await?;
    let session_id = h3::quic::StreamId::from(session.session_id()).into_inner();
    let link = Arc::new(Link {
        dest,
        conn: conn.clone(),
        session_id,
        dgram: Mutex::new(sender),
        udp_flows: Mutex::new(HashMap::new()),
        _control: Mutex::new(control),
    });
    let l = link.clone();
    tokio::spawn(async move {
        let _session = session;
        while let Ok(d) = reader.read_datagram().await {
            let Some((flow, data)) = get_varint(d.payload()) else {
                continue;
            };
            let target = l.udp_flows.lock().unwrap().get(&flow).cloned();
            if let Some((sock, src)) = target {
                let _ = sock.try_send_to(data, src);
            }
        }
    });
    Ok(link)
}

/// Open one flow stream: WebTransport signal, session ID, then the `{service, transport}` header.
async fn open_flow(
    link: &Link,
    service: &str,
    transport: u8,
) -> Result<(quinn::SendStream, quinn::RecvStream), Error> {
    let (mut s, r) = link.conn.open_bi().await?;
    let mut hdr = Vec::new();
    put_varint(&mut hdr, WT_BIDI);
    put_varint(&mut hdr, link.session_id);
    put_varint(&mut hdr, service.len() as u64);
    hdr.extend_from_slice(service.as_bytes());
    hdr.push(transport);
    s.write_all(&hdr).await?;
    Ok((s, r))
}

async fn tcp_forward(ep: Arc<Ep>, listen: SocketAddr, dest: [u8; 32], service: String) {
    let listener = TcpListener::bind(listen).await.unwrap();
    log(
        ROLE,
        format!("forward tcp {listen} -> {}/{service}", short(&dest)),
    );
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            continue;
        };
        let (ep, service) = (ep.clone(), service.clone());
        tokio::spawn(async move {
            let _ = sock.set_nodelay(true);
            // A failed link open closes the local connection at once: never a silent hang.
            let Ok(link) = get_link(&ep, dest).await else {
                return;
            };
            let (s, r) = match open_flow(&link, &service, TRANSPORT_TCP).await {
                Ok(x) => x,
                Err(e) => return log(ROLE, format!("flow open failed: {e}")),
            };
            if std::env::var("FLOW_PRIORITY").is_ok() {
                // Experiment (#464 decision 2B): small flows first. A flow keeps priority 0
                // until it has sent 64 KiB, then drops to -1 so bulk yields to interactive.
                let (mut sr, mut sw) = sock.into_split();
                let (mut s, mut r) = (s, r);
                let up = async move {
                    let mut buf = vec![0u8; 16384];
                    let mut sent = 0usize;
                    loop {
                        let n = sr.read(&mut buf).await?;
                        if n == 0 {
                            let _ = s.finish();
                            return Ok::<_, std::io::Error>(());
                        }
                        s.write_all(&buf[..n]).await?;
                        sent += n;
                        if sent > 65536 {
                            let _ = s.set_priority(-1);
                        }
                    }
                };
                let down = async move { tokio::io::copy(&mut r, &mut sw).await.map(|_| ()) };
                let _ = tokio::join!(up, down);
                return;
            }
            let mut remote = tokio::io::join(r, s);
            if let Err(e) = tokio::io::copy_bidirectional(&mut sock, &mut remote).await {
                log(ROLE, format!("tcp flow {service} ended: {e}"));
            }
        });
    }
}

struct UdpFlow {
    link: Arc<Link>,
    id: u64,
    _send: quinn::SendStream,
    warned: bool,
}

async fn udp_forward(ep: Arc<Ep>, listen: SocketAddr, dest: [u8; 32], service: String) {
    let sock = Arc::new(UdpSocket::bind(listen).await.unwrap());
    log(
        ROLE,
        format!("forward udp {listen} -> {}/{service}", short(&dest)),
    );
    let mut flows: HashMap<SocketAddr, UdpFlow> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let Ok((n, src)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let alive = flows
            .get(&src)
            .is_some_and(|f| f.link.conn.close_reason().is_none());
        if !alive {
            flows.remove(&src);
            let Ok(link) = get_link(&ep, dest).await else {
                continue;
            };
            let (s, mut r) = match open_flow(&link, &service, TRANSPORT_UDP).await {
                Ok(x) => x,
                Err(e) => {
                    log(ROLE, format!("udp flow open failed: {e}"));
                    continue;
                }
            };
            let id = quinn::VarInt::from(s.id()).into_inner();
            link.udp_flows
                .lock()
                .unwrap()
                .insert(id, (sock.clone(), src));
            let l = link.clone();
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                loop {
                    match r.read(&mut b).await {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(e) => {
                            log(ROLE, format!("udp flow {id} ended: {e}"));
                            break;
                        }
                    }
                }
                l.udp_flows.lock().unwrap().remove(&id);
            });
            flows.insert(
                src,
                UdpFlow {
                    link,
                    id,
                    _send: s,
                    warned: false,
                },
            );
        }
        let f = flows.get_mut(&src).unwrap();
        let max = f.link.max_udp(f.id);
        if n > max {
            // Oversized application messages are dropped and counted, never fragmented.
            ep.stats.udp_oversize.fetch_add(1, Ordering::Relaxed);
            if !f.warned {
                log(ROLE, format!("udp message {n} > max {max}: dropped"));
                f.warned = true;
            }
            continue;
        }
        let mut out = Vec::with_capacity(n + 8);
        put_varint(&mut out, f.id);
        out.extend_from_slice(&buf[..n]);
        if f.link
            .dgram
            .lock()
            .unwrap()
            .send_datagram(Bytes::from(out))
            .is_err()
        {
            ep.stats.udp_send_err.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[allow(dead_code)]
fn _unused(l: &Link) -> [u8; 32] {
    l.dest
}
