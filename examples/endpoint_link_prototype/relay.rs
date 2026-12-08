//! PROTOTYPE (#464) lab Relay: Tunnel WebTransport sessions, link control (OPEN/ACCEPT/REJECT),
//! identity placement, and blind link-ID rewriting of datagrams (#462 items 7-14, 23).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use h3::quic::{BidiStream as _, RecvStream as _, SendStream as _};
use h3_datagram::datagram_handler::{DatagramSender, SendDatagramError};
use runewarp::IdentityRole;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::common::*;

type ServerSession = h3_webtransport::server::WebTransportSession<h3_quinn::Connection, Bytes>;
type Sender = DatagramSender<h3_quinn::datagram::SendDatagramHandler, Bytes>;

struct RConn {
    id: u64,
    identity: [u8; 32],
    conn: quinn::Connection,
    session: Arc<ServerSession>,
    sender: Mutex<Sender>,
    next_link: AtomicU64,
    active: AtomicUsize,
}

impl RConn {
    /// Payload ceiling for one link datagram (link ID + inner packet): Quinn's DATAGRAM ceiling
    /// minus h3's 1-byte Quarter Stream ID for session 0.
    fn ceiling(&self) -> usize {
        self.conn.max_datagram_size().unwrap_or(0).saturating_sub(1)
    }
}

#[derive(Default)]
struct Stats {
    opens: AtomicU64,
    accepted: AtomicU64,
    rej_unavailable: AtomicU64,
    rej_too_small: AtomicU64,
    rej_by_dest: AtomicU64,
    fwd: AtomicU64,
    fwd_bytes: AtomicU64,
    drop_unmapped: AtomicU64,
    drop_too_big: AtomicU64,
    drop_send: AtomicU64,
}

struct Relay {
    conns: Mutex<HashMap<u64, Arc<RConn>>>,
    /// (connection, link ID) -> (peer connection, peer link ID)
    links: Mutex<HashMap<(u64, u64), (u64, u64)>>,
    allow: Option<HashMap<[u8; 32], Vec<[u8; 32]>>>,
    misroute: bool,
    stats: Stats,
}

impl Relay {
    fn allowed(&self, dest: &[u8; 32], caller: &[u8; 32]) -> bool {
        match &self.allow {
            None => true,
            Some(m) => m
                .get(dest)
                .is_some_and(|c| c.contains(caller) || c.contains(&[0; 32])),
        }
    }
}

fn parse_allow(s: &str) -> Option<HashMap<[u8; 32], Vec<[u8; 32]>>> {
    if s == "*" {
        return None;
    }
    let mut m = HashMap::new();
    for entry in s.split(';').filter(|e| !e.is_empty()) {
        let (dest, callers) = entry.split_once('=').expect("dest=caller|caller");
        let callers = callers
            .split('|')
            .map(|c| if c == "*" { [0; 32] } else { parse_id(c) })
            .collect();
        m.insert(parse_id(dest), callers);
    }
    Some(m)
}

pub async fn run() -> Result<(), Error> {
    let key = load_key(&std::env::var("RELAY_KEY")?);
    let listen: SocketAddr = std::env::var("LISTEN")
        .unwrap_or("0.0.0.0:4433".into())
        .parse()?;
    let mut sc = quinn::ServerConfig::with_crypto(server_crypto(&key, IdentityRole::Relay, None));
    sc.transport_config(Arc::new(tunnel_transport(false)));
    sc.migration(true);
    let ep_cfg = match std::env::var("RESET_KEY") {
        Ok(k) => {
            use sha2::Digest;
            let d: [u8; 32] = sha2::Sha256::digest(k.as_bytes()).into();
            let mut c = quinn::EndpointConfig::new(Arc::new(ResetKey(d)));
            // Persist the CID hash key too: Quinn drops CIDs from another key before any reset.
            let cid_key = u64::from_le_bytes(d[..8].try_into().unwrap());
            c.cid_generator(move || {
                Box::new(quinn_proto::HashedConnectionIdGenerator::from_key(cid_key))
            });
            c
        }
        Err(_) => quinn::EndpointConfig::default(),
    };
    let ep = quinn::Endpoint::new(
        ep_cfg,
        Some(sc),
        std::net::UdpSocket::bind(listen)?,
        Arc::new(quinn::TokioRuntime),
    )?;
    let relay = Arc::new(Relay {
        conns: Mutex::new(HashMap::new()),
        links: Mutex::new(HashMap::new()),
        allow: parse_allow(&std::env::var("ALLOW").unwrap_or("*".into())),
        misroute: std::env::var("MISROUTE").is_ok(),
        stats: Stats::default(),
    });
    log(
        "relay",
        format!(
            "listening {listen} id {}",
            id_text(key.endpoint_identity().as_bytes())
        ),
    );
    tokio::spawn(stats_loop(relay.clone()));
    let next = AtomicU64::new(1);
    while let Some(incoming) = ep.accept().await {
        let relay = relay.clone();
        let id = next.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            if let Err(e) = serve_tunnel(relay, id, incoming).await {
                log("relay", format!("tunnel {id} ended: {e}"));
            }
        });
    }
    Ok(())
}

async fn stats_loop(relay: Arc<Relay>) {
    let mut last = String::new();
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let s = &relay.stats;
        let line = format!(
            "{{\"opens\":{},\"accepted\":{},\"rej_unavailable\":{},\"rej_too_small\":{},\"rej_by_dest\":{},\"fwd\":{},\"fwd_bytes\":{},\"drop_unmapped\":{},\"drop_too_big\":{},\"drop_send\":{},\"links\":{},\"tunnels\":{}}}",
            s.opens.load(Ordering::Relaxed),
            s.accepted.load(Ordering::Relaxed),
            s.rej_unavailable.load(Ordering::Relaxed),
            s.rej_too_small.load(Ordering::Relaxed),
            s.rej_by_dest.load(Ordering::Relaxed),
            s.fwd.load(Ordering::Relaxed),
            s.fwd_bytes.load(Ordering::Relaxed),
            s.drop_unmapped.load(Ordering::Relaxed),
            s.drop_too_big.load(Ordering::Relaxed),
            s.drop_send.load(Ordering::Relaxed),
            relay.links.lock().unwrap().len() / 2,
            relay.conns.lock().unwrap().len(),
        );
        if line != last {
            log("relay", format!("stats {line}"));
            last = line;
        }
    }
}

async fn serve_tunnel(relay: Arc<Relay>, id: u64, incoming: quinn::Incoming) -> Result<(), Error> {
    let conn = incoming.await?;
    let identity = peer_id(&conn).ok_or("no identity")?;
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
    if req.uri().path() != TUNNEL_PATH {
        return Err("bad tunnel path".into());
    }
    let session = Arc::new(ServerSession::accept(req, stream, h3).await?);
    let mut reader = session.datagram_reader();
    let rconn = Arc::new(RConn {
        id,
        identity,
        conn: conn.clone(),
        sender: Mutex::new(session.datagram_sender()),
        session: session.clone(),
        next_link: AtomicU64::new(1),
        active: AtomicUsize::new(0),
    });
    relay.conns.lock().unwrap().insert(id, rconn.clone());
    log(
        "relay",
        format!(
            "tunnel {id} up from {} identity {} ceiling {}",
            conn.remote_address(),
            short(&identity),
            rconn.ceiling()
        ),
    );

    let r = relay.clone();
    let rc = rconn.clone();
    let streams = tokio::spawn(async move {
        while let Ok(Some(resolver)) = rc.session.accept_bi().await {
            let (r, rc) = (r.clone(), rc.clone());
            tokio::spawn(async move {
                if let Ok(h3_webtransport::server::AcceptedBi::BidiStream(_, s)) =
                    resolver.resolve().await
                {
                    if let Err(e) = handle_control(r, rc, s).await {
                        log("relay", format!("control error: {e}"));
                    }
                }
            });
        }
    });

    let r = relay.clone();
    let dgrams = tokio::spawn(async move {
        while let Ok(d) = reader.read_datagram().await {
            forward(&r, id, d.payload());
        }
    });

    let reason = conn.closed().await;
    streams.abort();
    dgrams.abort();
    relay.conns.lock().unwrap().remove(&id);
    log("relay", format!("tunnel {id} closed: {reason}"));
    Ok(())
}

fn forward(relay: &Relay, from: u64, payload: &Bytes) {
    let Some((link, rest)) = get_varint(payload) else {
        return;
    };
    let Some((pc, plink)) = relay.links.lock().unwrap().get(&(from, link)).copied() else {
        relay.stats.drop_unmapped.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let Some(peer) = relay.conns.lock().unwrap().get(&pc).cloned() else {
        relay.stats.drop_unmapped.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let mut out = Vec::with_capacity(rest.len() + 8);
    put_varint(&mut out, plink);
    out.extend_from_slice(rest);
    // Never fragment: drop and count what the next leg can't carry.
    if out.len() > peer.ceiling() {
        relay.stats.drop_too_big.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let len = out.len();
    match peer.sender.lock().unwrap().send_datagram(Bytes::from(out)) {
        Ok(()) => {
            relay.stats.fwd.fetch_add(1, Ordering::Relaxed);
            relay
                .stats
                .fwd_bytes
                .fetch_add(len as u64, Ordering::Relaxed);
        }
        Err(SendDatagramError::TooLarge { .. }) => {
            relay.stats.drop_too_big.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => {
            relay.stats.drop_send.fetch_add(1, Ordering::Relaxed);
        }
    }
}

type WtBidi = h3_webtransport::stream::BidiStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn handle_control(
    relay: Arc<Relay>,
    caller: Arc<RConn>,
    stream: WtBidi,
) -> Result<(), Error> {
    let (mut cs, mut cr) = stream.split();
    if read_varint(&mut cr).await? != KIND_LINK_CONTROL {
        cs.reset(0x10);
        return Ok(());
    }
    if cr.read_u8().await? != OP_OPEN {
        cs.reset(0x10);
        return Ok(());
    }
    let mut dest = [0u8; 32];
    cr.read_exact(&mut dest).await?;
    relay.stats.opens.fetch_add(1, Ordering::Relaxed);

    let placed = tokio::time::timeout(Duration::from_secs(5), place(&relay, &caller, dest)).await;
    let (dconn, mut ds, mut dr, la, lb) = match placed {
        Ok(Ok(p)) => p,
        other => {
            let code = match other {
                Ok(Err(c)) => c,
                _ => REJECT_UNAVAILABLE,
            };
            match code {
                REJECT_TOO_SMALL => relay.stats.rej_too_small.fetch_add(1, Ordering::Relaxed),
                REJECT_UNAVAILABLE => relay.stats.rej_unavailable.fetch_add(1, Ordering::Relaxed),
                _ => relay.stats.rej_by_dest.fetch_add(1, Ordering::Relaxed),
            };
            log(
                "relay",
                format!(
                    "reject {} -> {}: {}",
                    short(&caller.identity),
                    short(&dest),
                    reject_name(code)
                ),
            );
            cs.write_all(&[OP_REJECT, code]).await?;
            cs.shutdown().await?;
            return Ok(());
        }
    };
    relay.stats.accepted.fetch_add(1, Ordering::Relaxed);
    let mut reply = vec![OP_ACCEPT];
    put_varint(&mut reply, la);
    cs.write_all(&reply).await?;
    log(
        "relay",
        format!(
            "link {}:{} <-> {}:{} ({} -> {}) ceilings {} / {}",
            caller.id,
            la,
            dconn.id,
            lb,
            short(&caller.identity),
            short(&dconn.identity),
            caller.ceiling(),
            dconn.ceiling()
        ),
    );

    // The link lives until either control stream ends or either Tunnel connection closes.
    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let why = tokio::select! {
        r = async { loop { match cr.read(&mut b1).await { Ok(0) | Err(_) => break, _ => {} } } } => { let _ = r; "caller control ended" }
        r = async { loop { match dr.read(&mut b2).await { Ok(0) | Err(_) => break, _ => {} } } } => { let _ = r; "destination control ended" }
        _ = caller.conn.closed() => "caller tunnel closed",
        _ = dconn.conn.closed() => "destination tunnel closed",
    };
    {
        let mut links = relay.links.lock().unwrap();
        links.remove(&(caller.id, la));
        links.remove(&(dconn.id, lb));
    }
    caller.active.fetch_sub(1, Ordering::Relaxed);
    dconn.active.fetch_sub(1, Ordering::Relaxed);
    cs.reset(0);
    ds.reset(0);
    cr.stop_sending(0);
    dr.stop_sending(0);
    log("relay", format!("link {}:{} closed: {why}", caller.id, la));
    Ok(())
}

type Placed = (
    Arc<RConn>,
    h3_webtransport::stream::SendStream<h3_quinn::SendStream<Bytes>, Bytes>,
    h3_webtransport::stream::RecvStream<h3_quinn::RecvStream, Bytes>,
    u64,
    u64,
);

async fn place(relay: &Relay, caller: &Arc<RConn>, dest: [u8; 32]) -> Result<Placed, u8> {
    // 1. allow-peers, 2. a connection authenticated as exactly the destination, least active.
    if !relay.allowed(&dest, &caller.identity) {
        return Err(REJECT_UNAVAILABLE);
    }
    let dconn = relay
        .conns
        .lock()
        .unwrap()
        .values()
        .filter(|c| c.id != caller.id && c.conn.close_reason().is_none())
        .filter(|c| c.identity == dest || relay.misroute)
        .min_by_key(|c| (c.active.load(Ordering::Relaxed), c.id))
        .cloned()
        .ok_or(REJECT_UNAVAILABLE)?;
    let need = INNER_MIN_MTU as usize + 2;
    if caller.ceiling() < need || dconn.ceiling() < need {
        return Err(REJECT_TOO_SMALL);
    }
    let la = caller.next_link.fetch_add(1, Ordering::Relaxed);
    let lb = dconn.next_link.fetch_add(1, Ordering::Relaxed);
    let stream = dconn
        .session
        .open_bi(dconn.session.session_id())
        .await
        .map_err(|_| REJECT_UNAVAILABLE)?;
    let (mut ds, mut dr) = stream.split();
    let mut open = Vec::new();
    put_varint(&mut open, KIND_LINK_CONTROL);
    open.push(OP_OPEN);
    put_varint(&mut open, lb);
    // Lab fault: a lying Relay announces the wrong caller identity.
    open.extend_from_slice(if std::env::var("LIE_CALLER").is_ok() {
        &[7u8; 32]
    } else {
        &caller.identity
    });
    ds.write_all(&open).await.map_err(|_| REJECT_UNAVAILABLE)?;
    match dr.read_u8().await.map_err(|_| REJECT_UNAVAILABLE)? {
        OP_ACCEPT => {}
        OP_REJECT => return Err(dr.read_u8().await.unwrap_or(REJECT_UNAVAILABLE)),
        _ => return Err(REJECT_UNAVAILABLE),
    }
    {
        let mut links = relay.links.lock().unwrap();
        links.insert((caller.id, la), (dconn.id, lb));
        links.insert((dconn.id, lb), (caller.id, la));
    }
    caller.active.fetch_add(1, Ordering::Relaxed);
    dconn.active.fetch_add(1, Ordering::Relaxed);
    Ok((dconn, ds, dr, la, lb))
}
