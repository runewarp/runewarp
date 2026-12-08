//! PROTOTYPE Endpoint: one Tunnel connection to the Relay. Each association gets one backend UDP
//! socket per Visitor path, so a Visitor rebinding reaches the Local backend as a new source port
//! and the backend validates the new path itself (RFC 9000 section 9).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::carrier::{self, Carrier, ClientSession, ControlWrite, Sent};
use crate::relay::{frame, framing_len, unframe};

/// Largest server Initial seen from a real backend (quic-go pads to 1280). The Endpoint cannot
/// know a backend's Initial size before it answers, so it gates its direction on this.
pub const BACKEND_INITIAL_FLOOR: usize = 1280;

#[derive(Debug, Default, Clone)]
pub struct EndpointStats {
    pub buffered_before_open: u64,
    pub dropped_before_open: u64,
    pub backend_sockets: u64,
    pub to_backend: u64,
    pub from_backend: u64,
    pub drop_too_large: u64,
    pub refused_ceiling: u64,
    pub no_service: u64,
    pub closed: u64,
}

struct Path {
    socket: Arc<UdpSocket>,
    task: JoinHandle<()>,
}

struct Assoc {
    backend: SocketAddr,
    paths: HashMap<u64, Path>,
}

impl Drop for Assoc {
    fn drop(&mut self) {
        for path in self.paths.values() {
            path.task.abort();
        }
    }
}

#[derive(Default)]
struct State {
    assocs: HashMap<u64, Assoc>,
    pending: HashMap<u64, (Instant, Vec<(u64, Vec<u8>)>)>,
    stats: EndpointStats,
}

pub struct EndpointSide {
    pub endpoint: quinn::Endpoint,
    pub conn: quinn::Connection,
    pub carrier: Arc<Carrier>,
    pub session: Arc<ClientSession>,
    services: HashMap<String, SocketAddr>,
    state: Arc<Mutex<State>>,
    control: ControlWrite,
}

const PENDING_LIMIT: usize = 8;

impl EndpointSide {
    pub async fn connect(
        endpoint: quinn::Endpoint,
        relay: SocketAddr,
        relay_hostname: &str,
        services: HashMap<String, SocketAddr>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        let conn = endpoint.connect(relay, relay_hostname)?.await?;
        let (established, session) = carrier::connect(conn.clone(), relay_hostname).await?;
        let carrier::Established {
            carrier,
            mut reader,
            control_write,
            control_read: recv,
        } = established;
        let side = Arc::new(Self {
            endpoint,
            conn: conn.clone(),
            carrier,
            session,
            services,
            state: Arc::new(Mutex::new(State::default())),
            control: control_write,
        });
        let control_side = side.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(recv).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let parts: Vec<_> = line.split(' ').collect();
                match parts.as_slice() {
                    ["OPEN", id, sni] => control_side.open(id.parse().unwrap(), sni).await,
                    ["CLOSE", id] => {
                        let mut state = control_side.state.lock().unwrap();
                        if state.assocs.remove(&id.parse().unwrap()).is_some() {
                            state.stats.closed += 1;
                        }
                    }
                    _ => {}
                }
            }
        });
        let datagram_side = side.clone();
        tokio::spawn(async move {
            while let Ok(datagram) = reader.read_datagram().await {
                datagram_side.inbound(datagram.payload()).await;
            }
            // Tunnel loss retires every association.
            datagram_side.state.lock().unwrap().assocs.clear();
        });
        Ok(side)
    }

    pub fn stats(&self) -> EndpointStats {
        self.state.lock().unwrap().stats.clone()
    }

    /// Send full-ceiling filler datagrams (to an unused association) so Quinn sees large-packet
    /// loss on a shrunk path and runs black-hole detection deterministically.
    pub fn blast(&self, count: usize) {
        for _ in 0..count {
            if let Some(max) = self.carrier.ceiling() {
                let mut filler = frame(1 << 29, 0, &[]);
                filler.resize(max - 1, 0);
                let _ = self.carrier.send(filler);
            }
        }
    }

    pub fn association_count(&self) -> usize {
        self.state.lock().unwrap().assocs.len()
    }

    async fn open(&self, id: u64, sni: &str) {
        let backend = self
            .services
            .get(sni)
            .or_else(|| self.services.get("*"))
            .copied();
        let ceiling = self.carrier.ceiling().unwrap_or(0);
        let refuse = {
            let mut state = self.state.lock().unwrap();
            match backend {
                None => {
                    state.stats.no_service += 1;
                    Some("no-service")
                }
                Some(_) if ceiling < gate_floor() + framing_len(id, 0) => {
                    state.stats.refused_ceiling += 1;
                    Some("ceiling")
                }
                Some(backend) => {
                    state.assocs.insert(
                        id,
                        Assoc {
                            backend,
                            paths: HashMap::new(),
                        },
                    );
                    None
                }
            }
        };
        if let Some(reason) = refuse {
            self.state.lock().unwrap().pending.remove(&id);
            let _ = self
                .control
                .lock()
                .await
                .write_all(format!("CLOSE {id} {reason}\n").as_bytes())
                .await;
            return;
        }
        let pending = self.state.lock().unwrap().pending.remove(&id);
        if let Some((_, packets)) = pending {
            for (path, payload) in packets {
                self.deliver(id, path, payload).await;
            }
        }
    }

    async fn inbound(&self, datagram: &[u8]) {
        let Some((id, path, payload)) = unframe(datagram) else {
            return;
        };
        let known = {
            let mut state = self.state.lock().unwrap();
            if state.assocs.contains_key(&id) {
                true
            } else {
                // Packets may beat the reliable OPEN: buffer a few, briefly.
                let now = Instant::now();
                state
                    .pending
                    .retain(|_, (t, _)| now - *t < Duration::from_secs(1));
                let entry = state.pending.entry(id).or_insert_with(|| (now, Vec::new()));
                if entry.1.len() < PENDING_LIMIT {
                    entry.1.push((path, payload.to_vec()));
                    state.stats.buffered_before_open += 1;
                } else {
                    state.stats.dropped_before_open += 1;
                }
                false
            }
        };
        if known {
            self.deliver(id, path, payload.to_vec()).await;
        }
    }

    async fn deliver(&self, id: u64, path: u64, payload: Vec<u8>) {
        let (socket, backend) = {
            let mut state = self.state.lock().unwrap();
            let state = &mut *state;
            let Some(assoc) = state.assocs.get_mut(&id) else {
                return;
            };
            let backend = assoc.backend;
            if !assoc.paths.contains_key(&path) {
                let bind: SocketAddr = if backend.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                }
                .parse()
                .unwrap();
                let std_socket = std::net::UdpSocket::bind(bind).unwrap();
                std_socket.set_nonblocking(true).unwrap();
                let socket = Arc::new(UdpSocket::from_std(std_socket).unwrap());
                let task = tokio::spawn(backend_reader(
                    socket.clone(),
                    backend,
                    id,
                    path,
                    self.carrier.clone(),
                    self.state.clone(),
                ));
                assoc.paths.insert(path, Path { socket, task });
                state.stats.backend_sockets += 1;
            }
            state.stats.to_backend += 1;
            (assoc_socket(state, id, path), backend)
        };
        let _ = socket.send_to(&payload, backend).await;
    }
}

fn assoc_socket(state: &State, id: u64, path: u64) -> Arc<UdpSocket> {
    state.assocs[&id].paths[&path].socket.clone()
}

async fn backend_reader(
    socket: Arc<UdpSocket>,
    backend: SocketAddr,
    id: u64,
    path: u64,
    carrier: Arc<Carrier>,
    state: Arc<Mutex<State>>,
) {
    let mut buf = vec![0u8; 65_536];
    loop {
        let Ok((len, from)) = socket.recv_from(&mut buf).await else {
            return;
        };
        if from != backend {
            continue; // backend replies stay inside their association
        }
        let framed = frame(id, path, &buf[..len]);
        let result = carrier.send(framed);
        let mut state = state.lock().unwrap();
        state.stats.from_backend += 1;
        if let Sent::TooLarge = result {
            state.stats.drop_too_large += 1;
        }
    }
}

/// Lab override for the Endpoint-direction admission floor (default 1280).
fn gate_floor() -> usize {
    std::env::var("ENDPOINT_GATE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(BACKEND_INITIAL_FLOOR)
}
