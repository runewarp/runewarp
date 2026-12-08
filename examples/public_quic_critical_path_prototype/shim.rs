//! PROTOTYPE UDP shims: a NAT that can rebind its external port (optionally into a black hole
//! that swallows replies), and a path that drops datagrams over a size limit (PMTU black hole).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

#[derive(Default, Debug)]
pub struct PortCounters {
    pub trace: Mutex<Vec<(u128, char, usize)>>,
    pub start: Mutex<Option<std::time::Instant>>,
    pub sent_bytes: AtomicU64,
    pub received_bytes: AtomicU64,
    pub received_datagrams: AtomicU64,
}

struct External {
    socket: Arc<UdpSocket>,
    counters: Arc<PortCounters>,
    task: JoinHandle<()>,
}

pub struct Shim {
    pub inside_addr: SocketAddr,
    inside: Arc<UdpSocket>,
    target: SocketAddr,
    peer: Arc<Mutex<Option<SocketAddr>>>,
    external: Mutex<External>,
    /// Drop any datagram (either direction) longer than this. 0 = no limit.
    pub drop_over: Arc<AtomicUsize>,
    pub dropped_oversize: Arc<AtomicU64>,
}

impl Shim {
    pub async fn start(target: SocketAddr) -> Arc<Self> {
        let inside = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let inside_addr = inside.local_addr().unwrap();
        let peer = Arc::new(Mutex::new(None));
        let drop_over = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let external = Self::external(
            inside.clone(),
            peer.clone(),
            false,
            drop_over.clone(),
            dropped.clone(),
        )
        .await;
        let shim = Arc::new(Self {
            inside_addr,
            inside: inside.clone(),
            target,
            peer,
            external: Mutex::new(external),
            drop_over,
            dropped_oversize: dropped,
        });
        let outbound = shim.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok((len, from)) = outbound.inside.recv_from(&mut buf).await else {
                    return;
                };
                *outbound.peer.lock().unwrap() = Some(from);
                let limit = outbound.drop_over.load(Ordering::Relaxed);
                if limit != 0 && len > limit {
                    outbound.dropped_oversize.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let (socket, counters) = {
                    let ext = outbound.external.lock().unwrap();
                    (ext.socket.clone(), ext.counters.clone())
                };
                counters.sent_bytes.fetch_add(len as u64, Ordering::Relaxed);
                counters.note('>', len);
                let _ = socket.send_to(&buf[..len], outbound.target).await;
            }
        });
        shim
    }

    async fn external(
        inside: Arc<UdpSocket>,
        peer: Arc<Mutex<Option<SocketAddr>>>,
        black_hole: bool,
        drop_over: Arc<AtomicUsize>,
        dropped: Arc<AtomicU64>,
    ) -> External {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let counters = Arc::new(PortCounters::default());
        let reader_socket = socket.clone();
        let reader_counters = counters.clone();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            loop {
                let Ok((len, _)) = reader_socket.recv_from(&mut buf).await else {
                    return;
                };
                reader_counters
                    .received_bytes
                    .fetch_add(len as u64, Ordering::Relaxed);
                reader_counters
                    .received_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                reader_counters.note('<', len);
                let limit = drop_over.load(Ordering::Relaxed);
                if limit != 0 && len > limit {
                    dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if black_hole {
                    continue;
                }
                let peer = *peer.lock().unwrap();
                if let Some(peer) = peer {
                    let _ = inside.send_to(&buf[..len], peer).await;
                }
            }
        });
        External {
            socket,
            counters,
            task,
        }
    }

    pub fn external_addr(&self) -> SocketAddr {
        self.external.lock().unwrap().socket.local_addr().unwrap()
    }

    /// NAT rebinding: new external port; the old mapping disappears.
    pub async fn rebind(&self, black_hole: bool) -> Arc<PortCounters> {
        let next = Self::external(
            self.inside.clone(),
            self.peer.clone(),
            black_hole,
            self.drop_over.clone(),
            self.dropped_oversize.clone(),
        )
        .await;
        let counters = next.counters.clone();
        let old = std::mem::replace(&mut *self.external.lock().unwrap(), next);
        old.task.abort();
        counters
    }
}

impl PortCounters {
    fn note(&self, dir: char, len: usize) {
        let mut start = self.start.lock().unwrap();
        let start = *start.get_or_insert_with(std::time::Instant::now);
        self.trace
            .lock()
            .unwrap()
            .push((start.elapsed().as_millis(), dir, len));
    }
}
