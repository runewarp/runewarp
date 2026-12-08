//! PROTOTYPE (#464) `LinkCarrier` seam and the shared virtual `AsyncUdpSocket` (#462 items 29-30).
//!
//! One Quinn endpoint per process runs every link. Each link open gets a fresh virtual peer
//! address (`[fd00::n]:1`, never reused), so Quinn's own demux keys links apart. Sends look up the
//! carrier by destination address; receives are injected by the Tunnel datagram readers.

use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;

/// The carrier seam: send, receive (injected), current maximum datagram size, closed.
pub trait LinkCarrier: Send + Sync + std::fmt::Debug {
    /// Send one inner QUIC packet. Never blocks; drops when the carrier can't take it.
    fn send(&self, packet: &[u8]);
    /// Largest inner QUIC packet the carrier can take now.
    fn max_packet(&self) -> Option<usize>;
    fn closed(&self) -> bool;
}

#[derive(Default, Debug)]
pub struct Stats {
    pub sent: AtomicU64,
    pub recv: AtomicU64,
    pub recv_dropped_full: AtomicU64,
    pub send_unknown_peer: AtomicU64,
}

#[derive(Debug)]
pub struct VSock {
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    rx: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    routes: Mutex<HashMap<SocketAddr, Arc<dyn LinkCarrier>>>,
    next: AtomicU64,
    pub stats: Stats,
}

impl VSock {
    pub fn new() -> Arc<Self> {
        // Bounded receive queue: drop rather than block the Tunnel reader.
        let (tx, rx) = mpsc::channel(4096);
        Arc::new(Self {
            tx,
            rx: Mutex::new(rx),
            routes: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            stats: Stats::default(),
        })
    }

    /// A fresh virtual peer address for one link open, bound to its carrier.
    pub fn register(&self, carrier: Arc<dyn LinkCarrier>) -> SocketAddr {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let ip = Ipv6Addr::new(
            0xfd00,
            0,
            0,
            0,
            (n >> 48) as u16,
            (n >> 32) as u16,
            (n >> 16) as u16,
            n as u16,
        );
        let addr = SocketAddr::new(ip.into(), 1);
        let prev = self.routes.lock().unwrap().insert(addr, carrier);
        assert!(prev.is_none(), "virtual address collision");
        addr
    }

    pub fn unregister(&self, addr: SocketAddr) {
        self.routes.lock().unwrap().remove(&addr);
    }

    pub fn carrier(&self, addr: SocketAddr) -> Option<Arc<dyn LinkCarrier>> {
        self.routes.lock().unwrap().get(&addr).cloned()
    }

    pub fn routes(&self) -> usize {
        self.routes.lock().unwrap().len()
    }

    /// Hand one received inner packet to Quinn.
    pub fn inject(&self, from: SocketAddr, packet: Vec<u8>) {
        if self.tx.try_send((from, packet)).is_err() {
            self.stats.recv_dropped_full.fetch_add(1, Ordering::Relaxed);
        } else {
            self.stats.recv.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct AlwaysWritable;
impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for VSock {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        // Send readiness is bounded by the carrier: it drops instead of queueing without limit.
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let carrier = self.routes.lock().unwrap().get(&t.destination).cloned();
        match carrier {
            Some(c) => {
                let seg = t.segment_size.unwrap_or(t.contents.len());
                for chunk in t.contents.chunks(seg) {
                    c.send(chunk);
                    self.stats.sent.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => {
                self.stats.send_unknown_peer.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock().unwrap();
        let mut n = 0;
        while n < bufs.len().min(meta.len()) {
            match rx.poll_recv(cx) {
                Poll::Ready(Some((addr, data))) => {
                    let len = data.len().min(bufs[n].len());
                    bufs[n][..len].copy_from_slice(&data[..len]);
                    let mut m = RecvMeta::default();
                    m.addr = addr;
                    m.len = len;
                    m.stride = len;
                    meta[n] = m;
                    n += 1;
                }
                Poll::Ready(None) => return Poll::Ready(Err(io::Error::other("vsock closed"))),
                Poll::Pending => break,
            }
        }
        if n == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(n))
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0).into(),
            1,
        ))
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}
