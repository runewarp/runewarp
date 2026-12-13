//! A shaped UDP path between one Endpoint and its Relay, below the Tunnel connection's QUIC, so
//! that outer congestion control sees the bottleneck and its losses as on a real network.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::sleep_until;

use super::*;

/// How a shaped path carries each direction. Nothing about it is random beyond a fixed seed, so a
/// run loses the same share of the same kind of packets each time.
#[derive(Clone, Copy, Debug)]
pub(super) struct Shape {
    pub(super) bits_per_second: u64,
    /// The longest a packet waits in the bottleneck queue: one that would wait longer is lost.
    pub(super) queue: Duration,
    /// One-way delay after the queue.
    pub(super) delay: Duration,
    /// Lost at random besides what overflows the queue, per thousand packets.
    pub(super) loss_per_thousand: u64,
}

/// What one direction of a path did.
#[derive(Default)]
pub(super) struct Counts {
    pub(super) offered: AtomicU64,
    pub(super) offered_bytes: AtomicU64,
    /// Lost because the queue was full.
    pub(super) queue_full: AtomicU64,
    /// Lost at random.
    pub(super) lost: AtomicU64,
}

/// Toward the Relay, then toward the Endpoint.
pub(super) const TO_RELAY: usize = 0;
pub(super) const TO_ENDPOINT: usize = 1;

/// The path. The Endpoint dials [`Self::address`]; the Relay sees it come from [`Self::inside`].
/// Dropping it stops forwarding.
pub(super) struct ShapedPath {
    pub(super) address: SocketAddr,
    pub(super) inside: SocketAddr,
    pub(super) counts: Arc<[Counts; 2]>,
    _tasks: JoinSet<()>,
}

impl ShapedPath {
    /// `seed` tells the paths of one run apart, so they do not lose the same packets in step.
    pub(super) async fn to(relay: SocketAddr, shape: Shape, seed: u64) -> Self {
        let outside = Arc::new(UdpSocket::bind((relay.ip(), 0)).await.expect("path"));
        let inside = Arc::new(UdpSocket::bind((relay.ip(), 0)).await.expect("path"));
        inside.connect(relay).await.expect("path");
        let (address, inside_address) = (
            outside.local_addr().expect("address"),
            inside.local_addr().expect("address"),
        );
        let counts: Arc<[Counts; 2]> = Arc::default();
        let (endpoint, to_endpoint) = watch::channel(None::<SocketAddr>);
        let mut tasks = JoinSet::new();
        for direction in [TO_RELAY, TO_ENDPOINT] {
            let (queue, mut queued) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
            let mut link = Bottleneck {
                shape,
                random: 0x9e37_79b9_7f4a_7c15 ^ (seed << 1 | direction as u64),
                free: Instant::now(),
                counts: counts.clone(),
                direction,
                queue,
            };
            let (reading_outside, reading_inside, endpoint) =
                (outside.clone(), inside.clone(), endpoint.clone());
            tasks.spawn(async move {
                let (outside, inside) = (reading_outside, reading_inside);
                let mut packet = vec![0; 65_536];
                loop {
                    let received = match direction {
                        TO_RELAY => outside.recv_from(&mut packet).await.map(|(length, from)| {
                            endpoint.send_replace(Some(from));
                            length
                        }),
                        _ => inside.recv(&mut packet).await,
                    };
                    if let Ok(length) = received {
                        link.carry(&packet[..length]);
                    }
                }
            });
            let (outside, inside, to_endpoint) =
                (outside.clone(), inside.clone(), to_endpoint.clone());
            tasks.spawn(async move {
                while let Some((due, packet)) = queued.recv().await {
                    sleep_until(due).await;
                    match direction {
                        TO_RELAY => {
                            let _ = inside.send(&packet).await;
                        }
                        _ => {
                            let to = *to_endpoint.borrow();
                            if let Some(to) = to {
                                let _ = outside.send_to(&packet, to).await;
                            }
                        }
                    }
                }
            });
        }
        Self {
            address,
            inside: inside_address,
            counts,
            _tasks: tasks,
        }
    }

    /// Packets offered and lost, all directions together: (offered, queue full, lost at random).
    pub(super) fn tally(&self) -> [u64; 3] {
        self.counts
            .iter()
            .fold([0; 3], |[offered, full, lost], counts| {
                [
                    offered + counts.offered.load(Relaxed),
                    full + counts.queue_full.load(Relaxed),
                    lost + counts.lost.load(Relaxed),
                ]
            })
    }
}

/// One direction: lose at random, serialize at the path rate, drop what would queue too long, then
/// delay.
struct Bottleneck {
    shape: Shape,
    random: u64,
    free: Instant,
    counts: Arc<[Counts; 2]>,
    direction: usize,
    queue: mpsc::UnboundedSender<(Instant, Vec<u8>)>,
}

impl Bottleneck {
    fn carry(&mut self, packet: &[u8]) {
        let counts = &self.counts[self.direction];
        counts.offered.fetch_add(1, Relaxed);
        counts.offered_bytes.fetch_add(packet.len() as u64, Relaxed);
        // xorshift64: reproducible loss without a dependency on a generator's stability.
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        if self.random % 1_000 < self.shape.loss_per_thousand {
            counts.lost.fetch_add(1, Relaxed);
            return;
        }
        let now = Instant::now();
        self.free = self.free.max(now);
        if self.free - now > self.shape.queue {
            counts.queue_full.fetch_add(1, Relaxed);
            return;
        }
        self.free += Duration::from_nanos(
            packet.len() as u64 * 8 * 1_000_000_000 / self.shape.bits_per_second,
        );
        let _ = self
            .queue
            .send((self.free + self.shape.delay, packet.to_vec()));
    }
}

#[tokio::test]
async fn a_shaped_path_carries_its_rate_and_drops_what_overflows_its_queue() {
    // Echo whatever reaches the "Relay".
    let relay = Arc::new(UdpSocket::bind(localhost()).await.expect("relay"));
    let relay_address = relay.local_addr().expect("address");
    tokio::spawn({
        let relay = relay.clone();
        async move {
            let mut packet = vec![0; 2_048];
            while let Ok((length, from)) = relay.recv_from(&mut packet).await {
                let _ = relay.send_to(&packet[..length], from).await;
            }
        }
    });
    let shape = Shape {
        bits_per_second: 8_000_000,
        queue: Duration::from_millis(20),
        delay: Duration::from_millis(5),
        loss_per_thousand: 0,
    };
    let path = ShapedPath::to(relay_address, shape, 1).await;
    let client = UdpSocket::bind(localhost()).await.expect("client");
    client.connect(path.address).await.expect("connected");

    // 100 packets of 1,000 bytes at once: 20 ms of queue holds 20 of them at 8 Mbit/s.
    for _ in 0..100 {
        client.send(&[7; 1_000]).await.expect("sent");
    }
    let started = Instant::now();
    let mut echoed = 0;
    let mut packet = vec![0; 2_048];
    while timeout(Duration::from_millis(200), client.recv(&mut packet))
        .await
        .is_ok()
    {
        echoed += 1;
    }
    let toward = &path.counts[TO_RELAY];
    assert_eq!(toward.offered.load(Relaxed), 100);
    let carried = 100 - toward.queue_full.load(Relaxed);
    assert!((20..=23).contains(&carried), "{carried}");
    assert_eq!(echoed, carried);
    // What it carried took the time its rate allows, and the delay both ways.
    assert!(started.elapsed() >= Duration::from_millis(20));
    assert_eq!(path.tally()[2], 0);
}
