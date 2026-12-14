//! A shaped UDP path between Endpoints and their Relay, below the Tunnel connections' QUIC, so
//! that outer congestion control sees the bottleneck and its losses as on a real network.

use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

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

/// Asked of the kernel for each socket of a path. Linux gives a socket room for about 92 packets of
/// 1,000 bytes unless asked, and silently drops what a burst puts on top before the path reads it.
/// The kernel may grant less, so what reaches the modeled queue is [`Counts::offered`], never what
/// was sent.
const SOCKET_BUFFER: usize = 1024 * 1024;

/// What one direction of a path did.
#[derive(Default)]
pub(super) struct Counts {
    /// Read from the socket. A packet the kernel dropped before that is not in any count here.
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

/// A bottleneck each way that any number of paths may share, as Endpoints share a Relay's uplink.
#[derive(Clone)]
pub(super) struct Line {
    pub(super) counts: Arc<[Counts; 2]>,
    directions: Arc<[StdMutex<Bottleneck>; 2]>,
    /// Larger packets vanish, both ways.
    largest: Arc<AtomicUsize>,
}

impl Line {
    /// `seed` tells the lines of one run apart, so they do not lose the same packets in step.
    pub(super) fn new(shape: Shape, seed: u64) -> Self {
        let counts: Arc<[Counts; 2]> = Arc::default();
        let directions = [TO_RELAY, TO_ENDPOINT].map(|direction| {
            StdMutex::new(Bottleneck {
                shape,
                random: 0x9e37_79b9_7f4a_7c15 ^ (seed << 1 | direction as u64),
                free: Instant::now(),
                counts: counts.clone(),
                direction,
            })
        });
        Self {
            counts,
            directions: Arc::new(directions),
            largest: Arc::new(AtomicUsize::new(usize::MAX)),
        }
    }

    /// Silently lose packets above `bytes` of UDP payload from now on.
    pub(super) fn narrow_to(&self, bytes: usize) {
        self.largest.store(bytes, Relaxed);
    }

    /// Packets offered and lost, both directions together: (offered, queue full, lost at random).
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

/// The path of one Endpoint. The Endpoint dials [`Self::address`]; the Relay sees it come from [`Self::inside`].
/// Dropping it stops forwarding.
pub(super) struct ShapedPath {
    pub(super) address: SocketAddr,
    pub(super) inside: SocketAddr,
    pub(super) line: Line,
    _tasks: JoinSet<()>,
}

impl ShapedPath {
    /// A path with a [`Line`] to itself.
    pub(super) async fn to(relay: SocketAddr, shape: Shape, seed: u64) -> Self {
        Self::over(Line::new(shape, seed), relay).await
    }

    pub(super) async fn over(line: Line, relay: SocketAddr) -> Self {
        let outside = Arc::new(UdpSocket::bind((relay.ip(), 0)).await.expect("path"));
        let inside = Arc::new(UdpSocket::bind((relay.ip(), 0)).await.expect("path"));
        inside.connect(relay).await.expect("path");
        for socket in [&outside, &inside] {
            let socket = socket2::SockRef::from(&**socket);
            socket.set_recv_buffer_size(SOCKET_BUFFER).expect("buffer");
        }
        let (address, inside_address) = (
            outside.local_addr().expect("address"),
            inside.local_addr().expect("address"),
        );
        let (endpoint, to_endpoint) = watch::channel(None::<SocketAddr>);
        let mut tasks = JoinSet::new();
        for direction in [TO_RELAY, TO_ENDPOINT] {
            let (queue, mut queued) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
            let shared = line.directions.clone();
            let largest = line.largest.clone();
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
                    let Ok(length) = received else { continue };
                    if length > largest.load(Relaxed) {
                        continue;
                    }
                    let due = shared[direction]
                        .lock()
                        .expect("bottleneck")
                        .pass(Instant::now(), length);
                    if let Some(due) = due {
                        let _ = queue.send((due, packet[..length].to_vec()));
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
            line,
            _tasks: tasks,
        }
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
}

impl Bottleneck {
    /// When a packet of `length` bytes that arrives at `now` leaves the path, or `None` if it is
    /// lost. Depends on nothing but what passed before.
    fn pass(&mut self, now: Instant, length: usize) -> Option<Instant> {
        let counts = &self.counts[self.direction];
        counts.offered.fetch_add(1, Relaxed);
        counts.offered_bytes.fetch_add(length as u64, Relaxed);
        // xorshift64: reproducible loss without a dependency on a generator's stability.
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        if self.random % 1_000 < self.shape.loss_per_thousand {
            counts.lost.fetch_add(1, Relaxed);
            return None;
        }
        self.free = self.free.max(now);
        if self.free - now > self.shape.queue {
            counts.queue_full.fetch_add(1, Relaxed);
            return None;
        }
        self.free +=
            Duration::from_nanos(length as u64 * 8 * 1_000_000_000 / self.shape.bits_per_second);
        Some(self.free + self.shape.delay)
    }
}

/// 8 Mbit/s carries 1,000 bytes a millisecond, so this queue holds 20 such packets behind the one
/// going out.
const SMALL: Shape = Shape {
    bits_per_second: 8_000_000,
    queue: Duration::from_millis(20),
    delay: Duration::from_millis(5),
    loss_per_thousand: 0,
};

fn ms(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

fn bottleneck(shape: Shape, start: Instant) -> Bottleneck {
    Bottleneck {
        shape,
        random: 0x9e37_79b9_7f4a_7c15,
        free: start,
        counts: Arc::default(),
        direction: TO_RELAY,
    }
}

#[test]
fn a_bottleneck_serializes_at_its_rate_and_drops_what_overflows_its_queue() {
    let start = Instant::now();
    let mut link = bottleneck(SMALL, start);

    // 100 packets at one instant: one goes out, 20 wait up to 20 ms and the rest are lost.
    let due: Vec<_> = (0..100).map(|_| link.pass(start, 1_000)).collect();
    for (index, due) in due.iter().enumerate() {
        let carried = (index < 21).then(|| start + ms(index as u64 + 1) + ms(5));
        assert_eq!(*due, carried, "packet {index}");
    }
    // Each millisecond after that has room for one more, at the end of the queue.
    assert_eq!(link.pass(start + ms(1), 1_000), Some(start + ms(22 + 5)));
    assert_eq!(link.pass(start + ms(1), 1_000), None);
    // An idle path carries at once, and a shorter packet takes less time.
    assert_eq!(link.pass(start + ms(100), 500), {
        Some(start + ms(105) + Duration::from_micros(500))
    });

    let counts = &link.counts[TO_RELAY];
    assert_eq!(counts.offered.load(Relaxed), 103);
    assert_eq!(counts.offered_bytes.load(Relaxed), 102_500);
    assert_eq!(counts.queue_full.load(Relaxed), 80);
    assert_eq!(counts.lost.load(Relaxed), 0);
}

#[test]
fn a_bottleneck_loses_its_random_share_before_the_queue() {
    let start = Instant::now();
    let mut link = bottleneck(
        Shape {
            loss_per_thousand: 10,
            ..SMALL
        },
        start,
    );
    // Far enough apart that the queue never fills.
    let carried = (0..100_000)
        .filter(|index| link.pass(start + ms(2 * index), 1_000).is_some())
        .count() as u64;
    let counts = &link.counts[TO_RELAY];
    let lost = counts.lost.load(Relaxed);
    assert!((900..=1_100).contains(&lost), "{lost}");
    assert_eq!(carried + lost, 100_000);
    assert_eq!(counts.queue_full.load(Relaxed), 0);
}

#[tokio::test]
async fn a_shaped_path_carries_live_packets_at_its_rate_and_accounts_for_every_one() {
    /// Overflows the modeled queue and fits a default socket buffer more than twice.
    const BURST: usize = 40;
    // Echo whatever reaches the "Relay".
    let relay = UdpSocket::bind(localhost()).await.expect("relay");
    let path = ShapedPath::to(relay.local_addr().expect("address"), SMALL, 1).await;
    let mut echoing = JoinSet::new();
    echoing.spawn(async move {
        let mut packet = vec![0; 2_048];
        while let Ok((length, from)) = relay.recv_from(&mut packet).await {
            let _ = relay.send_to(&packet[..length], from).await;
        }
    });
    let client = UdpSocket::bind(localhost()).await.expect("client");
    client.connect(path.address).await.expect("connected");

    let started = Instant::now();
    for index in 0..BURST {
        client.send(&[index as u8; 1_000]).await.expect("sent");
    }
    let [toward, back] = &*path.line.counts;
    timeout(STEP, async {
        while toward.offered.load(Relaxed) < BURST as u64 {
            sleep(ms(1)).await;
        }
    })
    .await
    .expect("every packet reaches the modeled queue");
    let overflowed = toward.queue_full.load(Relaxed);
    let carried = BURST as u64 - overflowed;
    assert!(overflowed > 0 && carried >= 21, "{carried} carried");

    // Every carried packet comes back, in order, none sooner than the rate and both delays allow.
    let mut packet = vec![0; 2_048];
    let mut last = None;
    for nth in 1..=carried {
        let length = timeout(STEP, client.recv(&mut packet))
            .await
            .expect("every carried packet is echoed")
            .expect("received");
        let elapsed = started.elapsed();
        assert_eq!(length, 1_000);
        assert!(last < Some(packet[0]), "out of order");
        last = Some(packet[0]);
        // `nth` ms to leave the first queue, one more to pass the way back, and 5 ms each way.
        assert!(
            elapsed >= ms(nth + 1 + 10),
            "packet {nth} after {elapsed:?}"
        );
    }
    assert_eq!(back.offered.load(Relaxed), carried);
    assert_eq!(
        path.line.tally(),
        [BURST as u64 + carried, overflowed, 0],
        "nothing was lost but what overflowed"
    );
}
