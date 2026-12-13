//! A TCP Visitor and the Tunnel control stream beside datagrams that offer more than the path
//! carries.
//!
//! Every trial crosses an in-process UDP path of 20 Mbit/s each way with 5 ms of one-way delay
//! and a 40 ms drop-tail queue. Datagrams offer 150% of that on two contexts. A real TCP Visitor
//! echoes through both peers' production proxy, and a control probe offers a fresh context and
//! waits for the answer. Waits still open when a trial ends count, so starvation cannot hide.
//!
//! The suite runs the paced trials. `records_contention` also runs them without pacing and prints
//! the measurements behind `docs/research/tunnel-datagram-pacing.md`.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use super::*;
use crate::proxy::proxy_tcp_over_tunnel;
use crate::tunnel::WithdrawalOutcome;
use crate::tunnel::datagrams::{Contexts, DatagramContext, DatagramDrop};

const PATH_BITS: u64 = 20_000_000;
const PATH_DELAY: Duration = Duration::from_millis(5);
const PATH_QUEUE: Duration = Duration::from_millis(40);
const OFFERED_PERCENT: u64 = 150;
const SEND_BUFFER: usize = 64 * 1024;

/// Longest allowed wait for one Visitor exchange or control probe while the peer has credit.
const PROGRESS_BOUND: Duration = Duration::from_secs(1);

/// Who sends a direction of traffic. Doubles as the index into per-direction counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Sender {
    Relay = 0,
    Endpoint = 1,
}

#[derive(Default)]
struct PathCounts {
    queue_full: [AtomicU64; 2],
    lost: [AtomicU64; 2],
    queue_peak_us: [AtomicU64; 2],
}

/// The rate-limited path in front of a Relay's UDP socket. Dropping it stops forwarding.
struct ShapedPath {
    address: SocketAddr,
    counts: Arc<PathCounts>,
    _tasks: JoinSet<()>,
}

impl ShapedPath {
    /// Lose `loss_per_thousand` packets at random, seeded, besides what overflows the queue.
    async fn new(relay: SocketAddr, loss_per_thousand: u64) -> Self {
        let outside = Arc::new(UdpSocket::bind(localhost(0)).await.expect("path socket"));
        let inside = Arc::new(UdpSocket::bind(localhost(0)).await.expect("path socket"));
        let address = outside.local_addr().expect("path address");
        let counts = Arc::new(PathCounts::default());
        // Each direction delivers to the address the other one hears from.
        let (relay, to_relay) = watch::channel(relay);
        let (endpoint, to_endpoint) = watch::channel(address);
        let mut tasks = JoinSet::new();
        for (sender, source, heard, sink, to) in [
            (Sender::Endpoint, &outside, endpoint, &inside, to_relay),
            (Sender::Relay, &inside, relay, &outside, to_endpoint),
        ] {
            let (queue, mut queued) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
            let mut link = ShapedLink::new(sender, loss_per_thousand, counts.clone(), queue);
            let (source, sink) = (source.clone(), sink.clone());
            tasks.spawn(async move {
                let mut packet = [0; 2048];
                loop {
                    if let Ok((length, from)) = source.recv_from(&mut packet).await {
                        heard.send_replace(from);
                        link.carry(&packet[..length]);
                    }
                }
            });
            tasks.spawn(async move {
                while let Some((due, packet)) = queued.recv().await {
                    sleep_until(due).await;
                    let address = *to.borrow();
                    let _ = sink.send_to(&packet, address).await;
                }
            });
        }
        Self {
            address,
            counts,
            _tasks: tasks,
        }
    }
}

/// One direction: serialize at the path rate, drop what would queue too long, then delay.
struct ShapedLink {
    sender: usize,
    loss_per_thousand: u64,
    random: u64,
    free: Instant,
    counts: Arc<PathCounts>,
    queue: mpsc::UnboundedSender<(Instant, Vec<u8>)>,
}

impl ShapedLink {
    fn new(
        sender: Sender,
        loss_per_thousand: u64,
        counts: Arc<PathCounts>,
        queue: mpsc::UnboundedSender<(Instant, Vec<u8>)>,
    ) -> Self {
        Self {
            sender: sender as usize,
            loss_per_thousand,
            random: 0x9e37_79b9_7f4a_7c15 + sender as u64,
            free: Instant::now(),
            counts,
            queue,
        }
    }

    fn carry(&mut self, packet: &[u8]) {
        // xorshift64: reproducible loss without a dependency on a generator's stability.
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        if self.random % 1_000 < self.loss_per_thousand {
            self.counts.lost[self.sender].fetch_add(1, Relaxed);
            return;
        }
        let now = Instant::now();
        self.free = self.free.max(now);
        let waiting = self.free - now;
        if waiting > PATH_QUEUE {
            self.counts.queue_full[self.sender].fetch_add(1, Relaxed);
            return;
        }
        self.counts.queue_peak_us[self.sender].fetch_max(waiting.as_micros() as u64, Relaxed);
        self.free += Duration::from_nanos(packet.len() as u64 * 8 * 1_000_000_000 / PATH_BITS);
        let _ = self.queue.send((self.free + PATH_DELAY, packet.to_vec()));
    }
}

/// How long each repetition of one probe took, and how long the current one has been waiting.
#[derive(Default)]
struct Waits {
    finished: Mutex<Vec<Duration>>,
    waiting_since: Mutex<Option<Instant>>,
}

#[derive(Clone, Debug)]
struct Progress {
    completed: usize,
    p50: Duration,
    p95: Duration,
    /// Includes a repetition that had not finished.
    worst: Duration,
}

impl Waits {
    /// Time `probe` again and again, 20 ms apart.
    async fn repeat(&self, mut probe: impl AsyncFnMut()) {
        loop {
            let begun = Instant::now();
            *self.waiting_since.lock().expect("waits") = Some(begun);
            probe().await;
            *self.waiting_since.lock().expect("waits") = None;
            self.finished.lock().expect("waits").push(begun.elapsed());
            sleep(Duration::from_millis(20)).await;
        }
    }

    fn progress(&self) -> Progress {
        let mut finished = self.finished.lock().expect("waits").clone();
        finished.sort_unstable();
        let at = |percent: usize| {
            let rank = (finished.len() * percent).div_ceil(100);
            finished
                .get(rank.saturating_sub(1))
                .copied()
                .unwrap_or_default()
        };
        let waiting = self
            .waiting_since
            .lock()
            .expect("waits")
            .map(|since| since.elapsed());
        Progress {
            completed: finished.len(),
            p50: at(50),
            p95: at(95),
            worst: at(100).max(waiting.unwrap_or_default()),
        }
    }
}

/// A TCP echo backend, reached by one real TCP Visitor through the production proxy on both
/// peers.
async fn tcp_visitor(
    relay: &RelayTunnel,
    endpoint: &mut EndpointTunnel,
    tasks: &mut JoinSet<()>,
) -> TcpStream {
    let backend = TcpListener::bind(localhost(0)).await.expect("backend");
    let backend_address = backend.local_addr().expect("backend address");
    tasks.spawn(async move {
        let (mut socket, _) = backend.accept().await.expect("backend connection");
        let (mut read, mut write) = socket.split();
        let _ = tokio::io::copy(&mut read, &mut write).await;
        let _ = write.shutdown().await;
    });
    let ingress = TcpListener::bind(localhost(0)).await.expect("ingress");
    let visitor = TcpStream::connect(ingress.local_addr().expect("ingress address"))
        .await
        .expect("Visitor connects");
    visitor.set_nodelay(true).expect("nodelay");
    let (accepted, _) = ingress.accept().await.expect("Visitor arrives");
    let (remote_recv, remote_send) = relay
        .open_tunnel_stream(STEP)
        .await
        .expect("Visitor stream")
        .into_split();
    let (local_recv, local_send) = timeout(STEP, endpoint.accept_tunnel_stream())
        .await
        .expect("assignment arrives")
        .expect("connection open")
        .into_split();
    let to_backend = TcpStream::connect(backend_address)
        .await
        .expect("backend dial");
    for (socket, send, recv) in [
        (accepted, remote_send, remote_recv),
        (to_backend, local_send, local_recv),
    ] {
        socket.set_nodelay(true).expect("nodelay");
        tasks.spawn(async move {
            let bytes = Default::default();
            let _ = proxy_tcp_over_tunnel(
                socket,
                Vec::new(),
                send,
                recv,
                bytes,
                std::future::pending(),
            )
            .await;
        });
    }
    visitor
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Packets {
    /// The largest packet a datagram carries.
    Full,
    /// Two datagrams that together fill one Tunnel packet.
    Pairs,
}

#[derive(Clone, Copy, Debug)]
struct Trial {
    senders: &'static [Sender],
    packets: Packets,
    loss_per_thousand: u64,
    paced: bool,
    measured: Duration,
}

/// What one sending direction did.
#[derive(Clone, Debug)]
struct Direction {
    sender: Sender,
    offered_mbps: f64,
    delivered_mbps: f64,
    excess: u64,
    receiver_drops: u64,
    send_buffer_peak: usize,
    reader_queue_peak: usize,
    path_queue_full: u64,
    path_lost: u64,
    path_queue_peak_ms: u64,
    window: u64,
    rtt: Duration,
}

#[derive(Debug)]
struct Outcome {
    visitor: Progress,
    control: Progress,
    directions: Vec<Direction>,
    /// `withdraw` decided to placement sealed on the Relay, under load. `None` after 3 s.
    sealed_after: Option<Duration>,
    /// Load and Visitor ended to withdrawal confirmed.
    drained_after: Duration,
}

/// One sending side of the load and what its packets did.
struct Load {
    sender: Sender,
    contexts: Arc<Contexts>,
    receiver: Arc<Contexts>,
    connection: quinn::Connection,
    offered: Arc<AtomicU64>,
    delivered: Arc<AtomicU64>,
    send_buffer_peak: Arc<AtomicUsize>,
    reader_queue_peak: Arc<AtomicUsize>,
}

impl Load {
    /// Offer packets on `from` at [`OFFERED_PERCENT`] of the path rate until `stop`.
    fn start(
        &self,
        packets: Packets,
        from: Vec<DatagramContext>,
        to: Vec<DatagramContext>,
        stop: &Arc<AtomicBool>,
        tasks: &mut JoinSet<()>,
    ) {
        for mut context in to {
            let (delivered, peak) = (self.delivered.clone(), self.reader_queue_peak.clone());
            tasks.spawn(async move {
                while let Some(packet) = context.recv().await {
                    delivered.fetch_add(packet.len() as u64, Relaxed);
                    peak.fetch_max(context.queued(), Relaxed);
                }
            });
        }
        let (contexts, offered) = (self.contexts.clone(), self.offered.clone());
        let (connection, peak) = (self.connection.clone(), self.send_buffer_peak.clone());
        let stop = stop.clone();
        tasks.spawn(async move {
            let begun = Instant::now();
            let buffer = [9; 2048];
            let mut turn = from.iter().cycle();
            while !stop.load(Relaxed) {
                let size = match packets {
                    Packets::Full => contexts.max_packet(),
                    Packets::Pairs => contexts.max_packet() / 2 - 2,
                };
                let rate = (PATH_BITS * OFFERED_PERCENT / 100 / 8) as f64;
                let due = (begun.elapsed().as_secs_f64() * rate) as u64;
                while offered.load(Relaxed) < due {
                    let context = turn.next().expect("a load context");
                    let _ = context.send(&buffer[..size]);
                    offered.fetch_add(size as u64, Relaxed);
                    let used = SEND_BUFFER.saturating_sub(connection.datagram_send_buffer_space());
                    peak.fetch_max(used, Relaxed);
                }
                sleep(Duration::from_millis(1)).await;
            }
        });
    }
}

async fn open_context(
    relay: &RelayTunnel,
    endpoint: &EndpointTunnel,
) -> (DatagramContext, DatagramContext) {
    let (relay, endpoint) = (relay.contexts(), endpoint.contexts());
    let (remote, local) = tokio::join!(relay.open(STEP), async {
        let offer = timeout(STEP, endpoint.next_offer()).await;
        let offer = offer.expect("offer arrives").expect("connection open");
        offer.accept().expect("still offered")
    });
    (remote.expect("context opens"), local)
}

async fn run(trial: Trial) -> Outcome {
    let fixture = Fixture::new().expect("fixture");
    let relay_address = fixture.relay_endpoint.local_addr().expect("address");
    let path = ShapedPath::new(relay_address, trial.loss_per_thousand).await;
    let (relay_quic, endpoint_quic) = timeout(STEP * 2, async {
        tokio::join!(
            async {
                let incoming = fixture.relay_endpoint.accept().await.expect("handshake");
                incoming.await.expect("Relay handshake")
            },
            async {
                let connecting = fixture.endpoint_quic.connect(path.address, RELAY_NAME);
                connecting.expect("dial").await.expect("Endpoint handshake")
            }
        )
    })
    .await
    .expect("handshake finishes");
    let hostname = relay_hostname();
    let (relay, endpoint) = tokio::join!(
        RelayTunnel::establish(
            relay_quic.clone(),
            relay_hostname(),
            RelayRuntimeGeneration::generate()
        ),
        EndpointTunnel::establish(
            endpoint_quic.clone(),
            &hostname,
            Arc::new(Semaphore::new(8))
        ),
    );
    let (relay, mut endpoint) = (relay.expect("Relay"), endpoint.expect("Endpoint"));
    // Let both directions finish packet-size discovery, so "full" means full.
    timeout(Duration::from_secs(10), async {
        while [&relay_quic, &endpoint_quic]
            .iter()
            .any(|connection| connection.stats().path.current_mtu < 1452)
        {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("discovery finishes");

    let mut tasks = JoinSet::new();
    let mut visitor = tcp_visitor(&relay, &mut endpoint, &mut tasks).await;
    let stop = Arc::new(AtomicBool::new(false));
    // Open every load context first: an unpaced load would keep the next one from opening.
    let mut opened = Vec::new();
    for sender in trial.senders {
        let (mut remotes, mut locals) = (Vec::new(), Vec::new());
        for _ in 0..2 {
            let (remote, local) = open_context(&relay, &endpoint).await;
            remotes.push(remote);
            locals.push(local);
        }
        opened.push((*sender, remotes, locals));
    }
    let mut loads = Vec::new();
    for (sender, remotes, locals) in opened {
        let (contexts, receiver, connection, from, to) = match sender {
            Sender::Relay => (
                relay.contexts(),
                endpoint.contexts(),
                &relay_quic,
                remotes,
                locals,
            ),
            Sender::Endpoint => (
                endpoint.contexts(),
                relay.contexts(),
                &endpoint_quic,
                locals,
                remotes,
            ),
        };
        if !trial.paced {
            contexts.stop_pacing();
        }
        let load = Load {
            sender,
            contexts,
            receiver,
            connection: connection.clone(),
            offered: Arc::default(),
            delivered: Arc::default(),
            send_buffer_peak: Arc::default(),
            reader_queue_peak: Arc::default(),
        };
        load.start(trial.packets, from, to, &stop, &mut tasks);
        loads.push(load);
    }
    sleep(Duration::from_millis(500)).await;

    let before: Vec<_> = loads
        .iter()
        .map(|load| (load.offered.load(Relaxed), load.delivered.load(Relaxed)))
        .collect();
    let begun = Instant::now();
    let (exchanges, probes) = (Waits::default(), Waits::default());
    let (relay_contexts, endpoint_contexts) = (relay.contexts(), endpoint.contexts());
    let exchange = exchanges.repeat(async || {
        visitor.write_all(&[42; 32]).await.expect("Visitor writes");
        let mut echoed = [0; 32];
        visitor
            .read_exact(&mut echoed)
            .await
            .expect("Visitor reads");
        assert_eq!(echoed, [42; 32]);
    });
    let probe = probes.repeat(async || {
        let opened = relay_contexts.open(Duration::from_secs(60)).await;
        drop(opened.expect("the control probe is answered"));
    });
    let answer = async {
        while let Some(offer) = endpoint_contexts.next_offer().await {
            drop(offer.accept());
        }
    };
    tokio::select! {
        _ = async { tokio::join!(exchange, probe, answer) } => unreachable!("probes repeat"),
        () = sleep(trial.measured) => {}
    }
    let seconds = begun.elapsed().as_secs_f64();
    let directions = loads
        .iter()
        .zip(before)
        .map(|(load, (offered, delivered))| {
            let index = load.sender as usize;
            let mbps =
                |now: &AtomicU64, before| (now.load(Relaxed) - before) as f64 * 8.0 / seconds / 1e6;
            let quic = load.connection.stats().path;
            Direction {
                sender: load.sender,
                offered_mbps: mbps(&load.offered, offered),
                delivered_mbps: mbps(&load.delivered, delivered),
                excess: load.contexts.dropped(DatagramDrop::Excess),
                receiver_drops: [
                    DatagramDrop::Malformed,
                    DatagramDrop::Unknown,
                    DatagramDrop::Pending,
                    DatagramDrop::Overrun,
                ]
                .iter()
                .map(|reason| load.receiver.dropped(*reason))
                .sum(),
                send_buffer_peak: load.send_buffer_peak.load(Relaxed),
                reader_queue_peak: load.reader_queue_peak.load(Relaxed),
                path_queue_full: path.counts.queue_full[index].load(Relaxed),
                path_lost: path.counts.lost[index].load(Relaxed),
                path_queue_peak_ms: path.counts.queue_peak_us[index].load(Relaxed) / 1_000,
                window: quic.cwnd,
                rtt: quic.rtt,
            }
        })
        .collect();
    let (visitor_progress, control_progress) = (exchanges.progress(), probes.progress());

    // Withdraw while the load still runs. The seal must not wait for work to finish.
    let decided = Instant::now();
    let withdrawal = tokio::spawn(endpoint.withdrawal());
    let sealed_after = timeout(Duration::from_secs(3), async {
        while relay.accepts_visitors() {
            sleep(Duration::from_millis(1)).await;
        }
        decided.elapsed()
    })
    .await
    .ok();
    assert!(!endpoint.withdrawal_confirmed(), "load contexts are live");

    // End all work. The load tasks own the contexts, so the last ones close with them.
    let ended = Instant::now();
    stop.store(true, Relaxed);
    visitor.shutdown().await.expect("Visitor FIN");
    let outcome = timeout(Duration::from_secs(10), withdrawal)
        .await
        .expect("drain completes")
        .expect("withdrawal task");
    assert_eq!(outcome, WithdrawalOutcome::Confirmed);
    Outcome {
        visitor: visitor_progress,
        control: control_progress,
        directions,
        sealed_after,
        drained_after: ended.elapsed(),
    }
}

async fn paced_load_leaves_room(packets: Packets, loss_per_thousand: u64) {
    let outcome = run(Trial {
        senders: &[Sender::Relay, Sender::Endpoint],
        packets,
        loss_per_thousand,
        paced: true,
        measured: Duration::from_secs(2),
    })
    .await;
    for progress in [&outcome.visitor, &outcome.control] {
        assert!(progress.completed >= 5, "{outcome:#?}");
        assert!(progress.worst <= PROGRESS_BOUND, "{outcome:#?}");
    }
    assert!(
        outcome
            .sealed_after
            .is_some_and(|after| after <= PROGRESS_BOUND),
        "{outcome:#?}"
    );
    for direction in &outcome.directions {
        assert!(
            direction.excess > 0,
            "the load exceeds its rate: {outcome:#?}"
        );
        assert!(
            direction.delivered_mbps > 2.0,
            "datagrams still flow: {outcome:#?}"
        );
        // One burst and the packet that completed it.
        assert!(
            direction.send_buffer_peak <= 8 * 1024 + 1_500,
            "datagrams wait behind congestion control: {outcome:#?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_packets_leave_room_for_a_visitor_and_control() {
    paced_load_leaves_room(Packets::Full, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_packets_leave_room_under_loss() {
    paced_load_leaves_room(Packets::Full, 10).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paired_packets_leave_room_for_a_visitor_and_control() {
    paced_load_leaves_room(Packets::Pairs, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paired_packets_leave_room_under_loss() {
    paced_load_leaves_room(Packets::Pairs, 10).await;
}

/// This process's resident memory in KiB: both peers, the path and the load together.
async fn resident_kib() -> u64 {
    tokio::task::spawn_blocking(|| {
        let id = std::process::id().to_string();
        let output = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &id])
            .output()
            .expect("ps runs");
        let text = String::from_utf8_lossy(&output.stdout);
        text.trim().parse().expect("ps prints KiB")
    })
    .await
    .expect("ps task")
}

fn milliseconds(duration: Duration) -> String {
    format!("{:.0}", duration.as_secs_f64() * 1_000.0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a six-minute measurement; run alone with --ignored --nocapture"]
async fn records_contention() {
    println!(
        "pacing\tpackets\tloss%\tload\ttrial\tvisitor_n\tvisitor_p50\tvisitor_p95\tvisitor_worst\tcontrol_n\tcontrol_p95\tcontrol_worst\tsealed\tdrained\trss_before_kib\trss_peak_kib\tdirection\toffered\tdelivered\texcess\treceiver_drops\tsend_buffer_peak\treader_queue_peak\tpath_queue_full\tpath_lost\tpath_queue_ms\tcwnd\trtt_ms"
    );
    for paced in [false, true] {
        for packets in [Packets::Full, Packets::Pairs] {
            for loss_per_thousand in [0, 10] {
                for senders in [
                    &[Sender::Relay][..],
                    &[Sender::Endpoint],
                    &[Sender::Relay, Sender::Endpoint],
                ] {
                    for trial in 1..=3 {
                        let before = resident_kib().await;
                        let running = run(Trial {
                            senders,
                            packets,
                            loss_per_thousand,
                            paced,
                            measured: Duration::from_secs(3),
                        });
                        tokio::pin!(running);
                        let mut peak = before;
                        let outcome = loop {
                            tokio::select! {
                                outcome = &mut running => break outcome,
                                () = sleep(Duration::from_millis(100)) => {
                                    peak = peak.max(resident_kib().await);
                                }
                            }
                        };
                        let Outcome {
                            visitor, control, ..
                        } = &outcome;
                        for direction in &outcome.directions {
                            println!(
                                "{}\t{packets:?}\t{}\t{}\t{trial}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{before}\t{peak}\t{:?}\t{:.1}\t{:.1}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                                if paced { "paced" } else { "unpaced" },
                                loss_per_thousand / 10,
                                if senders.len() == 2 { "both" } else { "one" },
                                visitor.completed,
                                milliseconds(visitor.p50),
                                milliseconds(visitor.p95),
                                milliseconds(visitor.worst),
                                control.completed,
                                milliseconds(control.p95),
                                milliseconds(control.worst),
                                outcome
                                    .sealed_after
                                    .map_or("over 3000".into(), milliseconds),
                                milliseconds(outcome.drained_after),
                                direction.sender,
                                direction.offered_mbps,
                                direction.delivered_mbps,
                                direction.excess,
                                direction.receiver_drops,
                                direction.send_buffer_peak,
                                direction.reader_queue_peak,
                                direction.path_queue_full,
                                direction.path_lost,
                                direction.path_queue_peak_ms,
                                direction.window,
                                milliseconds(direction.rtt),
                            );
                        }
                    }
                }
            }
        }
    }
}
