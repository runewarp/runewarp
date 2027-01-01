//! One of two Relays restarts under live flows: every Endpoint comes back, retries stay bounded
//! and spread, and nothing is sent twice. A small run always checks that. The measurement repeats
//! it with hundreds of Endpoints behind one narrow, lossy line. Ignored: run it alone on an idle
//! machine.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use tokio::runtime::Runtime;

use super::super::cost::{cpu_seconds, megabits, resident_kib};
use super::super::path::{Line, Shape, ShapedPath, TO_ENDPOINT, TO_RELAY};
use super::*;
use crate::relay::QUIC_CLOSE_FLUSH_DURATION;

/// What an application sends at a time, and how often. It also waits that long to reconnect.
const CHUNK: usize = 512;
const EVERY: Duration = Duration::from_millis(250);

/// The Relay that restarts, and the one that does not.
const A: usize = 0;
const B: usize = 1;
const NAMES: [&str; 2] = ["a.test", "b.test"];

/// How many callers with a host each use which Relays, in which order.
#[derive(Clone, Copy)]
struct Pairs {
    both: usize,
    only_a: usize,
    only_b: usize,
}

impl Pairs {
    /// Which Relays each pair uses.
    fn relays(self) -> Vec<&'static [usize]> {
        let groups: [(&[usize], usize); 3] = [
            (&[A, B], self.both),
            (&[A], self.only_a),
            (&[B], self.only_b),
        ];
        groups
            .into_iter()
            .flat_map(|(relays, count)| std::iter::repeat_n(relays, count))
            .collect()
    }
}

/// A Relay with threads of its own, so that it can end as a process does: all at once.
struct RelayProcess {
    runtime: Option<Runtime>,
    harness: Arc<Harness>,
    /// Keeps the address from everyone else while the process is down.
    reserved: Option<std::net::UdpSocket>,
}

impl Drop for RelayProcess {
    fn drop(&mut self) {
        self.kill();
    }
}

impl RelayProcess {
    fn start(relay: impl FnOnce() -> Harness) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let harness = {
            let _inside = runtime.enter();
            Arc::new(relay())
        };
        Self {
            runtime: Some(runtime),
            harness,
            reserved: None,
        }
    }

    /// Stop accepting, close every connection and exit, as a Relay does when it has no grace left.
    async fn stop(&mut self) {
        self.harness.router.stop_accepting_new_work();
        self.harness.accepting.abort();
        while !self.harness.accepting.is_finished() {
            tokio::task::yield_now().await;
        }
        self.harness.router.close_all(b"graceful shutdown").await;
        sleep(QUIC_CLOSE_FLUSH_DURATION).await;
        self.kill();
        let reserved = timeout(STEP, async {
            loop {
                match std::net::UdpSocket::bind(self.harness.address) {
                    Ok(socket) => return socket,
                    Err(_) => sleep(Duration::from_millis(1)).await,
                }
            }
        })
        .await
        .expect("the process leaves its address");
        // Connected to a port nobody uses, it takes no packet from any Endpoint.
        reserved
            .connect((Ipv4Addr::LOCALHOST, 9))
            .expect("reserved");
        self.reserved = Some(reserved);
    }

    fn kill(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }

    /// Start again at the same address.
    async fn restart(
        &mut self,
        tunnels: &[(RelayTunnelConfig, PeerPolicy)],
        limits: RelayAdmissionLimits,
    ) {
        let old = self.harness.clone();
        self.reserved = None;
        *self = Self::start(|| old.restarted(tunnels, limits));
    }

    /// How long this process's threads have worked, together.
    fn busy(&self) -> Duration {
        let metrics = self.runtime.as_ref().expect("running").metrics();
        (0..metrics.num_workers())
            .map(|worker| metrics.worker_total_busy_duration(worker))
            .sum()
    }
}

/// Echoes chunks, and notices any that arrives twice or in another connection than its own.
struct Backend {
    address: SocketAddr,
    replayed: Arc<AtomicU64>,
    _serving: tokio::task::JoinHandle<()>,
}

impl Backend {
    async fn start() -> Self {
        let listener = TcpListener::bind(localhost()).await.expect("backend");
        let address = listener.local_addr().expect("address");
        let replayed = Arc::new(AtomicU64::new(0));
        let serving = tokio::spawn({
            let replayed = replayed.clone();
            let flows = Arc::new(StdMutex::new(HashSet::new()));
            async move {
                while let Ok((mut tcp, _)) = listener.accept().await {
                    let (flows, replayed) = (flows.clone(), replayed.clone());
                    tokio::spawn(async move {
                        let mut chunk = [0; CHUNK];
                        let mut next = 0;
                        while tcp.read_exact(&mut chunk).await.is_ok() {
                            let (flow, sequence) = read(&chunk);
                            let fresh = next > 0 || flows.lock().expect("flows").insert(flow);
                            if !fresh || sequence != next {
                                replayed.fetch_add(1, Relaxed);
                            }
                            next = sequence + 1;
                            if tcp.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        });
        Self {
            address,
            replayed,
            _serving: serving,
        }
    }
}

fn read(chunk: &[u8; CHUNK]) -> (u64, u64) {
    let number = |at: usize| u64::from_be_bytes(std::array::from_fn(|byte| chunk[at + byte]));
    (number(0), number(8))
}

fn written(flow: u64, sequence: u64) -> [u8; CHUNK] {
    let mut chunk = [0; CHUNK];
    chunk[..8].copy_from_slice(&flow.to_be_bytes());
    chunk[8..16].copy_from_slice(&sequence.to_be_bytes());
    chunk
}

/// What one application saw.
#[derive(Clone, Default)]
struct Seen {
    echoes: Vec<Instant>,
    /// When a flow that had worked ended.
    broken: Vec<Instant>,
    /// Connections that never answered.
    refused: usize,
}

impl Seen {
    /// Record one chunk of a flow that had already `answered`, or not.
    fn note(&mut self, echoed: bool, answered: bool) {
        match (echoed, answered) {
            (true, _) => self.echoes.push(Instant::now()),
            (false, true) => self.broken.push(Instant::now()),
            (false, false) => self.refused += 1,
        }
    }

    fn first_echo_after(&self, at: Instant) -> Option<Instant> {
        self.echoes.iter().copied().find(|echo| *echo > at)
    }

    /// The longest time without an echo that began after `from`.
    fn longest_stall(&self, from: Instant) -> Duration {
        let pairs = self.echoes.windows(2).filter(|pair| pair[0] > from);
        pairs
            .map(|pair| pair[1] - pair[0])
            .max()
            .unwrap_or_default()
    }
}

/// One application: it keeps a connection through `forward` going and opens another when it ends.
async fn use_forward(forward: SocketAddr, flows: Arc<AtomicU64>, seen: Arc<StdMutex<Seen>>) {
    loop {
        let flow = flows.fetch_add(1, Relaxed);
        let mut tcp = TcpStream::connect(forward).await.expect("Forward");
        let mut answered = false;
        for sequence in 0.. {
            let chunk = written(flow, sequence);
            let mut back = [0; CHUNK];
            let echoed =
                tcp.write_all(&chunk).await.is_ok() && tcp.read_exact(&mut back).await.is_ok();
            seen.lock().expect("seen").note(echoed, answered);
            if !echoed {
                break;
            }
            assert_eq!(back, chunk);
            answered = true;
            sleep(EVERY).await;
        }
        sleep(EVERY).await;
    }
}

/// One Endpoint process and the Relays it uses.
struct Member {
    daemon: Daemon,
    relays: &'static [usize],
    _role: DaemonRole,
    _paths: Vec<ShapedPath>,
}

struct World {
    relays: [RelayProcess; 2],
    policies: [Vec<(RelayTunnelConfig, PeerPolicy)>; 2],
    lines: [Line; 2],
    network: Network,
    members: Vec<Member>,
    /// Each pair's application, in the order of [`Pairs::relays`].
    applications: Vec<(&'static [usize], Arc<StdMutex<Seen>>)>,
    backend: Backend,
    _forwards: Vec<TcpForward>,
    running: tokio::task::JoinSet<()>,
}

impl World {
    /// Join everyone and wait until every application got an answer.
    async fn start(pairs: Pairs, shape: Shape) -> Self {
        let backend = Backend::start().await;
        let keyed: Vec<_> = pairs
            .relays()
            .into_iter()
            .map(|relays| (relays, key(), key()))
            .collect();
        let policies = [A, B].map(|relay| {
            let used = keyed.iter().enumerate();
            used.filter(|(_, (relays, _, _))| relays.contains(&relay))
                .map(|(index, (_, host, caller))| {
                    tunnel(&format!("pair-{index}"), None, &[host], Some(&[caller]))
                })
                .collect::<Vec<_>>()
        });
        let relays = [A, B].map(|relay| RelayProcess::start(|| Harness::new(&policies[relay])));
        let lines = [A, B].map(|relay| Line::new(shape, relay as u64));
        let network = Network::default();
        for relay in [A, B] {
            network.serve(NAMES[relay], &[&relays[relay].harness]);
        }
        let mut world = Self {
            relays,
            policies,
            lines,
            network,
            members: Vec::new(),
            applications: Vec::new(),
            backend,
            _forwards: Vec::new(),
            running: tokio::task::JoinSet::new(),
        };
        let flows = Arc::new(AtomicU64::new(0));
        for (relays, host, caller) in &keyed {
            let service = ServiceConfig {
                name: "bulk".to_owned(),
                tcp: Some(world.backend.address.to_string()),
                udp: None,
                allow: None,
            };
            world
                .member(relays, host, Local::hosting(vec![service], false), None)
                .await;
            let peer = ("home".to_owned(), host.endpoint_identity.clone());
            let mut calling = Local::calling(&["home"]);
            calling.pins = vec![peer.clone()];
            world.member(relays, caller, calling, Some(peer)).await;
            let calling = world.members.last().expect("added");
            let forward = calling.daemon.forward("home", "bulk").await;
            let seen = Arc::new(StdMutex::new(Seen::default()));
            let running = use_forward(forward.address(), flows.clone(), seen.clone());
            world.running.spawn(running);
            world._forwards.push(forward);
            world.applications.push((relays, seen));
        }
        timeout(Duration::from_secs(60), async {
            while !world.seen().iter().all(|(_, seen)| !seen.echoes.is_empty()) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("every application gets an answer");
        world
    }

    async fn member(
        &mut self,
        relays: &'static [usize],
        key: &GeneratedEndpointIdentity,
        mut local: Local,
        peer: Option<(String, EndpointIdentity)>,
    ) {
        let mut paths = Vec::new();
        for relay in relays {
            let to = self.relays[*relay].harness.address;
            let path = ShapedPath::over(self.lines[*relay].clone(), to).await;
            local.paths.insert(address(NAMES[*relay]), path.address);
            paths.push(path);
        }
        let (daemon, mut role) = Daemon::unassigned(key, &self.network, local);
        let assignment = EndpointManagedInput {
            routing: crate::EndpointRouting::Local,
            relays: relays.iter().map(|relay| address(NAMES[*relay])).collect(),
            peers: peer.into_iter().collect(),
        };
        role.apply(assignment).await.expect("running");
        self.members.push(Member {
            daemon,
            relays,
            _role: role,
            _paths: paths,
        });
    }

    fn seen(&self) -> Vec<(&'static [usize], Seen)> {
        self.applications
            .iter()
            .map(|(relays, seen)| (*relays, seen.lock().expect("seen").clone()))
            .collect()
    }

    /// Stop Relay A, leave it down for `down`, and start it again with `limits`. Returns when it stopped and
    /// when it was back.
    async fn restart(
        &mut self,
        down: Duration,
        limits: RelayAdmissionLimits,
    ) -> (Instant, Instant) {
        let stopped = Instant::now();
        self.relays[A].stop().await;
        sleep(down.saturating_sub(stopped.elapsed())).await;
        self.relays[A].restart(&self.policies[A], limits).await;
        self.network.serve(NAMES[A], &[&self.relays[A].harness]);
        (stopped, Instant::now())
    }

    /// Every event at `relay` since `from`, one list per Endpoint that uses it.
    fn events(&self, relay: usize, from: Instant) -> Vec<Vec<(Instant, Event)>> {
        let name = address(NAMES[relay]);
        self.members
            .iter()
            .filter(|member| member.relays.contains(&relay))
            .map(|member| {
                let entries = member.daemon.journal.entries().into_iter();
                entries
                    .filter(|(at, at_address, _)| *at_address == name && *at >= from)
                    .map(|(at, _, event)| (at, event))
                    .collect()
            })
            .collect()
    }

    /// Wait until every Endpoint that uses Relay A is joined to it again since `from`.
    async fn rejoined(&self, from: Instant, within: Duration) -> bool {
        let all = async {
            while !self.events(A, from).iter().all(|events| {
                let last = events.iter().rfind(|(_, event)| *event != Event::Dialed);
                matches!(last, Some((_, Event::Joined)))
            }) {
                sleep(Duration::from_millis(50)).await;
            }
        };
        timeout(within, all).await.is_ok()
    }

    /// Links retired on any Endpoint because their size checks failed for too long.
    fn retired_undersized(&self) -> u64 {
        let counters = self.members.iter().map(|member| &member.daemon.counters);
        counters.map(|counters| counters.retired_undersized()).sum()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_relay_gets_every_endpoint_back_and_replays_nothing() {
    let pairs = Pairs {
        both: 6,
        only_a: 3,
        only_b: 3,
    };
    let wide = Shape {
        bits_per_second: 100_000_000,
        queue: Duration::from_millis(50),
        delay: Duration::from_millis(2),
        loss_per_thousand: 0,
    };
    let mut world = World::start(pairs, wide).await;

    let limits = RelayAdmissionLimits::default();
    let (stopped, _) = world.restart(Duration::from_millis(500), limits).await;

    assert!(world.rejoined(stopped, 4 * STEP).await, "all come back");
    let moving = async {
        let restored = Instant::now();
        while !(world.seen().iter()).all(|(_, seen)| seen.first_echo_after(restored).is_some()) {
            sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(2 * STEP, moving).await.expect("flows everywhere");
    for events in world.events(A, stopped) {
        let dials = events.iter().filter(|(_, event)| *event == Event::Dialed);
        assert!(dials.count() <= 4, "{events:?}");
    }
    assert!(
        world.events(B, stopped).iter().all(Vec::is_empty),
        "nobody's connection to the healthy Relay changed"
    );
    for (relays, seen) in world.seen() {
        let broken = match relays[0] {
            A => 1,
            _ => 0,
        };
        assert_eq!(seen.broken.len(), broken, "on {relays:?}");
    }
    assert_eq!(world.backend.replayed.load(Relaxed), 0);
    assert_eq!(world.retired_undersized(), 0);
}

/// Every Relay gets 256 connections, as many as it lets handshake at once.
const CROWD: Pairs = Pairs {
    both: 96,
    only_a: 32,
    only_b: 32,
};

/// All of one Relay's Endpoints together, both ways.
const NARROW: Shape = Shape {
    bits_per_second: 20_000_000,
    queue: Duration::from_millis(25),
    delay: Duration::from_millis(5),
    loss_per_thousand: 0,
};

const REPEATS: usize = 3;
/// Load before the restart, and the part of it that is the baseline.
const SETTLE: Duration = Duration::from_secs(15);
const BASELINE: Duration = Duration::from_secs(10);
/// How long a run watches the restart at least, and at most. An Endpoint that missed the close
/// finds out when its connection idles out after a minute.
const WATCH: Duration = Duration::from_secs(30);
const PATIENCE: Duration = Duration::from_secs(100);

/// The longest times this machine kept a thread that does nothing but sleep from running, with
/// when each ended. What stalls while the machine pauses says nothing about Runewarp.
struct Pulse {
    late: Arc<StdMutex<Vec<(Instant, Duration)>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for Pulse {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
    }
}

impl Pulse {
    fn start() -> Self {
        let pulse = Self {
            late: Arc::default(),
            stop: Arc::default(),
        };
        let (late, stop) = (pulse.late.clone(), pulse.stop.clone());
        std::thread::spawn(move || {
            let beat = Duration::from_millis(20);
            let mut last = Instant::now();
            while !stop.load(Relaxed) {
                std::thread::sleep(beat);
                let now = Instant::now();
                late.lock()
                    .expect("pulse")
                    .push((now, (now - last).saturating_sub(beat)));
                last = now;
            }
        });
        pulse
    }

    fn longest_pause(&self, from: Instant, until: Instant) -> Duration {
        let late = self.late.lock().expect("pulse");
        let within = late.iter().filter(|(at, _)| *at > from && *at <= until);
        within.map(|(_, late)| *late).max().unwrap_or_default()
    }
}

/// How many of each, by the name before any detail.
fn kinds(reasons: impl Iterator<Item = String>) -> String {
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    for reason in reasons {
        let kind = reason.split(['(', ':']).next().unwrap_or_default().trim();
        *kinds.entry(kind.to_owned()).or_default() += 1;
    }
    format!("{kinds:?}")
}

/// Datagrams this machine dropped for full socket buffers so far, every process together.
async fn kernel_drops() -> u64 {
    tokio::task::spawn_blocking(|| {
        if let Ok(snmp) = std::fs::read_to_string("/proc/net/snmp") {
            let mut udp = snmp.lines().filter(|line| line.starts_with("Udp:"));
            let (names, values) = (udp.next().expect("names"), udp.next().expect("values"));
            let mut fields = names.split(' ').zip(values.split(' '));
            let (_, dropped) = fields
                .find(|(name, _)| *name == "RcvbufErrors")
                .expect("counted");
            return dropped.parse().expect("a count");
        }
        let output = std::process::Command::new("netstat")
            .args(["-s", "-p", "udp"])
            .output()
            .expect("netstat runs");
        let text = String::from_utf8_lossy(&output.stdout);
        let line = text
            .lines()
            .find(|line| line.contains("full socket buffers"));
        let count = line.and_then(|line| line.split_whitespace().next());
        count.expect("counted").parse().expect("a count")
    })
    .await
    .expect("count")
}

/// The median, the 95th percentile and the largest of `times`, in seconds.
fn spread(mut times: Vec<Duration>) -> String {
    times.sort();
    let at = |share: usize| times.get((times.len().saturating_sub(1)) * share / 100);
    let shown = |time: Option<&Duration>| {
        time.map_or("-".to_owned(), |time| format!("{:.2}", time.as_secs_f64()))
    };
    format!("{}/{}/{}", shown(at(50)), shown(at(95)), shown(at(100)))
}

/// The most of `times` within any `window`.
fn peak(times: &mut [Instant], window: Duration) -> usize {
    times.sort();
    (0..times.len())
        .map(|first| times[first..].partition_point(|time| *time - times[first] < window))
        .max()
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "fifteen restarts of a Relay with 256 Endpoints on a shaped line; run alone with --ignored --nocapture"]
async fn records_a_relay_restart_under_load() {
    println!(
        "{}",
        [
            "run",
            "loss_per_thousand",
            "down_s",
            "handshake_limit",
            "longest_machine_pause_s_before_after",
            "missed_close",
            "dials",
            "dials_per_s_for_10_s",
            "peak_dials_per_100ms",
            "peak_dials_per_s",
            "most_dials_by_one",
            "peak_attempts_at_once",
            "failed_attempts",
            "relay_refusals",
            "rejoined_after_back_s_p50_p95_max",
            "rejoined_after_back_s_max_if_told",
            "ended_again_on_a",
            "ended_on_b",
            "retired_undersized",
            "flow_gap_both_s_p50_p95_max",
            "flow_gap_only_a_s_p50_p95_max",
            "stall_only_b_before_s",
            "stall_only_b_after_s",
            "broken_before",
            "broken_at_restart",
            "broken_later_both_only_a_only_b",
            "replayed",
            "line_a_mbps_before_up_down",
            "line_a_mbps_first_5s_up_down",
            "line_a_offered_full_lost",
            "line_b_offered_full_lost",
            "kernel_drops",
            "cpu_percent_before",
            "cpu_percent_first_5s",
            "relay_a_busy_percent_before",
            "relay_a_busy_percent_first_5s",
            "rss_kib_before_peak_after",
            "connections_a_after",
            "links_held_a_b_after",
        ]
        .join("\t")
    );
    for (loss_per_thousand, down, handshakes) in [
        (0, 0, 256),
        (0, 5, 256),
        (10, 0, 256),
        (10, 5, 256),
        (10, 0, 32),
    ] {
        for run in 0..REPEATS {
            let down = Duration::from_secs(down);
            one_run(run, loss_per_thousand, down, handshakes).await;
        }
    }
}

async fn one_run(run: usize, loss_per_thousand: u64, down: Duration, handshakes: usize) {
    let pulse = Pulse::start();
    let shape = Shape {
        loss_per_thousand,
        ..NARROW
    };
    let mut world = World::start(CROWD, shape).await;
    sleep(SETTLE - BASELINE).await;
    let bytes = |line: &Line| {
        [TO_RELAY, TO_ENDPOINT].map(|way| line.counts[way].offered_bytes.load(Relaxed))
    };
    let rate = |after: [u64; 2], before: [u64; 2], over: Duration| {
        let [up, down] = [0, 1].map(|way| megabits(after[way] - before[way], over));
        format!("{up:.1}/{down:.1}")
    };
    let percent = |work: f64, over: Duration| work / over.as_secs_f64() * 100.0;

    let settled = Instant::now();
    let (cpu, busy, carried) = (
        cpu_seconds().await,
        world.relays[A].busy(),
        bytes(&world.lines[A]),
    );
    sleep(BASELINE).await;
    let cpu_before = percent(cpu_seconds().await - cpu, settled.elapsed());
    let busy_before = world.relays[A].busy() - busy;
    let busy_before = percent(busy_before.as_secs_f64(), settled.elapsed());
    let rate_before = rate(bytes(&world.lines[A]), carried, settled.elapsed());
    let rss_before = resident_kib().await;

    let retired = world.retired_undersized();
    let tallies = [A, B].map(|relay| world.lines[relay].tally());
    let carried = bytes(&world.lines[A]);
    let (dropped, cpu) = (kernel_drops().await, cpu_seconds().await);
    let (stopped, back) = world
        .restart(
            down,
            RelayAdmissionLimits {
                max_pending_handshakes: handshakes,
                ..RelayAdmissionLimits::default()
            },
        )
        .await;
    let fifth = stopped + down + STEP;
    let mut rss_peak = resident_kib().await;
    while Instant::now() < fifth {
        sleep(Duration::from_millis(250)).await;
        rss_peak = rss_peak.max(resident_kib().await);
    }
    // The new process's threads have worked only since it started.
    let busy_first = world.relays[A].busy().as_secs_f64();
    let (busy_first, cpu_first) = (
        percent(busy_first, back.elapsed()),
        percent(cpu_seconds().await - cpu, stopped.elapsed()),
    );
    let rate_first = rate(bytes(&world.lines[A]), carried, stopped.elapsed());
    while stopped.elapsed() < WATCH {
        sleep(Duration::from_millis(250)).await;
        rss_peak = rss_peak.max(resident_kib().await);
    }
    let all_back = world.rejoined(stopped, PATIENCE - WATCH).await;
    sleep(STEP).await;

    let events = world.events(A, stopped);
    let when = |wanted: fn(&Event) -> bool| -> Vec<Instant> {
        let events = events.iter().flatten();
        events
            .filter(|(_, event)| wanted(event))
            .map(|(at, _)| *at)
            .collect()
    };
    let mut dials = when(|event| *event == Event::Dialed);
    let failed = when(|event| matches!(event, Event::Failed(_)));
    let joined = when(|event| *event == Event::Joined);
    let per_second: Vec<usize> = (0..10)
        .map(|second| {
            let from = stopped + Duration::from_secs(second);
            let within = |at: &&Instant| **at >= from && **at < from + Duration::from_secs(1);
            dials.iter().filter(within).count()
        })
        .collect();
    // Told at once, or left to find out.
    let missed = |events: &[(Instant, Event)]| {
        let ended = events
            .iter()
            .find(|(_, event)| matches!(event, Event::Ended(_)));
        ended.is_none_or(|(at, _)| *at - stopped > Duration::from_secs(1))
    };
    let rejoined = |events: &[(Instant, Event)]| {
        let joined = events.iter().find(|(_, event)| *event == Event::Joined);
        joined.map(|(at, _)| at.saturating_duration_since(back))
    };
    let ended_again: usize = events
        .iter()
        .map(|events| {
            let ended = events
                .iter()
                .filter(|(_, event)| matches!(event, Event::Ended(_)));
            ended.count().saturating_sub(1)
        })
        .sum();
    let ended_on_b: Vec<_> = world.events(B, stopped).into_iter().flatten().collect();
    let mut at_once = 0_i64;
    let mut changes: Vec<(Instant, i64)> = (dials.iter().map(|at| (*at, 1)))
        .chain(failed.iter().chain(&joined).map(|at| (*at, -1)))
        .collect();
    changes.sort();
    let most_at_once = changes
        .iter()
        .map(|(_, change)| {
            at_once += change;
            at_once
        })
        .max();
    let failures = kinds(
        events
            .iter()
            .flatten()
            .filter_map(|(_, event)| match event {
                Event::Failed(reason) => Some(reason.clone()),
                _ => None,
            }),
    );
    let refusals = {
        let mut refusals = world.relays[A].harness.refusals.lock().await;
        let refusals = std::iter::from_fn(|| refusals.try_recv().ok());
        kinds(refusals.map(|refusal| format!("{refusal:?}")))
    };

    let seen = world.seen();
    let on = |relays: &'static [usize]| seen.iter().filter(move |(uses, _)| *uses == relays);
    let gaps = |relays| {
        let gaps = on(relays).map(|(_, seen)| {
            let last = seen.echoes.iter().rfind(|echo| **echo <= stopped);
            let next = seen.first_echo_after(stopped + BRIEF);
            next.map_or(Duration::MAX, |next| next - *last.expect("answered"))
        });
        spread(gaps.collect())
    };
    let stalls = |from: Instant, until: Instant| {
        let stalls = on(&[B]).map(|(_, seen)| {
            let mut seen = seen.clone();
            seen.echoes.retain(|echo| *echo <= until);
            seen.longest_stall(from)
        });
        stalls.max().unwrap_or_default().as_secs_f64()
    };
    let broken = |relays, from: Instant, until: Instant| -> usize {
        let broken = on(relays).flat_map(|(_, seen)| &seen.broken);
        broken.filter(|at| **at >= from && **at < until).count()
    };
    // A flow on A that outlives this did not end because of the restart itself.
    let expected = stopped + Duration::from_secs(1);
    let groups: [&'static [usize]; 3] = [&[A, B], &[A], &[B]];
    let everywhere = |from, until| -> usize {
        let each = groups.iter().map(|relays| broken(relays, from, until));
        each.sum()
    };
    let now = Instant::now();
    let later = groups.map(|relays| broken(relays, expected, now));
    let lines = [A, B].map(|relay| {
        let after = world.lines[relay].tally();
        [0, 1, 2].map(|index| after[index] - tallies[relay][index])
    });
    let told = events.iter().filter(|events| !missed(events));
    let told = told.filter_map(|events| rejoined(events)).max();
    println!(
        "{run}\t{loss_per_thousand}\t{}\t{handshakes}\t{:.2}/{:.2}\t{}\t{}\t{per_second:?}\t{}\t{}\t{}\t{}\t{failures}\t{refusals}\t{}{}\t{:.2}\t{ended_again}\t{}\t{}\t{}\t{}\t{:.2}\t{:.2}\t{}\t{}\t{later:?}\t{}\t{rate_before}\t{rate_first}\t{:?}\t{:?}\t{}\t{cpu_before:.0}\t{cpu_first:.0}\t{busy_before:.0}\t{busy_first:.0}\t{rss_before}/{rss_peak}/{}\t{}\t{:?}/{:?}",
        down.as_secs(),
        pulse.longest_pause(settled, stopped).as_secs_f64(),
        pulse.longest_pause(stopped, now).as_secs_f64(),
        events.iter().filter(|events| missed(events)).count(),
        dials.len(),
        peak(&mut dials, Duration::from_millis(100)),
        peak(&mut dials, Duration::from_secs(1)),
        events
            .iter()
            .map(|events| {
                let dials = events.iter().filter(|(_, event)| *event == Event::Dialed);
                dials.count()
            })
            .max()
            .unwrap_or(0),
        most_at_once.unwrap_or(0),
        spread(
            events
                .iter()
                .filter_map(|events| rejoined(events))
                .collect()
        ),
        if all_back { "" } else { " (not all)" },
        told.unwrap_or_default().as_secs_f64(),
        ended_on_b.len(),
        world.retired_undersized() - retired,
        gaps(&[A, B]),
        gaps(&[A]),
        stalls(settled, stopped),
        stalls(stopped, now),
        everywhere(settled, stopped),
        everywhere(stopped, expected),
        world.backend.replayed.load(Relaxed),
        lines[A],
        lines[B],
        kernel_drops().await - dropped,
        resident_kib().await,
        world.relays[A]
            .harness
            .router
            .active_connection_count()
            .await,
        world.relays[A].harness.admission.links_held(),
        world.relays[B].harness.admission.links_held(),
    );
    // The next run may reuse these addresses, so nobody may be left who still sends to them.
    world.running.shutdown().await;
    for member in std::mem::take(&mut world.members) {
        member.daemon.stop().await;
    }
}
