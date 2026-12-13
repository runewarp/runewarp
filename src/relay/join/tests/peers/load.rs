//! Size checks beside sustained TCP and UDP on a narrow path below the Tunnel connections' QUIC,
//! with and without random loss, while one leg keeps its full packet ceiling, loses it for a while
//! or loses it for good. Ignored: run it alone on an idle machine.

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::AsyncReadExt;

use super::cost::{drops, megabits};
use super::path::{Shape, ShapedPath};
use super::*;
use crate::endpoint::peer::{CheckDrop, MESSAGE};
use crate::tunnel::LINK_PACKET;

/// Callers, each with one link to the host.
const CALLERS: usize = 4;

/// Every Endpoint's path to the Relay, both ways.
const SHAPE: Shape = Shape {
    bits_per_second: 8_000_000,
    queue: Duration::from_millis(25),
    delay: Duration::from_millis(5),
    loss_per_thousand: 0,
};

/// What each caller offers its link in each direction: bulk TCP echoed back by the host, and full
/// UDP messages answered by it. Four callers offer about 4.6 Mbit/s each way through the host's
/// path before any framing, well below its rate.
const TCP_CHUNK: usize = 16 * 1024;
const TCP_EVERY: Duration = Duration::from_millis(125);
const UDP_EVERY: Duration = Duration::from_millis(50);

/// How long a run lasts, and when the host's leg loses full link packets.
const RUN: Duration = Duration::from_secs(30);
const SHRINK_AT: Duration = Duration::from_secs(12);
/// A restored shrink ends this long after the first link end found or heard of it.
const RESTORE_AFTER: Duration = Duration::from_secs(2);
const SAMPLE: Duration = Duration::from_millis(50);
const REPEATS: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Shrink {
    Never,
    /// The leg to the host drops full link packets until [`RESTORE_AFTER`] after detection.
    Restored,
    Kept,
}

/// A caller's load, as its application sees it.
#[derive(Default)]
struct Load {
    tcp_sent: AtomicU64,
    tcp_echoed: AtomicU64,
    udp_sent: AtomicU64,
    udp_answered: AtomicU64,
}

/// One look at every link end: its challenges so far and its health, and each caller's echoed
/// bytes.
struct Sample {
    at: Instant,
    ends: Vec<(u64, Health)>,
    echoed: Vec<u64>,
}

/// Sends the pacer refused on `sides`.
fn paced(sides: &[Arc<Contexts>]) -> u64 {
    sides.iter().map(|side| side.paced()).sum()
}

/// Seconds from `from` to `at`, if both happened.
fn seconds(at: Option<Instant>, from: Option<Instant>) -> String {
    match (at, from) {
        (Some(at), Some(from)) => format!("{:.2}", (at - from).as_secs_f64()),
        _ => "-".to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "eighteen 30-second runs of real links on a shaped path; run alone with --ignored --nocapture"]
async fn records_checks_on_a_shaped_path_under_load() {
    println!(
        "{}",
        [
            "run",
            "loss_per_thousand",
            "shrink",
            "tcp_offered_mbps",
            "tcp_echoed_mbps",
            "udp_answered_percent",
            "path_packets",
            "path_queue_full",
            "path_lost_random",
            "inner_packets",
            "inner_full",
            "inner_padded",
            "inner_largest",
            "endpoint_paced",
            "endpoint_drops_excess_oversized_overrun_pending",
            "relay_paced",
            "relay_drops_excess_oversized_overrun_pending",
            "carriage_overrun_rejected",
            "challenges",
            "proofs",
            "missed",
            "outstanding_at_end",
            "unsent_stale_excess",
            "recoveries_before_shrink",
            "recoveries_after_shrink",
            "retired",
            "max_challenges_per_link_per_s",
            "longest_tcp_stall_while_alive_s",
            "first_left_ready_s",
            "all_left_ready_s",
            "first_retired_s",
            "all_retired_s",
            "resumed_after_restore_s",
        ]
        .join("\t")
    );
    for loss_per_thousand in [0, 10] {
        for shrink in [Shrink::Never, Shrink::Restored, Shrink::Kept] {
            for run in 0..REPEATS {
                one_run(run, loss_per_thousand, shrink).await;
            }
        }
    }
}

async fn one_run(run: usize, loss_per_thousand: u64, shrink: Shrink) {
    let shape = Shape {
        loss_per_thousand,
        ..SHAPE
    };
    let host_key = key();
    let caller_keys: Vec<_> = (0..CALLERS).map(|_| key()).collect();
    let relay = relay(&[&host_key], &caller_keys.iter().collect::<Vec<_>>());
    let bulk = TcpBackend::echoing().await;
    let game = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
    let production = PeerTiming::default();

    // Every Endpoint reaches the Relay over its own shaped path.
    let mut paths = Vec::new();
    let mut endpoint_sides = Vec::new();
    let mut relay_sides = Vec::new();
    let mut host = Node::with(
        &host_key,
        Setup {
            services: vec![
                service("bulk", Some(bulk.address), None, &[]),
                service("game", None, Some(game.address), &[]),
            ],
            timing: production,
            ..Setup::default()
        },
    );
    let path = ShapedPath::to(relay.address, shape, 0).await;
    host.join_at(&relay, path.address, "a.test", PEER).await;
    let to_host = relay.relay_side_from(&host_key, path.inside).await;
    endpoint_sides.push(host.own_side(&relay));
    relay_sides.push(to_host.clone());
    paths.push(path);
    let mut callers = Vec::new();
    for (index, key) in caller_keys.iter().enumerate() {
        let mut node = Node::with(
            key,
            Setup {
                timing: production,
                ..Setup::default()
            },
        );
        let path = ShapedPath::to(relay.address, shape, 1 + index as u64).await;
        node.join_at(&relay, path.address, "a.test", NONE).await;
        endpoint_sides.push(node.own_side(&relay));
        relay_sides.push(relay.relay_side_from(key, path.inside).await);
        paths.push(path);
        callers.push(node);
    }
    for side in endpoint_sides.iter().chain(&relay_sides) {
        carries_links(side).await;
    }
    let mut links: Vec<PeerLink> = Vec::new();
    for node in &callers {
        links.push((*node.link(&host_key).await.expect("a link")).clone());
    }
    for _ in &callers {
        links.push(host.hosted().await);
    }
    let nodes: Vec<&Node> = std::iter::once(&host).chain(&callers).collect();

    // Each caller echoes bulk TCP at a bounded rate and sends full UDP messages.
    let loads: Vec<Arc<Load>> = (0..CALLERS).map(|_| Arc::default()).collect();
    let mut tasks = tokio::task::JoinSet::new();
    let mut forwards = Vec::new();
    for (node, load) in callers.iter().zip(&loads) {
        let tcp = node.forward_tcp(&host_key, "bulk").await;
        let stream = tokio::net::TcpStream::connect(tcp.address())
            .await
            .expect("local connection");
        let (mut reader, mut writer) = stream.into_split();
        let sending = load.clone();
        tasks.spawn(async move {
            let chunk = vec![7; TCP_CHUNK];
            let mut ticks = tokio::time::interval(TCP_EVERY);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                if writer.write_all(&chunk).await.is_err() {
                    break;
                }
                sending
                    .tcp_sent
                    .fetch_add(TCP_CHUNK as u64, Ordering::Relaxed);
            }
        });
        let echoed = load.clone();
        tasks.spawn(async move {
            let mut buffer = vec![0; 64 * 1024];
            while let Ok(read) = reader.read(&mut buffer).await {
                if read == 0 {
                    break;
                }
                echoed.tcp_echoed.fetch_add(read as u64, Ordering::Relaxed);
            }
        });
        let udp = node.forward_udp(&host_key, "game").await;
        let socket = Arc::new(UdpSocket::bind(localhost()).await.expect("client"));
        socket.connect(udp.address()).await.expect("connected");
        let (sending, receiving) = (socket.clone(), load.clone());
        let sent = load.clone();
        tasks.spawn(async move {
            let message = message(1, MESSAGE);
            let mut ticks = tokio::time::interval(UDP_EVERY);
            loop {
                ticks.tick().await;
                if sending.send(&message).await.is_ok() {
                    sent.udp_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        tasks.spawn(async move {
            let mut buffer = vec![0; 2_048];
            while socket.recv(&mut buffer).await.is_ok() {
                receiving.udp_answered.fetch_add(1, Ordering::Relaxed);
            }
        });
        forwards.push((tcp, udp));
    }

    // Everything counted from here.
    let tallies = || links.iter().map(PeerLink::check_tally).collect::<Vec<_>>();
    let proofs = || -> u64 { links.iter().map(|link| *link.proofs().borrow()).sum() };
    let sizes = || {
        nodes
            .iter()
            .fold([0_u64; 3], |[packets, full, padded], node| {
                let (sent, sent_full, sent_padded, _) = node.endpoint.test_hooks().sent.get();
                [packets + sent, full + sent_full, padded + sent_padded]
            })
    };
    let carriage = || {
        nodes.iter().fold([0_u64; 2], |[overrun, rejected], node| {
            [
                overrun + node.endpoint.overrun(),
                rejected + node.endpoint.rejected(),
            ]
        })
    };
    let check_drops = || {
        [CheckDrop::Unsent, CheckDrop::Stale, CheckDrop::Excess].map(|reason| {
            nodes
                .iter()
                .map(|node| node.counters.checks_dropped(reason))
                .sum::<u64>()
        })
    };
    let path_tally = || {
        paths.iter().fold([0_u64; 3], |total, path| {
            let tally = path.line.tally();
            [0, 1, 2].map(|index| total[index] + tally[index])
        })
    };
    let before = (
        tallies(),
        proofs(),
        sizes(),
        carriage(),
        check_drops(),
        path_tally(),
        drops(&endpoint_sides),
        drops(&relay_sides),
        paced(&endpoint_sides),
        paced(&relay_sides),
    );
    let load_before: Vec<[u64; 4]> = loads
        .iter()
        .map(|load| {
            [
                load.tcp_sent.load(Ordering::Relaxed),
                load.tcp_echoed.load(Ordering::Relaxed),
                load.udp_sent.load(Ordering::Relaxed),
                load.udp_answered.load(Ordering::Relaxed),
            ]
        })
        .collect();

    let started = Instant::now();
    let mut samples: Vec<Sample> = Vec::new();
    let (mut shrank, mut restored) = (None, None);
    let (mut first_left, mut all_left, mut first_retired, mut all_retired, mut resumed) =
        (None, None, None, None, None);
    let mut recoveries_at_shrink = 0;
    while started.elapsed() < RUN {
        sleep(SAMPLE).await;
        let at = Instant::now();
        let ends: Vec<(u64, Health)> = links
            .iter()
            .map(|link| (link.check_tally().challenges, link.health()))
            .collect();
        let echoed = loads
            .iter()
            .map(|load| load.tcp_echoed.load(Ordering::Relaxed))
            .collect();
        if shrink != Shrink::Never && shrank.is_none() && at - started >= SHRINK_AT {
            recoveries_at_shrink = tallies().iter().map(|tally| tally.recoveries).sum();
            to_host.discard_above(LINK_PACKET - 1);
            shrank = Some(at);
        }
        if shrank.is_some() {
            let left = ends.iter().filter(|(_, health)| *health != Health::Ready);
            let retired = ends.iter().filter(|(_, health)| *health == Health::Retired);
            let (left, retired) = (left.count(), retired.count());
            if left > 0 && first_left.is_none() {
                first_left = Some(at);
            }
            if left == ends.len() && all_left.is_none() {
                all_left = Some(at);
            }
            if retired > 0 && first_retired.is_none() {
                first_retired = Some(at);
            }
            if retired == ends.len() && all_retired.is_none() {
                all_retired = Some(at);
            }
        }
        if shrink == Shrink::Restored
            && restored.is_none()
            && first_left.is_some_and(|left| at - left >= RESTORE_AFTER)
        {
            to_host.discard_above(usize::MAX);
            restored = Some(at);
        }
        if restored.is_some()
            && resumed.is_none()
            && ends.iter().all(|(_, health)| *health == Health::Ready)
        {
            resumed = Some(at);
        }
        samples.push(Sample { at, ends, echoed });
    }
    let window = started.elapsed();
    let after = (
        tallies(),
        proofs(),
        sizes(),
        carriage(),
        check_drops(),
        path_tally(),
        drops(&endpoint_sides),
        drops(&relay_sides),
        paced(&endpoint_sides),
        paced(&relay_sides),
    );
    let largest = nodes
        .iter()
        .map(|node| node.endpoint.test_hooks().sent.get().3)
        .max();
    tasks.abort_all();
    drop(forwards);

    let difference = |after: &[u64], before: &[u64]| -> Vec<u64> {
        after.iter().zip(before).map(|(a, b)| a - b).collect()
    };
    let (challenges, outstanding, recoveries) = after.0.iter().zip(&before.0).fold(
        (0, 0, 0),
        |(challenges, outstanding, recoveries), (after, before)| {
            (
                challenges + after.challenges - before.challenges,
                outstanding + u64::from(after.outstanding),
                recoveries + after.recoveries,
            )
        },
    );
    let recoveries_before: u64 = before.0.iter().map(|tally| tally.recoveries).sum();
    let proven = after.1 - before.1;
    let (recoveries_before_shrink, recoveries_after_shrink) = match shrank {
        Some(_) => (
            recoveries_at_shrink - recoveries_before,
            recoveries - recoveries_at_shrink,
        ),
        None => (recoveries - recoveries_before, 0),
    };
    let retired = links
        .iter()
        .filter(|link| link.health() == Health::Retired)
        .count();
    // The most challenges one link end sent within any second.
    let per_second = (Duration::from_secs(1).as_millis() / SAMPLE.as_millis()) as usize;
    let burst = samples
        .windows(per_second + 1)
        .flat_map(|window| {
            let (first, last) = (&window[0].ends, &window[per_second].ends);
            first
                .iter()
                .zip(last)
                .map(|(before, after)| after.0 - before.0)
        })
        .max()
        .unwrap_or(0);
    // The longest time a caller's echo made no progress while its link was not yet retired.
    let mut stall = Duration::ZERO;
    for caller in 0..CALLERS {
        let mut since: Option<(Instant, u64)> = None;
        for sample in &samples {
            if sample.ends[caller].1 == Health::Retired {
                break;
            }
            let bytes = sample.echoed[caller];
            match since {
                Some((from, last)) if bytes == last => stall = stall.max(sample.at - from),
                _ => since = Some((sample.at, bytes)),
            }
        }
    }
    let load_delta = |field: usize| -> u64 {
        loads
            .iter()
            .zip(&load_before)
            .map(|(load, before)| {
                let now = [
                    load.tcp_sent.load(Ordering::Relaxed),
                    load.tcp_echoed.load(Ordering::Relaxed),
                    load.udp_sent.load(Ordering::Relaxed),
                    load.udp_answered.load(Ordering::Relaxed),
                ];
                now[field] - before[field]
            })
            .sum()
    };
    let path = difference(&after.5, &before.5);
    let inner = difference(&after.2, &before.2);
    let [unsent, stale, excess] = [0, 1, 2].map(|index| after.4[index] - before.4[index]);
    println!(
        "{run}\t{loss_per_thousand}\t{shrink:?}\t{:.2}\t{:.2}\t{:.1}\t{}\t{}\t{}\t{}\t{}\t{}\t{largest:?}\t{}\t{:?}\t{}\t{:?}\t{:?}\t{challenges}\t{proven}\t{}\t{outstanding}\t{unsent}/{stale}/{excess}\t{recoveries_before_shrink}\t{recoveries_after_shrink}\t{retired}\t{burst}\t{:.2}\t{}\t{}\t{}\t{}\t{}",
        megabits(load_delta(0), window),
        megabits(load_delta(1), window),
        load_delta(3) as f64 / load_delta(2).max(1) as f64 * 100.0,
        path[0],
        path[1],
        path[2],
        inner[0],
        inner[1],
        inner[2],
        after.8 - before.8,
        difference(&after.6, &before.6),
        after.9 - before.9,
        difference(&after.7, &before.7),
        difference(&after.3, &before.3),
        challenges.saturating_sub(proven + outstanding),
        stall.as_secs_f64(),
        seconds(first_left, shrank),
        seconds(all_left, shrank),
        seconds(first_retired, shrank),
        seconds(all_retired, shrank),
        seconds(resumed, restored),
    );
}
