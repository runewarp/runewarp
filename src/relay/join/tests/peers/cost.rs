//! What size checks cost. One measurement runs real links with their inner QUIC at production
//! check timings. Another offers the Relay the probe load of its 16,384-link limit on raw
//! contexts, with and without the pacer. The last runs real links under sustained traffic on a
//! narrow, lossy path, with and without a real shrink. All are ignored: run each alone on an idle
//! machine.

use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use tokio::io::AsyncReadExt;

use super::*;
use crate::endpoint::peer::MESSAGE;
use crate::tunnel::{ContextSender, PathConstraint};

/// How long each measurement watches a steady state.
const WINDOW: Duration = Duration::from_secs(30);

/// A size check's response with its flow ID and inner QUIC, about what crosses for one.
const RESPONSE_PACKET: usize = 64;

/// This process's resident memory in KiB, everything in it together.
async fn resident_kib() -> u64 {
    ps("rss=").await.trim().parse().expect("ps prints KiB")
}

/// This process's CPU time so far, in seconds, every thread together.
async fn cpu_seconds() -> f64 {
    ps("time=")
        .await
        .trim()
        .split(':')
        .map(|part| part.parse::<f64>().expect("ps prints a time"))
        .fold(0.0, |total, part| total * 60.0 + part)
}

async fn ps(field: &'static str) -> String {
    let id = std::process::id().to_string();
    tokio::task::spawn_blocking(move || {
        let output = std::process::Command::new("ps")
            .args(["-o", field, "-p", &id])
            .output()
            .expect("ps runs");
        String::from_utf8_lossy(&output.stdout).into_owned()
    })
    .await
    .expect("ps task")
}

const DROPS: [DatagramDrop; 4] = [
    DatagramDrop::Excess,
    DatagramDrop::Oversized,
    DatagramDrop::Overrun,
    DatagramDrop::Pending,
];

fn drops(sides: &[Arc<Contexts>]) -> [u64; 4] {
    DROPS.map(|reason| sides.iter().map(|side| side.dropped(reason)).sum())
}

fn megabits(bytes: u64, over: Duration) -> f64 {
    bytes as f64 * 8.0 / over.as_secs_f64() / 1_000_000.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "about two minutes of real links; run alone with --ignored --nocapture"]
async fn records_probe_cost_of_real_links() {
    println!(
        "links\tsetup_s\trss_joined_kib\trss_linked_kib\tkib_per_link\tcpu_s\tcpu_percent\tproofs_per_link_per_5s\thost_rx_mbps\thost_tx_mbps\thost_rx_packets_per_s\tdrops_excess_oversized_overrun_pending\tnot_ready"
    );
    for count in [16, 64, 256] {
        let host_key = key();
        let callers: Vec<_> = (0..count).map(|_| key()).collect();
        let relay = relay(&[&host_key], &callers.iter().collect::<Vec<_>>());
        let ssh = TcpBackend::start(b"").await;
        let production = PeerTiming::default();
        let mut host = Node::with(
            &host_key,
            Setup {
                services: vec![service("ssh", Some(ssh.address), None, &[])],
                timing: production,
                ..Setup::default()
            },
        );
        host.join(&relay, "a.test", PEER).await;
        let mut nodes = Vec::new();
        for key in &callers {
            let mut node = Node::with(
                key,
                Setup {
                    timing: production,
                    ..Setup::default()
                },
            );
            node.join(&relay, "a.test", NONE).await;
            nodes.push(node);
        }
        let joined = resident_kib().await;

        let started = Instant::now();
        let mut links = Vec::new();
        let mut flows = Vec::new();
        for node in &nodes {
            let link = node.link(&host_key).await.expect("a link");
            // An open flow keeps the link active, so it checks every five seconds.
            flows.push(link.open_tcp("ssh").await.expect("a flow"));
            links.push(link);
        }
        let setup = started.elapsed();
        let linked = resident_kib().await;

        let mut sides = vec![host.own_side(&relay), host.relay_side(&relay).await];
        for node in &nodes {
            sides.push(node.own_side(&relay));
            sides.push(node.relay_side(&relay).await);
        }
        let proofs = || -> u64 { links.iter().map(|link| *link.proofs().borrow()).sum() };
        let (proofs_before, drops_before) = (proofs(), drops(&sides));
        let host_before = host.own_side(&relay).connection_stats();
        let cpu_before = cpu_seconds().await;
        sleep(WINDOW).await;
        let cpu = cpu_seconds().await - cpu_before;
        let host_after = host.own_side(&relay).connection_stats();
        let proven = proofs() - proofs_before;
        let dropped: Vec<u64> = drops(&sides)
            .iter()
            .zip(drops_before)
            .map(|(after, before)| after - before)
            .collect();
        let not_ready = links
            .iter()
            .filter(|link| link.health() != Health::Ready)
            .count();
        println!(
            "{count}\t{:.1}\t{joined}\t{linked}\t{:.0}\t{cpu:.2}\t{:.1}\t{:.2}\t{:.3}\t{:.3}\t{:.0}\t{dropped:?}\t{not_ready}",
            setup.as_secs_f64(),
            (linked.saturating_sub(joined)) as f64 / count as f64,
            cpu / WINDOW.as_secs_f64() * 100.0,
            proven as f64 / count as f64 / (WINDOW.as_secs_f64() / 5.0),
            megabits(host_after.udp_rx.bytes - host_before.udp_rx.bytes, WINDOW),
            megabits(host_after.udp_tx.bytes - host_before.udp_tx.bytes, WINDOW),
            (host_after.udp_rx.datagrams - host_before.udp_rx.datagrams) as f64
                / WINDOW.as_secs_f64(),
        );
        drop(flows);
    }
}

/// How the probe load is spread over each five-second period.
#[derive(Clone, Copy, Debug)]
enum Schedule {
    /// Each connection spreads its links' challenges evenly.
    Staggered,
    /// Every link challenges at the start of the period.
    Synchronized,
}

/// What one side of the raw-context load saw.
#[derive(Default)]
struct Tally {
    challenges_sent: AtomicU64,
    challenges_refused: AtomicU64,
    challenges_received: AtomicU64,
    responses_received: AtomicU64,
}

/// Send a challenge on each of `senders` once per period, spread as `schedule` says.
async fn challenge(
    senders: Vec<ContextSender>,
    schedule: Schedule,
    tally: Arc<Tally>,
    stop: Arc<tokio::sync::Notify>,
) {
    let packet = vec![7_u8; LINK_PACKET];
    let period = Duration::from_secs(5);
    let gap = match schedule {
        Schedule::Staggered => period / senders.len().max(1) as u32,
        Schedule::Synchronized => Duration::ZERO,
    };
    let stopped = stop.notified();
    tokio::pin!(stopped);
    loop {
        let start = Instant::now();
        for (index, sender) in senders.iter().enumerate() {
            let at = start + gap * index as u32;
            tokio::select! {
                () = &mut stopped => return,
                () = tokio::time::sleep_until(at) => {}
            }
            match sender.send(&packet) {
                Ok(()) => tally.challenges_sent.fetch_add(1, Ordering::Relaxed),
                Err(_) => tally.challenges_refused.fetch_add(1, Ordering::Relaxed),
            };
        }
        tokio::select! {
            () = &mut stopped => return,
            () = tokio::time::sleep_until(start + period) => {}
        }
    }
}

/// Answer every challenge that arrives on `context` with a response-sized packet.
async fn answer(mut context: DatagramContext, tally: Arc<Tally>) {
    let response = [9_u8; RESPONSE_PACKET];
    while let Some(packet) = context.recv().await {
        if packet.len() == LINK_PACKET {
            tally.challenges_received.fetch_add(1, Ordering::Relaxed);
            let _ = context.send(&response);
        } else {
            tally.responses_received.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "16,384 links over 272 connections for about three minutes; run alone with --ignored --nocapture"]
async fn records_relay_probe_load_at_the_link_limit() {
    const HOSTS: usize = 16;
    const CALLERS: usize = 256;
    const PER_CALLER: usize = 64;
    let hosts: Vec<_> = (0..HOSTS).map(|_| key()).collect();
    let callers: Vec<_> = (0..CALLERS).map(|_| key()).collect();
    let harness = Harness::new(&[tunnel(
        "home",
        None,
        &hosts.iter().collect::<Vec<_>>(),
        Some(&callers.iter().collect::<Vec<_>>()),
    )]);
    let rss_start = resident_kib().await;

    let mut joined_hosts = Vec::new();
    for key in &hosts {
        joined_hosts.push(harness.join_ready(key, PEER).await);
    }
    let mut joined_callers = Vec::new();
    for key in &callers {
        joined_callers.push(harness.join_ready(key, NONE).await);
    }
    let rss_joined = resident_kib().await;

    // Every host takes whatever is offered, and every link a host takes answers challenges.
    let (host_tally, caller_tally) = (Arc::new(Tally::default()), Arc::new(Tally::default()));
    let mut host_senders: Vec<Vec<ContextSender>> = vec![Vec::new(); HOSTS];
    let (taken, mut accepted) = mpsc::unbounded_channel();
    let mut accepting = tokio::task::JoinSet::new();
    for (index, host) in joined_hosts.iter().enumerate() {
        let contexts = host.tunnel.contexts();
        let (taken, tally) = (taken.clone(), host_tally.clone());
        accepting.spawn(async move {
            while let Some(offer) = contexts.next_offer().await {
                if let Some(context) = offer.accept() {
                    let _ = taken.send((index, context.sender()));
                    tokio::spawn(answer(context, tally.clone()));
                }
            }
        });
    }

    let started = Instant::now();
    let mut caller_senders: Vec<Vec<ContextSender>> = Vec::new();
    let mut opening = tokio::task::JoinSet::new();
    for (index, caller) in joined_callers.iter().enumerate() {
        let contexts = caller.tunnel.contexts();
        let targets: Vec<EndpointIdentity> = (0..PER_CALLER)
            .map(|link| hosts[(index + link) % HOSTS].endpoint_identity.clone())
            .collect();
        let tally = caller_tally.clone();
        opening.spawn(async move {
            let mut senders = Vec::new();
            for target in targets {
                let context = loop {
                    let deadline = Instant::now() + STEP;
                    match contexts.open_link(&target, deadline).await {
                        Ok(context) => break context,
                        Err(_) => sleep(Duration::from_millis(20)).await,
                    }
                };
                senders.push(context.sender());
                tokio::spawn(answer(context, tally.clone()));
            }
            senders
        });
        // A few callers at a time, as their link setups share the Relay's permits.
        if opening.len() == 16 {
            caller_senders.push(
                opening
                    .join_next()
                    .await
                    .expect("a caller")
                    .expect("opened"),
            );
        }
    }
    caller_senders.extend(opening.join_all().await);
    drop(taken);
    let mut hosted = 0;
    while hosted < CALLERS * PER_CALLER {
        let (index, sender) = timeout(STEP, accepted.recv())
            .await
            .expect("every link is hosted")
            .expect("hosts accepting");
        host_senders[index].push(sender);
        hosted += 1;
    }
    let setup = started.elapsed();
    let rss_linked = resident_kib().await;

    let mut endpoint_sides: Vec<Arc<Contexts>> = Vec::new();
    let mut relay_sides: Vec<Arc<Contexts>> = Vec::new();
    for (peer, key) in joined_hosts
        .iter()
        .zip(&hosts)
        .chain(joined_callers.iter().zip(&callers))
    {
        endpoint_sides.push(peer.tunnel.contexts());
        relay_sides.push(harness.relay_side(key, &peer._quic).await);
    }

    println!(
        "links\tsetup_s\trss_start_kib\trss_joined_kib\trss_linked_kib\tschedule\tpaced\tcpu_s\tcpu_percent\trss_peak_kib\tchallenges_offered_per_s\tchallenge_mbps_into_relay\tchallenges_refused\tchallenge_delivery_percent\tresponse_delivery_percent\tendpoint_drops_excess_oversized_overrun_pending\trelay_drops_excess_oversized_overrun_pending"
    );
    for (schedule, paced) in [
        (Schedule::Staggered, true),
        (Schedule::Synchronized, true),
        (Schedule::Synchronized, false),
    ] {
        if !paced {
            for side in endpoint_sides.iter().chain(&relay_sides) {
                side.stop_pacing();
            }
        }
        let tallies = [&host_tally, &caller_tally];
        let counts = |tally: &Tally| {
            [
                tally.challenges_sent.load(Ordering::Relaxed),
                tally.challenges_refused.load(Ordering::Relaxed),
                tally.challenges_received.load(Ordering::Relaxed),
                tally.responses_received.load(Ordering::Relaxed),
            ]
        };
        let before = tallies.map(|tally| counts(tally));
        let (endpoint_before, relay_before) = (drops(&endpoint_sides), drops(&relay_sides));
        let stop = Arc::new(tokio::sync::Notify::new());
        let mut load = tokio::task::JoinSet::new();
        for senders in host_senders.iter().chain(&caller_senders) {
            let tally = match host_senders.iter().any(|host| std::ptr::eq(host, senders)) {
                true => host_tally.clone(),
                false => caller_tally.clone(),
            };
            load.spawn(challenge(senders.clone(), schedule, tally, stop.clone()));
        }
        let cpu_before = cpu_seconds().await;
        let mut peak = resident_kib().await;
        let measuring = Instant::now();
        while measuring.elapsed() < WINDOW {
            sleep(Duration::from_millis(500)).await;
            peak = peak.max(resident_kib().await);
        }
        let cpu = cpu_seconds().await - cpu_before;
        stop.notify_waiters();
        load.join_all().await;
        // Let what is in flight land.
        sleep(Duration::from_millis(500)).await;

        let after = tallies.map(|tally| counts(tally));
        let delta = |side: usize, field: usize| after[side][field] - before[side][field];
        // Hosts' challenges are received by callers, and the other way round.
        let sent = delta(0, 0) + delta(1, 0);
        let refused = delta(0, 1) + delta(1, 1);
        let received = delta(1, 2) + delta(0, 2);
        let responses = delta(0, 3) + delta(1, 3);
        let difference = |after: [u64; 4], before: [u64; 4]| -> Vec<u64> {
            after.iter().zip(before).map(|(a, b)| a - b).collect()
        };
        println!(
            "{}\t{:.1}\t{rss_start}\t{rss_joined}\t{rss_linked}\t{schedule:?}\t{paced}\t{cpu:.2}\t{:.1}\t{peak}\t{:.0}\t{:.1}\t{refused}\t{:.2}\t{:.2}\t{:?}\t{:?}",
            CALLERS * PER_CALLER,
            setup.as_secs_f64(),
            cpu / WINDOW.as_secs_f64() * 100.0,
            (sent + refused) as f64 / WINDOW.as_secs_f64(),
            megabits(sent * (LINK_PACKET as u64 + 4), WINDOW),
            received as f64 / sent.max(1) as f64 * 100.0,
            responses as f64 / received.max(1) as f64 * 100.0,
            difference(drops(&endpoint_sides), endpoint_before),
            difference(drops(&relay_sides), relay_before),
        );
    }
    accepting.abort_all();
}

/// What happens to the narrow path partway through a constrained run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Shrink {
    Never,
    /// One leg drops full link packets for [`RESTORE_AFTER`], then carries them again.
    Restored,
    Kept,
}

/// When a constrained run looked, the bulk bytes echoed by then, and each link's challenges so far
/// and health.
type Sample = (Instant, u64, Vec<(u64, Health)>);

/// How long each constrained run lasts, and when its path may shrink.
const CONSTRAINED: Duration = Duration::from_secs(40);
const SHRINK_AT: Duration = Duration::from_secs(15);
const RESTORE_AFTER: Duration = Duration::from_secs(4);
const SAMPLE: Duration = Duration::from_millis(200);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "five 40-second runs of real links on a narrow, lossy path; run alone with --ignored --nocapture"]
async fn records_checks_on_a_narrow_lossy_path_under_load() {
    const LINKS: usize = 4;
    const MBPS: u64 = 8;
    println!(
        "run\tlose_every\ttcp_mbps\tudp_delivered_percent\tpath_loss_percent\tpackets\tfull_packets\tlargest_packet\tchallenges\tproofs\tmissed_checks\trecoveries\tretired\tmax_challenges_per_link_per_s\tlongest_tcp_stall_s\tnot_ready_link_s\tfirst_retired_after_shrink_s\tall_retired_after_shrink_s\tall_ready_after_restore_s"
    );
    for (lose_every, shrink) in [
        (0, Shrink::Never),
        (100, Shrink::Never),
        (20, Shrink::Never),
        (100, Shrink::Restored),
        (100, Shrink::Kept),
    ] {
        let host_key = key();
        let callers: Vec<_> = (0..LINKS).map(|_| key()).collect();
        let relay = relay(&[&host_key], &callers.iter().collect::<Vec<_>>());
        let bulk = TcpBackend::echoing().await;
        let game = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
        let production = PeerTiming::default();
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
        host.join(&relay, "a.test", PEER).await;
        let mut nodes = Vec::new();
        for key in &callers {
            let mut node = Node::with(
                key,
                Setup {
                    timing: production,
                    ..Setup::default()
                },
            );
            node.join(&relay, "a.test", NONE).await;
            nodes.push(node);
        }
        let mut links: Vec<PeerLink> = Vec::new();
        for node in &nodes {
            links.push((*node.link(&host_key).await.expect("a link")).clone());
        }
        for _ in &nodes {
            links.push(host.hosted().await);
        }

        // Every leg out of the Relay is narrow and loses the same packets each run.
        let constraint = PathConstraint {
            rate: MBPS * 125_000,
            burst: 64 * 1024,
            lose_every,
        };
        let to_host = host.relay_side(&relay).await;
        let mut legs = vec![to_host.clone()];
        for node in &nodes {
            legs.push(node.relay_side(&relay).await);
        }
        for leg in &legs {
            leg.constrain(Some(constraint));
        }

        // Each caller echoes bulk TCP and sends 20 full UDP messages a second.
        let echoed = Arc::new(AtomicU64::new(0));
        let (udp_sent, udp_answered) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let mut load = tokio::task::JoinSet::new();
        let mut forwards = Vec::new();
        for node in &nodes {
            let tcp = node.forward_tcp(&host_key, "bulk").await;
            let stream = tokio::net::TcpStream::connect(tcp.address())
                .await
                .expect("local connection");
            let (mut reader, mut writer) = stream.into_split();
            load.spawn(async move {
                let chunk = vec![7; 16 * 1024];
                while writer.write_all(&chunk).await.is_ok() {}
            });
            let echoed = echoed.clone();
            load.spawn(async move {
                let mut buffer = vec![0; 64 * 1024];
                while let Ok(read) = reader.read(&mut buffer).await {
                    if read == 0 {
                        break;
                    }
                    echoed.fetch_add(read as u64, Ordering::Relaxed);
                }
            });
            let udp = node.forward_udp(&host_key, "game").await;
            let socket = Arc::new(UdpSocket::bind(localhost()).await.expect("client"));
            socket.connect(udp.address()).await.expect("connected");
            let (sent, answered) = (udp_sent.clone(), udp_answered.clone());
            let sending = socket.clone();
            load.spawn(async move {
                let message = message(1, MESSAGE);
                let mut ticks = tokio::time::interval(Duration::from_millis(50));
                loop {
                    ticks.tick().await;
                    if sending.send(&message).await.is_ok() {
                        sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
            load.spawn(async move {
                let mut buffer = vec![0; 2_048];
                while socket.recv(&mut buffer).await.is_ok() {
                    answered.fetch_add(1, Ordering::Relaxed);
                }
            });
            forwards.push((tcp, udp));
        }

        let started = Instant::now();
        let mut samples: Vec<Sample> = Vec::new();
        let (mut restored, mut resumed, mut first_retired, mut retired) = (None, None, None, None);
        let mut shrank = None;
        let mut recording = false;
        while started.elapsed() < CONSTRAINED {
            sleep(SAMPLE).await;
            let now = Instant::now();
            let states: Vec<(u64, Health)> = links
                .iter()
                .map(|link| (link.check_tally().0, link.health()))
                .collect();
            let all_ready = states.iter().all(|(_, health)| *health == Health::Ready);
            let all_retired = states.iter().all(|(_, health)| *health == Health::Retired);
            let any_retired = states.iter().any(|(_, health)| *health == Health::Retired);
            samples.push((now, echoed.load(Ordering::Relaxed), states));
            // A short look at every packet the host's link QUIC and checks send and receive.
            if !recording && now - started >= Duration::from_secs(5) {
                host.endpoint.record();
                recording = true;
            }
            if shrink != Shrink::Never && shrank.is_none() && now - started >= SHRINK_AT {
                to_host.discard_above(LINK_PACKET - 1);
                shrank = Some(now);
            }
            if shrank.is_some() && first_retired.is_none() && any_retired {
                first_retired = Some(now);
            }
            if shrink == Shrink::Restored
                && restored.is_none()
                && shrank.is_some_and(|at| now - at >= RESTORE_AFTER)
            {
                to_host.discard_above(usize::MAX);
                restored = Some(now);
            }
            if restored.is_some() && resumed.is_none() && all_ready {
                resumed = Some(now);
            }
            if shrank.is_some() && retired.is_none() && all_retired {
                retired = Some(now);
            }
        }
        let recorded = host.endpoint.recorded();
        host.endpoint.stop_recording();
        load.abort_all();
        drop(forwards);

        let window = started.elapsed();
        let (challenges, recoveries) = links
            .iter()
            .map(PeerLink::check_tally)
            .fold((0, 0), |(c, r), (dc, dr)| (c + dc, r + dr));
        let proofs: u64 = links.iter().map(|link| *link.proofs().borrow()).sum();
        let retired_links = links
            .iter()
            .filter(|link| link.health() == Health::Retired)
            .count();
        // The most challenges one link sent within any second.
        let per_second = (Duration::from_secs(1).as_millis() / SAMPLE.as_millis()) as usize;
        let mut burst = 0;
        for pair in samples.windows(per_second + 1) {
            let (first, last) = (&pair[0].2, &pair[per_second].2);
            for (before, after) in first.iter().zip(last) {
                burst = burst.max(after.0 - before.0);
            }
        }
        let mut stall = Duration::ZERO;
        let mut since: Option<(Instant, u64)> = None;
        for (at, bytes, _) in &samples {
            match since {
                Some((from, last)) if *bytes == last => stall = stall.max(*at - from),
                _ => since = Some((*at, *bytes)),
            }
        }
        let not_ready: usize = samples
            .iter()
            .map(|(_, _, states)| states.iter().filter(|(_, h)| *h != Health::Ready).count())
            .sum();
        let seconds = |at: Option<Instant>, from: Option<Instant>| match (at, from) {
            (Some(at), Some(from)) => format!("{:.2}", (at - from).as_secs_f64()),
            _ => "-".to_owned(),
        };
        let (offered, lost) = legs
            .iter()
            .map(|leg| leg.constrained_tally())
            .fold((0, 0), |(o, l), (offered_here, dl)| {
                (o + offered_here, l + dl)
            });
        let (sent, answered) = (
            udp_sent.load(Ordering::Relaxed),
            udp_answered.load(Ordering::Relaxed),
        );
        println!(
            "{shrink:?}\t{lose_every}\t{:.2}\t{:.1}\t{:.1}\t{}\t{}\t{:?}\t{challenges}\t{proofs}\t{}\t{recoveries}\t{retired_links}\t{burst}\t{:.1}\t{:.1}\t{}\t{}\t{}",
            megabits(echoed.load(Ordering::Relaxed), window),
            answered as f64 / sent.max(1) as f64 * 100.0,
            lost as f64 / offered.max(1) as f64 * 100.0,
            recorded.len(),
            recorded.iter().filter(|p| p.len() == LINK_PACKET).count(),
            recorded.iter().map(Bytes::len).max(),
            challenges.saturating_sub(proofs),
            stall.as_secs_f64(),
            not_ready as f64 * SAMPLE.as_secs_f64(),
            seconds(first_retired, shrank),
            seconds(retired, shrank),
            seconds(resumed, restored),
        );
    }
}
