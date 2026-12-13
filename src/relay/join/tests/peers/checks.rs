//! Size checks on live links: a path that shrinks under a link, silently or with notice, and a link
//! that recovers in time or is retired without replaying anything.

use super::*;
use crate::endpoint::peer::{FlowError, MESSAGE, PAD_FROM};
use crate::tunnel::LINK_PACKET;
use bytes::Bytes;

/// Checks that only a signal, never a periodic check, can start recovery within a test.
const SIGNALS_ONLY: CheckTiming = CheckTiming {
    interval: Duration::from_secs(60),
    unanswered: Duration::from_secs(30),
    recovery: Duration::from_millis(1_500),
    reprobe: Duration::from_millis(20),
};

/// What a path one byte short of a link packet still carries: keepalives, acknowledgements and even
/// a datagram with a full 1,208-byte session payload, which QUIC frames in fewer than 1,247 bytes,
/// but no full stream packet or size check.
const SHRUNK: usize = LINK_PACKET - 1;

/// A host serving `ssh` and `udp`, and its caller, both checking on `checks`.
pub(super) struct Pair {
    pub(super) relay: Harness,
    pub(super) host: Node,
    pub(super) caller: Node,
    pub(super) host_key: GeneratedEndpointIdentity,
    pub(super) ssh: TcpBackend,
    _udp: UdpBackend,
}

impl Pair {
    pub(super) async fn new(checks: CheckTiming) -> Self {
        let (caller_key, host_key) = (key(), key());
        let relay = relay(&[&host_key], &[&caller_key]);
        let ssh = TcpBackend::start(b"ssh:").await;
        let udp = UdpBackend::start(IpAddr::V4(Ipv4Addr::LOCALHOST), b"").await;
        let timing = PeerTiming {
            checks,
            ..PeerTiming::default()
        };
        let mut host = Node::with(
            &host_key,
            Setup {
                services: vec![
                    service("ssh", Some(ssh.address), None, &[]),
                    service("udp", None, Some(udp.address), &[]),
                ],
                timing,
                ..Setup::default()
            },
        );
        host.join(&relay, "a.test", PEER).await;
        let mut caller = Node::with(
            &caller_key,
            Setup {
                timing,
                ..Setup::default()
            },
        );
        caller.join(&relay, "a.test", NONE).await;
        Self {
            relay,
            host,
            caller,
            host_key,
            ssh,
            _udp: udp,
        }
    }

    /// The Relay's send to the host, which a shrinking path affects.
    pub(super) async fn to_host(&self) -> Arc<Contexts> {
        self.host.relay_side(&self.relay).await
    }

    /// A local connection through a TCP Forward that stays open, keeping its link active.
    pub(super) async fn held_flow(&self) -> (TcpForward, tokio::net::TcpStream) {
        let forward = self.caller.forward_tcp(&self.host_key, "ssh").await;
        let tcp = tokio::net::TcpStream::connect(forward.address())
            .await
            .expect("local connection");
        timeout(STEP, async {
            while self.ssh.accepted() == 0 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the backend is reached");
        (forward, tcp)
    }
}

/// When `link` first leaves `from`.
pub(super) async fn leaves(link: &PeerLink, from: Health, within: Duration) -> Instant {
    timeout(within, async {
        while link.health() == from {
            sleep(Duration::from_millis(1)).await;
        }
        Instant::now()
    })
    .await
    .unwrap_or_else(|_| panic!("still {from:?}"))
}

/// The next time this end's direction is proven.
pub(super) async fn next_proof(link: &PeerLink) {
    let mut proofs = link.proofs();
    proofs.borrow_and_update();
    timeout(STEP, proofs.changed())
        .await
        .expect("proven again")
        .expect("link alive");
}

/// Scheduling on a busy machine, on top of a deadline.
pub(super) const SLACK: Duration = Duration::from_millis(100);

/// When `link` first left Ready, and when it was retired, watched until it is or `within` passes.
fn watch(
    link: PeerLink,
    within: Duration,
) -> tokio::task::JoinHandle<(Option<Instant>, Option<Instant>)> {
    tokio::spawn(async move {
        let (mut left, started) = (None, Instant::now());
        while started.elapsed() < within {
            let health = link.health();
            let now = Instant::now();
            if health != Health::Ready && left.is_none() {
                left = Some(now);
            }
            if health == Health::Retired {
                return (left, Some(now));
            }
            sleep(Duration::from_millis(1)).await;
        }
        (left, None)
    })
}

/// At production timings, one direction silently stops carrying full link packets just after the
/// check that proves it, while small packets still cross. Both ends stop taking new flows within
/// six seconds, retire within five more, and a local connection on the link ends.
async fn a_silent_shrink_is_found_and_retired_at_both_ends(toward_caller: bool) {
    let mut pair = Pair::new(CheckTiming::default()).await;
    let (_forward, mut held) = pair.held_flow().await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let hosted = pair.host.hosted().await;
    let udp = pair.caller.forward_udp(&pair.host_key, "udp").await;
    let client = UdpClient::new(udp.address()).await;
    let small = message(1, 100);
    assert_eq!(client.exchange(&small).await, small);
    // The end whose checks prove the direction that shrinks, and the Relay's send on it.
    let (prover, leg) = match toward_caller {
        false => (&*link, pair.to_host().await),
        true => (&hosted, pair.caller.relay_side(&pair.relay).await),
    };

    next_proof(prover).await;
    leg.discard_above(SHRUNK);
    let shrank = Instant::now();
    let bound = Duration::from_secs(11) + SLACK;
    let (caller_end, host_end) = (watch((*link).clone(), bound), watch(hosted.clone(), bound));
    // Keepalives, acknowledgements and small datagrams still cross.
    assert_eq!(client.exchange(&small).await, small);

    // Once both ends found or heard of it, a new flow waits through recovery and never reaches
    // the backend.
    let found_by = shrank + Duration::from_secs(6) + SLACK;
    for end in [&*link, &hosted] {
        leaves(end, Health::Ready, found_by - Instant::now()).await;
    }
    let opened = link.open_tcp("ssh").await;
    assert!(matches!(opened, Err(FlowError::Retired)));
    let mut ends = Vec::new();
    for end in [caller_end, host_end] {
        let (left, retired) = end.await.expect("watched");
        let (left, retired) = (left.expect("left Ready"), retired.expect("retired"));
        ends.push((left - shrank, retired - left, retired - shrank));
    }
    println!(
        "toward the caller {toward_caller}: (detection, retirement, total) at the caller and the host {ends:?}"
    );
    for (detection, retirement, total) in ends {
        assert!(detection <= Duration::from_secs(6), "{detection:?}");
        assert!(
            retirement <= Duration::from_secs(5) + SLACK,
            "{retirement:?}"
        );
        assert!(total <= bound, "{total:?}");
    }
    assert_eq!(pair.ssh.accepted(), 1);
    let finder = match toward_caller {
        false => &pair.caller.counters,
        true => &pair.host.counters,
    };
    assert_eq!(
        finder
            .retired_undersized
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );

    // The local connection on the link ends with it.
    let mut rest = Vec::new();
    let ended = timeout(Duration::from_millis(500), held.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "the local connection is still open");
}

#[tokio::test]
async fn a_silent_shrink_toward_the_host_is_found_and_retired_at_both_ends() {
    a_silent_shrink_is_found_and_retired_at_both_ends(false).await;
}

#[tokio::test]
async fn a_silent_shrink_toward_the_caller_is_found_and_retired_at_both_ends() {
    a_silent_shrink_is_found_and_retired_at_both_ends(true).await;
}

#[tokio::test]
async fn a_link_that_proves_itself_again_in_time_keeps_its_flows() {
    let pair = Pair::new(QUICK).await;
    let (_forward, mut held) = pair.held_flow().await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let to_host = pair.to_host().await;

    next_proof(&link).await;
    to_host.discard_above(SHRUNK);
    leaves(&link, Health::Ready, STEP).await;
    to_host.discard_above(usize::MAX);
    reaches(&link, Health::Ready, QUICK.recovery).await;

    // The flow that waited through recovery still carries bytes both ways.
    held.write_all(b"still here").await.expect("write");
    held.shutdown().await.expect("FIN");
    let mut answer = Vec::new();
    timeout(STEP, held.read_to_end(&mut answer))
        .await
        .expect("answered")
        .expect("read");
    assert_eq!(answer, b"ssh:still here");
    assert_eq!(pair.ssh.accepted(), 1);
}

#[tokio::test]
async fn a_send_that_no_longer_fits_starts_the_only_deadline_at_once() {
    // The caller's own send, then the Relay's send to the host, which tells the caller.
    for shrinking in [0, 1] {
        let pair = Pair::new(SIGNALS_ONLY).await;
        let link = pair.caller.link(&pair.host_key).await.expect("the link");
        let forward = pair.caller.forward_udp(&pair.host_key, "udp").await;
        let client = UdpClient::new(forward.address()).await;
        let full = message(1, MESSAGE);
        assert_eq!(client.exchange(&full).await, full);
        let send = match shrinking {
            0 => pair.caller.own_side(&pair.relay),
            _ => pair.to_host().await,
        };
        send.limit_packets(1_000);

        // Full-size messages keep coming, each one another signal.
        let sending = tokio::spawn(async move {
            loop {
                client.send(&full).await;
                sleep(Duration::from_millis(20)).await;
            }
        });
        let started = Instant::now();
        let detected = leaves(&link, Health::Ready, STEP).await;
        assert!(detected - started < Duration::from_secs(1), "{shrinking}");
        let retired = leaves(&link, Health::Recovering, STEP).await;
        assert_eq!(link.health(), Health::Retired);
        let recovery = retired - detected;
        assert!(
            // Detection is seen up to a millisecond late.
            recovery >= SIGNALS_ONLY.recovery - Duration::from_millis(5)
                && recovery <= SIGNALS_ONLY.recovery + Duration::from_millis(100),
            "{recovery:?}"
        );
        sending.abort();
    }
}

#[tokio::test]
async fn new_flows_wait_through_recovery_and_fail_when_it_runs_out() {
    let pair = Pair::new(QUICK).await;
    let (_forward, _held) = pair.held_flow().await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let to_host = pair.to_host().await;
    next_proof(&link).await;
    to_host.discard_above(SHRUNK);
    leaves(&link, Health::Ready, STEP).await;

    let opened = link.open_tcp("ssh").await;
    assert!(matches!(opened, Err(FlowError::Retired)));
    assert_eq!(link.health(), Health::Retired);
    assert_eq!(pair.ssh.accepted(), 1);
}

#[tokio::test]
async fn an_idle_link_skips_checks_and_proves_itself_before_its_next_flow() {
    let mut pair = Pair::new(QUICK).await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let hosted = pair.host.hosted().await;
    let (caller_proofs, host_proofs) = (link.proofs(), hosted.proofs());
    let before = (*caller_proofs.borrow(), *host_proofs.borrow());
    // Several intervals with no flow: no checks either way.
    sleep(QUICK.interval * 3).await;
    assert_eq!((*caller_proofs.borrow(), *host_proofs.borrow()), before);
    assert_eq!(link.health(), Health::Ready);

    // The path shrank meanwhile. The next flow checks first, and nothing reaches the backend.
    pair.to_host().await.discard_above(SHRUNK);
    assert!(matches!(
        link.open_tcp("ssh").await,
        Err(FlowError::Retired)
    ));
    assert_eq!(pair.ssh.accepted(), 0);
}

#[tokio::test]
async fn an_idle_link_that_still_fits_rechecks_and_carries_the_flow() {
    let pair = Pair::new(QUICK).await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let proofs = link.proofs();
    let before = *proofs.borrow();
    sleep(QUICK.interval * 2).await;
    let flow = link.open_tcp("ssh").await.expect("a flow");
    assert!(*proofs.borrow() > before);
    drop(flow);
}

#[tokio::test]
async fn after_retirement_only_new_demand_links_again_and_nothing_is_replayed() {
    let mut pair = Pair::new(QUICK).await;
    let (forward, mut held) = pair.held_flow().await;
    held.write_all(b"once").await.expect("write");
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let _first = pair.host.hosted().await;
    let to_host = pair.to_host().await;
    next_proof(&link).await;
    to_host.discard_above(SHRUNK);
    timeout(STEP, link.retired()).await.expect("retired");
    let mut rest = Vec::new();
    let _ = timeout(STEP, held.read_to_end(&mut rest)).await;
    to_host.discard_above(usize::MAX);

    // Nothing links again by itself.
    assert!(
        timeout(QUICK.interval, pair.host.hosted.recv())
            .await
            .is_err()
    );
    assert_eq!(pair.ssh.accepted(), 1);

    // A new connection does, on a new link, and carries only its own bytes.
    let answer = tcp_exchange(forward.address(), b"new")
        .await
        .expect("answer");
    assert_eq!(answer, b"ssh:new");
    assert_eq!(pair.ssh.accepted(), 2);
    let again = pair.caller.link(&pair.host_key).await.expect("a new link");
    assert_eq!(again.health(), Health::Ready);
}

#[tokio::test]
async fn recovery_waits_for_fresh_proof_the_other_way_too() {
    // Rechecks soon after a signal, but no periodic check within the test.
    let pair = Pair::new(CheckTiming {
        unanswered: Duration::from_millis(100),
        ..SIGNALS_ONLY
    })
    .await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let forward = pair.caller.forward_udp(&pair.host_key, "udp").await;
    let client = UdpClient::new(forward.address()).await;
    let full = message(1, MESSAGE);
    assert_eq!(client.exchange(&full).await, full);

    // Both directions shrink. The caller hears of its own at once; the host's own check is far
    // off, so its recent proof would still pass if nothing asked it to check again.
    let to_host = pair.to_host().await;
    pair.caller
        .relay_side(&pair.relay)
        .await
        .discard_above(SHRUNK);
    to_host.limit_packets(1_000);
    client.send(&full).await;
    leaves(&link, Health::Ready, STEP).await;
    // Only the caller's direction comes back.
    to_host.limit_packets(usize::MAX);

    let retired = timeout(STEP, async {
        loop {
            match link.health() {
                Health::Ready => return false,
                Health::Retired => return true,
                _ => sleep(Duration::from_millis(1)).await,
            }
        }
    })
    .await
    .expect("settled");
    assert!(retired, "the link resumed without proof from the host");
}

#[tokio::test]
async fn a_caller_resumes_after_its_host_recovers_only_once_the_host_takes_flows() {
    // Rechecks soon after a signal, but no periodic check within the test.
    let mut pair = Pair::new(CheckTiming {
        unanswered: Duration::from_millis(100),
        ..SIGNALS_ONLY
    })
    .await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let hosted = pair.host.hosted().await;
    let forward = pair.caller.forward_udp(&pair.host_key, "udp").await;
    let client = UdpClient::new(forward.address()).await;
    let full = message(1, MESSAGE);
    assert_eq!(client.exchange(&full).await, full);

    // The host's own send shrinks, so only the host recovers.
    let from_host = pair.host.own_side(&pair.relay);
    from_host.limit_packets(1_000);
    client.send(&full).await;
    let found = leaves(&hosted, Health::Ready, STEP).await;
    // The host's notice crosses where its challenges do not, and the caller stops new flows too.
    let heard = leaves(&link, Health::Ready, STEP).await;
    assert!(heard - found <= SLACK, "{:?}", heard - found);
    let mut proofs = link.proofs();
    proofs.borrow_and_update();
    from_host.limit_packets(usize::MAX);

    // The caller proves its direction again once it hears of the recovery, and opens a flow as
    // soon as it is ready.
    timeout(STEP, proofs.changed())
        .await
        .expect("proven again")
        .expect("link alive");
    reaches(&link, Health::Ready, SIGNALS_ONLY.recovery).await;
    let _flow = link.open_tcp("ssh").await.expect("opened");
    timeout(STEP, async {
        while pair.ssh.accepted() == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the host took the flow");
}

/// A recovery notice naming `recovery`, as a peer sends it.
fn notice(recovery: u64) -> Vec<u8> {
    [&[3][..], &recovery.to_be_bytes()].concat()
}

#[tokio::test]
async fn a_caller_naming_new_recoveries_quickly_gets_paced_checks_and_the_link_resumes() {
    let mut pair = Pair::new(QUICK).await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let hosted = pair.host.hosted().await;
    let before = hosted.check_tally().challenges;
    let mut proofs = hosted.proofs();
    proofs.borrow_and_update();

    // About two hundred notices, each naming a new recovery, one every millisecond. The host
    // stops new flows on each, which the unit tests show, and proves its direction again.
    let burst = Duration::from_millis(200);
    let started = Instant::now();
    let mut recovery = 0;
    while started.elapsed() < burst {
        recovery += 1;
        link.send_as(0, &notice(recovery));
        sleep(Duration::from_millis(1)).await;
    }
    let sent = hosted.check_tally().challenges - before;
    println!(
        "{recovery} notices over {:?}: {sent} challenges",
        started.elapsed()
    );
    assert!(
        proofs.has_changed().expect("alive"),
        "the host never checked"
    );
    // About one challenge every reprobe, not one per notice.
    let paced = (started.elapsed().as_millis() / QUICK.reprobe.as_millis()) as u64 + 2;
    assert!(sent <= paced, "{sent} challenges for {recovery} notices");
    assert!(
        pair.host
            .counters
            .checks_dropped(crate::endpoint::peer::CheckDrop::Excess)
            > 0
    );

    // Once the notices stop, fresh proof both ways brings both ends back.
    reaches(&hosted, Health::Ready, QUICK.recovery).await;
    reaches(&link, Health::Ready, QUICK.recovery).await;
    let _flow = link.open_tcp("ssh").await.expect("opened");
}

#[tokio::test]
async fn full_tcp_packets_stall_one_byte_short_of_a_link_packet_and_the_link_is_found_out() {
    for toward_caller in [false, true] {
        let pair = Pair::new(QUICK).await;
        let (_forward, mut held) = pair.held_flow().await;
        let link = pair.caller.link(&pair.host_key).await.expect("the link");
        let udp = pair.caller.forward_udp(&pair.host_key, "udp").await;
        let client = UdpClient::new(udp.address()).await;
        let small = message(1, 100);
        assert_eq!(client.exchange(&small).await, small);
        let leg = match toward_caller {
            false => pair.to_host().await,
            true => pair.caller.relay_side(&pair.relay).await,
        };

        // Only small traffic runs, so nothing but a check can find the shrink. Whichever end
        // finds it, the caller hears at once.
        next_proof(&link).await;
        leg.discard_above(SHRUNK);
        let shrank = Instant::now();
        assert_eq!(client.exchange(&small).await, small, "{toward_caller}");
        let found_by = shrank + QUICK.interval + QUICK.unanswered + SLACK;
        let detected = leaves(&link, Health::Ready, found_by - Instant::now()).await;
        assert_eq!(client.exchange(&small).await, small, "{toward_caller}");

        // A bulk echo over the flow that was already open stalls, the link is retired, and the
        // local connection ends.
        let body = vec![7; 64 * 1024];
        held.write_all(&body).await.expect("written");
        held.shutdown().await.expect("FIN");
        let retired_by = detected + QUICK.recovery + SLACK;
        reaches(&link, Health::Retired, retired_by - Instant::now()).await;
        println!(
            "toward the caller {toward_caller}: detected {:?}, retired {:?} after the shrink",
            detected - shrank,
            shrank.elapsed()
        );
        let mut echoed = Vec::new();
        let ended = timeout(BRIEF, held.read_to_end(&mut echoed)).await;
        assert!(ended.is_ok(), "the local connection is still open");
        assert!(echoed.len() < body.len(), "{toward_caller}");
    }
}

/// The size of the QUIC packet that crossed as `wire`: a packet the carriage padded says how much.
fn quic_size(wire: &[u8]) -> usize {
    match wire[0] & 0x40 {
        0 => LINK_PACKET - 1 - usize::from(wire[0]),
        _ => wire.len(),
    }
}

#[tokio::test]
async fn a_path_that_carries_exactly_a_link_packet_keeps_its_link_and_its_traffic() {
    let mut pair = Pair::new(QUICK).await;
    let (_forward, _held) = pair.held_flow().await;
    let link = pair.caller.link(&pair.host_key).await.expect("the link");
    let hosted = pair.host.hosted().await;
    let legs = [
        pair.to_host().await,
        pair.caller.relay_side(&pair.relay).await,
    ];
    for leg in &legs {
        leg.discard_above(LINK_PACKET);
    }
    let wire = pair.caller.endpoint.test_hooks();

    // With no application data, the only full-size packets are the checks, in both directions.
    // QUIC frames a challenge in fewer bytes than a link packet, and the carriage pads it.
    wire.record();
    for _ in 0..2 {
        next_proof(&link).await;
        next_proof(&hosted).await;
    }
    for packets in [wire.sent(), wire.received()] {
        let full: Vec<usize> = packets
            .iter()
            .filter(|packet| packet.len() == LINK_PACKET)
            .map(|packet| quic_size(packet))
            .collect();
        println!("challenges took {full:?}-byte QUIC packets");
        assert!(full.len() >= 2);
        assert!(
            full.iter()
                .all(|size| (PAD_FROM..=LINK_PACKET).contains(size))
        );
    }

    // A full UDP message, the largest datagram the session sends, crosses as a link packet too.
    let udp = pair.caller.forward_udp(&pair.host_key, "udp").await;
    let client = UdpClient::new(udp.address()).await;
    wire.record();
    let message = message(1, MESSAGE);
    assert_eq!(client.exchange(&message).await, message);
    let carried: Vec<(usize, usize)> = wire
        .sent()
        .iter()
        .map(|packet| (packet.len(), quic_size(packet)))
        .filter(|&(_, size)| size > MESSAGE)
        .collect();
    println!("a full UDP message took (wire, QUIC) sizes {carried:?}");
    assert!(!carried.is_empty());
    assert!(carried.iter().all(|&(wire, _)| wire == LINK_PACKET));

    // Bulk traffic fills link packets exactly, and never more. Every packet that could hold a
    // full-size datagram crossed as exactly a link packet.
    let tcp = pair.caller.forward_tcp(&pair.host_key, "ssh").await;
    let body = vec![7; 256 * 1024];
    let echoed = tcp_exchange(tcp.address(), &body).await.expect("echoed");
    assert_eq!(echoed.len(), b"ssh:".len() + body.len());
    for _ in 0..2 {
        next_proof(&link).await;
    }
    assert_eq!(link.health(), Health::Ready);
    let recorded = wire.recorded();
    assert_eq!(recorded.iter().map(Bytes::len).max(), Some(LINK_PACKET));
    assert!(
        recorded
            .iter()
            .all(|packet| packet.len() == LINK_PACKET || packet.len() < PAD_FROM)
    );
    assert_eq!(pair.caller.endpoint.rejected(), 0);
}
