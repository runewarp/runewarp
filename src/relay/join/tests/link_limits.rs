//! What links may take from the Relay and from each connection, and that they give it back.

use super::link_wire::{accept_line, cancel_line, close_line, closed, failed, open_line};
use super::*;

fn limits(max_pending_stream_opens: usize) -> RelayAdmissionLimits {
    RelayAdmissionLimits {
        max_pending_stream_opens,
        ..RelayAdmissionLimits::default()
    }
}

/// Open `request` and have `host` accept it as `context`.
async fn link(
    caller: &mut RawPeer,
    request: u64,
    target: &GeneratedEndpointIdentity,
    host: &mut RawPeer,
    context: u64,
) {
    caller.wire.send(&open_line(request, target, 5_000)).await;
    let offer = host.wire.line().await;
    assert!(
        offer.contains(&format!("\"context\":{context},")),
        "{offer}"
    );
    host.wire.send(&accept_line(context)).await;
    let opened = caller.wire.line().await;
    assert!(
        opened.contains(&format!("\"opened\",\"request\":{request},")),
        "{opened}"
    );
}

#[test]
fn link_setups_get_a_small_part_of_the_stream_open_permits() {
    for (stream_opens, links) in [
        (0, 0),
        (1, 0),
        (2, 1),
        (15, 1),
        (16, 1),
        (17, 2),
        (4_096, 256),
    ] {
        let admission = RelayAdmissionPolicy::new(limits(stream_opens));
        for _ in 0..2 {
            let held: Vec<_> = std::iter::from_fn(|| admission.try_admit_link()).collect();
            assert_eq!(held.len(), links, "P = {stream_opens}");
            // Links alone never leave Visitors without a permit.
            assert_eq!(
                admission.try_admit_pending_stream_open().is_ok(),
                stream_opens > 0,
                "P = {stream_opens}"
            );
        }
        // Visitors can take them all, and then no link starts.
        let visitors: Vec<_> =
            std::iter::from_fn(|| admission.try_admit_pending_stream_open().ok()).collect();
        assert_eq!(visitors.len(), stream_opens);
        assert!(admission.try_admit_link().is_none());
    }
    assert_eq!(RelayAdmissionLimits::default().max_links, 16_384);
}

#[tokio::test]
async fn visitors_pass_while_link_setups_hold_all_their_permits() {
    let (host, visited, caller) = (key(), key(), key());
    let harness = Harness::limited(
        &[
            tunnel("home", None, &[&host], Some(&[&caller])),
            tunnel("web", Some("web.example.test"), &[&visited], None),
        ],
        limits(17),
    );
    let mut silent = harness.join_raw(&host, PEER).await;
    let mut visited = harness.join(&visited, VISITOR).await;
    let mut caller = harness.join_raw(&caller, NONE).await;
    let opens: String = (1..=3)
        .map(|request| open_line(request, &host, 5_000))
        .collect();
    caller.wire.send(&opens).await;
    for _ in 1..=2 {
        assert!(silent.wire.line().await.contains("\"offer\""));
    }
    assert_eq!(caller.wire.line().await, failed(3, "busy"));
    let spare = harness.admission.try_admit_pending_stream_open();
    assert!(spare.is_ok(), "a Visitor still gets a permit");
    harness
        .visitor_reaches("web.example.test", &mut visited, b"through")
        .await;

    // An accepted link no longer counts as a setup.
    silent.wire.send(&accept_line(1)).await;
    assert!(caller.wire.line().await.contains("\"opened\""));
    link(&mut caller, 4, &host, &mut silent, 3).await;
}

#[tokio::test]
async fn every_way_a_setup_ends_gives_its_permits_back() {
    let (host, caller, short) = (key(), key(), key());
    let harness = Harness::limited(
        &[tunnel("home", None, &[&host], Some(&[&caller, &short]))],
        // One link setup at a time.
        limits(2),
    );
    let mut callee = harness.join_raw(&host, PEER).await;
    let mut caller = harness.join_raw(&caller, NONE).await;

    // Rejected.
    caller.wire.send(&open_line(1, &host, 5_000)).await;
    callee.wire.line().await;
    callee
        .wire
        .send("{\"type\":\"reject\",\"context\":1,\"reason\":\"unavailable\"}\n")
        .await;
    assert_eq!(caller.wire.line().await, failed(1, "unavailable"));

    // Timed out.
    caller.wire.send(&open_line(2, &host, 50)).await;
    assert_eq!(caller.wire.line().await, failed(2, "timeout"));
    for _ in 0..2 {
        callee.wire.line().await;
    }

    // Cancelled.
    caller.wire.send(&open_line(3, &host, 5_000)).await;
    callee.wire.line().await;
    caller.wire.send(&cancel_line(3)).await;
    assert_eq!(caller.wire.line().await, failed(3, "cancelled"));
    assert_eq!(callee.wire.line().await, closed(3));

    // The caller is gone.
    let mut leaving = harness.join_raw(&short, NONE).await;
    leaving.wire.send(&open_line(1, &host, 5_000)).await;
    callee.wire.line().await;
    drop(leaving);
    assert_eq!(callee.wire.line().await, closed(4));

    // Too large for the path.
    callee.relay_side.limit_packets(LINK_PACKET - 1);
    caller.wire.send(&open_line(4, &host, 5_000)).await;
    assert_eq!(caller.wire.line().await, failed(4, "too_small"));
    callee.relay_side.limit_packets(usize::MAX);

    // Committed, and the link ends.
    link(&mut caller, 5, &host, &mut callee, 5).await;
    caller.wire.send(&close_line(1)).await;
    assert_eq!(callee.wire.line().await, closed(5));

    // The host is gone.
    caller.wire.send(&open_line(6, &host, 5_000)).await;
    callee.wire.line().await;
    drop(callee);
    assert_eq!(caller.wire.line().await, failed(6, "unavailable"));
    harness.settled(1).await;

    let mut callee = harness.join_raw(&host, PEER).await;
    link(&mut caller, 7, &host, &mut callee, 1).await;
}

#[tokio::test]
async fn a_caller_holds_64_links() {
    let (host, caller, stranger) = (key(), key(), key());
    let harness = Harness::new(&[tunnel("home", None, &[&host], Some(&[&caller]))]);
    let mut callee = harness.join_raw(&host, PEER).await;
    let mut caller = harness.join_raw(&caller, NONE).await;
    for id in 1..=64 {
        link(&mut caller, id, &host, &mut callee, id).await;
    }
    caller.wire.send(&open_line(65, &host, 5_000)).await;
    assert_eq!(caller.wire.line().await, failed(65, "busy"));
    // Only a caller that is allowed to call learns that.
    caller.wire.send(&open_line(66, &stranger, 5_000)).await;
    assert_eq!(caller.wire.line().await, failed(66, "unavailable"));

    callee.wire.send(&close_line(9)).await;
    assert_eq!(caller.wire.line().await, closed(9));
    link(&mut caller, 67, &host, &mut callee, 65).await;
}

#[tokio::test]
async fn a_caller_waits_for_64_answers_at_most() {
    let (host, caller) = (key(), key());
    let harness = Harness::new(&[tunnel("home", None, &[&host], Some(&[&caller]))]);
    let mut callee = harness.join_raw(&host, PEER).await;
    let mut caller = harness.join_raw(&caller, NONE).await;
    let opens: String = (1..=64)
        .map(|request| open_line(request, &host, 5_000))
        .collect();
    caller.wire.send(&opens).await;
    for _ in 1..=64 {
        assert!(callee.wire.line().await.contains("\"offer\""));
    }
    caller.wire.send(&open_line(65, &host, 5_000)).await;
    caller.wire.closed().await;
    harness.settled(1).await;
}

/// A replica that holds all the links it may, and one more caller that may call its key.
struct FullHost {
    harness: Harness,
    key: GeneratedEndpointIdentity,
    host: RawPeer,
    callers: Vec<RawPeer>,
    late: RawPeer,
}

impl FullHost {
    async fn new() -> Self {
        let host_key = key();
        let keys: Vec<_> = (0..17).map(|_| key()).collect();
        let granted: Vec<_> = keys.iter().collect();
        let harness = Harness::new(&[tunnel("home", None, &[&host_key], Some(&granted))]);
        let mut host = harness.join_raw(&host_key, PEER).await;
        let mut callers = Vec::new();
        let mut context = 0;
        for caller in &keys[..16] {
            let mut caller = harness.join_raw(caller, NONE).await;
            for request in 1..=64 {
                context += 1;
                link(&mut caller, request, &host_key, &mut host, context).await;
            }
            callers.push(caller);
        }
        let late = harness.join_raw(&keys[16], NONE).await;
        Self {
            harness,
            key: host_key,
            host,
            callers,
            late,
        }
    }

    async fn open(&mut self, request: u64, timeout_ms: u64) {
        let open = open_line(request, &self.key, timeout_ms);
        self.late.wire.send(&open).await;
    }

    /// One whole caller leaves, and its links with it.
    async fn release(&mut self) {
        drop(self.callers.pop());
        for _ in 0..64 {
            assert!(self.host.wire.line().await.contains("\"close\""));
        }
    }
}

#[tokio::test]
async fn a_host_holds_1024_links() {
    let mut full = FullHost::new().await;
    full.open(1, 5_000).await;
    assert_eq!(full.late.wire.line().await, failed(1, "busy"));

    full.release().await;
    link(&mut full.late, 2, &full.key, &mut full.host, 1_025).await;
}

#[tokio::test]
async fn a_suspect_replica_is_better_than_a_full_one() {
    let mut full = FullHost::new().await;
    let mut spare = full.harness.join_raw(&full.key, PEER).await;
    // The spare one lets an offer time out.
    full.open(1, 50).await;
    assert!(spare.wire.line().await.contains("\"offer\""));
    assert_eq!(spare.wire.line().await, closed(1));
    assert!(full.late.wire.line().await.contains("\"failed\""));

    full.open(2, 5_000).await;
    let offer = tokio::select! {
        offer = spare.wire.line() => offer,
        answer = full.late.wire.line() => panic!("no offer: {answer}"),
    };
    assert!(offer.contains("\"offer\",\"context\":2,"), "{offer}");

    // With room again, the first one comes before the suspect.
    full.release().await;
    link(&mut full.late, 3, &full.key, &mut full.host, 1_025).await;
    spare.wire.send(&accept_line(2)).await;
    let opened = full.late.wire.line().await;
    assert!(opened.contains("\"opened\",\"request\":2,"), "{opened}");
}

#[tokio::test]
async fn a_full_replica_takes_no_time_from_another() {
    let mut full = FullHost::new().await;
    let mut spare = full.harness.join_raw(&full.key, PEER).await;
    full.open(1, 1_000).await;
    assert!(spare.wire.line().await.contains("\"offer\""));
    // Past half the time: a full replica is no alternative to keep it for.
    sleep(Duration::from_millis(600)).await;
    spare.wire.send(&accept_line(1)).await;
    let opened = full.late.wire.line().await;
    assert!(opened.contains("\"opened\",\"request\":1,"), "{opened}");
}

#[tokio::test]
async fn the_relay_bounds_all_links_together() {
    let (host, first, second) = (key(), key(), key());
    let harness = Harness::limited(
        &[tunnel("home", None, &[&host], Some(&[&first, &second]))],
        RelayAdmissionLimits {
            max_links: 2,
            ..RelayAdmissionLimits::default()
        },
    );
    let mut callee = harness.join_raw(&host, PEER).await;
    let mut first = harness.join_raw(&first, NONE).await;
    let mut second = harness.join_raw(&second, NONE).await;
    link(&mut first, 1, &host, &mut callee, 1).await;
    link(&mut second, 1, &host, &mut callee, 2).await;
    for caller in [&mut first, &mut second] {
        caller.wire.send(&open_line(2, &host, 5_000)).await;
        assert_eq!(caller.wire.line().await, failed(2, "busy"));
    }
    callee.wire.send(&close_line(1)).await;
    assert_eq!(first.wire.line().await, closed(1));
    link(&mut second, 3, &host, &mut callee, 3).await;
}
